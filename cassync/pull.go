package cassync

import (
	"context"
	"fmt"
	"slices"

	"github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/proto"
)

// PullSnapshot fills the local CAS for the selected snapshot's workspace tree.
// The snapshot keeps its parent references for lineage.
func (c *Client) PullSnapshot(ctx context.Context, lease proto.JobEpoch, snapshot cas.Digest) error {
	if _, err := proto.CASObjectTarget(snapshot.String(), lease, ""); err != nil {
		return err
	}
	if err := c.pullObjects(ctx, lease, []cas.Digest{snapshot}, c.store.Has, nil,
		func(id cas.Digest, raw []byte) error {
			return c.storeMetadata(id, raw, proto.CASSnapshot)
		}); err != nil {
		return err
	}
	snap, err := c.store.ReadSnapshot(snapshot)
	if err != nil {
		return err
	}

	seenTrees := map[cas.Digest]bool{snap.Tree: true}
	var blobs objectSizes
	for level := []cas.Digest{snap.Tree}; len(level) != 0; {
		if err := c.pullObjects(ctx, lease, level, c.store.Has, nil,
			func(id cas.Digest, raw []byte) error {
				return c.storeMetadata(id, raw, proto.CASTree)
			}); err != nil {
			return err
		}
		var next []cas.Digest
		for _, id := range level {
			tree, err := c.store.ReadTree(id)
			if err != nil {
				return err
			}
			for _, entry := range tree.Entries {
				child, ok := entry.Digest()
				if !ok { // Gitlinks carry Git OIDs, not D6 digests.
					continue
				}
				if entry.Kind == cas.TreeEntryDir {
					if !seenTrees[child] {
						next = append(next, child)
						seenTrees[child] = true
					}
				} else if err := blobs.add(child, entry.Size); err != nil {
					return err
				}
			}
		}
		level = next
	}

	var small objectSizes
	var large []cas.Digest
	for _, id := range blobs.ids {
		if blobs.sizes[id] <= cas.ChunkMax {
			if err := small.add(id, blobs.sizes[id]); err != nil {
				return err
			}
		} else {
			large = append(large, id)
		}
	}
	var verifyLocal []cas.Digest
	for _, id := range small.ids {
		if c.store.Has(id) {
			verifyLocal = append(verifyLocal, id)
		}
	}
	if err := c.pullChunks(ctx, lease, small); err != nil {
		return err
	}
	for _, id := range verifyLocal {
		if err := c.verifyLocalBlob(id, small.sizes[id]); err != nil {
			return err
		}
	}
	// Bound the number of index payloads held until their chunks arrive.
	for batch := range slices.Chunk(large, 16) {
		if err := c.pullIndexes(ctx, lease, batch, blobs.sizes); err != nil {
			return err
		}
	}
	return nil
}

// pullObjects fetches absent objects for one logical level. It first asks
// /cas/have in bounded chunks (preserving the existing probe batching), then
// downloads the confirmed-present objects through SCB1 batch-get or the
// concurrent single-object pool and streams each raw payload to handle as
// each group/object completes.
func (c *Client) pullObjects(ctx context.Context, lease proto.JobEpoch, ids []cas.Digest,
	has func(cas.Digest) bool, sizes map[cas.Digest]uint64,
	handle func(id cas.Digest, raw []byte) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var absent []cas.Digest
	for _, id := range ids {
		if !has(id) {
			absent = append(absent, id)
		}
	}
	for batch := range slices.Chunk(absent, proto.MaxCASHaveDigests) {
		missing, err := c.missing(ctx, lease, batch)
		if err != nil {
			return err
		}
		for _, id := range batch {
			if missing[id] {
				return fmt.Errorf("cassync: hub is missing %s", id)
			}
		}
		if err := c.getObjects(ctx, lease, batch, sizes, func(id cas.Digest, raw []byte) error {
			if err := handle(id, raw); err != nil {
				return fmt.Errorf("cassync: pull %s: %w", id, err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// storeMetadata verifies a tree/snapshot payload's content hash and decodes
// it before publishing it in the tree namespace.
func (c *Client) storeMetadata(id cas.Digest, raw []byte, kind proto.CASObjectKind) error {
	if err := checkDigest(id, raw); err != nil {
		return err
	}
	switch kind {
	case proto.CASSnapshot:
		if _, err := cas.DecodeSnapshot(raw); err != nil {
			return err
		}
	case proto.CASTree:
		if _, err := cas.DecodeTree(raw); err != nil {
			return err
		}
	}
	_, err := c.store.PutBytes(cas.NSTree, raw)
	return err
}

func (c *Client) pullIndexes(ctx context.Context, lease proto.JobEpoch, ids []cas.Digest, sizes map[cas.Digest]uint64) error {
	fetched := make(map[cas.Digest][]byte)
	hasValidIndex := func(id cas.Digest) bool {
		if !c.store.HasChunkIndex(id) {
			return false
		}
		idx, err := c.store.ReadChunkIndex(id)
		if err != nil {
			return false
		}
		wantSize, ok := sizes[id]
		return ok && idx.FileSize == wantSize
	}
	if err := c.pullObjects(ctx, lease, ids, hasValidIndex, nil,
		func(id cas.Digest, raw []byte) error {
			// Chunk-index wire digests are the named FileID, not the hash
			// of the encoded index; structural validation happens below.
			fetched[id] = raw
			return nil
		}); err != nil {
		return err
	}

	var chunks objectSizes
	for _, id := range ids {
		var idx *cas.ChunkIndex
		var err error
		if raw, ok := fetched[id]; ok {
			idx, err = cas.DecodeChunkIndex(raw)
		} else {
			idx, err = c.store.ReadChunkIndex(id)
		}
		if err != nil {
			return fmt.Errorf("cassync: index %s: %w", id, err)
		}
		if idx.FileID != id || idx.FileSize != sizes[id] {
			return fmt.Errorf("%w: chunk index for %s (%d bytes) names %s (%d bytes)", cas.ErrCorruptIndex, id, sizes[id], idx.FileID, idx.FileSize)
		}
		for _, chunk := range idx.Chunks {
			if err := chunks.add(chunk.ID, uint64(chunk.Len)); err != nil {
				return err
			}
		}
	}
	if err := c.pullChunks(ctx, lease, chunks); err != nil {
		return err
	}
	for _, id := range ids {
		var err error
		if raw, ok := fetched[id]; ok {
			err = c.store.PutChunkIndex(id, raw)
		} else {
			err = c.store.VerifyChunkIndex(id)
		}
		if err != nil {
			return fmt.Errorf("cassync: index %s: %w", id, err)
		}
	}
	return nil
}

func (c *Client) pullChunks(ctx context.Context, lease proto.JobEpoch, chunks objectSizes) error {
	return c.pullObjects(ctx, lease, chunks.ids, c.store.Has, chunks.sizes,
		func(id cas.Digest, raw []byte) error {
			size := chunks.sizes[id]
			if err := checkSize(id, size, uint64(len(raw))); err != nil {
				return err
			}
			if err := checkDigest(id, raw); err != nil {
				return err
			}
			_, err := c.store.PutBytes(cas.NSBlob, raw)
			return err
		})
}

func (c *Client) verifyLocalBlob(id cas.Digest, size uint64) error {
	f, err := c.store.OpenObject(id)
	if err != nil {
		return err
	}
	defer f.Close()
	got, n, err := cas.SHA256Reader(f)
	if err != nil {
		return err
	}
	if err := checkSize(id, size, uint64(n)); err != nil {
		return err
	}
	if got != id {
		return fmt.Errorf("%w: want %s, got %s", cas.ErrMismatch, id, got)
	}
	return nil
}

type objectSizes struct {
	ids   []cas.Digest
	sizes map[cas.Digest]uint64
}

func (o *objectSizes) add(id cas.Digest, size uint64) error {
	if old, exists := o.sizes[id]; exists {
		return checkSize(id, old, size)
	}
	if o.sizes == nil {
		o.sizes = make(map[cas.Digest]uint64)
	}
	o.ids = append(o.ids, id)
	o.sizes[id] = size
	return nil
}

func checkSize(id cas.Digest, want, got uint64) error {
	if want != got {
		return fmt.Errorf("%w: %s has size %d, expected %d", cas.ErrBadFormat, id, got, want)
	}
	return nil
}

func checkDigest(want cas.Digest, raw []byte) error {
	if got := cas.SHA256Of(raw); got != want {
		return fmt.Errorf("%w: want %s, got %s", cas.ErrMismatch, want, got)
	}
	return nil
}
