package cassync

import (
	"context"
	"errors"
	"fmt"
	"os"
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
			if !errors.Is(err, cas.ErrMismatch) {
				return err
			}
			// Corrupt local blob: Store.Read removes a writable mismatch, then
			// re-fetch the authoritative copy from the hub and re-verify.
			if _, rerr := c.store.Read(id); rerr != nil && !errors.Is(rerr, cas.ErrMismatch) {
				return rerr
			}
			if c.store.Has(id) {
				return err
			}
			var repair objectSizes
			if aerr := repair.add(id, small.sizes[id]); aerr != nil {
				return aerr
			}
			if perr := c.pullChunks(ctx, lease, repair); perr != nil {
				return perr
			}
			if verr := c.verifyLocalBlob(id, small.sizes[id]); verr != nil {
				return verr
			}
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
		if err != nil || idx.FileID != id {
			return false
		}
		wantSize, ok := sizes[id]
		return ok && idx.FileSize == wantSize
	}
	if err := c.pullObjects(ctx, lease, ids, hasValidIndex, nil,
		func(id cas.Digest, raw []byte) error {
			// Chunk-index wire digests are the named FileID, not the hash
			// of the encoded index; structural validation happens below.
			fetched[id] = append([]byte(nil), raw...)
			return nil
		}); err != nil {
		return err
	}

	type resolvedIndex struct {
		idx   *cas.ChunkIndex
		raw   []byte
		fresh bool
	}
	validateDecoded := func(id cas.Digest, raw []byte) (*cas.ChunkIndex, error) {
		idx, err := cas.DecodeChunkIndex(raw)
		if err != nil {
			return nil, err
		}
		if idx.FileID != id || idx.FileSize != sizes[id] {
			return nil, fmt.Errorf("%w: chunk index for %s (%d bytes) names %s (%d bytes)", cas.ErrCorruptIndex, id, sizes[id], idx.FileID, idx.FileSize)
		}
		return idx, nil
	}
	resolved := make(map[cas.Digest]*resolvedIndex, len(ids))
	for _, id := range ids {
		if _, ok := sizes[id]; !ok {
			return fmt.Errorf("cassync: index %s: missing expected size", id)
		}
		if raw, ok := fetched[id]; ok {
			idx, err := validateDecoded(id, raw)
			if err != nil {
				return fmt.Errorf("cassync: index %s: %w", id, err)
			}
			resolved[id] = &resolvedIndex{idx: idx, raw: raw, fresh: true}
			continue
		}
		idx, err := c.store.ReadChunkIndex(id)
		if err != nil || idx.FileID != id || idx.FileSize != sizes[id] {
			raw, ferr := c.fetchIndexRaw(ctx, lease, id)
			if ferr != nil {
				return fmt.Errorf("cassync: index %s: %w", id, ferr)
			}
			idx, derr := validateDecoded(id, raw)
			if derr != nil {
				return fmt.Errorf("cassync: index %s: %w", id, derr)
			}
			fetched[id] = raw
			resolved[id] = &resolvedIndex{idx: idx, raw: raw, fresh: true}
			continue
		}
		resolved[id] = &resolvedIndex{idx: idx}
	}

	var chunks objectSizes
	for _, id := range ids {
		r := resolved[id]
		var local objectSizes
		addLocal := func(idx *cas.ChunkIndex) error {
			local = objectSizes{}
			for _, chunk := range idx.Chunks {
				if err := local.add(chunk.ID, uint64(chunk.Len)); err != nil {
					return err
				}
			}
			return nil
		}
		if err := addLocal(r.idx); err != nil {
			if r.fresh {
				return fmt.Errorf("cassync: index %s: %w", id, err)
			}
			raw, ferr := c.fetchIndexRaw(ctx, lease, id)
			if ferr != nil {
				return fmt.Errorf("cassync: index %s: %w", id, ferr)
			}
			idx, derr := validateDecoded(id, raw)
			if derr != nil {
				return fmt.Errorf("cassync: index %s: %w", id, derr)
			}
			fetched[id] = raw
			r.idx, r.raw, r.fresh = idx, raw, true
			if err := addLocal(idx); err != nil {
				return fmt.Errorf("cassync: index %s: %w", id, err)
			}
		}
		for _, cid := range local.ids {
			if err := chunks.add(cid, local.sizes[cid]); err != nil {
				return fmt.Errorf("cassync: index %s: %w", id, err)
			}
		}
	}
	refreshIndex := func(id cas.Digest, r *resolvedIndex) error {
		raw, err := c.fetchIndexRaw(ctx, lease, id)
		if err != nil {
			return err
		}
		idx, err := validateDecoded(id, raw)
		if err != nil {
			return err
		}
		r.idx, r.raw, r.fresh = idx, raw, true
		return nil
	}

	// A cached index may be decodable yet reference a chunk absent locally
	// and absent from the hub (a corrupted index digest). Probe only the
	// locally absent chunks so a genuinely missing but hub-present chunk is
	// still fetched with no index round-trip, while a hub-missing chunk
	// triggers a one-time re-fetch/replacement of the cached index.
	var absentChunks []cas.Digest
	for _, cid := range chunks.ids {
		if !c.store.Has(cid) {
			absentChunks = append(absentChunks, cid)
		}
	}
	if len(absentChunks) > 0 {
		hubMissing := make(map[cas.Digest]bool)
		for batch := range slices.Chunk(absentChunks, proto.MaxCASHaveDigests) {
			missing, err := c.missing(ctx, lease, batch)
			if err != nil {
				return err
			}
			for id, miss := range missing {
				if miss {
					hubMissing[id] = true
				}
			}
		}
		if len(hubMissing) > 0 {
			repaired := false
			for _, id := range ids {
				r := resolved[id]
				for _, chunk := range r.idx.Chunks {
					if !hubMissing[chunk.ID] {
						continue
					}
					if r.fresh {
						return fmt.Errorf("cassync: hub is missing %s", chunk.ID)
					}
					if err := refreshIndex(id, r); err != nil {
						return fmt.Errorf("cassync: index %s: %w", id, err)
					}
					repaired = true
					break
				}
			}
			if repaired {
				chunks = objectSizes{}
				for _, id := range ids {
					for _, chunk := range resolved[id].idx.Chunks {
						if err := chunks.add(chunk.ID, uint64(chunk.Len)); err != nil {
							return fmt.Errorf("cassync: index %s: %w", id, err)
						}
					}
				}
			}
		}
	}
	if err := c.pullChunks(ctx, lease, chunks); err != nil {
		return err
	}

	repairWithIndex := func(id cas.Digest, r *resolvedIndex, raw []byte, idx *cas.ChunkIndex) error {
		var need objectSizes
		for _, chunk := range idx.Chunks {
			if !c.validLocalObject(chunk.ID) {
				if err := need.add(chunk.ID, uint64(chunk.Len)); err != nil {
					return err
				}
			}
		}
		if len(need.ids) > 0 {
			if err := c.pullChunks(ctx, lease, need); err != nil {
				return err
			}
		}
		if err := c.store.PutChunkIndex(id, raw); err != nil {
			return err
		}
		r.idx, r.raw, r.fresh = idx, raw, true
		return nil
	}
	repair := func(id cas.Digest, r *resolvedIndex) error {
		raw, err := c.fetchIndexRaw(ctx, lease, id)
		if err != nil {
			return err
		}
		idx, err := validateDecoded(id, raw)
		if err != nil {
			return err
		}
		return repairWithIndex(id, r, raw, idx)
	}
	for _, id := range ids {
		r := resolved[id]
		if r.fresh {
			if err := c.store.PutChunkIndex(id, r.raw); err != nil {
				if !errors.Is(err, cas.ErrMismatch) && !errors.Is(err, cas.ErrCorruptIndex) && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("cassync: index %s: %w", id, err)
				}
				if rerr := repairWithIndex(id, r, r.raw, r.idx); rerr != nil {
					return fmt.Errorf("cassync: index %s: %w", id, rerr)
				}
			}
			continue
		}
		err := c.store.VerifyChunkIndex(id)
		if err == nil {
			continue
		}
		if !errors.Is(err, cas.ErrMismatch) && !errors.Is(err, cas.ErrCorruptIndex) && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cassync: index %s: %w", id, err)
		}
		if rerr := repair(id, r); rerr != nil {
			return fmt.Errorf("cassync: index %s: %w", id, rerr)
		}
	}
	return nil
}

// fetchIndexRaw fetches one chunk-index payload directly from the hub,
// bypassing the local-presence check so a decodable-but-wrong cached index
// can be replaced with the hub's authoritative copy.
func (c *Client) fetchIndexRaw(ctx context.Context, lease proto.JobEpoch, id cas.Digest) ([]byte, error) {
	var raw []byte
	if err := c.pullObjects(ctx, lease, []cas.Digest{id},
		func(cas.Digest) bool { return false }, nil,
		func(_ cas.Digest, body []byte) error {
			raw = append([]byte(nil), body...)
			return nil
		}); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("cassync: hub returned no chunk index for %s", id)
	}
	return raw, nil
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
	if got != id {
		return fmt.Errorf("%w: want %s, got %s", cas.ErrMismatch, id, got)
	}
	if err := checkSize(id, size, uint64(n)); err != nil {
		return err
	}
	return nil
}

// validLocalObject reports whether id is present locally and its stored bytes
// still hash to id. A corrupt writable object is removed (Store.Read deletes
// hash mismatches) so the caller can re-fetch the hub's authoritative copy.
func (c *Client) validLocalObject(id cas.Digest) bool {
	if !c.store.Has(id) {
		return false
	}
	err := c.store.Verify(id)
	if err == nil {
		return true
	}
	if errors.Is(err, cas.ErrMismatch) {
		_, _ = c.store.Read(id)
	}
	return false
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
