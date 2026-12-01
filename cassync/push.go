package cassync

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/proto"
)

// CheckpointMeta identifies the turn and its originating event. Reuse the
// idempotency key with the same workspace and metadata when retrying a turn.
type CheckpointMeta struct {
	TurnSeq        uint64
	SourceEventID  string
	IdempotencyKey string
	// CommitBody optionally supplies the Git commit bytes after tree and
	// parent headers. The default is deterministic.
	CommitBody []byte
}

// CaptureAndPushDelta captures a quiesced workspace and advances the job's
// checkpoint. A parent, when supplied, identifies an existing hub snapshot.
func (c *Client) CaptureAndPushDelta(ctx context.Context, jobID string, leaseEpoch uint64, workDir string, parentSnapshot *cas.Digest, meta CheckpointMeta) (cas.Digest, error) {
	target, err := proto.CheckpointTarget(jobID)
	if err != nil {
		return cas.Digest{}, err
	}
	req := proto.CheckpointRequest{
		LeaseEpoch: leaseEpoch, TurnSeq: meta.TurnSeq,
		SourceEventID: meta.SourceEventID, IdempotencyKey: meta.IdempotencyKey,
	}
	snap := cas.Snapshot{CommitBody: meta.CommitBody}
	if snap.CommitBody == nil {
		snap.CommitBody = []byte("author Spawn <spawn@localhost> 0 +0000\ncommitter Spawn <spawn@localhost> 0 +0000\n\nSpawn checkpoint\n")
	}
	if parentSnapshot != nil {
		snap.Parents = []cas.Digest{*parentSnapshot}
		req.ParentSnapshot = parentSnapshot.String()
	}

	plan := uploadPlan{seen: make(map[cas.Digest]bool)}
	snap.Tree, err = c.captureWorkspace(ctx, workDir, &plan)
	if err != nil {
		return cas.Digest{}, err
	}
	snapshot, err := c.store.PutSnapshot(&snap)
	if err != nil {
		return cas.Digest{}, err
	}
	req.Snapshot = snapshot.String()
	if err := req.Validate(); err != nil {
		return cas.Digest{}, err
	}
	plan.add(snapshot, proto.CASSnapshot)
	lease := proto.JobEpoch{JobID: jobID, LeaseEpoch: leaseEpoch}

	for batch := range slices.Chunk(plan.ordered(), proto.MaxCASHaveDigests) {
		ids := make([]cas.Digest, 0, len(batch))
		for _, obj := range batch {
			ids = append(ids, obj.id)
		}
		missing, err := c.missing(ctx, lease, ids)
		if err != nil {
			return snapshot, err
		}
		for _, obj := range batch {
			if missing[obj.id] {
				if err := c.put(ctx, lease, obj); err != nil {
					return snapshot, fmt.Errorf("cassync: push %s: %w", obj.id, err)
				}
			}
		}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return snapshot, err
	}
	_, err = c.do(ctx, http.MethodPost, target, body, proto.MaxResponseBody, true)
	return snapshot, err
}

type uploadObject struct {
	id   cas.Digest
	kind proto.CASObjectKind
}

type uploadPlan struct {
	seen     map[cas.Digest]bool
	chunks   []uploadObject
	indexes  []uploadObject
	metadata []uploadObject
}

func (p *uploadPlan) add(id cas.Digest, kind proto.CASObjectKind) {
	if p.seen[id] {
		return
	}
	p.seen[id] = true
	obj := uploadObject{id, kind}
	switch kind {
	case proto.CASChunk:
		p.chunks = append(p.chunks, obj)
	case proto.CASChunkIndex:
		p.indexes = append(p.indexes, obj)
	default:
		p.metadata = append(p.metadata, obj)
	}
}

func (p *uploadPlan) ordered() []uploadObject {
	return slices.Concat(p.chunks, p.indexes, p.metadata)
}

func (c *Client) put(ctx context.Context, lease proto.JobEpoch, obj uploadObject) error {
	var raw []byte
	var err error
	if obj.kind == proto.CASChunkIndex {
		idx, readErr := c.store.ReadChunkIndex(obj.id)
		if readErr != nil {
			return readErr
		}
		raw, err = idx.Encode()
	} else {
		raw, err = c.store.Read(obj.id)
	}
	if err != nil {
		return err
	}
	target, err := proto.CASObjectTarget(obj.id.String(), lease, obj.kind)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPut, target, raw, proto.MaxResponseBody, false)
	return err
}

func (c *Client) captureWorkspace(ctx context.Context, workDir string, plan *uploadPlan) (cas.Digest, error) {
	fi, err := os.Lstat(workDir)
	if err != nil {
		return cas.Digest{}, err
	}
	if !fi.IsDir() {
		return cas.Digest{}, fmt.Errorf("cassync: workspace %q must be a plain directory", workDir)
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return cas.Digest{}, err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil {
		return cas.Digest{}, err
	}
	if !os.SameFile(fi, opened) {
		return cas.Digest{}, fmt.Errorf("cassync: workspace %q changed during capture", workDir)
	}
	return c.captureTree(ctx, root, ".", plan)
}

func (c *Client) captureTree(ctx context.Context, root *os.Root, dir string, plan *uploadPlan) (cas.Digest, error) {
	if err := ctx.Err(); err != nil {
		return cas.Digest{}, err
	}
	children, err := fs.ReadDir(root.FS(), dir)
	if err != nil {
		return cas.Digest{}, err
	}
	entries := make([]cas.TreeEntry, 0, len(children))
	for _, child := range children {
		if err := ctx.Err(); err != nil {
			return cas.Digest{}, err
		}
		name := child.Name()
		if strings.EqualFold(name, ".git") && (child.IsDir() || child.Type().IsRegular()) {
			continue
		}
		if !cas.IsValidEntryName([]byte(name)) {
			return cas.Digest{}, fmt.Errorf("cassync: invalid workspace name %q", name)
		}
		path := filepath.Join(dir, name)
		entry, err := c.captureEntry(ctx, root, path, child, plan)
		if err != nil {
			return cas.Digest{}, fmt.Errorf("cassync: capture %s: %w", path, err)
		}
		if entry.Kind != 0 {
			entries = append(entries, entry)
		}
	}
	tree, err := cas.NewTree(entries)
	if err != nil {
		return cas.Digest{}, err
	}
	id, err := c.store.PutTree(tree)
	if err == nil && (dir == "." || id != cas.EmptyTreeDigest()) {
		plan.add(id, proto.CASTree)
	}
	return id, err
}

func (c *Client) captureEntry(ctx context.Context, root *os.Root, path string, child fs.DirEntry, plan *uploadPlan) (cas.TreeEntry, error) {
	name := []byte(child.Name())
	switch mode := child.Type(); {
	case mode.IsDir():
		id, err := c.captureTree(ctx, root, path, plan)
		if err != nil || id == cas.EmptyTreeDigest() {
			return cas.TreeEntry{}, err
		}
		return cas.NewDirEntry(name, id), nil
	case mode&os.ModeSymlink != 0:
		target, err := root.Readlink(path)
		if err != nil {
			return cas.TreeEntry{}, err
		}
		id, err := c.store.PutBytes(cas.NSBlob, []byte(target))
		if err != nil {
			return cas.TreeEntry{}, err
		}
		plan.add(id, proto.CASChunk)
		return cas.NewSymlinkEntry(name, id, uint64(len(target))), nil
	case mode.IsRegular():
		blob, mode, err := c.captureFile(ctx, root, path, child, plan)
		if err != nil {
			return cas.TreeEntry{}, err
		}
		if mode.Perm()&0o111 != 0 {
			return cas.NewExecutableEntry(name, blob.Digest, blob.Size), nil
		}
		return cas.NewFileEntry(name, blob.Digest, blob.Size), nil
	default:
		return cas.TreeEntry{}, fmt.Errorf("unsupported file mode %s", mode)
	}
}

func (c *Client) captureFile(ctx context.Context, root *os.Root, path string, child fs.DirEntry, plan *uploadPlan) (cas.StoredBlob, os.FileMode, error) {
	fi, err := child.Info()
	if err != nil {
		return cas.StoredBlob{}, 0, err
	}
	f, err := root.OpenFile(path, os.O_RDONLY|captureOpenFlags, 0)
	if err != nil {
		return cas.StoredBlob{}, 0, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return cas.StoredBlob{}, 0, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(fi, opened) {
		return cas.StoredBlob{}, 0, fmt.Errorf("file changed during capture")
	}
	r := captureReader{ctx, f}
	var blob cas.StoredBlob
	if opened.Size() <= cas.ChunkMax {
		raw, err := io.ReadAll(io.LimitReader(r, opened.Size()+1))
		if err != nil {
			return cas.StoredBlob{}, 0, err
		}
		blob.Digest, err = c.store.PutBytes(cas.NSBlob, raw)
		if err != nil {
			return cas.StoredBlob{}, 0, err
		}
		blob.Size = uint64(len(raw))
	} else {
		blob, err = c.store.PutBlob(cas.NSBlob, r)
		if err != nil {
			return cas.StoredBlob{}, 0, err
		}
	}
	after, err := f.Stat()
	if err != nil {
		return cas.StoredBlob{}, 0, err
	}
	if blob.Size != uint64(opened.Size()) || after.Size() != opened.Size() || after.ModTime() != opened.ModTime() || after.Mode() != opened.Mode() {
		return cas.StoredBlob{}, 0, fmt.Errorf("file changed during capture")
	}

	if blob.Chunked {
		idx, err := c.store.ReadChunkIndex(blob.Digest)
		if err != nil {
			return cas.StoredBlob{}, 0, err
		}
		for _, chunk := range idx.Chunks {
			plan.add(chunk.ID, proto.CASChunk)
		}
		plan.add(blob.Digest, proto.CASChunkIndex)
	} else {
		plan.add(blob.Digest, proto.CASChunk)
	}
	return blob, opened.Mode(), nil
}

type captureReader struct {
	ctx context.Context
	r   io.Reader
}

func (r captureReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
