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
	// Reject an invalid turn sequence or event key before scanning the
	// workspace or writing any CAS object.
	if err := req.ValidateIdentity(); err != nil {
		return cas.Digest{}, err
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
	var symlinks []cas.SymlinkTarget
	snap.Tree, err = c.captureWorkspace(ctx, workDir, &plan, &symlinks)
	if err != nil {
		return cas.Digest{}, err
	}
	// Enforce the exact restore-side symlink containment and chain rules
	// before the snapshot is persisted or anything is uploaded, so a
	// checkpoint that takeover could not restore is never saved.
	if err := cas.ValidateSymlinkChains(symlinks); err != nil {
		return cas.Digest{}, fmt.Errorf("cassync: workspace symlink chain: %w", err)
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

	// Probe presence for the whole ordered plan in the existing bounded
	// have batches. The probes are independent of upload ordering.
	missing := make(map[cas.Digest]bool)
	for batch := range slices.Chunk(plan.ordered(), proto.MaxCASHaveDigests) {
		ids := make([]cas.Digest, 0, len(batch))
		for _, obj := range batch {
			ids = append(ids, obj.id)
		}
		part, err := c.missing(ctx, lease, ids)
		if err != nil {
			return snapshot, err
		}
		for id, isMissing := range part {
			missing[id] = isMissing
		}
	}
	// Upload in strict dependency waves. Each stage is fully drained via
	// SCB1 batches (up to four parallel requests per wave) or the bounded
	// single-object worker pool before the next stage starts:
	//   Chunk/Blob objects  ->  ChunkIndex objects  ->  Tree objects
	//   ->  Snapshot/Commit objects.
	// Tree order inside the tree stage is capture post-order (children
	// first), which the framed batch preserves per group.
	for _, stage := range plan.stages() {
		var todo []uploadObject
		for _, obj := range stage {
			if missing[obj.id] {
				todo = append(todo, obj)
			}
		}
		if err := c.putObjects(ctx, lease, todo); err != nil {
			return snapshot, err
		}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return snapshot, err
	}
	raw, err := c.do(ctx, http.MethodPost, target, body, proto.MaxResponseBody, true)
	if err != nil {
		return snapshot, err
	}
	var ack proto.CheckpointResponse
	if err := proto.ValidateJSON(raw); err != nil {
		return snapshot, fmt.Errorf("cassync: checkpoint response: %w", err)
	}
	if err := json.Unmarshal(raw, &ack); err != nil {
		return snapshot, fmt.Errorf("cassync: checkpoint response: %w", err)
	}
	if err := ack.ValidateFor(req, jobID); err != nil {
		return snapshot, fmt.Errorf("cassync: checkpoint response: %w", err)
	}
	return snapshot, nil
}

type uploadObject struct {
	id   cas.Digest
	kind proto.CASObjectKind
}

type uploadPlan struct {
	seen map[cas.Digest]bool
	// chunks holds ordinary file blobs and FastCDC chunks (the node's
	// CASChunk kind covers both, per the proto kind doc comment).
	chunks []uploadObject
	// indexes holds spawn-chunks-v1 index records keyed by FileID.
	indexes []uploadObject
	// trees holds directory/tree objects in capture post-order (child
	// trees are added before their parents).
	trees []uploadObject
	// snapshots holds the checkpoint snapshot(s); exactly one per push.
	snapshots []uploadObject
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
	case proto.CASTree:
		p.trees = append(p.trees, obj)
	case proto.CASSnapshot:
		p.snapshots = append(p.snapshots, obj)
	}
}

// ordered returns every planned object in probe order: dependency groups
// concatenated (chunks, indexes, trees, snapshots). The /cas/have probes
// chunk this sequence at MaxCASHaveDigests.
func (p *uploadPlan) ordered() []uploadObject {
	return slices.Concat(p.chunks, p.indexes, p.trees, p.snapshots)
}

// stages returns the strict upload waves in dependency order. Each wave is
// drained before the next begins.
func (p *uploadPlan) stages() [][]uploadObject {
	return [][]uploadObject{p.chunks, p.indexes, p.trees, p.snapshots}
}

func (c *Client) put(ctx context.Context, lease proto.JobEpoch, obj uploadObject) error {
	raw, err := c.objectRaw(obj)
	if err != nil {
		return err
	}
	target, err := proto.CASObjectTarget(obj.id.String(), lease, obj.kind)
	if err != nil {
		return err
	}
	ackRaw, err := c.do(ctx, http.MethodPut, target, raw, proto.MaxResponseBody, false)
	if err != nil {
		return err
	}
	var ack proto.CASObjectPutResponse
	if err := proto.ValidateJSON(ackRaw); err != nil {
		return fmt.Errorf("cas object put %s ack: %w", obj.id, err)
	}
	if err := json.Unmarshal(ackRaw, &ack); err != nil {
		return fmt.Errorf("cas object put %s ack: %w", obj.id, err)
	}
	if err := ack.ValidateAck(obj.id.String(), uint64(len(raw))); err != nil {
		return err
	}
	return nil
}

func (c *Client) captureWorkspace(ctx context.Context, workDir string, plan *uploadPlan, links *[]cas.SymlinkTarget) (cas.Digest, error) {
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
	return c.captureTree(ctx, root, ".", nil, 0, plan, links)
}

func (c *Client) captureTree(ctx context.Context, root *os.Root, dir string, relParts []string, depth int, plan *uploadPlan, links *[]cas.SymlinkTarget) (cas.Digest, error) {
	if err := ctx.Err(); err != nil {
		return cas.Digest{}, err
	}
	// Same bound as internal/cas materialization (root tree is depth 0).
	if depth > cas.MaxMaterializeDepth {
		return cas.Digest{}, fmt.Errorf("cassync: workspace tree depth exceeds %d", cas.MaxMaterializeDepth)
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
		childRelParts := make([]string, 0, len(relParts)+1)
		childRelParts = append(childRelParts, relParts...)
		childRelParts = append(childRelParts, name)
		childRelSlash := strings.Join(childRelParts, "/")
		path := filepath.Join(dir, name)
		entry, err := c.captureEntry(ctx, root, path, child, relParts, childRelParts, childRelSlash, depth, plan, links)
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

func (c *Client) captureEntry(ctx context.Context, root *os.Root, path string, child fs.DirEntry, dirParts, childRelParts []string, childRelSlash string, depth int, plan *uploadPlan, links *[]cas.SymlinkTarget) (cas.TreeEntry, error) {
	name := []byte(child.Name())
	switch mode := child.Type(); {
	case mode.IsDir():
		id, err := c.captureTree(ctx, root, path, childRelParts, depth+1, plan, links)
		if err != nil || id == cas.EmptyTreeDigest() {
			return cas.TreeEntry{}, err
		}
		return cas.NewDirEntry(name, id), nil
	case mode&os.ModeSymlink != 0:
		target, err := root.Readlink(path)
		if err != nil {
			return cas.TreeEntry{}, err
		}
		// Fail closed with the exact restore-side rule before the target
		// bytes are even stored: absolute or escaping links would produce a
		// checkpoint that MaterializeTree rejects on takeover.
		if err := cas.ValidateSymlinkTarget(dirParts, []byte(target)); err != nil {
			return cas.TreeEntry{}, fmt.Errorf("symlink %s -> %q: %w", childRelSlash, target, err)
		}
		id, err := c.store.PutBytes(cas.NSBlob, []byte(target))
		if err != nil {
			return cas.TreeEntry{}, err
		}
		plan.add(id, proto.CASChunk)
		*links = append(*links, cas.SymlinkTarget{
			RelPath: childRelSlash,
			Dir:     slices.Clone(dirParts),
			Target:  filepath.ToSlash(target),
		})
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
