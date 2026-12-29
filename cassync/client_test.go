package cassync

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

var testLease = proto.JobEpoch{JobID: "job-cas-0001", LeaseEpoch: 7}

type testSigner struct {
	key  ed25519.PrivateKey
	boot string

	mu  sync.Mutex
	seq uint64
}

func (s *testSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	return proto.NewSignedRequest(s.key, method, target, proto.KeyID(s.key.Public().(ed25519.PublicKey)), s.boot, seq, 1234, body)
}

type hubStats struct {
	probes, gets, puts, getBytes, putBytes int
	batchSizes                             []int
	checkpoints                            []proto.CheckpointRequest
	// SCB1 batch route accounting (objects counted per entry so the
	// existing gets/puts/bytes assertions stay route-agnostic).
	batchGetRequests, batchPutRequests int
	batchGetSizes, batchPutSizes       []int
	batchGetObjects, batchPutObjects   int
	batchGetBytes, batchPutBytes       int
}

type testHub struct {
	mu      sync.Mutex
	store   *cas.Store
	server  *httptest.Server
	primary ed25519.PrivateKey
	nodes   map[string]ed25519.PublicKey
	lastSeq map[string]uint64
	// seenSeq is the replay cache per node boot: concurrent SCB1 batches
	// and the fallback pool sign consecutive sequences whose requests may
	// arrive out of order, so the fake rejects an exact repeated seq
	// (replay) instead of requiring strict arrival order.
	seenSeq          map[string]map[uint64]struct{}
	stats            hubStats
	replace          map[cas.Digest][]byte
	tamperHave       bool
	failPut          bool
	badPutAck        bool
	badCheckpointAck bool
	// batchEnabled serves the SCB1 routes; when false the batch routes
	// answer 400 "unexpected" so clients exercise the fallback pool.
	batchEnabled bool
	// batchRTT delays every batch request by this much (RTT simulation).
	batchRTT time.Duration
	// singleRTT delays every single-object GET/PUT by this much (the
	// serial baseline of the 200-object benchmark).
	singleRTT time.Duration
	// batchGetStatus, when nonzero, makes batch-get answer that status
	// (used for the 404/400 fallback test).
	batchGetStatus int
	// batchPutStatus, when nonzero, makes batch-put answer that status.
	batchPutStatus int
	// truncateOnce maps a digest text to the number of batch-get rounds
	// that must answer status=2 (truncated_retry) before serving it.
	truncateOnce map[string]int
	// truncateAlways makes every batch-get entry truncated_retry (the
	// zero-progress infinite-loop guard test).
	truncateAlways bool
}

func newTestHub(t *testing.T) *testHub {
	t.Helper()
	_, primary, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &testHub{
		store: openTestStore(t), primary: primary, nodes: map[string]ed25519.PublicKey{},
		lastSeq: map[string]uint64{}, seenSeq: map[string]map[uint64]struct{}{},
		replace: map[cas.Digest][]byte{},
		// The shared hub speaks SCB1 by default so the broad parity suite
		// exercises batch pull/push; dedicated fallback tests flip this off.
		batchEnabled: true,
	}
	h.server = httptest.NewServer(h)
	t.Cleanup(h.server.Close)
	return h
}

func openTestStore(t *testing.T) *cas.Store {
	t.Helper()
	s, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (h *testHub) client(t *testing.T, s *cas.Store) *Client {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.nodes[proto.KeyID(pub)] = pub
	h.mu.Unlock()
	gw, err := transport.ParseGateway(h.server.URL, h.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{Store: s, Gateway: gw, Signer: &testSigner{key: key, boot: strings.Repeat("a", 32)}, Primary: h.primary.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (h *testHub) takeStats() hubStats {
	h.mu.Lock()
	defer h.mu.Unlock()
	stats := h.stats
	h.stats = hubStats{}
	return stats
}

func (h *testHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// Batch-put bodies can be several MiB (client groups up to 8 MiB of
	// payload); read the full framed cap so signature verification sees the
	// complete body. Single-object bodies stay at most ChunkMax.
	raw, err := io.ReadAll(io.LimitReader(r.Body, proto.MaxCASBatchBody+1))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	key := h.nodes[r.Header.Get(proto.HeaderNodeID)]
	env, err := proto.CheckRequest(&proto.RawRequest{Method: r.Method, Target: r.RequestURI, Header: r.Header, Body: raw}, key)
	if err != nil {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	// Replay protection for the fake: reject a sequence number already
	// seen for this node, while tolerating out-of-order arrival of
	// consecutive seqs from concurrent batch/pool requests.
	seen := h.seenSeq[env.NodeID]
	if seen == nil {
		seen = map[uint64]struct{}{}
		h.seenSeq[env.NodeID] = seen
	}
	if _, dup := seen[env.Seq]; dup {
		http.Error(w, "replayed sequence", http.StatusUnauthorized)
		return
	}
	seen[env.Seq] = struct{}{}
	if env.Seq > h.lastSeq[env.NodeID] {
		h.lastSeq[env.NodeID] = env.Seq
	}

	err = h.handle(w, r, env, raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}

func (h *testHub) handle(w http.ResponseWriter, r *http.Request, env proto.Envelope, raw []byte) error {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == proto.CASBatchGetPath:
		return h.handleBatchGet(w, r, env, raw)
	case r.Method == http.MethodPut && r.URL.Path == proto.CASBatchPutPath:
		return h.handleBatchPut(w, r, env, raw)
	case r.Method == http.MethodPost && r.URL.Path == proto.CASHavePath:
		var req proto.CASHaveRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return err
		}
		if err := req.Validate(); err != nil {
			return err
		}
		if req.JobEpoch != testLease {
			return errors.New("fenced have")
		}
		h.stats.probes++
		h.stats.batchSizes = append(h.stats.batchSizes, len(req.Digests))
		res := proto.CASHaveResponse{Have: []string{}, Missing: []string{}}
		for _, text := range req.Digests {
			id, err := cas.ParseDigest(text)
			if err != nil {
				return err
			}
			if h.store.Has(id) || h.store.HasChunkIndex(id) {
				res.Have = append(res.Have, text)
			} else {
				res.Missing = append(res.Missing, text)
			}
		}
		return h.reply(w, env, struct {
			proto.CASHaveResponse
			ServerTimeMs int `json:"server_time_ms"`
		}{res, 4567}, h.tamperHave)

	case r.Method == http.MethodPost && r.URL.Path == "/node/v1/jobs/"+testLease.JobID+"/checkpoint":
		var req proto.CheckpointRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return err
		}
		if err := req.Validate(); err != nil {
			return err
		}
		if req.LeaseEpoch != testLease.LeaseEpoch {
			return errors.New("fenced checkpoint")
		}
		id, err := cas.ParseDigest(req.Snapshot)
		if err != nil {
			return err
		}
		snap, err := h.store.ReadSnapshot(id)
		if err != nil {
			return err
		}
		if req.ParentSnapshot != "" && (len(snap.Parents) != 1 || snap.Parents[0].String() != req.ParentSnapshot) {
			return errors.New("checkpoint parent does not match snapshot")
		}
		if err := h.verifyTreeClosure(snap.Tree); err != nil {
			return err
		}
		h.stats.checkpoints = append(h.stats.checkpoints, req)
		ack := proto.CheckpointResponse{
			V:            proto.CASProtocolVersion,
			JobID:        testLease.JobID,
			LeaseEpoch:   req.LeaseEpoch,
			TurnSeq:      req.TurnSeq,
			Snapshot:     req.Snapshot,
			TreeDigest:   snap.Tree.String(),
			RecordedAtMs: 4567,
			ServerTimeMs: 4567,
		}
		if h.badCheckpointAck {
			ack.Snapshot = "sha256:" + strings.Repeat("c", 64)
		}
		return h.reply(w, env, ack, false)

	case strings.HasPrefix(r.URL.Path, proto.CASObjectsPath):
		if h.singleRTT > 0 {
			time.Sleep(h.singleRTT)
		}
		if r.URL.Query().Get("job_id") != testLease.JobID || r.URL.Query().Get("lease_epoch") != fmt.Sprint(testLease.LeaseEpoch) {
			return errors.New("fenced CAS object")
		}
		id, err := cas.ParseDigest(strings.TrimPrefix(r.URL.Path, proto.CASObjectsPath))
		if err != nil {
			return err
		}
		switch r.Method {
		case http.MethodGet:
			return h.get(w, id)
		case http.MethodPut:
			if r.Header.Get("Content-Type") != "application/octet-stream" {
				return errors.New("wrong upload content type")
			}
			if h.failPut {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, "lease epoch fencing conflict\n")
				return nil
			}
			kind := proto.CASObjectKind(r.URL.Query().Get("kind"))
			if err := h.put(id, kind, raw); err != nil {
				return err
			}
			h.stats.puts++
			h.stats.putBytes += len(raw)
			ack := proto.CASObjectPutResponse{
				V:            proto.CASProtocolVersion,
				Digest:       id.String(),
				Stored:       true,
				Bytes:        uint64(len(raw)),
				ServerTimeMs: 4567,
			}
			if h.badPutAck {
				ack.Digest = "sha256:" + strings.Repeat("b", 64)
				ack.Bytes = uint64(len(raw)) + 1
			}
			return h.writeJSON(w, http.StatusOK, ack)
		}
	}
	return errors.New("unexpected method or target")
}

func (h *testHub) get(w http.ResponseWriter, id cas.Digest) error {
	raw, replaced := h.replace[id]
	if !replaced {
		var err error
		if h.store.Has(id) {
			raw, err = h.store.Read(id)
		} else {
			var idx *cas.ChunkIndex
			idx, err = h.store.ReadChunkIndex(id)
			if err == nil {
				raw, err = idx.Encode()
			}
		}
		if err != nil {
			return err
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	h.stats.gets++
	h.stats.getBytes += len(raw)
	_, err := w.Write(raw)
	return err
}

func (h *testHub) put(id cas.Digest, kind proto.CASObjectKind, raw []byte) error {
	namespace := cas.NSTree
	switch kind {
	case proto.CASChunk:
		namespace = cas.NSBlob
	case proto.CASChunkIndex:
		return h.store.PutChunkIndex(id, raw)
	case proto.CASTree:
		tree, err := cas.DecodeTree(raw)
		if err != nil {
			return err
		}
		for _, entry := range tree.Entries {
			if child, ok := entry.Digest(); ok && !h.store.Has(child) && !h.store.HasChunkIndex(child) {
				return fmt.Errorf("tree uploaded before child %s", child)
			}
		}
	case proto.CASSnapshot:
		snap, err := cas.DecodeSnapshot(raw)
		if err != nil {
			return err
		}
		if !h.store.Has(snap.Tree) {
			return errors.New("snapshot uploaded before its tree")
		}
		for _, parent := range snap.Parents {
			if !h.store.Has(parent) {
				return errors.New("snapshot uploaded before its parent")
			}
		}
	default:
		return fmt.Errorf("unknown kind %q", kind)
	}
	if got := cas.SHA256Of(raw); got != id {
		return fmt.Errorf("%w: want %s, got %s", cas.ErrMismatch, id, got)
	}
	_, err := h.store.PutBytes(namespace, raw)
	return err
}

func (h *testHub) verifyTreeClosure(id cas.Digest) error {
	tree, err := h.store.ReadTree(id)
	if err != nil {
		return err
	}
	for _, entry := range tree.Entries {
		child, ok := entry.Digest()
		if !ok {
			continue
		}
		if entry.Kind == cas.TreeEntryDir {
			if err := h.verifyTreeClosure(child); err != nil {
				return err
			}
			continue
		}
		n, err := h.store.StreamBlob(child, io.Discard)
		if err != nil {
			return err
		}
		if n != entry.Size {
			return fmt.Errorf("blob %s has size %d, want %d", child, n, entry.Size)
		}
	}
	return nil
}

func (h *testHub) reply(w http.ResponseWriter, env proto.Envelope, body any, tamper bool) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	header, err := proto.SignResponse(h.primary, env, http.StatusOK, 4567, raw)
	if err != nil {
		return err
	}
	for key, values := range header {
		w.Header()[key] = values
	}
	if tamper {
		raw[len(raw)-2] = '8'
	}
	_, err = w.Write(raw)
	return err
}

// writeJSON writes an unsigned JSON response (used for PUT acks, whose
// payloads are authenticated by their content-addressed object bytes).
func (h *testHub) writeJSON(w http.ResponseWriter, status int, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, err = w.Write(raw)
	return err
}

func writeFile(t *testing.T, path string, raw []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, raw, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func turn(seq uint64) CheckpointMeta {
	return CheckpointMeta{TurnSeq: seq, SourceEventID: fmt.Sprintf("event-%d", seq), IdempotencyKey: fmt.Sprintf("checkpoint-%d", seq)}
}

func push(t *testing.T, c *Client, dir string, parent *cas.Digest, seq uint64) cas.Digest {
	t.Helper()
	id, err := c.CaptureAndPushDelta(t.Context(), testLease.JobID, testLease.LeaseEpoch, dir, parent, turn(seq))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestDeltaCheckpointAndBlankNodeTakeover(t *testing.T) {
	hub := newTestHub(t)
	nodeA := hub.client(t, openTestStore(t))
	dir := t.TempDir()
	child := filepath.Join(dir, "nested")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatal(err)
	}
	large := make([]byte, 16*1024*1024)
	rng := rand.NewChaCha8([32]byte{31})
	_, _ = rng.Read(large)
	largePath := filepath.Join(child, "large")
	writeFile(t, largePath, large, 0o644)
	exec := []byte("#!/bin/sh\nexit 0\n")
	writeFile(t, filepath.Join(dir, "run"), exec, 0o755)
	writeFile(t, filepath.Join(dir, "plain"), exec, 0o644)
	writeFile(t, filepath.Join(dir, "empty"), nil, 0o644)
	writeFile(t, filepath.Join(dir, ".git"), []byte("gitdir: workspace-metadata"), 0o644)
	if err := os.Symlink("nested/large", filepath.Join(dir, "current")); err != nil {
		t.Fatal(err)
	}

	parent := push(t, nodeA, dir, nil, 1)
	initial := hub.takeStats()
	if initial.putBytes < len(large) || len(initial.checkpoints) != 1 || initial.checkpoints[0].ParentSnapshot != "" {
		t.Fatalf("initial checkpoint: %+v", initial)
	}

	// Change a byte inside one FastCDC chunk of one file.
	large[6*1024*1024] ^= 1
	writeFile(t, largePath, large, 0o644)
	next := push(t, nodeA, dir, &parent, 2)
	delta := hub.takeStats()
	if next == parent || delta.puts != 5 || delta.putBytes == 0 || delta.putBytes >= initial.putBytes/3 {
		t.Fatalf("delta uploaded %d objects and %d bytes, initial upload %d bytes", delta.puts, delta.putBytes, initial.putBytes)
	}
	t.Logf("single-byte edit uploaded %d of %d initial bytes", delta.putBytes, initial.putBytes)
	if len(delta.checkpoints) != 1 {
		t.Fatalf("delta checkpoint: %+v", delta)
	}
	checkpoint := delta.checkpoints[0]
	if checkpoint.Snapshot != next.String() || checkpoint.ParentSnapshot != parent.String() ||
		checkpoint.LeaseEpoch != testLease.LeaseEpoch || checkpoint.TurnSeq != 2 ||
		checkpoint.IdempotencyKey != turn(2).IdempotencyKey || checkpoint.SourceEventID != turn(2).SourceEventID {
		t.Fatalf("incorrect checkpoint metadata: %+v", checkpoint)
	}
	if retry := push(t, nodeA, dir, &parent, 2); retry != next {
		t.Fatalf("checkpoint retried as %s, want %s", retry, next)
	}
	if retry := hub.takeStats(); retry.puts != 0 || !reflect.DeepEqual(retry.checkpoints, delta.checkpoints) {
		t.Fatalf("retry uploaded or changed the checkpoint: %+v", retry)
	}

	nodeB := hub.client(t, openTestStore(t))
	if err := nodeB.PullSnapshot(t.Context(), testLease, next); err != nil {
		t.Fatal(err)
	}
	fetched := hub.takeStats()
	if fetched.getBytes < len(large) || fetched.gets == 0 || fetched.probes == 0 {
		t.Fatalf("blank pull: %+v", fetched)
	}
	dest := t.TempDir() // Existing empty destinations are supported.
	report, err := nodeB.Materialize(next, dest)
	if err != nil {
		t.Fatal(err)
	}
	if report.Files != 4 || report.Dirs != 1 || report.Symlinks != 1 || report.Dest != dest {
		t.Fatalf("materialize report: %+v", report)
	}
	// Restored workspace directories are explicitly 0o700 regardless of umask.
	for _, dir := range []string{".", "nested"} {
		fi, err := os.Stat(filepath.Join(dest, dir))
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("restored dir %q: fi=%v err=%v, want perm 0700", dir, fi, err)
		}
	}
	for _, file := range []struct {
		path string
		raw  []byte
		mode os.FileMode
	}{{"nested/large", large, 0o644}, {"run", exec, 0o755}, {"plain", exec, 0o644}, {"empty", nil, 0o644}} {
		path := filepath.Join(dest, file.path)
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, file.raw) {
			t.Fatalf("%s: %d bytes instead of expected %d, error %v", file.path, len(got), len(file.raw), err)
		}
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != file.mode {
			t.Fatalf("%s: stat=%v, error=%v, want mode %o", file.path, fi, err, file.mode)
		}
	}
	if target, err := os.Readlink(filepath.Join(dest, "current")); err != nil || target != "nested/large" {
		t.Fatalf("symlink = %q, %v", target, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, ".git")); !os.IsNotExist(err) {
		t.Fatalf("captured git metadata: %v", err)
	}
	writeFile(t, filepath.Join(dest, "plain"), []byte("workspace change"), 0o644)
	if got, err := os.ReadFile(filepath.Join(dest, "run")); err != nil || !bytes.Equal(got, exec) {
		t.Fatalf("changing a same-content neighbor altered the executable: %q, %v", got, err)
	}
	id := cas.SHA256Of(exec)
	cached, err := nodeB.store.Read(id)
	if err != nil || !bytes.Equal(cached, exec) {
		t.Fatalf("workspace write altered the CAS: %q, %v", cached, err)
	}
	fi, err := os.Stat(nodeB.store.ObjectPath(id))
	if err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("CAS object permissions changed: %v, %v", fi, err)
	}

	if err := nodeB.PullSnapshot(t.Context(), testLease, next); err != nil {
		t.Fatal(err)
	}
	if warm := hub.takeStats(); warm.getBytes != 0 || warm.gets != 0 || warm.probes != 0 {
		t.Fatalf("warm pull transferred objects: %+v", warm)
	}

	chunkedID := cas.SHA256Of(large)
	idx, err := nodeB.store.ReadChunkIndex(chunkedID)
	if err != nil {
		t.Fatal(err)
	}
	chunk := idx.Chunks[0]
	if err := os.Remove(nodeB.store.ObjectPath(chunk.ID)); err != nil {
		t.Fatal(err)
	}
	if err := nodeB.PullSnapshot(t.Context(), testLease, next); err != nil {
		t.Fatal(err)
	}
	if repaired := hub.takeStats(); repaired.gets != 1 || repaired.getBytes != int(chunk.Len) {
		t.Fatalf("repair pulled more than one missing chunk: %+v", repaired)
	}
}

func TestPullRejectsMalformedObjects(t *testing.T) {
	for _, tc := range []struct {
		name       string
		treeSize   uint64
		replace    []byte
		brokenTree bool
		want       error
	}{
		{name: "tampered digest", treeSize: 4, replace: []byte("oops"), want: cas.ErrMismatch},
		{name: "short object", treeSize: 5, want: cas.ErrBadFormat},
		{name: "oversized object", treeSize: 3},
		{name: "malformed tree", brokenTree: true, want: cas.ErrBadFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := newTestHub(t)
			raw := []byte("good")
			id, err := hub.store.PutBytes(cas.NSBlob, raw)
			if err != nil {
				t.Fatal(err)
			}
			tree, err := cas.NewTree([]cas.TreeEntry{cas.NewFileEntry([]byte("file"), id, tc.treeSize)})
			if err != nil {
				t.Fatal(err)
			}
			treeID, err := hub.store.PutTree(tree)
			if err != nil {
				t.Fatal(err)
			}
			invalidID := id
			if tc.brokenTree {
				treeID, err = hub.store.PutBytes(cas.NSTree, []byte("malformed tree"))
				if err != nil {
					t.Fatal(err)
				}
				invalidID = treeID
			}
			snap, err := hub.store.PutSnapshot(&cas.Snapshot{Tree: treeID})
			if err != nil {
				t.Fatal(err)
			}
			if tc.replace != nil {
				hub.mu.Lock()
				hub.replace[id] = tc.replace
				hub.mu.Unlock()
			}

			node := hub.client(t, openTestStore(t))
			err = node.PullSnapshot(t.Context(), testLease, snap)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("PullSnapshot error = %v, want %v", err, tc.want)
			}
			if node.store.Has(invalidID) {
				t.Fatal("published invalid object to local CAS")
			}
		})
	}
}

func TestPullRejectsIndexWithWrongWholeFileDigest(t *testing.T) {
	hub := newTestHub(t)
	raw := bytes.Repeat([]byte{'a'}, cas.ChunkMax+1)
	blob, err := hub.store.PutBlob(cas.NSBlob, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	idx, err := hub.store.ReadChunkIndex(blob.Digest)
	if err != nil {
		t.Fatal(err)
	}
	chunk := &idx.Chunks[0]
	chunk.ID, err = hub.store.PutBytes(cas.NSBlob, bytes.Repeat([]byte{'b'}, int(chunk.Len)))
	if err != nil {
		t.Fatal(err)
	}
	badIndex, err := idx.Encode()
	if err != nil {
		t.Fatal(err)
	}
	tree, err := cas.NewTree([]cas.TreeEntry{cas.NewFileEntry([]byte("file"), blob.Digest, blob.Size)})
	if err != nil {
		t.Fatal(err)
	}
	treeID, err := hub.store.PutTree(tree)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := hub.store.PutSnapshot(&cas.Snapshot{Tree: treeID})
	if err != nil {
		t.Fatal(err)
	}
	node := hub.client(t, openTestStore(t))
	for _, tc := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"malformed index", badIndex[:len(badIndex)-1], cas.ErrBadFormat},
		{"inconsistent whole file", badIndex, cas.ErrCorruptIndex},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub.mu.Lock()
			hub.replace[blob.Digest] = tc.raw
			hub.mu.Unlock()
			if err := node.PullSnapshot(t.Context(), testLease, snap); !errors.Is(err, tc.want) {
				t.Fatalf("PullSnapshot error = %v, want %v", err, tc.want)
			}
			if node.store.HasChunkIndex(blob.Digest) {
				t.Fatal("published invalid index to local CAS")
			}
		})
	}
}

func TestPushRequiresValidHaveAndSuccessfulUploads(t *testing.T) {
	hub := newTestHub(t)
	node := hub.client(t, openTestStore(t))
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "file"), []byte("hello"), 0o644)
	hub.mu.Lock()
	hub.tamperHave = true
	hub.mu.Unlock()
	_, err := node.CaptureAndPushDelta(t.Context(), testLease.JobID, testLease.LeaseEpoch, dir, nil, turn(1))
	if err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("expected signed have response rejection, got %v", err)
	}
	if stats := hub.takeStats(); stats.puts != 0 || len(stats.checkpoints) != 0 {
		t.Fatalf("upload proceeded after tampered have response: %+v", stats)
	}

	hub.mu.Lock()
	hub.tamperHave = false
	hub.failPut = true
	hub.mu.Unlock()
	_, err = node.CaptureAndPushDelta(t.Context(), testLease.JobID, testLease.LeaseEpoch, dir, nil, turn(1))
	if err == nil || !strings.Contains(err.Error(), "HTTP 409") {
		t.Fatalf("expected failed PUT with HTTP 409, got %v", err)
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected typed *HTTPError status 409, got %T %v", err, err)
	}
	if !strings.Contains(httpErr.Body, "fencing") {
		t.Fatalf("HTTPError body not bounded/preserved: %q", httpErr.Body)
	}
	if stats := hub.takeStats(); len(stats.checkpoints) != 0 {
		t.Fatalf("committed despite a failed upload: %+v", stats)
	}

	hub.mu.Lock()
	hub.failPut = false
	hub.mu.Unlock()
	push(t, node, dir, nil, 1)
}

func TestHaveBatchesAreBounded(t *testing.T) {
	hub := newTestHub(t)
	nodeA := hub.client(t, openTestStore(t))
	dir := t.TempDir()
	for i := range proto.MaxCASHaveDigests + 1 {
		name := fmt.Sprintf("file-%04d", i)
		writeFile(t, filepath.Join(dir, name), []byte(name), 0o644)
	}
	id := push(t, nodeA, dir, nil, 1)
	if stats := hub.takeStats(); !reflect.DeepEqual(stats.batchSizes, []int{1024, 3}) {
		t.Fatalf("push batches: %v", stats.batchSizes)
	}
	nodeB := hub.client(t, openTestStore(t))
	if err := nodeB.PullSnapshot(t.Context(), testLease, id); err != nil {
		t.Fatal(err)
	}
	if stats := hub.takeStats(); !reflect.DeepEqual(stats.batchSizes, []int{1, 1, 1024, 1}) {
		t.Fatalf("pull batches: %v", stats.batchSizes)
	}
}

func TestCaptureAndPushRejectsUnsafeSymlinks(t *testing.T) {
	for _, tc := range []struct {
		name   string
		link   string
		target string
	}{
		{name: "absolute_root_link", link: "python", target: "/usr/bin/python3"},
		{name: "root_parent_escape", link: "link", target: "../outside"},
		{name: "nested_absolute", link: "venv/bin/python", target: "/usr/bin/python3"},
		{name: "nested_parent_escape", link: "venv/bin/python", target: "../../../etc/passwd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := newTestHub(t)
			node := hub.client(t, openTestStore(t))
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "file"), []byte("hello"), 0o644)
			linkPath := filepath.Join(dir, filepath.FromSlash(tc.link))
			if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, linkPath); err != nil {
				t.Fatal(err)
			}
			_, err := node.CaptureAndPushDelta(t.Context(), testLease.JobID, testLease.LeaseEpoch, dir, nil, turn(1))
			if err == nil {
				t.Fatal("capture/push accepted an unrestorable symlink")
			}
			if !cas.IsErrSymlinkEscape(err) {
				t.Fatalf("expected cas.ErrSymlinkEscape, got %v", err)
			}
			if stats := hub.takeStats(); stats.probes != 0 || stats.puts != 0 || len(stats.checkpoints) != 0 {
				t.Fatalf("unsafe workspace reached the hub: %+v", stats)
			}
		})
	}
}

func TestCaptureRejectsSymlinkChainLoop(t *testing.T) {
	hub := newTestHub(t)
	node := hub.client(t, openTestStore(t))
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Each raw target is lexically contained, but the two links form a loop
	// that restore's chain verifier rejects; capture must reject it too.
	if err := os.Symlink("2", filepath.Join(dir, "d", "1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("1", filepath.Join(dir, "d", "2")); err != nil {
		t.Fatal(err)
	}
	_, err := node.CaptureAndPushDelta(t.Context(), testLease.JobID, testLease.LeaseEpoch, dir, nil, turn(1))
	if err == nil || !cas.IsErrSymlinkEscape(err) {
		t.Fatalf("expected symlink loop rejection, got %v", err)
	}
	if stats := hub.takeStats(); stats.puts != 0 || len(stats.checkpoints) != 0 {
		t.Fatalf("chain loop reached the hub: %+v", stats)
	}
}

func TestCaptureRejectsTreeDeeperThanMaxDepth(t *testing.T) {
	hub := newTestHub(t)
	node := hub.client(t, openTestStore(t))
	dir := t.TempDir()
	// cas.MaxMaterializeDepth+1 nested directory components: the capture walk
	// reaches depth 129 and must fail exactly like materialization does.
	deep := filepath.Join(dir, strings.Repeat("d/", cas.MaxMaterializeDepth+1))
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(deep, "leaf"), []byte("deep"), 0o644)
	_, err := node.CaptureAndPushDelta(t.Context(), testLease.JobID, testLease.LeaseEpoch, dir, nil, turn(1))
	if err == nil {
		t.Fatalf("accepted tree deeper than %d", cas.MaxMaterializeDepth)
	}
	if !strings.Contains(err.Error(), "depth exceeds 128") {
		t.Fatalf("expected depth bound error, got %v", err)
	}
	if stats := hub.takeStats(); stats.probes != 0 || stats.puts != 0 || len(stats.checkpoints) != 0 {
		t.Fatalf("deep tree reached the hub: %+v", stats)
	}
}

func TestCaptureAndPushRejectsInvalidCheckpointMeta(t *testing.T) {
	hub := newTestHub(t)
	node := hub.client(t, openTestStore(t))
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "file"), []byte("hello"), 0o644)
	for _, meta := range []CheckpointMeta{
		{TurnSeq: 0, SourceEventID: "event-0", IdempotencyKey: "key-0"},
		{TurnSeq: 1, SourceEventID: " event-1", IdempotencyKey: "key-1"},
		{TurnSeq: 1, SourceEventID: "event-1", IdempotencyKey: "key-1\n"},
		{TurnSeq: 1, SourceEventID: "event-1\t", IdempotencyKey: "key-1"},
	} {
		if _, err := node.CaptureAndPushDelta(t.Context(), testLease.JobID, testLease.LeaseEpoch, dir, nil, meta); err == nil {
			t.Fatalf("invalid meta %+v was accepted", meta)
		}
	}
	if stats := hub.takeStats(); stats.probes != 0 || stats.puts != 0 || len(stats.checkpoints) != 0 {
		t.Fatalf("invalid meta reached the hub: %+v", stats)
	}
	// A valid caller with TurnSeq >= 1 and trimmed keys pushes cleanly.
	push(t, node, dir, nil, 1)
}

// TestMaterializeRejectsCraftedSymlinkInCAS keeps the restore-side fail-closed
// check covered at the cassync layer: a bad symlink is injected directly into
// the local CAS (bypassing capture) and Materialize must reject it and leave
// the caller's destination empty.
func TestMaterializeRejectsCraftedSymlinkInCAS(t *testing.T) {
	hub := newTestHub(t)
	node := hub.client(t, openTestStore(t))
	for _, tc := range []struct {
		name   string
		subdir string
		target string
	}{
		{name: "absolute", target: "/etc/passwd"},
		{name: "root_parent_escape", target: "../outside"},
		{name: "nested_parent_escape", subdir: "sub", target: "../../outside"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targetID, err := node.store.PutBytes(cas.NSBlob, []byte(tc.target))
			if err != nil {
				t.Fatal(err)
			}
			targetLen := uint64(len(tc.target))
			var treeID cas.Digest
			if tc.subdir == "" {
				tr, err := cas.NewTree([]cas.TreeEntry{
					cas.NewSymlinkEntry([]byte("bad"), targetID, targetLen),
				})
				if err != nil {
					t.Fatal(err)
				}
				treeID, err = node.store.PutTree(tr)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				sub, err := cas.NewTree([]cas.TreeEntry{
					cas.NewSymlinkEntry([]byte("bad"), targetID, targetLen),
				})
				if err != nil {
					t.Fatal(err)
				}
				subID, err := node.store.PutTree(sub)
				if err != nil {
					t.Fatal(err)
				}
				tr, err := cas.NewTree([]cas.TreeEntry{cas.NewDirEntry([]byte(tc.subdir), subID)})
				if err != nil {
					t.Fatal(err)
				}
				treeID, err = node.store.PutTree(tr)
				if err != nil {
					t.Fatal(err)
				}
			}
			snap, err := node.store.PutSnapshot(&cas.Snapshot{Tree: treeID})
			if err != nil {
				t.Fatal(err)
			}
			dest := t.TempDir()
			if _, err := node.Materialize(snap, dest); !cas.IsErrSymlinkEscape(err) {
				t.Fatalf("Materialize crafted %s = %v, want ErrSymlinkEscape", tc.name, err)
			}
			if entries, err := os.ReadDir(dest); err != nil || len(entries) != 0 {
				t.Fatalf("failed restore published entries: %d entries, err=%v", len(entries), err)
			}
		})
	}
}

// TestMaterializeRejectsCraftedSymlinkChainLoopInCAS injects a lexically
// clean but cyclic pair of symlinks directly into CAS. The per-link checks
// pass while walking, so only ValidateSymlinkChains catches the loop; the
// restore must fail closed and publish nothing.
func TestMaterializeRejectsCraftedSymlinkChainLoopInCAS(t *testing.T) {
	hub := newTestHub(t)
	node := hub.client(t, openTestStore(t))
	loop1, err := node.store.PutBytes(cas.NSBlob, []byte("loop2"))
	if err != nil {
		t.Fatal(err)
	}
	loop2, err := node.store.PutBytes(cas.NSBlob, []byte("loop1"))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := cas.NewTree([]cas.TreeEntry{
		cas.NewSymlinkEntry([]byte("loop1"), loop1, uint64(len("loop2"))),
		cas.NewSymlinkEntry([]byte("loop2"), loop2, uint64(len("loop1"))),
	})
	if err != nil {
		t.Fatal(err)
	}
	treeID, err := node.store.PutTree(tr)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := node.store.PutSnapshot(&cas.Snapshot{Tree: treeID})
	if err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	if _, err := node.Materialize(snap, dest); !cas.IsErrSymlinkEscape(err) {
		t.Fatalf("Materialize crafted chain loop = %v, want ErrSymlinkEscape", err)
	}
	if entries, err := os.ReadDir(dest); err != nil || len(entries) != 0 {
		t.Fatalf("failed loop restore published entries: %d entries, err=%v", len(entries), err)
	}
}

func TestHTTPErrorClassifiesStatusAndBoundedBody(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		body       string
		wantStatus int
		wantBody   string
	}{
		{name: "lease fencing 409", status: http.StatusConflict, body: "lease epoch fenced\n", wantStatus: http.StatusConflict, wantBody: "fenced"},
		{name: "staging limit 413", status: http.StatusRequestEntityTooLarge, body: "cas staging quota exceeded\n", wantStatus: http.StatusRequestEntityTooLarge, wantBody: "staging"},
		{name: "transient 503 oversized body", status: http.StatusServiceUnavailable, body: strings.Repeat("x", maxHTTPErrorBody*3), wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			_, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			gw, err := transport.ParseGateway(srv.URL, srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			c, err := New(Config{Store: openTestStore(t), Gateway: gw, Signer: &testSigner{key: key, boot: strings.Repeat("a", 32)}})
			if err != nil {
				t.Fatal(err)
			}
			reqBody := []byte(`{"job_id":"job-cas-0001","lease_epoch":7,"digests":["sha256:` + strings.Repeat("a", 64) + `"]}`)
			_, err = c.do(t.Context(), http.MethodPost, proto.CASHavePath, reqBody, proto.MaxCASHaveBody, false)
			if err == nil {
				t.Fatal("expected non-2xx error")
			}
			var httpErr *HTTPError
			if !errors.As(err, &httpErr) {
				t.Fatalf("error type %T is not *HTTPError: %v", err, err)
			}
			if httpErr.StatusCode != tc.wantStatus {
				t.Fatalf("StatusCode = %d, want %d", httpErr.StatusCode, tc.wantStatus)
			}
			if len(httpErr.Body) > maxHTTPErrorBody {
				t.Fatalf("error body not bounded: %d bytes", len(httpErr.Body))
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", tc.wantStatus)) {
				t.Fatalf("Error() does not report status: %v", err)
			}
			if tc.wantBody != "" && !strings.Contains(httpErr.Body, tc.wantBody) {
				t.Fatalf("error body %q does not contain %q", httpErr.Body, tc.wantBody)
			}
		})
	}
}

func TestPushRejectsMismatchedPutAck(t *testing.T) {
	hub := newTestHub(t)
	hub.mu.Lock()
	hub.badPutAck = true
	hub.mu.Unlock()
	node := hub.client(t, openTestStore(t))
	// This test targets the single-object PUT ack echo contract; force the
	// fallback pool so the batch route is not used.
	node.batchUnsupported.Store(true)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "file"), []byte("hello"), 0o644)
	_, err := node.CaptureAndPushDelta(t.Context(), testLease.JobID, testLease.LeaseEpoch, dir, nil, turn(1))
	if err == nil || !strings.Contains(err.Error(), "does not match uploaded") {
		t.Fatalf("expected PUT ack echo mismatch, got %v", err)
	}
	if stats := hub.takeStats(); len(stats.checkpoints) != 0 {
		t.Fatalf("checkpoint committed after a bad PUT ack: %+v", stats)
	}
}

func TestPushRejectsMismatchedCheckpointAck(t *testing.T) {
	hub := newTestHub(t)
	node := hub.client(t, openTestStore(t))
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "file"), []byte("hello"), 0o644)
	push(t, node, dir, nil, 1)
	hub.mu.Lock()
	hub.badCheckpointAck = true
	hub.mu.Unlock()
	_, err := node.CaptureAndPushDelta(t.Context(), testLease.JobID, testLease.LeaseEpoch, dir, nil, turn(2))
	if err == nil || !strings.Contains(err.Error(), "snapshot digest does not match request") {
		t.Fatalf("expected checkpoint ack shape/echo rejection, got %v", err)
	}
}
