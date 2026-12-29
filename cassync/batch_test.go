package cassync

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// clientWith builds a Client against h with an explicit worker concurrency.
func (h *testHub) clientWith(t *testing.T, s *cas.Store, concurrency int) *Client {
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
	c, err := New(Config{
		Store:       s,
		Gateway:     gw,
		Signer:      &testSigner{key: key, boot: strings.Repeat("a", 32)},
		Primary:     h.primary.Public().(ed25519.PublicKey),
		Concurrency: concurrency,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func collectObjects(ctx context.Context, c *Client, lease proto.JobEpoch, ids []cas.Digest, sizes map[cas.Digest]uint64) (map[cas.Digest][]byte, error) {
	out := make(map[cas.Digest][]byte, len(ids))
	err := c.getObjects(ctx, lease, ids, sizes, func(id cas.Digest, raw []byte) error {
		out[id] = raw
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestSCB1BatchParityEndToEnd pushes a workspace with trees, nested
// directories, a chunked (>4 MiB) file, small files, an executable and a
// symlink over SCB1 batch-put, then pulls it over SCB1 batch-get into a
// blank store and materializes the exact workspace. It also asserts the
// batch routes were actually used.
func TestSCB1BatchParityEndToEnd(t *testing.T) {
	hub := newTestHub(t)
	nodeA := hub.clientWith(t, openTestStore(t), 8)

	dir := t.TempDir()
	nested := filepath.Join(dir, "deep", "nested")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 8*1024*1024+777)
	rng := rand.NewChaCha8([32]byte{11})
	if _, err := rng.Read(big); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(nested, "big.bin"), big, 0o644)
	small := []byte("hello scb1 batch parity")
	writeFile(t, filepath.Join(dir, "small.txt"), small, 0o644)
	exec := []byte("#!/bin/sh\necho scb1\n")
	writeFile(t, filepath.Join(dir, "run.sh"), exec, 0o755)
	writeFile(t, filepath.Join(dir, "empty"), nil, 0o644)
	if err := os.Symlink(filepath.Join("deep", "nested", "big.bin"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}

	snap := push(t, nodeA, dir, nil, 1)
	pushStats := hub.takeStats()
	if pushStats.batchPutRequests == 0 {
		t.Fatalf("push did not use SCB1 batch-put: %+v", pushStats)
	}
	if pushStats.batchPutObjects < 6 {
		t.Fatalf("batch-put object count %d too low: %+v", pushStats.batchPutObjects, pushStats)
	}
	t.Logf("push over %d batch-put requests covering %d objects (%d bytes)",
		pushStats.batchPutRequests, pushStats.batchPutObjects, pushStats.batchPutBytes)

	nodeB := hub.clientWith(t, openTestStore(t), 8)
	if err := nodeB.PullSnapshot(t.Context(), testLease, snap); err != nil {
		t.Fatal(err)
	}
	pullStats := hub.takeStats()
	if pullStats.batchGetRequests == 0 {
		t.Fatalf("pull did not use SCB1 batch-get: %+v", pullStats)
	}
	if pullStats.batchGetObjects < 6 {
		t.Fatalf("batch-get object count %d too low: %+v", pullStats.batchGetObjects, pullStats)
	}
	t.Logf("pull over %d batch-get requests covering %d objects (%d bytes)",
		pullStats.batchGetRequests, pullStats.batchGetObjects, pullStats.batchGetBytes)

	dest := t.TempDir()
	if _, err := nodeB.Materialize(snap, dest); err != nil {
		t.Fatal(err)
	}
	gotBig, err := os.ReadFile(filepath.Join(dest, "deep", "nested", "big.bin"))
	if err != nil || !bytesEqual(gotBig, big) {
		t.Fatalf("chunked file mismatch: err=%v len=%d want %d", err, len(gotBig), len(big))
	}
	gotSmall, err := os.ReadFile(filepath.Join(dest, "small.txt"))
	if err != nil || !bytesEqual(gotSmall, small) {
		t.Fatalf("small file mismatch: %q %v", gotSmall, err)
	}
	gotExec, err := os.ReadFile(filepath.Join(dest, "run.sh"))
	if err != nil || !bytesEqual(gotExec, exec) {
		t.Fatalf("exec file mismatch: %q %v", gotExec, err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "run.sh")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("run.sh mode = %v err=%v", fi, err)
	}
	if target, err := os.Readlink(filepath.Join(dest, "link")); err != nil || target != filepath.Join("deep", "nested", "big.bin") {
		t.Fatalf("symlink = %q, %v", target, err)
	}
}

// TestSCB1BatchTruncatedRetryContinuation verifies status=2 entries are
// retried in follow-up batches and eventually succeed.
func TestSCB1BatchTruncatedRetryContinuation(t *testing.T) {
	hub := newTestHub(t)
	store := openTestStore(t)
	ids := make([]cas.Digest, 3)
	payloads := make([][]byte, 3)
	for i := range ids {
		p := []byte(fmt.Sprintf("object-%d-%s", i, strings.Repeat("x", 64)))
		payloads[i] = p
		id, err := hub.store.PutBytes(cas.NSBlob, p)
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
	}
	// The middle digest is truncated once, then served.
	hub.truncateOnce = map[string]int{ids[1].String(): 1}

	c := hub.clientWith(t, store, 4)
	raws, err := collectObjects(t.Context(), c, testLease, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(raws) != 3 {
		t.Fatalf("got %d objects, want 3", len(raws))
	}
	for i, id := range ids {
		if !bytesEqual(raws[id], payloads[i]) {
			t.Fatalf("object %d bytes mismatch after retry", i)
		}
	}
	st := hub.takeStats()
	if st.batchGetRequests != 2 {
		t.Fatalf("batch-get requests = %d, want 2 (initial + retry)", st.batchGetRequests)
	}
	if got := st.batchGetSizes; len(got) != 2 || got[0] != 3 || got[1] != 1 {
		t.Fatalf("batch-get sizes = %v, want [3 1]", got)
	}
}

// TestSCB1BatchTruncatedZeroProgressGuard verifies a server that returns
// truncated_retry for every entry forever fails instead of looping.
func TestSCB1BatchTruncatedZeroProgressGuard(t *testing.T) {
	hub := newTestHub(t)
	hub.truncateAlways = true
	c := hub.clientWith(t, openTestStore(t), 4)
	id := cas.SHA256Of([]byte("doomed"))
	start := time.Now()
	_, err := collectObjects(t.Context(), c, testLease, []cas.Digest{id}, nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected zero-progress truncated_retry error")
	}
	if !strings.Contains(err.Error(), "zero progress") {
		t.Fatalf("error %q does not mention zero progress", err.Error())
	}
	if elapsed > 5*time.Second {
		t.Fatalf("guard did not stop the retry loop promptly: %v", elapsed)
	}
	st := hub.takeStats()
	if st.batchGetRequests != 1 {
		t.Fatalf("batch-get requests = %d, want exactly 1 before the guard", st.batchGetRequests)
	}
}

// poolHub is a concurrency-focused fake gateway: batch routes answer a
// configurable status (404/400) and single-object routes add a delay while
// tracking peak in-flight requests. It uses no global handler lock so the
// client worker pool can actually run requests in parallel.
type poolHub struct {
	server *httptest.Server
	status int

	mu      sync.Mutex
	objects map[string][]byte // keyed by full "sha256:<hex>" digest text

	gets        atomic.Int64
	puts        atomic.Int64
	inFlight    atomic.Int64
	maxInFlight atomic.Int64
	delay       time.Duration
}

func newPoolHub(t *testing.T, status int, delay time.Duration) *poolHub {
	t.Helper()
	h := &poolHub{status: status, delay: delay, objects: map[string][]byte{}}
	h.server = httptest.NewServer(http.HandlerFunc(h.ServeHTTP))
	t.Cleanup(h.server.Close)
	return h
}

func (h *poolHub) track() func() {
	n := h.inFlight.Add(1)
	for {
		m := h.maxInFlight.Load()
		if n <= m || h.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}
	if h.delay > 0 {
		time.Sleep(h.delay)
	}
	return func() { h.inFlight.Add(-1) }
}

func (h *poolHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == proto.CASBatchGetPath || r.URL.Path == proto.CASBatchPutPath {
		w.WriteHeader(h.status)
		return
	}
	if strings.HasPrefix(r.URL.Path, proto.CASObjectsPath) {
		defer h.track()()
		digest := r.URL.Path[len(proto.CASObjectsPath):] // full "sha256:<hex>"
		switch r.Method {
		case http.MethodGet:
			h.gets.Add(1)
			h.mu.Lock()
			raw := h.objects[digest]
			h.mu.Unlock()
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(raw)
		case http.MethodPut:
			h.puts.Add(1)
			body, err := io.ReadAll(io.LimitReader(r.Body, proto.MaxCASObjectBytes+1))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			h.mu.Lock()
			h.objects[digest] = append([]byte(nil), body...)
			h.mu.Unlock()
			ack := proto.CASObjectPutResponse{
				V: proto.CASProtocolVersion, Digest: digest,
				Stored: true, Bytes: uint64(len(body)), ServerTimeMs: 1,
			}
			raw, _ := json.Marshal(ack)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

// TestSCB1FallbackWorkerPool verifies that a 404 or 400 on the batch routes
// latches batchUnsupported and drives the bounded Concurrency worker pool
// for both GET and PUT single-object routes, with real parallelism.
func TestSCB1FallbackWorkerPool(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusBadRequest} {
		t.Run(fmt.Sprintf("batch_status_%d", status), func(t *testing.T) {
			hub := newPoolHub(t, status, 20*time.Millisecond)
			_, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			gw, err := transport.ParseGateway(hub.server.URL, hub.server.Client())
			if err != nil {
				t.Fatal(err)
			}
			c, err := New(Config{
				Store:       openTestStore(t),
				Gateway:     gw,
				Signer:      &testSigner{key: key, boot: strings.Repeat("a", 32)},
				Concurrency: 8,
			})
			if err != nil {
				t.Fatal(err)
			}

			const n = 32
			ids := make([]cas.Digest, n)
			payloads := make([][]byte, n)
			for i := range n {
				p := []byte(fmt.Sprintf("fallback-object-%03d-%s", i, strings.Repeat("z", 40)))
				payloads[i] = p
				id := cas.SHA256Of(p)
				ids[i] = id
				hub.mu.Lock()
				hub.objects[id.String()] = p
				hub.mu.Unlock()
			}
			lease := testLease

			// GET fallback.
			raws, err := collectObjects(t.Context(), c, lease, ids, nil)
			if err != nil {
				t.Fatalf("getObjects fallback: %v", err)
			}
			if len(raws) != n {
				t.Fatalf("got %d raws, want %d", len(raws), n)
			}
			for i, id := range ids {
				if !bytesEqual(raws[id], payloads[i]) {
					t.Fatalf("GET fallback object %d mismatch", i)
				}
			}
			if !c.BatchUnsupported() {
				t.Fatal("batchUnsupported was not latched after batch failure")
			}
			if got := hub.gets.Load(); got != n {
				t.Fatalf("single GETs = %d, want %d", got, n)
			}
			if max := hub.maxInFlight.Load(); max < 2 {
				t.Fatalf("fallback GET pool never ran concurrent requests: maxInFlight=%d", max)
			}
			t.Logf("GET fallback: %d objects, peak in-flight %d", n, hub.maxInFlight.Load())

			// PUT fallback (new client so the flag starts clear and the
			// batch-put 404/400 is observed first).
			c2, err := New(Config{
				Store:       openTestStore(t),
				Gateway:     gw,
				Signer:      &testSigner{key: key, boot: strings.Repeat("b", 32)},
				Concurrency: 8,
			})
			if err != nil {
				t.Fatal(err)
			}
			putStore := c2.store
			objs := make([]uploadObject, n)
			for i, p := range payloads {
				id, err := putStore.PutBytes(cas.NSBlob, p)
				if err != nil {
					t.Fatal(err)
				}
				objs[i] = uploadObject{id: id, kind: proto.CASChunk}
			}
			hub.puts.Store(0)
			hub.maxInFlight.Store(0)
			if err := c2.putObjects(t.Context(), lease, objs); err != nil {
				t.Fatalf("putObjects fallback: %v", err)
			}
			if got := hub.puts.Load(); got != n {
				t.Fatalf("single PUTs = %d, want %d", got, n)
			}
			if max := hub.maxInFlight.Load(); max < 2 {
				t.Fatalf("fallback PUT pool never ran concurrent requests: maxInFlight=%d", max)
			}
			t.Logf("PUT fallback: %d objects, peak in-flight %d", n, hub.maxInFlight.Load())
		})
	}
}

// TestResolveConcurrencyContract covers Config/env/default/clamp rules.
func TestResolveConcurrencyContract(t *testing.T) {
	t.Setenv("SPAWN_NODE_CAS_CONCURRENCY", "")
	if got := resolveConcurrency(0); got != DefaultConcurrency {
		t.Errorf("unset env: got %d want %d", got, DefaultConcurrency)
	}
	if got := resolveConcurrency(7); got != 7 {
		t.Errorf("explicit Config wins: got %d want 7", got)
	}
	t.Setenv("SPAWN_NODE_CAS_CONCURRENCY", "3")
	if got := resolveConcurrency(0); got != 3 {
		t.Errorf("env=3: got %d want 3", got)
	}
	t.Setenv("SPAWN_NODE_CAS_CONCURRENCY", "100")
	if got := resolveConcurrency(0); got != MaxConcurrency {
		t.Errorf("env=100 clamp: got %d want %d", got, MaxConcurrency)
	}
	t.Setenv("SPAWN_NODE_CAS_CONCURRENCY", "0")
	if got := resolveConcurrency(0); got != 1 {
		t.Errorf("env=0 clamp: got %d want 1", got)
	}
	t.Setenv("SPAWN_NODE_CAS_CONCURRENCY", "garbage")
	if got := resolveConcurrency(0); got != DefaultConcurrency {
		t.Errorf("bad env: got %d want %d", got, DefaultConcurrency)
	}
	if got := resolveConcurrency(999); got != MaxConcurrency {
		t.Errorf("Config=999 clamp: got %d want %d", got, MaxConcurrency)
	}
}

// TestSCB1Benchmark200RTT compares the 1-worker serial single-object path
// against the SCB1 batch path for 200 objects over a simulated 100 ms RTT.
// The RTT is overridable via SCB1_BENCH_RTT_MS for fast iteration; the
// verification run uses the default 100 ms and logs exact timings/speedup.
func TestSCB1Benchmark200RTT(t *testing.T) {
	const n = 200
	rtt := 100 * time.Millisecond
	if v := os.Getenv("SCB1_BENCH_RTT_MS"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms >= 0 {
			rtt = time.Duration(ms) * time.Millisecond
		}
	}
	ctx := t.Context()

	payloads := make([][]byte, n)
	ids := make([]cas.Digest, n)
	sizes := make(map[cas.Digest]uint64, n)
	for i := range n {
		p := make([]byte, 512)
		for j := range p {
			p[j] = byte(i*31 + j*7 + j/251)
		}
		payloads[i] = p
		ids[i] = cas.SHA256Of(p)
		sizes[ids[i]] = uint64(len(p))
	}
	lease := testLease
	verifyRaws := func(t *testing.T, raws map[cas.Digest][]byte) {
		t.Helper()
		if len(raws) != n {
			t.Fatalf("raws = %d, want %d", len(raws), n)
		}
		for i, id := range ids {
			if !bytesEqual(raws[id], payloads[i]) {
				t.Fatalf("object %d content mismatch", i)
			}
		}
	}

	// ---- Pull: 1-worker serial single GETs ----
	hPullSer := newTestHub(t)
	hPullSer.singleRTT = rtt
	for _, p := range payloads {
		if _, err := hPullSer.store.PutBytes(cas.NSBlob, p); err != nil {
			t.Fatal(err)
		}
	}
	cPullSer := hPullSer.clientWith(t, openTestStore(t), 1)
	cPullSer.batchUnsupported.Store(true)
	start := time.Now()
	rawsSer, err := collectObjects(ctx, cPullSer, lease, ids, sizes)
	pullSerialMs := time.Since(start).Milliseconds()
	if err != nil {
		t.Fatalf("serial pull: %v", err)
	}
	verifyRaws(t, rawsSer)
	if got := hPullSer.takeStats().gets; got != n {
		t.Fatalf("serial pull GETs = %d want %d", got, n)
	}

	// ---- Pull: SCB1 batch ----
	hPullBat := newTestHub(t)
	hPullBat.batchRTT = rtt
	for _, p := range payloads {
		if _, err := hPullBat.store.PutBytes(cas.NSBlob, p); err != nil {
			t.Fatal(err)
		}
	}
	cPullBat := hPullBat.clientWith(t, openTestStore(t), 16)
	start = time.Now()
	rawsBat, err := collectObjects(ctx, cPullBat, lease, ids, sizes)
	pullBatchMs := time.Since(start).Milliseconds()
	if err != nil {
		t.Fatalf("batch pull: %v", err)
	}
	verifyRaws(t, rawsBat)
	pullSt := hPullBat.takeStats()
	if pullSt.batchGetRequests != 1 || pullSt.batchGetObjects != n {
		t.Fatalf("batch pull stats: requests=%d objects=%d", pullSt.batchGetRequests, pullSt.batchGetObjects)
	}

	// ---- Push: 1-worker serial single PUTs ----
	hPushSer := newTestHub(t)
	hPushSer.singleRTT = rtt
	pushStoreSer := openTestStore(t)
	objsSer := make([]uploadObject, n)
	for i, p := range payloads {
		id, err := pushStoreSer.PutBytes(cas.NSBlob, p)
		if err != nil {
			t.Fatal(err)
		}
		objsSer[i] = uploadObject{id: id, kind: proto.CASChunk}
	}
	cPushSer := hPushSer.clientWith(t, pushStoreSer, 1)
	cPushSer.batchUnsupported.Store(true)
	start = time.Now()
	if err := cPushSer.putObjects(ctx, lease, objsSer); err != nil {
		t.Fatalf("serial push: %v", err)
	}
	pushSerialMs := time.Since(start).Milliseconds()
	if got := hPushSer.takeStats().puts; got != n {
		t.Fatalf("serial push PUTs = %d want %d", got, n)
	}

	// ---- Push: SCB1 batch ----
	hPushBat := newTestHub(t)
	hPushBat.batchRTT = rtt
	pushStoreBat := openTestStore(t)
	objsBat := make([]uploadObject, n)
	for i, p := range payloads {
		id, err := pushStoreBat.PutBytes(cas.NSBlob, p)
		if err != nil {
			t.Fatal(err)
		}
		objsBat[i] = uploadObject{id: id, kind: proto.CASChunk}
	}
	cPushBat := hPushBat.clientWith(t, pushStoreBat, 16)
	start = time.Now()
	if err := cPushBat.putObjects(ctx, lease, objsBat); err != nil {
		t.Fatalf("batch push: %v", err)
	}
	pushBatchMs := time.Since(start).Milliseconds()
	pushBatSt := hPushBat.takeStats()
	if pushBatSt.batchPutRequests != 1 || pushBatSt.batchPutObjects != n {
		t.Fatalf("batch push stats: requests=%d objects=%d", pushBatSt.batchPutRequests, pushBatSt.batchPutObjects)
	}

	combinedSerial := pullSerialMs + pushSerialMs
	combinedBatch := pullBatchMs + pushBatchMs
	pullSpeedup := float64(pullSerialMs) / float64(maxInt64(pullBatchMs, 1))
	pushSpeedup := float64(pushSerialMs) / float64(maxInt64(pushBatchMs, 1))
	combinedSpeedup := float64(combinedSerial) / float64(maxInt64(combinedBatch, 1))
	t.Logf("SCB1 BENCH n=%d rtt=%s", n, rtt)
	t.Logf("  pull  serial-1worker=%dms  scb1-batch=%dms  speedup=%.1fx", pullSerialMs, pullBatchMs, pullSpeedup)
	t.Logf("  push  serial-1worker=%dms  scb1-batch=%dms  speedup=%.1fx", pushSerialMs, pushBatchMs, pushSpeedup)
	t.Logf("  total serial=%dms  batch=%dms  speedup=%.1fx", combinedSerial, combinedBatch, combinedSpeedup)

	// The RTT amortization is enormous; keep a loose anti-flake floor so a
	// broken batching path fails CI without depending on exact timings.
	if pullSpeedup < 10 || pushSpeedup < 10 || combinedSpeedup < 10 {
		t.Fatalf("batch speedup too small: pull=%.1fx push=%.1fx total=%.1fx", pullSpeedup, pushSpeedup, combinedSpeedup)
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// TestSCB1StreamingHandleAndSiblingCancel verifies:
//  1. batchGetAll invokes handle as each batchGetOne group completes, before
//     slower sibling groups finish.
//  2. runBatchGetGroups and batchPutAll cancel sibling in-flight requests
//     immediately when another group fails (e.g. 409 conflict).
func TestSCB1StreamingHandleAndSiblingCancel(t *testing.T) {
	t.Run("streaming handle invoked before sibling group finishes", func(t *testing.T) {
		// Create 260 tiny objects so groupGetDigests splits them into 2 groups (256 + 4).
		const n = proto.MaxCASBatchObjects + 4
		ids := make([]cas.Digest, n)
		sizes := make(map[cas.Digest]uint64, n)
		objs := make(map[string][]byte, n)
		for i := range n {
			p := []byte(fmt.Sprintf("stream-obj-%04d", i))
			id := cas.SHA256Of(p)
			ids[i] = id
			sizes[id] = uint64(len(p))
			objs[id.String()] = p
		}
		releaseSlow := make(chan struct{})
		var reqNum atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != proto.CASBatchGetPath {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var req proto.CASBatchGetRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if reqNum.Add(1) == 2 {
				select {
				case <-releaseSlow:
				case <-r.Context().Done():
					return
				}
			}
			entries := make([]proto.CASBatchGetEntry, len(req.Digests))
			for i, d := range req.Digests {
				rawD, _ := proto.CASBatchRawDigest(d)
				entries[i] = proto.CASBatchGetEntry{Digest: rawD, Status: proto.CASBatchStatusFound, Data: objs[d]}
			}
			body, err := proto.EncodeCASBatchGetResponse(entries)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(body)
		}))
		defer srv.Close()

		_, key, _ := ed25519.GenerateKey(nil)
		gw, err := transport.ParseGateway(srv.URL, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(Config{
			Store:   openTestStore(t),
			Gateway: gw,
			Signer:  &testSigner{key: key, boot: strings.Repeat("c", 32)},
		})
		if err != nil {
			t.Fatal(err)
		}

		var handled atomic.Int32
		var releasedOnce sync.Once
		err = c.getObjects(t.Context(), testLease, ids, sizes, func(id cas.Digest, raw []byte) error {
			if !bytesEqual(raw, objs[id.String()]) {
				return fmt.Errorf("mismatch for %s", id)
			}
			// As soon as the first group delivers an object to handle while
			// group 2 is still blocked on releaseSlow, unblock group 2!
			if handled.Add(1) == 1 {
				releasedOnce.Do(func() { close(releaseSlow) })
			}
			return nil
		})
		if err != nil {
			t.Fatalf("streaming getObjects: %v", err)
		}
		if got := handled.Load(); got != n {
			t.Fatalf("handled = %d, want %d", got, n)
		}
	})

	t.Run("batchGet cancels sibling on first 409 error", func(t *testing.T) {
		const n = proto.MaxCASBatchObjects + 4
		ids := make([]cas.Digest, n)
		sizes := make(map[cas.Digest]uint64, n)
		for i := range n {
			p := []byte(fmt.Sprintf("cancel-get-%04d", i))
			ids[i] = cas.SHA256Of(p)
			sizes[ids[i]] = uint64(len(p))
		}
		siblingStarted := make(chan struct{})
		siblingCanceled := make(chan struct{})
		testDone := make(chan struct{})
		defer close(testDone)
		var reqNum atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Drain request body so net/http starts background read to detect
			// client-side context cancellation / TCP close promptly.
			_, _ = io.Copy(io.Discard, r.Body)
			if reqNum.Add(1) == 1 {
				close(siblingStarted)
				select {
				case <-r.Context().Done():
					close(siblingCanceled)
				case <-testDone:
				}
				return
			}
			select {
			case <-siblingStarted:
			case <-testDone:
				return
			}
			w.WriteHeader(http.StatusConflict)
		}))
		defer srv.Close()

		_, key, _ := ed25519.GenerateKey(nil)
		gw, _ := transport.ParseGateway(srv.URL, srv.Client())
		c, _ := New(Config{
			Store:   openTestStore(t),
			Gateway: gw,
			Signer:  &testSigner{key: key, boot: strings.Repeat("d", 32)},
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		err := c.getObjects(ctx, testLease, ids, sizes, func(cas.Digest, []byte) error { return nil })
		if err == nil {
			t.Fatal("expected error from 409 sibling")
		}
		select {
		case <-siblingCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("sibling batch-get request was not canceled after 409")
		}
	})

	t.Run("batchPut cancels sibling on first 409 error", func(t *testing.T) {
		store := openTestStore(t)
		const n = proto.MaxCASBatchObjects + 4
		objs := make([]uploadObject, n)
		for i := range n {
			p := []byte(fmt.Sprintf("cancel-put-%04d", i))
			id, err := store.PutBytes(cas.NSBlob, p)
			if err != nil {
				t.Fatal(err)
			}
			objs[i] = uploadObject{id: id, kind: proto.CASChunk}
		}
		siblingStarted := make(chan struct{})
		siblingCanceled := make(chan struct{})
		testDone := make(chan struct{})
		defer close(testDone)
		var reqNum atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Drain request body so net/http starts background read to detect
			// client-side context cancellation / TCP close promptly.
			_, _ = io.Copy(io.Discard, r.Body)
			if reqNum.Add(1) == 1 {
				close(siblingStarted)
				select {
				case <-r.Context().Done():
					close(siblingCanceled)
				case <-testDone:
				}
				return
			}
			select {
			case <-siblingStarted:
			case <-testDone:
				return
			}
			w.WriteHeader(http.StatusConflict)
		}))
		defer srv.Close()

		_, key, _ := ed25519.GenerateKey(nil)
		gw, _ := transport.ParseGateway(srv.URL, srv.Client())
		c, _ := New(Config{
			Store:   store,
			Gateway: gw,
			Signer:  &testSigner{key: key, boot: strings.Repeat("e", 32)},
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		err := c.putObjects(ctx, testLease, objs)
		if err == nil {
			t.Fatal("expected error from 409 sibling")
		}
		select {
		case <-siblingCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("sibling batch-put request was not canceled after 409")
		}
	})
}
