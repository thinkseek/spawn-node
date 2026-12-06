package artifacts_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

type env struct {
	gw      *fakegw.Gateway
	fetcher *artifacts.Fetcher
	store   *cas.Store
}

func setup(t *testing.T) *env {
	t.Helper()
	_, primary, _ := ed25519.GenerateKey(nil)
	_, node, _ := ed25519.GenerateKey(nil)
	gw := fakegw.New(primary)
	gw.AddNode(node.Public().(ed25519.PublicKey))
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	store, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &artifacts.Fetcher{Store: store, Gateway: g, Signer: &fakegw.Signer{Key: node},
		Primary: primary.Public().(ed25519.PublicKey), Logf: t.Logf,
		Sleep: func(ctx context.Context, d time.Duration) bool { return ctx.Err() == nil }}
	t.Cleanup(func() {
		if v := gw.Violations(); len(v) != 0 {
			t.Errorf("the node sent requests the gateway refuses: %v", v)
		}
	})
	return &env{gw, f, store}
}

func blob(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func art(data []byte) proto.ArtifactURL {
	d := cas.SHA256Of(data).String()
	return proto.ArtifactURL{Role: "delta_bundle", Digest: d, Size: int64(len(data)), URL: "/node/v1/artifacts/" + d}
}

func TestFetchVerifiesAndStores(t *testing.T) {
	e := setup(t)
	data := blob(200_000)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)
	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, data) {
		t.Fatal("stored bytes differ")
	}
	// A second fetch is served from the store (re-verified), not the network.
	if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a); err != nil || e.gw.ArtifactGets(a.Digest) != 1 {
		t.Fatalf("refetched: %d gets, %v", e.gw.ArtifactGets(a.Digest), err)
	}
}

// A corrupted download is refused (never committed) and fetched again
// from zero; the store ends with the right bytes.
func TestCorruptDownloadRefusedAndRefetched(t *testing.T) {
	e := setup(t)
	data := blob(100_000)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)
	e.gw.OnArtifact = func(_ string, n int, d []byte) []byte {
		if n == 1 {
			bad := append([]byte(nil), d...)
			bad[5000] ^= 0xff
			return bad
		}
		return d
	}
	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, data) || e.gw.ArtifactGets(a.Digest) != 2 {
		t.Fatalf("gets %d", e.gw.ArtifactGets(a.Digest))
	}
	for _, r := range e.gw.Ranges() {
		t.Errorf("the refetch after a mismatch resumed (%s) instead of starting from zero", r)
	}
	// Corrupt every time: digest_mismatch, nothing stored.
	data2 := blob(5000)
	a2 := art(data2)
	e.gw.PutArtifact(a2.Digest, data2)
	e.gw.OnArtifact = func(_ string, _ int, d []byte) []byte { return append([]byte("X"), d[1:]...) }
	_, err = e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a2)
	var ae *artifacts.Error
	if !errors.As(err, &ae) || ae.Code != artifacts.CodeDigestMismatch || e.store.Has(cas.MustDigest(a2.Digest)) {
		t.Fatalf("persistent corruption: %v", err)
	}
}

// A transfer cut short resumes with Range from the partial file.
func TestPartialRangeResume(t *testing.T) {
	e := setup(t)
	data := blob(300_000)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)
	e.gw.OnArtifact = func(_ string, n int, d []byte) []byte {
		if n == 1 {
			return d[:123_456] // the connection dropped
		}
		return d
	}
	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, data) {
		t.Fatal("resumed bytes differ")
	}
	if r := e.gw.Ranges(); len(r) != 1 || r[0] != "bytes=123456-" {
		t.Fatalf("ranges %v", r)
	}
	// A partial file left by a crash is resumed by the next process.
	data2 := blob(50_000)
	a2 := art(data2)
	e.gw.PutArtifact(a2.Digest, data2)
	e.gw.OnArtifact = nil
	os.WriteFile(e.store.PartialPath(cas.MustDigest(a2.Digest)), data2[:10_000], 0o600)
	if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a2); err != nil {
		t.Fatal(err)
	}
	if r := e.gw.Ranges(); len(r) != 2 || r[1] != "bytes=10000-" {
		t.Fatalf("ranges %v", r)
	}
}

func requireNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s unexpectedly exists or cannot be checked: %v", path, err)
	}
}

func TestDownloadSegmentedPartialFailurePreservesContiguousPrefixAndResumes(t *testing.T) {
	e := setup(t)
	e.fetcher.Attempts = 1
	data := blob(9 << 20)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)

	var failSegments atomic.Bool
	failSegments.Store(true)
	e.gw.ServeArtifact = func(w http.ResponseWriter, r *http.Request, digest string) bool {
		if digest == a.Digest && failSegments.Load() && r.Header.Get("Range") != "bytes=0-4194303" {
			http.Error(w, "segment unavailable", http.StatusServiceUnavailable)
			return true
		}
		return false
	}

	_, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	var ae *artifacts.Error
	if !errors.As(err, &ae) || ae.Code != artifacts.CodeFetchFailed {
		t.Fatalf("first download error = %v, want *artifacts.Error(%s)", err, artifacts.CodeFetchFailed)
	}
	part := e.store.PartialPath(cas.MustDigest(a.Digest))
	got, err := os.ReadFile(part)
	if err != nil {
		t.Fatalf("read contiguous partial prefix: %v", err)
	}
	if len(got) != 4<<20 || !bytes.Equal(got, data[:4<<20]) {
		t.Fatalf("partial prefix length/content = %d bytes, want exact verified first %d bytes", len(got), 4<<20)
	}
	requireNotExist(t, part+".seg")

	failSegments.Store(false)
	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	got, err = os.ReadFile(p)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("resumed object failed SHA-256 content check: len=%d err=%v", len(got), err)
	}
	resumed := false
	for _, r := range e.gw.Ranges() {
		if r == "bytes=4194304-" {
			resumed = true
		}
	}
	if !resumed {
		t.Fatalf("resume Range missing from %v; want bytes=4194304-", e.gw.Ranges())
	}
	requireNotExist(t, part+".seg")
}

func TestDownloadSegmentedChunk0FailureLeavesNoCorruptPart(t *testing.T) {
	e := setup(t)
	e.fetcher.Attempts = 1
	data := blob(9 << 20)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)

	var abortChunk0 atomic.Bool
	abortChunk0.Store(true)
	e.gw.ServeArtifact = func(w http.ResponseWriter, r *http.Request, digest string) bool {
		if digest == a.Digest && abortChunk0.Load() && r.Header.Get("Range") == "bytes=0-4194303" {
			w.Header().Set("Content-Range", "bytes 0-4194303/"+itoa(len(data)))
			w.Header().Set("Content-Length", itoa(4<<20))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(data[:1<<20])
			return true
		}
		return false
	}

	_, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	var ae *artifacts.Error
	if !errors.As(err, &ae) || ae.Code != artifacts.CodeFetchFailed {
		t.Fatalf("chunk 0 download error = %v, want *artifacts.Error(%s)", err, artifacts.CodeFetchFailed)
	}
	part := e.store.PartialPath(cas.MustDigest(a.Digest))
	requireNotExist(t, part)
	requireNotExist(t, part+".seg")

	abortChunk0.Store(false)
	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatalf("retry after chunk 0 failure: %v", err)
	}
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("retried object differs: len=%d err=%v", len(got), err)
	}
}

func TestDownloadSegmentedRepeatedCancelReportsFetchFailedNotDigestMismatch(t *testing.T) {
	e := setup(t)
	e.fetcher.Attempts = 2
	e.fetcher.NoProgress = 40 * time.Millisecond
	data := blob(9 << 20)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)

	e.gw.ServeArtifact = func(_ http.ResponseWriter, r *http.Request, digest string) bool {
		if digest == a.Digest && r.Header.Get("Range") != "bytes=0-4194303" {
			<-r.Context().Done()
			return true
		}
		return false
	}

	_, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	var ae *artifacts.Error
	if !errors.As(err, &ae) || ae.Code != artifacts.CodeFetchFailed {
		t.Fatalf("repeated cancellation error = %v, want *artifacts.Error(%s), never %s", err, artifacts.CodeFetchFailed, artifacts.CodeDigestMismatch)
	}
	part := e.store.PartialPath(cas.MustDigest(a.Digest))
	requireNotExist(t, part+".seg")
}

// An absolute https:// URL (a presigned object-store URL) is fetched with
// no envelope header at all, and still only believed by its digest.
func TestAbsoluteURLWithoutEnvelope(t *testing.T) {
	e := setup(t)
	data := blob(70_000)
	d := cas.SHA256Of(data).String()
	var mu sync.Mutex
	var headers []http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		headers = append(headers, r.Header.Clone())
		n := len(headers)
		mu.Unlock()
		if strings.HasPrefix(r.Header.Get("Range"), "bytes=") {
			var start int
			if _, err := fmtSscan(r.Header.Get("Range"), &start); err == nil {
				w.Header().Set("Content-Range", "bytes "+itoa(start)+"-"+itoa(len(data)-1)+"/"+itoa(len(data)))
				w.WriteHeader(206)
				w.Write(data[start:])
				return
			}
		}
		if n == 1 {
			w.Write(data[:1000])
			return
		}
		w.Write(data)
	}))
	defer srv.Close()
	e.fetcher.HTTPS = srv.Client()
	if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, proto.ArtifactURL{Role: "x", Digest: d, Size: int64(len(data)), URL: srv.URL + "/bucket/obj?sig=abc"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(headers) != 2 || headers[1].Get("Range") != "bytes=1000-" {
		t.Fatalf("requests %d", len(headers))
	}
	for _, h := range headers {
		for k := range h {
			if strings.HasPrefix(strings.ToLower(k), "spawn-") {
				t.Errorf("envelope header %s sent to an absolute URL", k)
			}
		}
	}
	// Plain http absolute URLs are refused.
	if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, proto.ArtifactURL{Digest: cas.SHA256Of([]byte("q")).String(), URL: "http://example.invalid/x"}); err == nil {
		t.Fatal("http:// accepted")
	}
}

func TestRegistryManifestSignedOnly(t *testing.T) {
	e := setup(t)
	r := strings.Repeat("ab", 32)
	e.gw.Manifest = map[string]any{"registry": r, "pack": map[string]any{"digest": "sha256:" + strings.Repeat("cd", 32), "size": 10}}
	m, err := e.fetcher.RegistryManifest(context.Background())
	if err != nil || m.Registry != r || m.Pack.Size != 10 {
		t.Fatalf("%+v %v", m, err)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	e.fetcher.Primary = other.Public().(ed25519.PublicKey)
	if _, err := e.fetcher.RegistryManifest(context.Background()); err == nil {
		t.Fatal("a manifest signed by another key was believed")
	}
}

func TestFetchConcurrentSameDigestDeduplicates(t *testing.T) {
	e := setup(t)
	data := blob(64_000)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)

	started := make(chan struct{})
	release := make(chan struct{})
	var onceStart, onceRelease sync.Once
	releaseAll := func() { onceRelease.Do(func() { close(release) }) }
	t.Cleanup(releaseAll)

	e.gw.ServeArtifact = func(_ http.ResponseWriter, r *http.Request, digest string) bool {
		if digest == a.Digest {
			onceStart.Do(func() { close(started) })
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		return false
	}

	const n = 8
	stats := make([]artifacts.FetchStats, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		stats[0], errs[0] = e.fetcher.FetchWithStats(context.Background(), cas.NSArtifacts, a)
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial artifact fetch to block")
	}

	for i := 1; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			stats[idx], errs[idx] = e.fetcher.FetchWithStats(context.Background(), cas.NSArtifacts, a)
		}(i)
	}
	time.Sleep(30 * time.Millisecond)
	releaseAll()
	wg.Wait()

	var hits, misses int
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("caller %d failed: %v", i, errs[i])
		}
		got, rerr := os.ReadFile(stats[i].Path)
		if rerr != nil || !bytes.Equal(got, data) {
			t.Fatalf("caller %d stored bytes differ: err=%v len=%d", i, rerr, len(got))
		}
		if stats[i].CacheHit {
			hits++
		} else {
			misses++
		}
	}
	if misses != 1 || hits != n-1 {
		t.Fatalf("misses=%d hits=%d, want 1 and %d", misses, hits, n-1)
	}
	if gets := e.gw.ArtifactGets(a.Digest); gets != 1 {
		t.Fatalf("ArtifactGets = %d, want 1", gets)
	}
	if _, err := os.Stat(e.store.PartialPath(cas.MustDigest(a.Digest))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected partial file state: %v", err)
	}
}

func TestFetchWaiterRespectsContextCancel(t *testing.T) {
	e := setup(t)
	data := blob(32_000)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)

	started := make(chan struct{})
	release := make(chan struct{})
	var onceStart, onceRelease sync.Once
	releaseAll := func() { onceRelease.Do(func() { close(release) }) }
	t.Cleanup(releaseAll)

	e.gw.ServeArtifact = func(_ http.ResponseWriter, r *http.Request, digest string) bool {
		if digest == a.Digest {
			onceStart.Do(func() { close(started) })
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		return false
	}

	done1 := make(chan error, 1)
	var st1 artifacts.FetchStats
	go func() {
		var err error
		st1, err = e.fetcher.FetchWithStats(context.Background(), cas.NSArtifacts, a)
		done1 <- err
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for leader fetch")
	}

	waitCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done2 := make(chan error, 1)
	go func() {
		_, err := e.fetcher.FetchWithStats(waitCtx, cas.NSArtifacts, a)
		done2 <- err
	}()

	time.Sleep(25 * time.Millisecond)
	cancel()

	select {
	case err2 := <-done2:
		var ae *artifacts.Error
		if !errors.As(err2, &ae) || ae.Code != artifacts.CodeFetchFailed || !errors.Is(err2, context.Canceled) {
			t.Fatalf("waiter error = %v, want *artifacts.Error(%s) wrapping context.Canceled", err2, artifacts.CodeFetchFailed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled waiter did not unblock before leader completed")
	}

	releaseAll()
	select {
	case err1 := <-done1:
		if err1 != nil || st1.CacheHit {
			t.Fatalf("leader error=%v cacheHit=%v", err1, st1.CacheHit)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("leader did not finish")
	}
	if gets := e.gw.ArtifactGets(a.Digest); gets != 1 {
		t.Fatalf("ArtifactGets = %d, want 1", gets)
	}
}
