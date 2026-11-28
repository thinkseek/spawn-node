package artifacts_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
)

func TestFetcherCASHitMissBytesAndEqualJitter502503(t *testing.T) {
	_, primary, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, node, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gw := fakegw.New(primary)
	gw.AddNode(node.Public().(ed25519.PublicKey))

	data := blob(64 * 1024)
	a := art(data)
	gw.PutArtifact(a.Digest, data)

	var gets atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch gets.Add(1) {
		case 1:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("bad gateway"))
			return
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("service unavailable"))
			return
		}
		gw.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	store, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		sleeps   []time.Duration
		callback atomic.Int64
	)
	f := &artifacts.Fetcher{
		Store:   store,
		Gateway: g,
		Signer:  &fakegw.Signer{Key: node},
		Primary: primary.Public().(ed25519.PublicKey),
		Logf:    t.Logf,
		Sleep: func(ctx context.Context, d time.Duration) bool {
			mu.Lock()
			sleeps = append(sleeps, d)
			mu.Unlock()
			return ctx.Err() == nil
		},
		OnTelemetry: func() { callback.Add(1) },
	}

	// 1. Cold fetch sees 502 -> EqualJitter[500ms,1s] -> 503 -> EqualJitter[1s,2s] -> 200.
	st1, err := f.FetchWithStats(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatalf("FetchWithStats cold: %v", err)
	}
	if st1.CacheHit || st1.Bytes != int64(len(data)) || st1.TransientRefusals != 2 {
		t.Fatalf("cold FetchStats = %+v", st1)
	}
	got, err := os.ReadFile(st1.Path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("stored artifact mismatch: %v", err)
	}

	mu.Lock()
	gotSleeps := append([]time.Duration(nil), sleeps...)
	mu.Unlock()
	if len(gotSleeps) != 2 {
		t.Fatalf("sleeps len = %d, want 2 (%v)", len(gotSleeps), gotSleeps)
	}
	if gotSleeps[0] < 500*time.Millisecond || gotSleeps[0] > time.Second {
		t.Fatalf("attempt 0 equal-jitter delay %v out of [500ms, 1s]", gotSleeps[0])
	}
	if gotSleeps[1] < time.Second || gotSleeps[1] > 2*time.Second {
		t.Fatalf("attempt 1 equal-jitter delay %v out of [1s, 2s]", gotSleeps[1])
	}

	// 2. Warm fetch hits CAS directly without touching network.
	st2, err := f.FetchWithStats(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatalf("FetchWithStats warm: %v", err)
	}
	if !st2.CacheHit || st2.Bytes != int64(len(data)) || st2.TransientRefusals != 0 {
		t.Fatalf("warm FetchStats = %+v", st2)
	}
	if gets.Load() != 3 {
		t.Fatalf("network requests = %d, want 3 (502 + 503 + 200)", gets.Load())
	}

	snap := f.TelemetrySnapshot()
	if snap.CASHits != 1 || snap.CASMisses != 1 {
		t.Fatalf("CAS hits/misses = %+v", snap)
	}
	if snap.BytesFetched != int64(len(data)) || snap.BytesDeduped != int64(len(data)) {
		t.Fatalf("BytesFetched=%d BytesDeduped=%d, want %d each", snap.BytesFetched, snap.BytesDeduped, len(data))
	}
	if snap.Gateway502 != 1 || snap.Gateway503 != 1 || snap.TransientRefusals != 2 || snap.BackoffEvents != 2 {
		t.Fatalf("transient stats = %+v", snap)
	}
	if snap.TotalBackoffMs < 1500 || snap.TotalBackoffMs > 3000 {
		t.Fatalf("TotalBackoffMs = %d, want in [1500, 3000]", snap.TotalBackoffMs)
	}
	if callback.Load() < 4 {
		t.Fatalf("OnTelemetry callbacks = %d, want >= 4", callback.Load())
	}
}
