package artifacts_test

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
)

// chaChaData returns n deterministic pseudo-random bytes.
func chaChaData(t *testing.T, n int, seed byte) []byte {
	t.Helper()
	var key [32]byte
	for i := range key {
		key[i] = seed + byte(i)
	}
	rng := rand.NewChaCha8(key)
	b := make([]byte, n)
	if _, err := rng.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// segmentedServer is a Range-capable artifact handler hook with concurrency
// instrumentation and a forced-200 mode.
type segmentedServer struct {
	mu          sync.Mutex
	ranges      []string
	inFlight    atomic.Int64
	maxInFlight atomic.Int64
	delay       time.Duration
	force200    bool
	data        []byte
}

func (s *segmentedServer) handle(w http.ResponseWriter, r *http.Request, _ string) bool {
	rg := r.Header.Get("Range")
	s.mu.Lock()
	s.ranges = append(s.ranges, rg)
	s.mu.Unlock()

	n := s.inFlight.Add(1)
	for {
		m := s.maxInFlight.Load()
		if n <= m || s.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}
	defer s.inFlight.Add(-1)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}

	total := len(s.data)
	if s.force200 || rg == "" {
		w.Header().Set("Content-Length", strconv.Itoa(total))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(s.data)
		return true
	}
	spec, ok := strings.CutPrefix(rg, "bytes=")
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	rangePart, _, _ := strings.Cut(spec, ",")
	startS, endS, hasEnd := strings.Cut(rangePart, "-")
	start, err := strconv.Atoi(startS)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	end := total - 1
	if hasEnd && endS != "" {
		if e, err := strconv.Atoi(endS); err == nil {
			end = e
		}
	}
	if end >= total {
		end = total - 1
	}
	if start < 0 || start > end {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", total))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return true
	}
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, total))
	w.Header().Set("Content-Length", strconv.Itoa(end-start+1))
	w.WriteHeader(http.StatusPartialContent)
	_, _ = w.Write(s.data[start : end+1])
	return true
}

func (s *segmentedServer) rangeHeaders() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ranges...)
}

// TestSegmentedParallel206Download verifies the fresh-large-artifact path:
// an initial bytes=0-4194303 probe gets 206, the remaining 4 MiB segments
// download concurrently (peak in-flight > 1), and the committed store bytes
// hash-verify to the artifact digest.
func TestSegmentedParallel206Download(t *testing.T) {
	e := setup(t)
	data := chaChaData(t, 12*1024*1024+123, 99)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)

	srv := &segmentedServer{data: data, delay: 25 * time.Millisecond}
	e.gw.ServeArtifact = srv.handle

	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("segmented download bytes differ: got %d want %d", len(got), len(data))
	}
	if id := cas.SHA256Of(got).String(); id != a.Digest {
		t.Fatalf("committed bytes hash %s != artifact %s", id, a.Digest)
	}

	ranges := srv.rangeHeaders()
	wantRanges := map[string]bool{
		"bytes=0-4194303":         false,
		"bytes=4194304-8388607":   false,
		"bytes=8388608-12582911":  false,
		"bytes=12582912-12583034": false,
	}
	if len(ranges) != len(wantRanges) {
		t.Fatalf("got %d range requests %v, want %d", len(ranges), ranges, len(wantRanges))
	}
	for _, rg := range ranges {
		if _, ok := wantRanges[rg]; !ok {
			t.Errorf("unexpected Range header %q (all: %v)", rg, ranges)
		}
		wantRanges[rg] = true
	}
	for rg, seen := range wantRanges {
		if !seen {
			t.Errorf("missing expected segment Range %q; got %v", rg, ranges)
		}
	}
	if max := srv.maxInFlight.Load(); max < 2 {
		t.Fatalf("segments were not downloaded concurrently: peak in-flight=%d", max)
	}
	t.Logf("segmented 206: %d range requests, peak in-flight %d", len(ranges), srv.maxInFlight.Load())
}

// TestSegmentedProbe200FallsBackToStream verifies that when the initial
// Range probe is answered 200, the fetcher finishes that same stream
// sequentially: exactly one request (the probe Range) is made and the full
// bytes are committed, with no redownload of chunk 0.
func TestSegmentedProbe200FallsBackToStream(t *testing.T) {
	e := setup(t)
	data := chaChaData(t, 10*1024*1024+7, 123)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)

	srv := &segmentedServer{data: data, force200: true}
	e.gw.ServeArtifact = srv.handle

	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("200-fallback bytes differ: got %d want %d", len(got), len(data))
	}
	ranges := srv.rangeHeaders()
	if len(ranges) != 1 || ranges[0] != "bytes=0-4194303" {
		t.Fatalf("200 fallback made %d requests with ranges %v, want exactly the probe", len(ranges), ranges)
	}
}

// TestLargeArtifactPartialResumeUsesSingleStream verifies the have > 0
// path still takes the single-stream Range resume for a large artifact
// (segmented fan-out is only for fresh downloads).
func TestLargeArtifactPartialResumeUsesSingleStream(t *testing.T) {
	e := setup(t)
	data := chaChaData(t, 9*1024*1024+55, 201)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)

	// Simulate a crashed download that left the first 1000 bytes.
	part := e.store.PartialPath(cas.MustDigest(a.Digest))
	if err := os.WriteFile(part, data[:1000], 0o600); err != nil {
		t.Fatal(err)
	}

	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("resumed large artifact bytes differ: got %d want %d", len(got), len(data))
	}
	ranges := e.gw.Ranges()
	found := false
	for _, rg := range ranges {
		if rg == "bytes=1000-" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected single-stream resume Range bytes=1000-, got %v", ranges)
	}
}
