package coord

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type audit175BlockingWriter struct {
	mu        sync.Mutex
	hdr       http.Header
	status    int
	body      bytes.Buffer
	deadlines []time.Time
	started   chan struct{}
	release   chan struct{}
	blockOnce sync.Once
}

func newAudit175BlockingWriter() *audit175BlockingWriter {
	return &audit175BlockingWriter{
		hdr:     http.Header{},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (w *audit175BlockingWriter) Header() http.Header { return w.hdr }

func (w *audit175BlockingWriter) WriteHeader(code int) {
	w.mu.Lock()
	w.status = code
	w.mu.Unlock()
}

func (w *audit175BlockingWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadlines = append(w.deadlines, t)
	w.mu.Unlock()
	return nil
}

func (w *audit175BlockingWriter) Write(p []byte) (int, error) {
	blocked := false
	w.blockOnce.Do(func() {
		blocked = true
		close(w.started)
	})
	if blocked {
		<-w.release
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body.Write(p)
}

func (w *audit175BlockingWriter) Flush() {}

func (w *audit175BlockingWriter) snapshot() (int, string, []time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status, w.body.String(), append([]time.Time(nil), w.deadlines...)
}

// Audit 175 P1-5: unary responses arm a write deadline and a dequeued offline
// byte charge stays reserved until the response write completes, so a stalled
// client cannot free the hub budget and refill it while its response is in
// flight.
func TestCoordUnaryWriteDeadlineAndRecvRetainsChargeAudit175(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	const chID = "chan-audit175-recv"
	raw := audit164CompactEnvelope(t, chID, peerA, peerB, now.UnixMilli())
	L := int64(len(raw))
	h, err := NewHandler(Config{
		Clock:                 func() time.Time { return now },
		MaxOfflineQueuedBytes: L,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	pairPeers(t, h, chID, peerA, peerB)
	if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusAccepted {
		t.Fatalf("initial offline send = %d %s, want 202", code, body)
	}

	w := newAudit175BlockingWriter()
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(w.release) }) }
	defer unblock()
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/coord/v1/channels/"+chID+"/recv?peer="+peerB, nil))
		close(done)
	}()
	select {
	case <-w.started:
	case <-time.After(3 * time.Second):
		t.Fatal("recv handler did not start writing response")
	}

	// While the response write is blocked, the dequeued byte charge must stay
	// reserved and the write deadline must be armed.
	h.mu.Lock()
	held := h.offlineQueuedBytes
	h.mu.Unlock()
	if held != L {
		t.Fatalf("offlineQueuedBytes while response write blocked = %d, want %d", held, L)
	}
	_, _, deadlines := w.snapshot()
	if len(deadlines) == 0 {
		t.Fatal("unary response did not arm a write deadline")
	}
	d := deadlines[0]
	if d.Before(time.Now().Add(sseWriteTimeout-time.Minute)) || d.After(time.Now().Add(sseWriteTimeout+time.Minute)) {
		t.Fatalf("unary write deadline = %v, want ~%v from now", d, sseWriteTimeout)
	}
	if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusTooManyRequests || !strings.Contains(body, "queue_full") {
		t.Fatalf("send while recv write blocked = %d %s, want 429 queue_full", code, body)
	}

	unblock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("recv handler did not finish after write completed")
	}
	status, body, _ := w.snapshot()
	if status != http.StatusOK || !strings.Contains(body, chID) {
		t.Fatalf("recv response = %d %s, want 200 containing envelope", status, body)
	}
	h.mu.Lock()
	after := h.offlineQueuedBytes
	h.mu.Unlock()
	if after != 0 {
		t.Fatalf("offlineQueuedBytes after response write completed = %d, want 0", after)
	}
	if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusAccepted {
		t.Fatalf("send after charge released = %d %s, want 202", code, body)
	}
}

// Audit 175 P1-5: SSE backlog bytes stay charged until the backlog is written
// and flushed (or the stream returns early).
func TestCoordStreamRetainsBacklogChargeUntilFlushedAudit175(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	const chID = "chan-audit175-stream"
	raw := audit164CompactEnvelope(t, chID, peerA, peerB, now.UnixMilli())
	L := int64(len(raw))
	h, err := NewHandler(Config{
		Clock:                 func() time.Time { return now },
		MaxOfflineQueuedBytes: L,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	pairPeers(t, h, chID, peerA, peerB)
	if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusAccepted {
		t.Fatalf("initial offline send = %d %s, want 202", code, body)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newAudit175BlockingWriter()
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(w.release) }) }
	defer unblock()
	done := make(chan struct{})
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/coord/v1/channels/"+chID+"/stream?peer="+peerB, nil).WithContext(ctx)
		h.ServeHTTP(w, req)
		close(done)
	}()
	select {
	case <-w.started:
	case <-time.After(3 * time.Second):
		t.Fatal("stream handler did not start writing response")
	}
	h.mu.Lock()
	held := h.offlineQueuedBytes
	h.mu.Unlock()
	if held != L {
		t.Fatalf("offlineQueuedBytes while SSE backlog write blocked = %d, want %d", held, L)
	}

	cancel()
	unblock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stream handler did not stop after context cancellation")
	}
	h.mu.Lock()
	after := h.offlineQueuedBytes
	total := h.sseTotal
	h.mu.Unlock()
	if after != 0 || total != 0 {
		t.Fatalf("after stream exit offline=%d sseTotal=%d, want 0/0", after, total)
	}
}
