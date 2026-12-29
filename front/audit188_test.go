package front

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type audit188FrontFailWriter struct {
	hdr     http.Header
	writes  atomic.Int32
	errAt   int32
	failed  chan struct{}
	flushes atomic.Int32
}

func (w *audit188FrontFailWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = http.Header{}
	}
	return w.hdr
}
func (w *audit188FrontFailWriter) WriteHeader(int) {}
func (w *audit188FrontFailWriter) Write(p []byte) (int, error) {
	if w.writes.Add(1) == w.errAt {
		close(w.failed)
		return 0, errors.New("audit188 write failure")
	}
	return len(p), nil
}
func (w *audit188FrontFailWriter) Flush()                           { w.flushes.Add(1) }
func (w *audit188FrontFailWriter) SetWriteDeadline(time.Time) error { return nil }

func audit188Event(id uint64) upstreamMsg {
	return upstreamMsg{
		Type:         "event",
		ID:           id,
		EventName:    "e",
		Detail:       json.RawMessage(`{"pad":"x"}`),
		RecordedAtMs: 1000 + int64(id)*10,
	}
}

func waitAudit188Front(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// Audit 188 P2-6: a live SSE frame's byte charge stays reserved until its
// write and flush complete, then releases cleanly; a failed write releases the
// in-flight frame via deferred disconnect cleanup without a leak.
func TestStreamHubLiveFrameChargeReleasedAfterFlushAudit188(t *testing.T) {
	t.Run("completion releases after write+flush", func(t *testing.T) {
		hub := NewStreamHub(nil, nil)
		hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 10, RecordedAtMs: 1000})
		frameLen := int64(len(formatSSEEvent(audit188Event(11))))

		tw := &gateWriter{
			gateAt:  3, // retry, ready, then the first live event
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := httptest.NewRequest(http.MethodGet, "/api/stream", nil).WithContext(ctx)
		done := make(chan struct{})
		go func() {
			hub.ServeSSE(tw, req)
			close(done)
		}()
		waitAudit188Front(t, func() bool { return tw.written() >= 2 }, "SSE did not reach ready")

		hub.IngestMessage(audit188Event(11))
		select {
		case <-tw.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("handler never blocked writing live frame")
		}
		sub := firstSubscriber(t, hub)
		if got := hub.QueuedBytes(); got != frameLen {
			t.Fatalf("hub queued bytes while live write blocked = %d, want %d", got, frameLen)
		}
		if got := sub.queuedBytes.Load(); got != frameLen {
			t.Fatalf("subscriber queued bytes while live write blocked = %d, want %d", got, frameLen)
		}

		close(tw.release)
		waitAudit188Front(t, func() bool { return hub.QueuedBytes() == 0 }, "live frame charge not released after write+flush")
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("ServeSSE did not exit after cancel")
		}
		if _, ok := <-sub.ch; ok {
			t.Fatal("subscriber channel still open after detach")
		}
		hub.mu.Lock()
		n := len(hub.subscribers)
		hub.mu.Unlock()
		if n != 0 || hub.QueuedBytes() != 0 {
			t.Fatalf("after disconnect subscribers=%d queued=%d, want 0/0", n, hub.QueuedBytes())
		}
	})

	t.Run("write error cleanup releases in-flight frame", func(t *testing.T) {
		hub := NewStreamHub(nil, nil)
		hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 10, RecordedAtMs: 1000})
		frameLen := int64(len(formatSSEEvent(audit188Event(11))))

		w := &audit188FrontFailWriter{errAt: 3} // retry, ready, then fail live event
		w.failed = make(chan struct{})
		req := httptest.NewRequest(http.MethodGet, "/api/stream", nil).WithContext(context.Background())
		done := make(chan struct{})
		go func() {
			hub.ServeSSE(w, req)
			close(done)
		}()
		waitAudit188Front(t, func() bool { return w.writes.Load() >= 2 }, "SSE did not reach ready")
		hub.IngestMessage(audit188Event(11))
		select {
		case <-w.failed:
		case <-time.After(3 * time.Second):
			t.Fatal("handler never attempted live frame write")
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("ServeSSE did not return after write error")
		}
		if got := hub.QueuedBytes(); got != 0 {
			t.Fatalf("queued bytes after write error = %d, want 0 (frame=%d)", got, frameLen)
		}
		hub.mu.Lock()
		n := len(hub.subscribers)
		hub.mu.Unlock()
		if n != 0 {
			t.Fatalf("subscribers after write error = %d, want 0", n)
		}
	})
}

// Audit 188 P2-7: replay snapshot bytes are charged against subscriber and
// hub budgets at attach, capped (falling back to resync instead of an
// unbounded snapshot), and each replayed frame releases after write+flush.
func TestStreamHubReplaySnapshotByteAccountingAudit188(t *testing.T) {
	newReplayHub := func(t *testing.T, events int) (*StreamHub, []byte) {
		t.Helper()
		hub := NewStreamHub(nil, nil)
		hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 0, RecordedAtMs: 1000})
		for i := 1; i <= events; i++ {
			hub.IngestMessage(audit188Event(uint64(i)))
		}
		frame := formatSSEEvent(audit188Event(1))
		return hub, frame
	}

	t.Run("replay charged at attach and released per frame after flush", func(t *testing.T) {
		hub, frame := newReplayHub(t, 5)
		frameLen := int64(len(frame))
		totalReplay := 5 * frameLen

		tw := &gateWriter{
			gateAt:  2, // retry, then the first replayed event
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := httptest.NewRequest(http.MethodGet, "/api/stream", nil).WithContext(ctx)
		req.Header.Set("Last-Event-ID", "0")
		done := make(chan struct{})
		go func() {
			hub.ServeSSE(tw, req)
			close(done)
		}()
		select {
		case <-tw.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("handler never blocked writing first replay frame")
		}
		sub := firstSubscriber(t, hub)
		if got := hub.QueuedBytes(); got != totalReplay {
			t.Fatalf("hub queued bytes while first replay blocked = %d, want %d", got, totalReplay)
		}
		if got := sub.queuedBytes.Load(); got != totalReplay {
			t.Fatalf("subscriber queued bytes while first replay blocked = %d, want %d", got, totalReplay)
		}
		close(tw.release)
		waitAudit188Front(t, func() bool { return hub.QueuedBytes() == 0 }, "replay bytes not released after write+flush")
		waitAudit188Front(t, func() bool { return tw.written() >= 1+5+1 }, "replay and ready frames not all written")
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("ServeSSE did not exit after cancel")
		}
		if sub.queuedBytes.Load() != 0 || hub.QueuedBytes() != 0 {
			t.Fatalf("after replay disconnect sub=%d hub=%d, want 0/0", sub.queuedBytes.Load(), hub.QueuedBytes())
		}
	})

	t.Run("oversized replay is capped with resync", func(t *testing.T) {
		hub, frame := newReplayHub(t, 5)
		frameLen := int64(len(frame))
		hub.maxSubBytes = 2 * frameLen

		replay, reason, _, sub, err := hub.attachSubscriberChecked(0, true)
		if err != nil {
			t.Fatal(err)
		}
		if reason != "behind" || len(replay) != 0 {
			hub.detachSubscriber(sub)
			t.Fatalf("oversized replay = (len=%d, reason=%q), want (0, behind)", len(replay), reason)
		}
		if sub.queuedBytes.Load() != 0 || hub.QueuedBytes() != 0 {
			hub.detachSubscriber(sub)
			t.Fatalf("oversized replay charged sub=%d hub=%d, want 0/0", sub.queuedBytes.Load(), hub.QueuedBytes())
		}
		hub.detachSubscriber(sub)

		// Hub-wide budget also caps replay.
		hub.maxSubBytes = MaxSubscriberQueueBytes
		hub.maxHubQueuedBytes = 3 * frameLen
		replay, reason, _, sub, err = hub.attachSubscriberChecked(0, true)
		if err != nil {
			t.Fatal(err)
		}
		if reason != "behind" || len(replay) != 0 || sub.queuedBytes.Load() != 0 || hub.QueuedBytes() != 0 {
			hub.detachSubscriber(sub)
			t.Fatalf("hub-capped replay = (len=%d, reason=%q, sub=%d, hub=%d), want behind/0/0/0",
				len(replay), reason, sub.queuedBytes.Load(), hub.QueuedBytes())
		}
		hub.detachSubscriber(sub)
	})

	t.Run("replay write error releases entire snapshot", func(t *testing.T) {
		hub, _ := newReplayHub(t, 5)
		w := &audit188FrontFailWriter{errAt: 2, failed: make(chan struct{})}
		req := httptest.NewRequest(http.MethodGet, "/api/stream", nil)
		req.Header.Set("Last-Event-ID", "0")
		done := make(chan struct{})
		go func() {
			hub.ServeSSE(w, req)
			close(done)
		}()
		select {
		case <-w.failed:
		case <-time.After(3 * time.Second):
			t.Fatal("handler never attempted replay frame write")
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("ServeSSE did not return after replay write error")
		}
		if got := hub.QueuedBytes(); got != 0 {
			t.Fatalf("queued bytes after replay write error = %d, want 0", got)
		}
		hub.mu.Lock()
		n := len(hub.subscribers)
		hub.mu.Unlock()
		if n != 0 {
			t.Fatalf("subscribers after replay write error = %d, want 0", n)
		}
	})
}
