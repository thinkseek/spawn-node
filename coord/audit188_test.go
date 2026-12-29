package coord

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type audit188SSEWriter struct {
	mu        sync.Mutex
	hdr       http.Header
	status    int
	body      []byte
	started   chan struct{}
	release   chan struct{}
	blockOnce sync.Once
	failEvent bool
	errored   chan struct{}
	errOnce   sync.Once
	flushes   atomic.Int32
}

func newAudit188SSEWriter(failEvent bool) *audit188SSEWriter {
	return &audit188SSEWriter{
		hdr:       http.Header{},
		started:   make(chan struct{}),
		release:   make(chan struct{}),
		failEvent: failEvent,
		errored:   make(chan struct{}),
	}
}

func (w *audit188SSEWriter) Header() http.Header { return w.hdr }

func (w *audit188SSEWriter) WriteHeader(code int) {
	w.mu.Lock()
	w.status = code
	w.mu.Unlock()
}

func (w *audit188SSEWriter) SetWriteDeadline(time.Time) error { return nil }

func (w *audit188SSEWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "event: envelope") {
		if w.failEvent {
			w.errOnce.Do(func() { close(w.errored) })
			return 0, errors.New("audit188 broken pipe")
		}
		w.mu.Lock()
		block := !w.closedStarted()
		w.mu.Unlock()
		if block {
			w.blockOnce.Do(func() { close(w.started) })
			<-w.release
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.body = append(w.body, p...)
	return len(p), nil
}

// closedStarted reports whether the blocking signal channel was already used.
// Guarded by w.mu.
func (w *audit188SSEWriter) closedStarted() bool {
	select {
	case <-w.started:
		return true
	default:
		return false
	}
}

func (w *audit188SSEWriter) Flush() { w.flushes.Add(1) }

func (w *audit188SSEWriter) snapshot() (int, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status, string(w.body)
}

func audit188LiveSubscriber(t *testing.T, h *Handler, chID, peer string) *sseSubscriber {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.channels[chID]
	if ch == nil {
		t.Fatalf("channel %s missing", chID)
	}
	for sub := range ch.sseSubs[peer] {
		return sub
	}
	return nil
}

func waitAudit188(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// Audit 188 P2-5: a live SSE frame's byte charge stays reserved until its
// write and flush complete, and is released cleanly on completion or write
// failure without double-release or leak.
func TestCoordSSELiveFrameChargeReleasedAfterFlushAudit188(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	const chID = "chan-audit188-live"
	raw := audit164CompactEnvelope(t, chID, peerA, peerB, now.UnixMilli())
	L := int64(len(raw))

	t.Run("completion releases after flush", func(t *testing.T) {
		h, err := NewHandler(Config{Clock: func() time.Time { return now }, MaxQueuePerPeer: 8})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		pairPeers(t, h, chID, peerA, peerB)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w := newAudit188SSEWriter(false)
		done := make(chan struct{})
		go func() {
			req := httptest.NewRequest(http.MethodGet,
				"/coord/v1/channels/"+chID+"/stream?peer="+peerB, nil).WithContext(ctx)
			h.ServeHTTP(w, req)
			close(done)
		}()
		waitAudit188(t, func() bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.sseTotal == 1
		}, "stream subscriber did not attach")
		if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusAccepted {
			t.Fatalf("send = %d %s, want 202", code, body)
		}
		select {
		case <-w.started:
		case <-time.After(3 * time.Second):
			t.Fatal("stream handler never blocked writing live frame")
		}
		sub := audit188LiveSubscriber(t, h, chID, peerB)
		h.mu.Lock()
		heldHub, heldSub := h.sseQueuedBytes, int64(0)
		if sub != nil {
			heldSub = sub.queuedBytes
		}
		h.mu.Unlock()
		if heldHub != L || heldSub != L {
			t.Fatalf("in-flight live frame charge hub=%d sub=%d, want %d/%d", heldHub, heldSub, L, L)
		}

		close(w.release)
		waitAudit188(t, func() bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.sseQueuedBytes == 0
		}, "live frame charge not released after write+flush")
		if w.flushes.Load() == 0 {
			t.Fatal("frame charge released without a flush")
		}
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("stream handler did not exit after cancel")
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.sseTotal != 0 || h.sseQueuedBytes != 0 {
			t.Fatalf("after stream exit sseTotal=%d sseQueuedBytes=%d, want 0/0", h.sseTotal, h.sseQueuedBytes)
		}
	})

	t.Run("write failure cleanup releases in-flight charge", func(t *testing.T) {
		h, err := NewHandler(Config{Clock: func() time.Time { return now }, MaxQueuePerPeer: 8})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		pairPeers(t, h, chID, peerA, peerB)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w := newAudit188SSEWriter(true)
		done := make(chan struct{})
		go func() {
			req := httptest.NewRequest(http.MethodGet,
				"/coord/v1/channels/"+chID+"/stream?peer="+peerB, nil).WithContext(ctx)
			h.ServeHTTP(w, req)
			close(done)
		}()
		waitAudit188(t, func() bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.sseTotal == 1
		}, "stream subscriber did not attach")
		if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusAccepted {
			t.Fatalf("send = %d %s, want 202", code, body)
		}
		select {
		case <-w.errored:
		case <-time.After(3 * time.Second):
			t.Fatal("stream handler never attempted live frame write")
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("stream handler did not return after write failure")
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.sseTotal != 0 || h.sseQueuedBytes != 0 {
			t.Fatalf("after write failure sseTotal=%d sseQueuedBytes=%d, want 0/0", h.sseTotal, h.sseQueuedBytes)
		}
	})
}

// Audit 188 P2-10: /recv long-poll waiters are bounded per peer and hub-wide
// (HTTP 429 when exceeded), waiter slots release on cancel/wake/send, and
// /recv, /stream, and /pair are rate limited.
func TestCoordWaiterCapsAndRouteRateLimitsAudit188(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	peerC := strings.Repeat("c", 64)
	peerD := strings.Repeat("d", 64)

	h, err := NewHandler(Config{
		Clock:             func() time.Time { return now },
		MaxWaitersPerPeer: 2,
		MaxWaitersTotal:   3,
		RatePerSec:        1000,
		RateBurst:         1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	pairPeers(t, h, "chan-waiters-1", peerA, peerB)
	pairPeers(t, h, "chan-waiters-2", peerC, peerD)

	type waiter struct {
		rec    *httptest.ResponseRecorder
		done   chan struct{}
		cancel context.CancelFunc
	}
	startWaiter := func(chID, peer string, waitMs int) waiter {
		ctx, cancel := context.WithCancel(context.Background())
		w := waiter{rec: httptest.NewRecorder(), done: make(chan struct{}), cancel: cancel}
		go func() {
			defer cancel()
			defer close(w.done)
			req := httptest.NewRequest(http.MethodGet,
				"/coord/v1/channels/"+chID+"/recv?peer="+peer+"&wait_ms="+strconv.Itoa(waitMs), nil).WithContext(ctx)
			h.ServeHTTP(w.rec, req)
		}()
		return w
	}

	var w1, w2 waiter
	w1 = startWaiter("chan-waiters-1", peerB, 10000)
	w2 = startWaiter("chan-waiters-1", peerB, 10000)
	waitAudit188(t, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.waitersTotal == 2 && len(h.channels["chan-waiters-1"].waiters[peerB]) == 2
	}, "two waiters did not register")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/coord/v1/channels/chan-waiters-1/recv?peer="+peerB+"&wait_ms=1000", nil))
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "waiters") {
		t.Fatalf("per-peer waiter cap response = %d %s, want 429 waiters", rec.Code, rec.Body.String())
	}

	w3 := startWaiter("chan-waiters-2", peerD, 10000)
	waitAudit188(t, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.waitersTotal == 3
	}, "third waiter did not register")

	recTotal := httptest.NewRecorder()
	h.ServeHTTP(recTotal, httptest.NewRequest(http.MethodGet,
		"/coord/v1/channels/chan-waiters-2/recv?peer="+peerD+"&wait_ms=1000", nil))
	if recTotal.Code != http.StatusTooManyRequests || !strings.Contains(recTotal.Body.String(), "waiters") {
		t.Fatalf("total waiter cap response = %d %s, want 429 waiters", recTotal.Code, recTotal.Body.String())
	}

	w1.cancel()
	w2.cancel()
	w3.cancel()
	for _, w := range []waiter{w1, w2, w3} {
		select {
		case <-w.done:
		case <-time.After(3 * time.Second):
			t.Fatal("canceled waiter did not exit")
		}
	}
	waitAudit188(t, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.waitersTotal == 0
	}, "waiter slots not released on cancel")

	// A send wakes a parked waiter and releases its slot.
	w4 := startWaiter("chan-waiters-1", peerB, 10000)
	waitAudit188(t, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.waitersTotal == 1
	}, "woken waiter did not register")
	raw := audit164CompactEnvelope(t, "chan-waiters-1", peerA, peerB, now.UnixMilli())
	if code, body := sendEnvelopeRawAudit154(t, h, "chan-waiters-1", raw); code != http.StatusAccepted {
		t.Fatalf("send = %d %s, want 202", code, body)
	}
	select {
	case <-w4.done:
	case <-time.After(3 * time.Second):
		t.Fatal("waiter did not wake after send")
	}
	if w4.rec.Code != http.StatusOK || !strings.Contains(w4.rec.Body.String(), peerB) {
		t.Fatalf("woken waiter response = %d %s, want 200 with envelopes", w4.rec.Code, w4.rec.Body.String())
	}
	waitAudit188(t, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.waitersTotal == 0
	}, "waiter slot not released on send wake")

	// Route rate limits: burst 1 per route key.
	t.Run("pair recv stream rate limited", func(t *testing.T) {
		rh, err := NewHandler(Config{Clock: func() time.Time { return now }, RatePerSec: 1, RateBurst: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer rh.Close()
		pairBody := []byte(`{"peer_id":"` + peerA + `"}`)
		rec := httptest.NewRecorder()
		rh.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/coord/v1/channels/rate-ch/pair", strings.NewReader(string(pairBody))))
		if rec.Code != http.StatusOK {
			t.Fatalf("first pair = %d %s, want 200", rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		rh.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/coord/v1/channels/rate-ch/pair", strings.NewReader(string(pairBody))))
		if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "rate_limited") {
			t.Fatalf("second pair = %d %s, want 429 rate_limited", rec.Code, rec.Body.String())
		}

		// Advance a mutable clock between pairs so each call has fresh tokens.
		cur := now
		rh3, err := NewHandler(Config{
			Clock:      func() time.Time { return cur },
			RatePerSec: 1,
			RateBurst:  1,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rh3.Close()
		for _, peer := range []string{peerA, peerB} {
			body := []byte(`{"peer_id":"` + peer + `"}`)
			rec := httptest.NewRecorder()
			rh3.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/coord/v1/channels/rate-rec/pair", strings.NewReader(string(body))))
			if rec.Code != http.StatusOK {
				t.Fatalf("pair %s = %d %s", peer, rec.Code, rec.Body.String())
			}
			cur = cur.Add(2 * time.Second)
		}
		rec = httptest.NewRecorder()
		rh3.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/coord/v1/channels/rate-rec/recv?peer="+peerB, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("first recv = %d %s, want 200", rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		rh3.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/coord/v1/channels/rate-rec/recv?peer="+peerB, nil))
		if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "rate_limited") {
			t.Fatalf("second recv = %d %s, want 429 rate_limited", rec.Code, rec.Body.String())
		}
	})
}
