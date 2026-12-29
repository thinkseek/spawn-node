package coord

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/e2e"
)

type deadlineRecorder struct {
	mu             sync.Mutex
	hdr            http.Header
	deadlineSet    bool
	deadlineCalls  int
	unarmedWrites  int
	unarmedFlushes int
	eventCh        chan struct{}
	eventOnce      sync.Once
}

func newDeadlineRecorder() *deadlineRecorder {
	return &deadlineRecorder{hdr: http.Header{}, eventCh: make(chan struct{})}
}

func (w *deadlineRecorder) Header() http.Header { return w.hdr }

func (w *deadlineRecorder) WriteHeader(int) {
	w.mu.Lock()
	if !w.deadlineSet {
		w.unarmedWrites++
	}
	w.deadlineSet = false
	w.mu.Unlock()
}

func (w *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	if t.After(time.Now()) {
		w.deadlineSet = true
	}
	w.deadlineCalls++
	w.mu.Unlock()
	return nil
}

func (w *deadlineRecorder) Write(p []byte) (int, error) {
	w.mu.Lock()
	if !w.deadlineSet {
		w.unarmedWrites++
	}
	w.deadlineSet = false
	n := len(p)
	hasEvent := bytes.Contains(p, []byte("event: envelope"))
	w.mu.Unlock()
	if hasEvent {
		w.eventOnce.Do(func() { close(w.eventCh) })
	}
	return n, nil
}

func (w *deadlineRecorder) Flush() {
	w.mu.Lock()
	if !w.deadlineSet {
		w.unarmedFlushes++
	}
	w.deadlineSet = false
	w.mu.Unlock()
}

func pairPeers(t *testing.T, h *Handler, channelID string, peers ...string) {
	t.Helper()
	for _, p := range peers {
		body, _ := json.Marshal(map[string]string{"peer_id": p})
		req := httptest.NewRequest(http.MethodPost, "/coord/v1/channels/"+channelID+"/pair", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("pair %s on %s = %d %s", p, channelID, rec.Code, rec.Body.String())
		}
	}
}

// Audit 124 P2-4: every SSE write and flush has a fresh write deadline set
// through http.ResponseController.
func TestCoordSSEWriteDeadlinePerWriteAudit124(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	h, err := NewHandler(Config{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	peerA := e2e.KeyID(privA.Public().(ed25519.PublicKey))
	_, privB, _ := ed25519.GenerateKey(rand.Reader)
	peerB := e2e.KeyID(privB.Public().(ed25519.PublicKey))
	const chID = "chan-deadline"
	pairPeers(t, h, chID, peerA, peerB)

	env := map[string]any{
		"v": "spawn-e2e-v2", "from": peerA, "to": peerB,
		"channel_id": chID, "at_ms": now.UnixMilli(), "ct": "AAAA",
	}
	raw, _ := json.Marshal(env)
	req := httptest.NewRequest(http.MethodPost, "/coord/v1/channels/"+chID+"/send", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("send = %d %s", rec.Code, rec.Body.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	streamReq := httptest.NewRequest(http.MethodGet, "/coord/v1/channels/"+chID+"/stream?peer="+peerB, nil).WithContext(ctx)
	rw := newDeadlineRecorder()
	done := make(chan struct{})
	go func() {
		h.handleStream(rw, streamReq, chID)
		close(done)
	}()
	select {
	case <-rw.eventCh:
	case <-time.After(2 * time.Second):
		t.Fatal("no SSE event written")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stream handler did not exit after cancel")
	}
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.deadlineCalls == 0 {
		t.Fatal("SetWriteDeadline was never called")
	}
	if rw.unarmedWrites != 0 {
		t.Fatalf("%d SSE writes were not preceded by SetWriteDeadline", rw.unarmedWrites)
	}
	if rw.unarmedFlushes != 0 {
		t.Fatalf("%d SSE flushes were not preceded by SetWriteDeadline", rw.unarmedFlushes)
	}
}

// Audit 124 P2-4: per-peer and total SSE subscriber caps reject excess
// streams cleanly and release slots when streams close.
func TestCoordSSESubscriberCapsAudit124(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	h, err := NewHandler(Config{
		Clock:             func() time.Time { return now },
		MaxSSESubsPerPeer: 1,
		MaxSSESubsTotal:   2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	peers := make([]string, 4)
	for i := range peers {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		peers[i] = e2e.KeyID(priv.Public().(ed25519.PublicKey))
	}
	pairPeers(t, h, "chan-cap-1", peers[0], peers[1])
	pairPeers(t, h, "chan-cap-2", peers[2], peers[3])

	srv := httptest.NewServer(h)
	defer srv.Close()
	open := func(channelID, peer string) (*http.Response, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
			fmt.Sprintf("%s/coord/v1/channels/%s/stream?peer=%s", srv.URL, channelID, peer), nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("stream %s/%s: %v", channelID, peer, err)
		}
		return resp, cancel
	}

	resp1, cancel1 := open("chan-cap-1", peers[0])
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first stream = %d", resp1.StatusCode)
	}
	// Per-peer cap (1) rejects a second stream for the same peer.
	respDup, cancelDup := open("chan-cap-1", peers[0])
	if respDup.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("duplicate peer stream = %d, want 429", respDup.StatusCode)
	}
	respDup.Body.Close()
	cancelDup()

	// Second peer on channel 1 fits the total cap (2).
	resp2, cancel2 := open("chan-cap-1", peers[1])
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second stream = %d", resp2.StatusCode)
	}
	// Third stream on another channel exceeds the total cap.
	resp3, cancel3 := open("chan-cap-2", peers[2])
	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("total-capped stream = %d, want 429", resp3.StatusCode)
	}
	resp3.Body.Close()
	cancel3()

	// Closing a stream releases its slot.
	cancel1()
	resp1.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		h.mu.Lock()
		n := h.sseTotal
		h.mu.Unlock()
		if n < 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sseTotal did not drop after close: %d", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	resp4, cancel4 := open("chan-cap-2", peers[2])
	if resp4.StatusCode != http.StatusOK {
		t.Fatalf("stream after slot release = %d, want 200", resp4.StatusCode)
	}
	cancel2()
	resp2.Body.Close()
	cancel4()
	resp4.Body.Close()
}
