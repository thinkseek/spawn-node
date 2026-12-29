package coord

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sendPrettyEnvelopeAudit146(t *testing.T, h *Handler, now time.Time, chID, from, to string) {
	t.Helper()
	env := map[string]any{
		"v": requestVersion, "from": from, "to": to,
		"channel_id": chID, "at_ms": now.UnixMilli(), "ct": "AAAA",
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("\n")) {
		t.Fatalf("test envelope is not pretty-printed: %s", raw)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/coord/v1/channels/"+chID+"/send", bytes.NewReader(raw)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("send = %d %s", rec.Code, rec.Body.String())
	}
}

func attachTestSubscriberAudit146(t *testing.T, h *Handler, chID, peer string) *sseSubscriber {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.channels[chID]
	if ch == nil {
		t.Fatalf("channel %s missing", chID)
	}
	if ch.sseSubs[peer] == nil {
		ch.sseSubs[peer] = make(map[*sseSubscriber]struct{})
	}
	sub := &sseSubscriber{ch: make(chan []byte, h.cfg.MaxQueuePerPeer)}
	ch.sseSubs[peer][sub] = struct{}{}
	h.sseTotal++
	return sub
}

// Audit 146 P2-9: pretty-printed envelopes are compacted before SSE framing so
// embedded newlines can never split or break the data: line.
// Audit 146 P1-4: exceeding the per-subscriber queued byte budget drops the
// slow subscriber and releases all queued byte accounting.
func TestCoordSSECompactJSONAndSubscriberByteBudgetAudit146(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	h, err := NewHandler(Config{
		Clock:           func() time.Time { return now },
		MaxQueuePerPeer: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	const chID = "chan-byte-budget"
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	pairPeers(t, h, chID, peerA, peerB)
	sub := attachTestSubscriberAudit146(t, h, chID, peerB)

	sendPrettyEnvelopeAudit146(t, h, now, chID, peerA, peerB)
	var data []byte
	select {
	case data = <-sub.ch:
	default:
		t.Fatal("no SSE payload queued")
	}
	if bytes.ContainsAny(data, "\r\n") {
		t.Fatalf("SSE data payload contains embedded line break: %q", data)
	}
	if got := bytes.Count(data, []byte("\n")); got != 0 {
		t.Fatalf("SSE data payload newline count = %d, want 0: %q", got, data)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("SSE data is not valid compact JSON: %v (%q)", err, data)
	}

	h.mu.Lock()
	queued := sub.queuedBytes
	if queued != int64(len(data)) {
		h.mu.Unlock()
		t.Fatalf("subscriber queued bytes = %d, want %d", queued, len(data))
	}
	if h.sseQueuedBytes != queued {
		h.mu.Unlock()
		t.Fatalf("hub queued bytes = %d, want %d", h.sseQueuedBytes, queued)
	}
	// Leaving room for less than one more frame forces the next send over cap.
	h.maxSubQueueBytes = queued + 1
	h.mu.Unlock()

	sendPrettyEnvelopeAudit146(t, h, now, chID, peerA, peerB)
	h.mu.Lock()
	if !sub.closed {
		h.mu.Unlock()
		t.Fatal("slow subscriber exceeding per-subscriber byte budget was not dropped")
	}
	if h.sseTotal != 0 || h.sseQueuedBytes != 0 {
		h.mu.Unlock()
		t.Fatalf("after drop: sseTotal=%d sseQueuedBytes=%d, want 0/0", h.sseTotal, h.sseQueuedBytes)
	}
	if _, present := h.channels[chID].sseSubs[peerB][sub]; present {
		h.mu.Unlock()
		t.Fatal("dropped subscriber still registered")
	}
	h.mu.Unlock()
	if _, ok := <-sub.ch; ok {
		t.Fatal("dropped subscriber channel was not closed")
	}
}

// Audit 146 P1-4: the hub-wide queued byte budget caps aggregate memory across
// subscribers, evicting the largest consumer instead of allowing unbounded
// queueing, and releases accounting when frames are dequeued/dropped.
func TestCoordSSEHubQueuedBytesBudgetAudit146(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	h, err := NewHandler(Config{
		Clock:           func() time.Time { return now },
		MaxQueuePerPeer: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	const chID = "chan-hub-budget"
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	pairPeers(t, h, chID, peerA, peerB)
	sub := attachTestSubscriberAudit146(t, h, chID, peerB)

	sendPrettyEnvelopeAudit146(t, h, now, chID, peerA, peerB)
	var first []byte
	select {
	case first = <-sub.ch:
	default:
		t.Fatal("no first SSE frame queued")
	}
	frameLen := int64(len(first))
	h.releaseSSEQueued(sub, frameLen)
	h.mu.Lock()
	if sub.queuedBytes != 0 || h.sseQueuedBytes != 0 {
		h.mu.Unlock()
		t.Fatalf("after dequeue: sub=%d hub=%d, want 0/0", sub.queuedBytes, h.sseQueuedBytes)
	}
	h.maxHubQueuedBytes = frameLen // room for exactly one queued frame hub-wide
	h.mu.Unlock()

	sendPrettyEnvelopeAudit146(t, h, now, chID, peerA, peerB)
	h.mu.Lock()
	if sub.closed || h.sseQueuedBytes != frameLen {
		h.mu.Unlock()
		t.Fatalf("one-frame hub queue: closed=%v hub=%d want open/%d", sub.closed, h.sseQueuedBytes, frameLen)
	}
	h.mu.Unlock()
	select {
	case <-sub.ch:
	default:
		t.Fatal("second SSE frame not queued")
	}

	sendPrettyEnvelopeAudit146(t, h, now, chID, peerA, peerB)
	h.mu.Lock()
	if !sub.closed {
		h.mu.Unlock()
		t.Fatal("subscriber over hub-wide queued byte budget was not dropped")
	}
	if h.sseQueuedBytes != 0 || h.sseTotal != 0 {
		h.mu.Unlock()
		t.Fatalf("after hub-budget drop: hub=%d total=%d, want 0/0", h.sseQueuedBytes, h.sseTotal)
	}
	h.mu.Unlock()
	if _, ok := <-sub.ch; ok {
		t.Fatal("hub-budget-dropped subscriber channel was not closed")
	}
}
