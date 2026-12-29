package coord

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func sendEnvelopeRawAudit154(t *testing.T, h *Handler, chID string, raw []byte) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/coord/v1/channels/"+chID+"/send", bytes.NewReader(raw)))
	return rec.Code, rec.Body.String()
}

// Audit 154 P2-1: clock-skew arithmetic must not overflow or negate MinInt64.
func TestCoordClockSkewBoundaryAudit154(t *testing.T) {
	const nowMs int64 = 1_795_600_000_000
	for _, tc := range []struct {
		name string
		at   int64
		want bool
	}{
		{"min int64", math.MinInt64, true},
		{"max int64", math.MaxInt64, true},
		{"now", nowMs, false},
		{"plus max skew", nowMs + MaxClockSkewMs, false},
		{"minus max skew", nowMs - MaxClockSkewMs, false},
		{"plus max skew + 1", nowMs + MaxClockSkewMs + 1, true},
		{"minus max skew - 1", nowMs - MaxClockSkewMs - 1, true},
	} {
		if got := clockSkewExceeded(tc.at, nowMs); got != tc.want {
			t.Errorf("%s: clockSkewExceeded(%d, %d) = %v, want %v", tc.name, tc.at, nowMs, got, tc.want)
		}
	}
	// Extreme raw at_ms must be rejected cleanly over HTTP too.
	now := time.Unix(1_795_600_000, 0)
	h, err := NewHandler(Config{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	const chID = "chan-skew-boundary"
	peerA, peerB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	pairPeers(t, h, chID, peerA, peerB)
	for _, at := range []int64{math.MinInt64, math.MaxInt64} {
		raw, _ := json.Marshal(map[string]any{
			"v": requestVersion, "from": peerA, "to": peerB,
			"channel_id": chID, "at_ms": at, "ct": "AAAA",
		})
		if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code == http.StatusAccepted {
			t.Fatalf("extreme at_ms %d was accepted: %s", at, body)
		}
	}
}

// Audit 154 P1-2: offline per-peer queues are bounded by a hub-wide byte
// budget, release bytes on delivery/expiry/channel delete, and enforce a
// distinct peer-queue cap.
func TestCoordOfflineQueueByteBudgetAudit154(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	var clockMu sync.Mutex
	curNow := now
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advance := func(t time.Time) {
		clockMu.Lock()
		curNow = t
		clockMu.Unlock()
	}
	h, err := NewHandler(Config{
		Clock:           clock,
		ChannelTTL:      10 * time.Second,
		EnvelopeTTL:     5 * time.Second,
		MaxQueuePerPeer: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	const chID = "chan-offline-budget"
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	pairPeers(t, h, chID, peerA, peerB)
	raw, _ := json.Marshal(map[string]any{
		"v": requestVersion, "from": peerA, "to": peerB,
		"channel_id": chID, "at_ms": now.UnixMilli(), "ct": "AAAA",
	})
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	envLen := int64(compact.Len())
	h.mu.Lock()
	h.maxOfflineQueuedBytes = envLen
	h.mu.Unlock()
	if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusAccepted {
		t.Fatalf("first offline send = %d %s", code, body)
	}
	h.mu.Lock()
	if h.offlineQueuedBytes != envLen {
		h.mu.Unlock()
		t.Fatalf("offlineQueuedBytes = %d, want %d", h.offlineQueuedBytes, envLen)
	}
	h.mu.Unlock()
	if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusTooManyRequests || !strings.Contains(body, "queue_full") {
		t.Fatalf("second offline send over byte budget = %d %s, want 429 queue_full", code, body)
	}
	// Delivery releases queued bytes.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/coord/v1/channels/"+chID+"/recv?peer="+peerB, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("recv = %d %s", rec.Code, rec.Body.String())
	}
	h.mu.Lock()
	if h.offlineQueuedBytes != 0 {
		h.mu.Unlock()
		t.Fatalf("offlineQueuedBytes after delivery = %d, want 0", h.offlineQueuedBytes)
	}
	h.mu.Unlock()
	if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusAccepted {
		t.Fatalf("send after delivery release = %d %s", code, body)
	}
	// Expiry releases queued bytes.
	expiredNow := now.Add(6 * time.Second)
	advance(expiredNow)
	h.SweepExpired()
	h.mu.Lock()
	if h.offlineQueuedBytes != 0 {
		h.mu.Unlock()
		t.Fatalf("offlineQueuedBytes after expiry = %d, want 0", h.offlineQueuedBytes)
	}
	h.mu.Unlock()
	if code, body := sendEnvelopeRawAudit154(t, h, chID, raw); code != http.StatusAccepted {
		t.Fatalf("send after expiry release = %d %s", code, body)
	}
	// Channel delete releases queued bytes.
	later := expiredNow.Add(11 * time.Second)
	advance(later)
	h.SweepExpired()
	h.mu.Lock()
	if _, exists := h.channels[chID]; exists {
		h.mu.Unlock()
		t.Fatal("expired channel was not deleted")
	}
	if h.offlineQueuedBytes != 0 {
		h.mu.Unlock()
		t.Fatalf("offlineQueuedBytes after channel delete = %d, want 0", h.offlineQueuedBytes)
	}
	h.mu.Unlock()
}

// Audit 154 P1-2: the shared hub-wide budget also bounds offline bytes, and
// distinct per-peer queues per channel are capped.
func TestCoordOfflineQueueSharedBudgetAndPeerCapAudit154(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	h, err := NewHandler(Config{
		Clock:                    func() time.Time { return now },
		MaxQueuedPeersPerChannel: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	const chID = "chan-offline-peers"
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	pairPeers(t, h, chID, peerA, peerB)
	toB, _ := json.Marshal(map[string]any{
		"v": requestVersion, "from": peerA, "to": peerB,
		"channel_id": chID, "at_ms": now.UnixMilli(), "ct": "AAAA",
	})
	if code, body := sendEnvelopeRawAudit154(t, h, chID, toB); code != http.StatusAccepted {
		t.Fatalf("first peer queue send = %d %s", code, body)
	}
	toA, _ := json.Marshal(map[string]any{
		"v": requestVersion, "from": peerB, "to": peerA,
		"channel_id": chID, "at_ms": now.UnixMilli(), "ct": "AAAA",
	})
	if code, body := sendEnvelopeRawAudit154(t, h, chID, toA); code != http.StatusTooManyRequests || !strings.Contains(body, "queue_full") {
		t.Fatalf("second distinct peer queue = %d %s, want 429 queue_full", code, body)
	}
	// A tight shared hub budget rejects offline queueing even when the
	// offline-only budget is generous.
	h2, err := NewHandler(Config{
		Clock:             func() time.Time { return now },
		MaxHubQueuedBytes: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	pairPeers(t, h2, chID, peerA, peerB)
	if code, body := sendEnvelopeRawAudit154(t, h2, chID, toB); code != http.StatusTooManyRequests || !strings.Contains(body, "queue_full") {
		t.Fatalf("send over shared hub byte budget = %d %s, want 429 queue_full", code, body)
	}
	h2.mu.Lock()
	if h2.offlineQueuedBytes != 0 {
		h2.mu.Unlock()
		t.Fatalf("offlineQueuedBytes after rejected shared-budget send = %d, want 0", h2.offlineQueuedBytes)
	}
	h2.mu.Unlock()
}

// Audit 154 P2-11: incoming coord envelopes with duplicate JSON keys are
// rejected before unmarshal/compact.
func TestCoordRejectsDuplicateEnvelopeJSONKeysAudit154(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	h, err := NewHandler(Config{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	const chID = "chan-dup-keys"
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	pairPeers(t, h, chID, peerA, peerB)
	peerAJSON, _ := json.Marshal(peerA)
	peerBJSON, _ := json.Marshal(peerB)
	raw := []byte(`{"v":"` + requestVersion + `","from":` + string(peerAJSON) +
		`,"to":` + string(peerBJSON) + `,"to":` + string(peerBJSON) +
		`,"channel_id":"` + chID + `","at_ms":` + jsonInt(now.UnixMilli()) + `,"ct":"AAAA"}`)
	code, body := sendEnvelopeRawAudit154(t, h, chID, raw)
	if code != http.StatusBadRequest {
		t.Fatalf("duplicate-key envelope = %d %s, want 400", code, body)
	}
	h.mu.Lock()
	if h.offlineQueuedBytes != 0 {
		h.mu.Unlock()
		t.Fatalf("duplicate-key envelope queued %d bytes", h.offlineQueuedBytes)
	}
	h.mu.Unlock()
}
func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
