package coord

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func audit164CompactEnvelope(t *testing.T, chID, from, to string, nowMs int64) []byte {
	t.Helper()
	env := map[string]any{
		"v": requestVersion, "from": from, "to": to,
		"channel_id": chID, "at_ms": nowMs, "ct": "AAAA",
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	return compact.Bytes()
}

// Audit 164 P2-4: MaxHubQueuedBytes bounds SSE and offline queues
// symmetrically on both enqueue paths (no combined 64 MiB bypass).
func TestCoordSymmetricHubQueuedBytesBudgetAudit164(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	chOffline := "chan-budget-01"
	chSSE1 := "chan-budget-02"
	chSSE2 := "chan-budget-03"
	rawOffline := audit164CompactEnvelope(t, chOffline, peerA, peerB, now.UnixMilli())
	rawSSE1 := audit164CompactEnvelope(t, chSSE1, peerA, peerB, now.UnixMilli())
	rawSSE2 := audit164CompactEnvelope(t, chSSE2, peerA, peerB, now.UnixMilli())
	L := int64(len(rawOffline))
	if int64(len(rawSSE1)) != L || int64(len(rawSSE2)) != L {
		t.Fatalf("fixture envelope lengths differ: %d %d %d", L, len(rawSSE1), len(rawSSE2))
	}

	t.Run("sse enqueue honors offline occupancy", func(t *testing.T) {
		h, err := NewHandler(Config{
			Clock:                    func() time.Time { return now },
			MaxQueuePerPeer:          8,
			MaxQueuedPeersPerChannel: 4,
			MaxHubQueuedBytes:        L,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		pairPeers(t, h, chOffline, peerA, peerB)
		pairPeers(t, h, chSSE1, peerA, peerB)
		if code, body := sendEnvelopeRawAudit154(t, h, chOffline, rawOffline); code != http.StatusAccepted {
			t.Fatalf("offline send = %d %s, want 202", code, body)
		}
		sub := attachTestSubscriberAudit146(t, h, chSSE1, peerB)
		if code, body := sendEnvelopeRawAudit154(t, h, chSSE1, rawSSE1); code != http.StatusTooManyRequests || !strings.Contains(body, "queue_full") {
			t.Fatalf("SSE send while offline budget full = %d %s, want 429 queue_full", code, body)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.offlineQueuedBytes != L || h.sseQueuedBytes != 0 || sub.queuedBytes != 0 {
			t.Fatalf("queued bytes offline=%d sse=%d sub=%d, want offline=%d sse=0 sub=0",
				h.offlineQueuedBytes, h.sseQueuedBytes, sub.queuedBytes, L)
		}
		if h.sseQueuedBytes+h.offlineQueuedBytes > h.maxHubQueuedBytes {
			t.Fatalf("combined queued bytes %d exceed hub budget %d", h.sseQueuedBytes+h.offlineQueuedBytes, h.maxHubQueuedBytes)
		}
	})

	t.Run("sse eviction counts offline occupancy", func(t *testing.T) {
		h, err := NewHandler(Config{
			Clock:                    func() time.Time { return now },
			MaxQueuePerPeer:          8,
			MaxQueuedPeersPerChannel: 4,
			MaxHubQueuedBytes:        2 * L,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		for _, ch := range []string{chOffline, chSSE1, chSSE2} {
			pairPeers(t, h, ch, peerA, peerB)
		}
		if code, body := sendEnvelopeRawAudit154(t, h, chOffline, rawOffline); code != http.StatusAccepted {
			t.Fatalf("offline send = %d %s, want 202", code, body)
		}
		sub1 := attachTestSubscriberAudit146(t, h, chSSE1, peerB)
		if code, body := sendEnvelopeRawAudit154(t, h, chSSE1, rawSSE1); code != http.StatusAccepted {
			t.Fatalf("first SSE send = %d %s, want 202", code, body)
		}
		sub2 := attachTestSubscriberAudit146(t, h, chSSE2, peerB)
		if code, body := sendEnvelopeRawAudit154(t, h, chSSE2, rawSSE2); code != http.StatusAccepted {
			t.Fatalf("second SSE send = %d %s, want 202 (evicting old SSE)", code, body)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if !sub1.closed || sub1.queuedBytes != 0 {
			t.Fatalf("old SSE subscriber not evicted: closed=%v queued=%d", sub1.closed, sub1.queuedBytes)
		}
		if sub2.closed || sub2.queuedBytes != L {
			t.Fatalf("new SSE subscriber closed=%v queued=%d, want open/%d", sub2.closed, sub2.queuedBytes, L)
		}
		if h.offlineQueuedBytes != L || h.sseQueuedBytes != L {
			t.Fatalf("queued bytes offline=%d sse=%d, want %d/%d", h.offlineQueuedBytes, h.sseQueuedBytes, L, L)
		}
		if h.sseQueuedBytes+h.offlineQueuedBytes > h.maxHubQueuedBytes {
			t.Fatalf("combined queued bytes %d exceed hub budget %d", h.sseQueuedBytes+h.offlineQueuedBytes, h.maxHubQueuedBytes)
		}
	})
}
