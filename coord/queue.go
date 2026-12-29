package coord

import (
	"net/http"
	"time"
)

func queuedEnvelopesBytes(q []queuedEnvelope) int64 {
	var n int64
	for _, env := range q {
		n += int64(len(env.raw))
	}
	return n
}

func hubBudgetAllows(offlineBytes, sseBytes, payloadBytes, maxHubBytes int64) bool {
	return SpawnCoordLimitsDecideHubBudget(offlineBytes, sseBytes, payloadBytes, maxHubBytes) == SpawnCoordLimitsBudgetDecisionBudgetAllow
}

func byteBudgetAllows(usedBytes, payloadBytes, maxBytes int64) bool {
	return SpawnCoordLimitsDecideByteBudget(usedBytes, payloadBytes, maxBytes) == SpawnCoordLimitsBudgetDecisionBudgetAllow
}

// offlineQueueAdmissionLocked applies the Cairn-verified offline queue length,
// payload, per-peer byte and hub-wide byte budgets. It returns a zero status
// when the enqueue is admitted, otherwise the HTTP status/code/message to emit.
// Caller holds h.mu.
func (h *Handler) offlineQueueAdmissionLocked(ch *channelState, peer string, qLen int, payloadBytes int64) (int, string, string) {
	decision := SpawnCoordLimitsDecideEnqueueBudget(
		int64(qLen),
		int64(h.cfg.MaxQueuePerPeer),
		h.offlineQueuedBytes,
		payloadBytes,
		h.maxOfflineQueuedBytes,
		h.cfg.MaxEnvelopeBytes,
	)
	switch decision {
	case SpawnCoordLimitsEnqueueDecisionRejectPayloadTooLarge:
		return http.StatusRequestEntityTooLarge, "payload_too_large", "envelope exceeds max size"
	case SpawnCoordLimitsEnqueueDecisionRejectQueueLen:
		return http.StatusTooManyRequests, "queue_full", "recipient queue full"
	}
	if _, queued := ch.queues[peer]; !queued && len(ch.queues) >= h.cfg.MaxQueuedPeersPerChannel {
		return http.StatusTooManyRequests, "queue_full", "channel queued peer limit reached"
	}
	if !hubBudgetAllows(h.offlineQueuedBytes, h.sseQueuedBytes, payloadBytes, h.maxHubQueuedBytes) {
		return http.StatusTooManyRequests, "queue_full", "offline queue byte budget exceeded"
	}
	if decision != SpawnCoordLimitsEnqueueDecisionEnqueueAllow {
		return http.StatusTooManyRequests, "queue_full", "offline queue byte budget exceeded"
	}
	return 0, "", ""
}

func (h *Handler) releaseOfflineLocked(n int64) {
	if n <= 0 {
		return
	}
	h.offlineQueuedBytes = SpawnCoordLimitsClampQueuedBytes(h.offlineQueuedBytes - n)
}

// releaseOfflineAfterWrite releases a dequeued offline byte charge after the
// response write completes so a stalled client cannot free the hub budget and
// refill it while its response is still in flight.
func (h *Handler) releaseOfflineAfterWrite(n int64) {
	if n <= 0 {
		return
	}
	h.mu.Lock()
	h.releaseOfflineLocked(n)
	h.mu.Unlock()
}

func (h *Handler) expireQueueLocked(ch *channelState, peer string, now time.Time) []queuedEnvelope {
	before := queuedEnvelopesBytes(ch.queues[peer])
	kept := expireQueueLocked(ch, peer, now)
	h.releaseOfflineLocked(before - queuedEnvelopesBytes(kept))
	return kept
}

func (h *Handler) deleteChannelLocked(id string) {
	ch := h.channels[id]
	if ch == nil {
		return
	}
	for _, q := range ch.queues {
		h.releaseOfflineLocked(queuedEnvelopesBytes(q))
	}
	for peer, ws := range ch.waiters {
		for _, wch := range ws {
			close(wch)
		}
		h.waitersTotal -= len(ws)
		delete(ch.waiters, peer)
	}
	if h.waitersTotal < 0 {
		h.waitersTotal = 0
	}
	delete(h.channels, id)
}

func (h *Handler) sweepLocked(now time.Time) {
	for id, ch := range h.channels {
		for peer := range ch.queues {
			h.expireQueueLocked(ch, peer, now)
		}
		if h.channelExpiredLocked(ch, now) {
			h.deleteChannelLocked(id)
		}
	}
}
