package coord

import "time"

func queuedEnvelopesBytes(q []queuedEnvelope) int64 {
	var n int64
	for _, env := range q {
		n += int64(len(env.raw))
	}
	return n
}

func (h *Handler) releaseOfflineLocked(n int64) {
	if n <= 0 {
		return
	}
	h.offlineQueuedBytes -= n
	if h.offlineQueuedBytes < 0 {
		h.offlineQueuedBytes = 0
	}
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
