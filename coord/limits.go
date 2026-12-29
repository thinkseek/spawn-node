package coord

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type rateBucket struct {
	tokens float64
	at     time.Time
}

func (h *Handler) allowRateLocked(key string, now time.Time) bool {
	if len(h.buckets) >= ratePruneAt && (h.lastPrune.IsZero() || now.Sub(h.lastPrune) >= ratePruneCooldown) {
		h.lastPrune = now
		for k, b := range h.buckets {
			if b.tokens+now.Sub(b.at).Seconds()*h.cfg.RatePerSec >= h.cfg.RateBurst {
				delete(h.buckets, k)
			}
		}
	}
	b, ok := h.buckets[key]
	if !ok && len(h.buckets) >= rateMaxBuckets {
		return false
	}
	tokens := h.cfg.RateBurst
	if ok {
		elapsed := now.Sub(b.at).Seconds()
		if elapsed < 0 {
			elapsed = 0
		}
		tokens = b.tokens + elapsed*h.cfg.RatePerSec
		if tokens > h.cfg.RateBurst {
			tokens = h.cfg.RateBurst
		}
	}
	if tokens < 1.0 {
		h.buckets[key] = rateBucket{tokens: tokens, at: now}
		return false
	}
	h.buckets[key] = rateBucket{tokens: tokens - 1.0, at: now}
	return true
}

func clientIP(remoteAddr string) string {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return addr.String()
	}
	return "127.0.0.1"
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	b, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	setUnaryWriteDeadline(w)
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": msg,
		"code":  code,
	})
}

// parseWaitMs parses the optional /recv wait_ms query parameter and enforces
// the Cairn-verified 0..=30000 ms window (absent => 0).
func parseWaitMs(raw string) (int64, bool) {
	if raw == "" {
		return 0, true
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	clamped := SpawnCoordLimitsClampWaitMs(v)
	if clamped != v {
		return 0, false
	}
	return clamped, true
}
