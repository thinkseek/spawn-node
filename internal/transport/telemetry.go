package transport

import (
	"net/http"
	"time"
)

// Counters records CAS transfer accounting, gateway refusals, and bounded
// backoff metrics across transport-using node components using JSON-safe ints.
type Counters struct {
	CASHits           int64 `json:"cas_hits"`
	CASMisses         int64 `json:"cas_misses"`
	BytesFetched      int64 `json:"bytes_fetched"`
	BytesDeduped      int64 `json:"bytes_deduped"`
	TransientRefusals int64 `json:"transient_refusals"`
	Gateway502        int64 `json:"gateway_502"`
	Gateway503        int64 `json:"gateway_503"`
	TransportErrors   int64 `json:"transport_errors"`
	UnsignedAnswers   int64 `json:"unsigned_answers"`
	BackoffEvents     int64 `json:"backoff_events"`
	TotalBackoffMs    int64 `json:"total_backoff_ms"`
	Consecutive502503 int64 `json:"consecutive_502_503"`
	SignedBackoffs    int64 `json:"signed_backoffs,omitempty"`
	LocalSkips        int64 `json:"local_skips,omitempty"`
	BuildErrors       int64 `json:"build_errors,omitempty"`
	LastBackoffMs     int64 `json:"last_backoff_ms,omitempty"`
}

// Add folds cumulative counters from other into c and preserves gauge maxima/latest.
func (c *Counters) Add(other Counters) {
	c.CASHits += other.CASHits
	c.CASMisses += other.CASMisses
	c.BytesFetched += other.BytesFetched
	c.BytesDeduped += other.BytesDeduped
	c.TransientRefusals += other.TransientRefusals
	c.Gateway502 += other.Gateway502
	c.Gateway503 += other.Gateway503
	c.TransportErrors += other.TransportErrors
	c.UnsignedAnswers += other.UnsignedAnswers
	c.BackoffEvents += other.BackoffEvents
	c.TotalBackoffMs += other.TotalBackoffMs
	c.SignedBackoffs += other.SignedBackoffs
	c.LocalSkips += other.LocalSkips
	c.BuildErrors += other.BuildErrors
	if other.Consecutive502503 > c.Consecutive502503 {
		c.Consecutive502503 = other.Consecutive502503
	}
	if other.LastBackoffMs > 0 {
		c.LastBackoffMs = other.LastBackoffMs
	}
}

// RecordCASHit records a CAS cache hit of size bytes.
func (c *Counters) RecordCASHit(bytes int64) {
	c.CASHits++
	c.BytesDeduped += bytes
}

// RecordCASMiss records a CAS cache miss fetch of size bytes.
func (c *Counters) RecordCASMiss(bytes int64) {
	c.CASMisses++
	c.BytesFetched += bytes
}

// RecordTransientHTTP records an HTTP 502 or 503 gateway refusal if status matches.
func (c *Counters) RecordTransientHTTP(status int) bool {
	switch status {
	case http.StatusBadGateway:
		c.TransientRefusals++
		c.Gateway502++
		return true
	case http.StatusServiceUnavailable:
		c.TransientRefusals++
		c.Gateway503++
		return true
	default:
		return false
	}
}

// RecordBackoff records one backoff event of duration d and returns its rounded ms.
func (c *Counters) RecordBackoff(d time.Duration) int64 {
	ms := DurationMsNonZero(d)
	c.BackoffEvents++
	c.TotalBackoffMs += ms
	c.LastBackoffMs = ms
	return ms
}
