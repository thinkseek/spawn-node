package artifacts

import (
	"math/rand/v2"
	"net/http"
	"time"
)

// FetchStats reports the outcome and byte accounting of one FetchWithStats call.
type FetchStats struct {
	Path              string
	Bytes             int64
	CacheHit          bool
	TransientRefusals int64
	Gateway502        int64
	Gateway503        int64
	BackoffMs         int64
}

// Telemetry records cumulative CAS hits/misses, bytes fetched/deduped, and gateway refusals.
type Telemetry struct {
	CASHits           int64 `json:"cas_hits"`
	CASMisses         int64 `json:"cas_misses"`
	BytesFetched      int64 `json:"bytes_fetched"`
	BytesDeduped      int64 `json:"bytes_deduped"`
	TransientRefusals int64 `json:"transient_refusals"`
	Gateway502        int64 `json:"gateway_502"`
	Gateway503        int64 `json:"gateway_503"`
	BackoffEvents     int64 `json:"backoff_events"`
	TotalBackoffMs    int64 `json:"total_backoff_ms"`
}

// TelemetrySnapshot returns a copy of the fetcher's accumulated telemetry.
func (f *Fetcher) TelemetrySnapshot() Telemetry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stats
}

func (f *Fetcher) notifyTelemetry() {
	if f.OnTelemetry != nil {
		f.OnTelemetry()
	}
}

func (f *Fetcher) recordCASHit(bytes int64) {
	f.mu.Lock()
	f.stats.CASHits++
	f.stats.BytesDeduped += bytes
	f.mu.Unlock()
	f.notifyTelemetry()
}

func (f *Fetcher) recordCASMiss(bytes int64) {
	f.mu.Lock()
	f.stats.CASMisses++
	f.stats.BytesFetched += bytes
	f.mu.Unlock()
	f.notifyTelemetry()
}

func (f *Fetcher) recordTransientHTTP(status int) {
	f.mu.Lock()
	f.stats.TransientRefusals++
	switch status {
	case http.StatusBadGateway:
		f.stats.Gateway502++
	case http.StatusServiceUnavailable:
		f.stats.Gateway503++
	}
	f.mu.Unlock()
	f.notifyTelemetry()
}

func (f *Fetcher) recordBackoff(ms int64) {
	f.mu.Lock()
	f.stats.BackoffEvents++
	f.stats.TotalBackoffMs += ms
	f.mu.Unlock()
	f.notifyTelemetry()
}

func isTransientGatewayStatus(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable
}

func equalJitterDelay(attempt int, base, capDur time.Duration) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	ceil := capDur
	if attempt < 16 {
		if d := base << attempt; d < ceil {
			ceil = d
		}
	}
	half := ceil / 2
	if half == 0 {
		return ceil
	}
	span := ceil - half
	return half + time.Duration(rand.Int64N(int64(span)+1))
}

func durationMsNonZero(d time.Duration) int64 {
	ms := d.Milliseconds()
	if d > 0 && ms == 0 {
		return 1
	}
	return ms
}
