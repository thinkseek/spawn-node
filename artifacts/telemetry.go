package artifacts

import (
	"net/http"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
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

// TelemetrySnapshot returns a copy of the fetcher's accumulated telemetry.
func (f *Fetcher) TelemetrySnapshot() transport.Counters {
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
	f.stats.RecordCASHit(bytes)
	f.mu.Unlock()
	f.notifyTelemetry()
}

func (f *Fetcher) recordCASMiss(bytes int64) {
	f.mu.Lock()
	f.stats.RecordCASMiss(bytes)
	f.mu.Unlock()
	f.notifyTelemetry()
}

func (f *Fetcher) recordTransientHTTP(status int) bool {
	if status != http.StatusBadGateway && status != http.StatusServiceUnavailable {
		return false
	}
	f.mu.Lock()
	f.stats.RecordTransientHTTP(status)
	f.mu.Unlock()
	f.notifyTelemetry()
	return true
}

func (f *Fetcher) recordBackoff(d time.Duration) int64 {
	f.mu.Lock()
	ms := f.stats.RecordBackoff(d)
	f.mu.Unlock()
	f.notifyTelemetry()
	return ms
}
