package result

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/thinkseek/spawn-node/proto"
)

// TelemetryFile holds per-job work-time, CAS hit, and gateway refusal metrics.
const TelemetryFile = "telemetry.json"

// Telemetry records per-job or cumulative work-time, CAS dedup, and transient refusal metrics.
// Every field uses JSON-safe integers so it remains compatible with ValidateJSON.
type Telemetry struct {
	WallMs            int64 `json:"wall_ms"`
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

// SubmitTelemetry records gateway refusals and retries observed by a result Submitter.
type SubmitTelemetry struct {
	TransientRefusals int64 `json:"transient_refusals"`
	Gateway502        int64 `json:"gateway_502"`
	Gateway503        int64 `json:"gateway_503"`
	TransportErrors   int64 `json:"transport_errors"`
	UnsignedAnswers   int64 `json:"unsigned_answers"`
	BackoffEvents     int64 `json:"backoff_events"`
	TotalBackoffMs    int64 `json:"total_backoff_ms"`
}

// WriteTelemetry writes dir/telemetry.json atomically and verifies strict JSON integers-only.
func WriteTelemetry(dir string, t Telemetry) error {
	line, err := json.Marshal(t)
	if err != nil {
		return err
	}
	if err := proto.ValidateJSON(line); err != nil {
		return fmt.Errorf("result telemetry validate: %w", err)
	}
	line = append(line, '\n')
	tmp := filepath.Join(dir, ".telemetry.tmp")
	if err := os.WriteFile(tmp, line, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, TelemetryFile))
}

// ReadTelemetry reads and parses dir/telemetry.json.
func ReadTelemetry(dir string) (Telemetry, error) {
	b, err := os.ReadFile(filepath.Join(dir, TelemetryFile))
	if err != nil {
		return Telemetry{}, err
	}
	var t Telemetry
	if err := json.Unmarshal(b, &t); err != nil {
		return Telemetry{}, err
	}
	return t, nil
}
