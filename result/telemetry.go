package result

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// TelemetryFile holds per-job work-time, CAS hit, and gateway refusal metrics.
const TelemetryFile = "telemetry.json"

// Telemetry records per-job work-time, CAS dedup, and transient refusal metrics.
// Every field uses JSON-safe integers so it remains compatible with ValidateJSON.
type Telemetry struct {
	WallMs int64 `json:"wall_ms"`
	transport.Counters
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
	f, err := os.CreateTemp(dir, ".telemetry-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, TelemetryFile)); err != nil {
		return err
	}
	cleanup = false
	return safedir.SyncDir(dir)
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
