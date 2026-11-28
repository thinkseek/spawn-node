package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

const (
	// TelemetryFile holds read-only node runtime telemetry under state/.
	TelemetryFile = "telemetry.json"
	telemetryV1   = 1
)

// NodeTelemetry summarizes cumulative work-time, CAS hit/miss dedup, and transient refusal metrics.
// Every field uses strict integer JSON types with zero secret material.
type NodeTelemetry struct {
	SchemaVersion     int   `json:"schema_version"`
	UpdatedAtUnixMs   int64 `json:"updated_at_unix_ms"`
	JobsCompleted     int64 `json:"jobs_completed"`
	TotalWallMs       int64 `json:"total_wall_ms"`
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
}

// TelemetrySnapshot gathers a consistent telemetry snapshot across Node components.
func (n *Node) TelemetrySnapshot() NodeTelemetry {
	t := NodeTelemetry{
		SchemaVersion:   telemetryV1,
		UpdatedAtUnixMs: time.Now().UnixMilli(),
	}
	if n == nil {
		return t
	}
	if n.Executor != nil {
		et := n.Executor.TelemetrySnapshot()
		t.JobsCompleted = et.JobsCompleted
		t.TotalWallMs = et.TotalWallMs
	}
	if n.Fetcher != nil {
		ft := n.Fetcher.TelemetrySnapshot()
		t.CASHits = ft.CASHits
		t.CASMisses = ft.CASMisses
		t.BytesFetched = ft.BytesFetched
		t.BytesDeduped = ft.BytesDeduped
		t.TransientRefusals += ft.TransientRefusals
		t.Gateway502 += ft.Gateway502
		t.Gateway503 += ft.Gateway503
		t.BackoffEvents += ft.BackoffEvents
		t.TotalBackoffMs += ft.TotalBackoffMs
	}
	if n.Loop != nil {
		hs := n.Loop.Snapshot()
		t.TransientRefusals += hs.Refusals.Transient5xx
		t.Gateway502 += hs.Refusals.Gateway502
		t.Gateway503 += hs.Refusals.Gateway503
		t.TransportErrors += hs.Refusals.TransportErrors
		t.UnsignedAnswers += hs.Refusals.UnsignedAnswers
		t.BackoffEvents += hs.Refusals.BackoffEvents
		t.TotalBackoffMs += hs.Refusals.TotalBackoffMs
		t.Consecutive502503 = hs.Refusals.Consecutive502503
	}
	if n.Submitter != nil {
		st := n.Submitter.TelemetrySnapshot()
		t.TransientRefusals += st.TransientRefusals
		t.Gateway502 += st.Gateway502
		t.Gateway503 += st.Gateway503
		t.TransportErrors += st.TransportErrors
		t.UnsignedAnswers += st.UnsignedAnswers
		t.BackoffEvents += st.BackoffEvents
		t.TotalBackoffMs += st.TotalBackoffMs
	}
	return t
}

// PersistTelemetry atomically writes <stateDir>/telemetry.json.
func (n *Node) PersistTelemetry() error {
	if n == nil || n.stateDir == "" {
		return nil
	}
	tel := n.TelemetrySnapshot()
	raw, err := json.Marshal(tel)
	if err != nil {
		return err
	}
	if err := proto.ValidateJSON(raw); err != nil {
		return fmt.Errorf("daemon telemetry validate: %w", err)
	}
	raw = append(raw, '\n')

	n.telemetryMu.Lock()
	defer n.telemetryMu.Unlock()
	tmp := filepath.Join(n.stateDir, ".telemetry.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(n.stateDir, TelemetryFile))
}

// ReadNodeTelemetry loads <root>/state/telemetry.json strictly read-only without
// creating directories or following symlinks. Returns (nil, nil) if missing.
func ReadNodeTelemetry(root string) (*NodeTelemetry, error) {
	if root == "" {
		return nil, errors.New("root path is required")
	}
	stateDir := filepath.Join(root, "state")
	sfi, err := os.Lstat(stateDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if sfi.Mode()&os.ModeSymlink != 0 || !sfi.IsDir() {
		return nil, errors.New("state path is not a plain directory")
	}
	p := filepath.Join(stateDir, TelemetryFile)
	fi, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("telemetry.json is not a regular non-symlink file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	var tel NodeTelemetry
	if err := json.Unmarshal(b, &tel); err != nil {
		return nil, fmt.Errorf("decode telemetry.json: %w", err)
	}
	if tel.SchemaVersion != telemetryV1 {
		return nil, fmt.Errorf("unsupported telemetry schema_version %d", tel.SchemaVersion)
	}
	return &tel, nil
}
