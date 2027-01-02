package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	// TelemetryFile holds read-only node runtime telemetry under state/.
	TelemetryFile                 = "telemetry.json"
	telemetryV1                   = 1
	defaultTelemetryFlushInterval = 2 * time.Second
)

// NodeTelemetry summarizes cumulative work-time, CAS hit/miss dedup, and transient refusal metrics.
// Every field uses strict integer JSON types with zero secret material.
type NodeTelemetry struct {
	SchemaVersion   int   `json:"schema_version"`
	UpdatedAtUnixMs int64 `json:"updated_at_unix_ms"`
	JobsCompleted   int64 `json:"jobs_completed"`
	TotalWallMs     int64 `json:"total_wall_ms"`
	// AgentFaults lists agents whose exit was never confirmed: their
	// charges are withheld until the node restarts (doctor: unhealthy).
	AgentFaults []string `json:"agent_faults,omitempty"`
	transport.Counters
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
	if n.AgentExecutor != nil {
		t.AgentFaults = n.AgentExecutor.Faults()
	}
	if n.Fetcher != nil {
		t.Counters.Add(n.Fetcher.TelemetrySnapshot())
	}
	if n.Submitter != nil {
		t.Counters.Add(n.Submitter.TelemetrySnapshot())
	}
	if n.Loop != nil {
		hs := n.Loop.Snapshot()
		t.Counters.Add(hs.Refusals)
		t.Consecutive502503 = hs.Refusals.Consecutive502503
	}
	return t
}

// MarkTelemetryDirty coalesces frequent component telemetry updates for
// background rate-limited persistence to <stateDir>/telemetry.json.
func (n *Node) MarkTelemetryDirty() {
	if n == nil || n.stateDir == "" {
		return
	}
	n.telemetryDirty.Store(true)
	if n.telemetryNotify != nil {
		select {
		case n.telemetryNotify <- struct{}{}:
		default:
		}
	}
}

func (n *Node) telemetryLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultTelemetryFlushInterval
	}
	var (
		timer  *time.Timer
		timerC <-chan time.Time
	)
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerC = nil
		}
	}
	defer stopTimer()

	for {
		select {
		case <-ctx.Done():
			return
		case <-n.telemetryNotify:
			if timerC == nil {
				timer = time.NewTimer(interval)
				timerC = timer.C
			}
		case <-timerC:
			timer = nil
			timerC = nil
			if n.telemetryDirty.Load() {
				_ = n.PersistTelemetry()
			}
		}
	}
}

// PersistTelemetry atomically writes <stateDir>/telemetry.json.
func (n *Node) PersistTelemetry() error {
	if n == nil || n.stateDir == "" {
		return nil
	}
	n.telemetryMu.Lock()
	defer n.telemetryMu.Unlock()

	n.telemetryDirty.Store(false)
	tel := n.TelemetrySnapshot()
	raw, err := json.Marshal(tel)
	if err != nil {
		return err
	}
	if err := proto.ValidateJSON(raw); err != nil {
		return fmt.Errorf("daemon telemetry validate: %w", err)
	}
	raw = append(raw, '\n')

	f, err := os.CreateTemp(n.stateDir, ".telemetry-*.tmp")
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
	if _, err := f.Write(raw); err != nil {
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
	if err := os.Rename(tmp, filepath.Join(n.stateDir, TelemetryFile)); err != nil {
		return err
	}
	cleanup = false
	if err := safedir.SyncDir(n.stateDir); err != nil {
		return err
	}
	n.telemetryWrites.Add(1)
	return nil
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
