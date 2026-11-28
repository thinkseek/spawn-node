package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

func TestReadNodeTelemetryReadOnlyAndSymlinkSafe(t *testing.T) {
	missingRoot := filepath.Join(t.TempDir(), "does-not-exist")
	got, err := ReadNodeTelemetry(missingRoot)
	if err != nil || got != nil {
		t.Fatalf("missing root: got=%+v err=%v", got, err)
	}
	if _, statErr := os.Stat(missingRoot); !os.IsNotExist(statErr) {
		t.Fatalf("ReadNodeTelemetry must stay read-only, found %s", missingRoot)
	}

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err = ReadNodeTelemetry(root)
	if err != nil || got != nil {
		t.Fatalf("missing telemetry.json: got=%+v err=%v", got, err)
	}

	// Refuse symlinked telemetry.json fail-closed.
	secretTarget := filepath.Join(t.TempDir(), "node.key")
	if err := os.WriteFile(secretTarget, []byte(`{"schema_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	telPath := filepath.Join(stateDir, TelemetryFile)
	if err := os.Symlink(secretTarget, telPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadNodeTelemetry(root); err == nil {
		t.Fatal("expected ReadNodeTelemetry to reject symlinked telemetry.json")
	}
	_ = os.Remove(telPath)

	// Persist and read back cleanly via Node.
	n := &Node{stateDir: stateDir}
	if err := n.PersistTelemetry(); err != nil {
		t.Fatalf("PersistTelemetry: %v", err)
	}
	got, err = ReadNodeTelemetry(root)
	if err != nil || got == nil || got.SchemaVersion != 1 {
		t.Fatalf("ReadNodeTelemetry after persist: got=%+v err=%v", got, err)
	}
}

func TestDaemonEndToEndTelemetryAnd502Persistence(t *testing.T) {
	n := newNode(t)
	sg := n.grantFor("gate-d1-telemetry-01", 1, okGate)

	var (
		mu       sync.Mutex
		accepted bool
		gotMeta  []byte
		beats    atomic.Int64
		granted  bool
	)
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if beats.Add(1) == 1 {
			return fakegw.Reply{Status: http.StatusBadGateway, Body: []byte(`{"error":"bad_gateway"}`), Unsigned: true}
		}
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		mu.Lock()
		isAccepted := accepted
		mu.Unlock()
		a := proto.Ack{NextBeatMs: 50, LeaseTTLS: 90}
		if !granted {
			granted = true
			a.Grants = []proto.SignedGrant{sg}
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		for _, p := range hb.LeaseResultsPending {
			if isAccepted {
				a.AckedResults = append(a.AckedResults, p)
			}
		}
		return n.gw.Ack(a)
	}
	n.gw.OnResult = func(env proto.Envelope, meta, log []byte) fakegw.Reply {
		mu.Lock()
		gotMeta = append([]byte(nil), meta...)
		accepted = true
		mu.Unlock()
		return n.gw.Ack(proto.Ack{})
	}

	n.start()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := accepted && granted
		mu.Unlock()
		if done && len(n.pendingInLastBeat()) == 0 {
			n.mu.Lock()
			beatCount := len(n.beats)
			n.mu.Unlock()
			if beatCount >= 3 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	n.stop()

	mu.Lock()
	metaRaw := gotMeta
	wasAccepted := accepted
	mu.Unlock()
	if !wasAccepted || len(metaRaw) == 0 {
		t.Fatal("daemon did not complete and upload result after transient 502")
	}

	var decoded result.Meta
	if err := json.Unmarshal(metaRaw, &decoded); err != nil {
		t.Fatalf("decode uploaded meta: %v", err)
	}
	if decoded.Telemetry == nil || decoded.Telemetry.CASMisses == 0 || decoded.Telemetry.BytesFetched <= 0 {
		t.Fatalf("uploaded meta.Telemetry missing or incomplete: %+v", decoded.Telemetry)
	}

	persisted, err := ReadNodeTelemetry(n.root)
	if err != nil || persisted == nil {
		t.Fatalf("ReadNodeTelemetry(%s): got=%+v err=%v", n.root, persisted, err)
	}
	if persisted.JobsCompleted != 1 {
		t.Fatalf("persisted.JobsCompleted = %d, want 1", persisted.JobsCompleted)
	}
	if persisted.CASMisses == 0 || persisted.BytesFetched <= 0 {
		t.Fatalf("persisted CAS fetch metrics invalid: %+v", persisted)
	}
	if persisted.Gateway502 < 1 || persisted.TransientRefusals < 1 || persisted.BackoffEvents < 1 || persisted.TotalBackoffMs < 500 {
		t.Fatalf("persisted 502/backoff metrics missing: %+v", persisted)
	}
}

func TestMarkTelemetryDirtyCoalescesBurstWrites(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	n := &Node{
		stateDir:        stateDir,
		telemetryNotify: make(chan struct{}, 1),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.telemetryLoop(ctx, 40*time.Millisecond)
	}()

	// Fire 200 rapid dirty signals inside a tight burst; telemetryLoop must coalesce them.
	for i := 0; i < 200; i++ {
		n.MarkTelemetryDirty()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && n.telemetryWrites.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	writes := n.telemetryWrites.Load()
	if writes < 1 || writes > 3 {
		cancel()
		<-done
		t.Fatalf("coalesced telemetry writes = %d, want in [1, 3] for 200 burst signals", writes)
	}
	cancel()
	<-done

	got, err := ReadNodeTelemetry(root)
	if err != nil || got == nil || got.SchemaVersion != telemetryV1 {
		t.Fatalf("ReadNodeTelemetry after burst = %+v err=%v", got, err)
	}
}
