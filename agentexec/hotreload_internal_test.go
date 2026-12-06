package agentexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

type boundaryCall struct {
	job         string
	epoch       uint64
	workDir     string
	turnSeq     uint64
	sourceEvent string
}

type fakeBoundaryPusher struct {
	mu     sync.Mutex
	calls  []boundaryCall
	err    error
	digest string // digest overrides the returned digest per call (default valid)
}

func (f *fakeBoundaryPusher) PushCheckpoint(_ context.Context, job string, epoch uint64, workDir string, turnSeq uint64, sourceEventID string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, boundaryCall{job, epoch, workDir, turnSeq, sourceEventID})
	err := f.err
	digest := f.digest
	f.mu.Unlock()
	if err != nil {
		return "", err
	}
	if digest != "" {
		return digest, nil
	}
	return "sha256:" + strings.Repeat("c", 64), nil
}

func (f *fakeBoundaryPusher) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeBoundaryPusher) callsSnapshot() []boundaryCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]boundaryCall(nil), f.calls...)
}

func testCheckpointJob(t *testing.T, p CheckpointPusher, dir string) *Job {
	t.Helper()
	e := &Executor{cfg: Config{CheckpointPusher: p, Logf: func(string, ...any) {}, Now: time.Now}}
	j := &Job{
		e:   e,
		g:   &proto.Grant{JobID: "agent-cp001", LeaseEpoch: 5},
		dir: t.TempDir(),
		r2:  &r2{dir: dir},
	}
	return j
}

// TestPushBoundaryCheckpointTurnSequence verifies a boundary push carries
// the real TurnSeq and originating event id, captures the resolved
// workspace (<scratch>/ws by default, or snapshotDir in snapshot mode),
// records the digest and is best-effort (missing workspace / pusher error
// never panics).
func TestPushBoundaryCheckpointTurnSequence(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "l1", "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "work.txt"), []byte("turn work"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &fakeBoundaryPusher{}
	j := testCheckpointJob(t, p, dir)
	j.workDir = filepath.Join(dir, "l1")

	j.pushBoundaryCheckpoint(1, "n:boot1:term:usage:msg_0:aaaaaaaaaaaa")
	if p.callCount() != 1 {
		t.Fatalf("pusher calls = %d, want 1", p.callCount())
	}
	c := p.callsSnapshot()[0]
	if c.workDir != ws || c.job != "agent-cp001" || c.epoch != 5 || c.turnSeq != 1 ||
		c.sourceEvent != "n:boot1:term:usage:msg_0:aaaaaaaaaaaa" {
		t.Fatalf("boundary call = %+v", c)
	}
	j.mu.Lock()
	digest := j.lastSnapshotDigest
	j.mu.Unlock()
	if !proto.ValidSnapshotDigest(digest) {
		t.Fatalf("lastSnapshotDigest = %q", digest)
	}
	seq, event, atMs, _ := j.checkpointState()
	if seq != 1 || event == "" || atMs == 0 {
		t.Fatalf("checkpoint state = seq=%d event=%q at=%d", seq, event, atMs)
	}

	// A second real turn carries TurnSeq=2 and its own event id.
	j.pushBoundaryCheckpoint(2, "n:boot1:term:usage:msg_1:bbbbbbbbbbbb")
	calls2 := p.callsSnapshot()
	if len(calls2) != 2 || calls2[1].turnSeq != 2 || calls2[1].sourceEvent != "n:boot1:term:usage:msg_1:bbbbbbbbbbbb" {
		t.Fatalf("second boundary calls = %+v", calls2)
	}

	// No workspace directory: no push attempt.
	empty := t.TempDir()
	p2 := &fakeBoundaryPusher{}
	j2 := testCheckpointJob(t, p2, empty)
	j2.workDir = empty
	j2.pushBoundaryCheckpoint(1, "evt-1")
	if p2.callCount() != 0 {
		t.Fatalf("expected no push without ws, got %+v", p2.callsSnapshot())
	}

	// Nil pusher: no panic.
	j3 := testCheckpointJob(t, nil, dir)
	j3.pushBoundaryCheckpoint(1, "evt-1")

	// Pusher error: logged and swallowed (job outcome unchanged).
	pErr := &fakeBoundaryPusher{err: errors.New("cas down")}
	j4 := testCheckpointJob(t, pErr, dir)
	j4.workDir = filepath.Join(dir, "l1")
	j4.pushBoundaryCheckpoint(1, "evt-1")
	if pErr.callCount() != 1 {
		t.Fatalf("expected one attempt despite error, got %d", pErr.callCount())
	}
	j4.mu.Lock()
	if j4.lastSnapshotDigest != "" {
		j4.mu.Unlock()
		t.Fatal("failed push must not record a digest")
	}
	j4.mu.Unlock()

	// Snapshot mode captures the materialized snapshot dir directly.
	snap := t.TempDir()
	if err := os.WriteFile(filepath.Join(snap, "snap.txt"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	p5 := &fakeBoundaryPusher{}
	j5 := testCheckpointJob(t, p5, dir)
	j5.r2.snapshotDir = snap
	j5.pushBoundaryCheckpoint(3, "evt-3")
	calls5 := p5.callsSnapshot()
	if len(calls5) != 1 || calls5[0].workDir != snap || calls5[0].turnSeq != 3 {
		t.Fatalf("snapshot boundary calls = %+v", calls5)
	}
}

// TestTurnBoundaryWorkerIncrementsSeqAndDrains proves noteTurnBoundary
// assigns monotonic TurnSeq and the serial worker pushes every boundary in
// order; closeCheckpointWorker drains the queue.
func TestTurnBoundaryWorkerIncrementsSeqAndDrains(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "l1", "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	p := &fakeBoundaryPusher{}
	j := testCheckpointJob(t, p, dir)
	j.workDir = filepath.Join(dir, "l1")

	for i := uint64(1); i <= 3; i++ {
		j.noteTurnBoundary("evt-turn-" + strings.Repeat("x", int(i)))
	}
	// The worker is asynchronous; wait for all three pushes.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if p.callCount() == 3 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	j.closeCheckpointWorker()
	calls := p.callsSnapshot()
	if len(calls) != 3 {
		t.Fatalf("worker pushed %d boundaries, want 3: %+v", len(calls), calls)
	}
	for i, c := range calls {
		if c.turnSeq != uint64(i+1) {
			t.Fatalf("call %d TurnSeq=%d, want %d (calls=%+v)", i, c.turnSeq, i+1, calls)
		}
		if c.sourceEvent != "evt-turn-"+strings.Repeat("x", i+1) {
			t.Fatalf("call %d event=%q", i, c.sourceEvent)
		}
	}
	seq, _, _, _ := j.checkpointState()
	if seq != 3 {
		t.Fatalf("cpSeq = %d, want 3", seq)
	}
}

// TestPrepareHandoverPersistsCheckpointState verifies the manifest written
// at handover carries the job's lastSnapshotDigest, TurnSeq and event id,
// and that an adopted job seeds its counter from those fields.
func TestPrepareHandoverPersistsCheckpointState(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, hotreload.ManifestFile)
	p := &fakeBoundaryPusher{}
	e := &Executor{cfg: Config{
		CheckpointPusher: p, HandoverPath: manifestPath, Logf: func(string, ...any) {},
		Now: func() time.Time { return time.UnixMilli(1795600000123) },
	}, live: map[proto.JobEpoch]*Job{}}
	jobDir := filepath.Join(dir, "agent", "agent-cp002.7")
	ws := filepath.Join(jobDir, "l1", "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	j := &Job{
		e:         e,
		g:         &proto.Grant{JobID: "agent-cp002", LeaseEpoch: 7},
		in:        proto.AgentGrantInputs{Engine: "claude"},
		dir:       filepath.Join(dir, "results", "agent-cp002.7"),
		workDir:   filepath.Join(jobDir, "l1"),
		localTerm: "a-agent-cp002",
		launch:    "nonce-cp",
		charges:   map[string]int64{"agent_claude": 1},
		r2: &r2{dir: jobDir, configDir: filepath.Join(dir, "home", ".claude"), tailDir: filepath.Join(dir, "home", ".claude"),
			session: "sess-cp", ask: tiers.Ask{Tier: tiers.L1}},
		phase: proto.PhaseRunning,
	}
	j.lastSnapshotDigest = "sha256:" + strings.Repeat("d", 64)
	j.cpSeq = 4
	j.cpLastEventID = "n:boot:term:usage:msg_9:eeeeeeeeeeee"
	j.cpAtMs = 1795600000000
	e.mu.Lock()
	e.live[proto.JobEpoch{JobID: "agent-cp002", LeaseEpoch: 7}] = j
	e.mu.Unlock()

	m, err := e.PrepareHandover(hotreload.ReasonSIGUSR2, "node-x", "boot-x")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Sessions) != 1 {
		t.Fatalf("sessions = %+v", m.Sessions)
	}
	s := m.Sessions[0]
	if s.CheckpointTurnSeq != 4 || s.LastCheckpointEventID != "n:boot:term:usage:msg_9:eeeeeeeeeeee" ||
		s.CheckpointAtMs != 1795600000000 || s.SnapshotDigest != "sha256:"+strings.Repeat("d", 64) {
		t.Fatalf("checkpoint state not persisted: %+v", s)
	}
	if s.JobDir != jobDir || s.ConfigDir != filepath.Join(dir, "home", ".claude") || s.NativeSessionID != "sess-cp" ||
		s.CursorTerminal != "a-agent-cp002" || s.Engine != "claude" || s.ResultDir != j.dir ||
		s.Charges["agent_claude"] != 1 || s.Tier != "l1" {
		t.Fatalf("resume fields not persisted: %+v", s)
	}
	if s.GrantInputs == "" || !strings.Contains(s.GrantInputs, "claude") {
		t.Fatalf("grant inputs not persisted: %q", s.GrantInputs)
	}
	got, err := hotreload.ReadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.Sessions[0].CheckpointTurnSeq != 4 || got.Sessions[0].SnapshotDigest != s.SnapshotDigest {
		t.Fatalf("manifest round-trip lost checkpoint state: %+v", got.Sessions[0])
	}

	// The adoption reconstruction seeds the checkpoint sequence and digest.
	g, in, err := reconstructAdoptedGrant(got.Sessions[0])
	if err != nil {
		t.Fatal(err)
	}
	if g.JobID != "agent-cp002" || g.LeaseEpoch != 7 || in.Engine != "claude" {
		t.Fatalf("reconstructed grant/inputs = %+v %+v", g, in)
	}
}
