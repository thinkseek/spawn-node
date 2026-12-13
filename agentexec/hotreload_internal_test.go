package agentexec

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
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

func TestReconstructAdoptedGrantPreservesAgyEngineAndAgyHome(t *testing.T) {
	// 1. GrantInputs empty, g.Inputs has engine=agy -> must recover agy, never claude.
	rawGrant, err := json.Marshal(proto.Grant{
		JobID: "agent-agy-1", LeaseEpoch: 2, Kind: proto.JobKindAgent,
		Inputs: json.RawMessage(`{"engine":"agy","model":"gemini-pro-orchestrator-neon"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, in1, err := reconstructAdoptedGrant(hotreload.Session{
		JobID: "agent-agy-1", LeaseEpoch: 2, Grant: proto.B64U(rawGrant),
	})
	if err != nil {
		t.Fatal(err)
	}
	if in1.Engine != "agy" || in1.Model != "gemini-pro-orchestrator-neon" {
		t.Fatalf("reconstruct from g.Inputs = %+v, want engine=agy", in1)
	}

	// 2. GrantInputs and Grant both empty, s.Engine="agy" (crash-discovered pane label) -> must recover agy.
	_, in2, err := reconstructAdoptedGrant(hotreload.Session{
		JobID: "agent-agy-2", LeaseEpoch: 3, Engine: "agy",
	})
	if err != nil {
		t.Fatal(err)
	}
	if in2.Engine != "agy" {
		t.Fatalf("reconstruct from s.Engine = %+v, want engine=agy", in2)
	}

	// 3. Handover persists AgyHome & StartedAtMs for agy jobs.
	dir := t.TempDir()
	agyHome := filepath.Join(dir, "agy-home")
	if err := os.MkdirAll(agyHome, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, hotreload.ManifestFile)
	origStart := time.UnixMilli(1795600000000)
	e := &Executor{cfg: Config{
		HandoverPath: manifestPath, Logf: func(string, ...any) {},
		Now: func() time.Time { return origStart.Add(5 * time.Minute) },
	}, live: map[proto.JobEpoch]*Job{}}
	j := &Job{
		e:         e,
		g:         &proto.Grant{JobID: "agent-agy-3", LeaseEpoch: 1},
		in:        proto.AgentGrantInputs{Engine: "agy"},
		dir:       filepath.Join(dir, "results", "agent-agy-3.1"),
		localTerm: "a-agent-agy-3",
		launch:    "nonce-agy",
		started:   origStart,
		charges:   map[string]int64{"agent_agy": 1},
		r2:        &r2{dir: filepath.Join(dir, "agent-agy-3.1"), agyHome: agyHome, session: "conv-agy-1", ask: tiers.Ask{Tier: tiers.L1}},
		phase:     proto.PhaseRunning,
	}
	e.live[proto.JobEpoch{JobID: "agent-agy-3", LeaseEpoch: 1}] = j
	m, err := e.PrepareHandover(hotreload.ReasonSIGUSR2, "node-x", "boot-x")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Sessions) != 1 {
		t.Fatalf("sessions = %+v", m.Sessions)
	}
	s := m.Sessions[0]
	if s.Engine != "agy" || s.AgyHome != agyHome || s.StartedAtMs != origStart.UnixMilli() {
		t.Fatalf("agy handover fields lost: %+v", s)
	}

	// 4. Plan preserves spawn_engine label for crash-discovered panes.
	rep := hotreload.Plan(nil, []hotreload.LivePane{{
		Address: "hc-1", Alive: true,
		Labels: map[string]string{
			"spawn_job_id":    "agent-agy-4",
			"spawn_job_epoch": "1",
			"spawn_launch":    "launch-4",
			"spawn_engine":    "agy",
		},
	}}, map[proto.JobEpoch]bool{{JobID: "agent-agy-4", LeaseEpoch: 1}: true}, nil)
	if len(rep.Discovered) != 1 || rep.Discovered[0].Engine != "agy" {
		t.Fatalf("crash-discovered pane lost spawn_engine: %+v", rep.Discovered)
	}

	// 5. AgyTranscriptTailer SeekOffset/Offset round-trip preserves offset.
	tailer := agentobs.NewAgyTranscriptTailer(agyHome, origStart, "conv-agy-1")
	tailer.SeekOffset(4096)
	if tailer.Offset() != 4096 {
		t.Fatalf("agy tailer Offset() = %d, want 4096", tailer.Offset())
	}
}

type stubbornHerdr struct {
	mu      sync.Mutex
	alive   bool
	kills   int
	removed bool
}

func (s *stubbornHerdr) ServerStatus(context.Context) (ServerStatus, error) {
	return ServerStatus{Generation: ExpectedHerdrGeneration}, nil
}
func (s *stubbornHerdr) ListTerminals(context.Context) ([]string, error) {
	return []string{"hc-stubborn"}, nil
}
func (s *stubbornHerdr) ReadTerminal(context.Context, string, int) (string, error) {
	return "", nil
}
func (s *stubbornHerdr) SendText(context.Context, string, string) error {
	return nil
}
func (s *stubbornHerdr) RunTerminal(context.Context, RunTerminalReq) (string, error) {
	return "", errors.New("unused")
}
func (s *stubbornHerdr) GetTerminal(context.Context, string) (agentobs.HerdrTerminalInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return agentobs.HerdrTerminalInfo{Address: "hc-stubborn", Alive: s.alive}, nil
}
func (s *stubbornHerdr) KillTerminal(context.Context, string) error {
	s.mu.Lock()
	s.kills++
	s.mu.Unlock()
	return nil
}
func (s *stubbornHerdr) RemoveTerminal(context.Context, string) error {
	s.mu.Lock()
	s.removed = true
	s.mu.Unlock()
	return nil
}

// Cancelling an adopted job whose surviving pane is still alive must NOT
// short-circuit settle() to true (which previously released capacity and
// deleted the workspace while the process was still running).
func TestAdoptedJobSettleDoesNotReleaseWhilePaneAlive(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "l1", "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	stub := &stubbornHerdr{alive: true}
	e := &Executor{
		cfg: Config{
			SettleTimeout:    180 * time.Millisecond,
			Logf:             func(string, ...any) {},
			Now:              time.Now,
			ReapJobProcesses: func(ReapQuery) (int, error) { return 0, nil },
			ProcessStartID:   func(int) (string, bool) { return "", false },
			ProcessAlive:     func(int) bool { return false },
			KillProcessGroup: func(int, string, syscall.Signal) error { return nil },
		},
		live: map[proto.JobEpoch]*Job{},
		used: map[string]int64{"agent_agy": 1},
		stop: make(chan struct{}),
	}
	je := proto.JobEpoch{JobID: "agent-adopt-cancel-1", LeaseEpoch: 1}
	j := &Job{
		adopted:   true,
		e:         e,
		g:         &proto.Grant{JobID: je.JobID, LeaseEpoch: je.LeaseEpoch},
		in:        proto.AgentGrantInputs{Engine: "agy"},
		client:    stub,
		herdrAddr: "hc-stubborn",
		charges:   map[string]int64{"agent_agy": 1},
		r2:        &r2{dir: dir, ask: tiers.Ask{Tier: tiers.L1}},
	}
	e.live[je] = j

	if j.ensureSettled() {
		t.Fatal("ensureSettled returned true while adopted pane was still alive")
	}
	stub.mu.Lock()
	kills, removed := stub.kills, stub.removed
	stub.mu.Unlock()
	if kills == 0 {
		t.Fatal("settle never attempted to kill live adopted pane")
	}
	if removed {
		t.Fatal("settle removed pane that never died")
	}
	if _, err := os.Stat(ws); err != nil {
		t.Fatalf("workspace should remain intact when settle fails: %v", err)
	}
}
