package agentexec_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
	"github.com/thinkseek/spawn-node/watchdog"
)

// writeHandoverManifest writes a C2 manifest with one live-style session.
func writeHandoverManifest(t *testing.T, dir string, s hotreload.Session) string {
	t.Helper()
	path := filepath.Join(dir, hotreload.ManifestFile)
	m := &hotreload.Manifest{
		Version: hotreload.ManifestVersion, Seq: 1, CreatedAtMs: 1795600000000,
		NodeID: "node-x", BootID: "boot-x", Reason: hotreload.ReasonSIGUSR2,
		Sessions: []hotreload.Session{s},
	}
	if err := hotreload.WriteManifest(path, m); err != nil {
		t.Fatal(err)
	}
	return path
}

func adoptSession() hotreload.Session {
	return hotreload.Session{
		JobID: "agent-adopt01", LeaseEpoch: 3, Launch: "nonce-adopt",
		HerdrAddr: "a-adopt", CgroupScope: hotreload.ScopeHC,
		NativeSessionID: "native-sess-1", CursorTerminal: "a-adopt",
	}
}

// TestAdoptReconnectsManifestSession proves Executor.Adopt reconnects
// a held, live labelled spawn-hc session with its cursor, reports Adopted,
// consumes the manifest and never kills the pane.
func TestAdoptReconnectsManifestSession(t *testing.T) {
	dir := t.TempDir()
	s := adoptSession()
	manifestPath := writeHandoverManifest(t, dir, s)

	cursors, err := agentobs.OpenCursorStore(filepath.Join(dir, agentobs.CursorsFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := cursors.Advance("a-adopt", agentobs.TerminalCursor{Seq: 12, TranscriptOffset: 4096}); err != nil {
		t.Fatal(err)
	}

	api := newDetachedHerdr(false, map[string]map[string]string{
		"a-adopt": launchLabels("agent-adopt01", "3", "nonce-adopt"),
	})
	exec := newSettleExec(t, api, func(c *agentexec.Config) {
		c.HandoverPath = manifestPath
		c.Cursors = cursors
	})

	held := map[proto.JobEpoch]bool{{JobID: "agent-adopt01", LeaseEpoch: 3}: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rep, err := exec.Adopt(ctx, held)
	if err != nil {
		t.Fatal(err)
	}
	if rep.AdoptedCount() != 1 || len(rep.Adopted) != 1 {
		t.Fatalf("report = %+v", rep)
	}
	a := rep.Adopted[0]
	if a.JobID != "agent-adopt01" || a.LeaseEpoch != 3 || a.PaneAddress != "a-adopt" ||
		!a.CursorResumed || a.CgroupScope != hotreload.ScopeHC || a.NativeSessionID != "native-sess-1" {
		t.Fatalf("adopted session = %+v", a)
	}
	if rep.HCOutside != 1 {
		t.Fatalf("hc outside = %d, want 1", rep.HCOutside)
	}
	if len(api.killed) != 0 || len(api.removed) != 0 {
		t.Fatalf("adoption must not kill/remove panes: killed=%v removed=%v", api.killed, api.removed)
	}
	// The consumed manifest is removed after a successful listing.
	if _, err := os.Stat(manifestPath); !os.IsNotExist(err) {
		t.Fatalf("consumed manifest should be removed, stat err=%v", err)
	}
	st := exec.HotReloadState()
	if st == nil || st.Phase != proto.HotReloadPhaseAdopted || st.Adopted != 1 || len(st.Sessions) != 1 {
		t.Fatalf("HotReloadState = %+v", st)
	}
	if st.Sessions[0].JobID != "agent-adopt01" || st.Sessions[0].Cgroup != "hc" {
		t.Fatalf("wire session = %+v", st.Sessions[0])
	}
}

// TestAdoptDiscoversUnmanifestedPane covers a crash before the
// manifest write: a live labelled pane for a held lease is still adopted.
func TestAdoptDiscoversUnmanifestedPane(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, hotreload.ManifestFile) // absent
	api := newDetachedHerdr(false, map[string]map[string]string{
		"a-new": launchLabels("agent-disc001", "9", "nonce-new"),
	})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.HandoverPath = manifestPath })
	held := map[proto.JobEpoch]bool{{JobID: "agent-disc001", LeaseEpoch: 9}: true}
	rep, err := exec.Adopt(context.Background(), held)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Discovered) != 1 || rep.Discovered[0].PaneAddress != "a-new" {
		t.Fatalf("discovered = %+v", rep.Discovered)
	}
	if st := exec.HotReloadState(); st == nil || st.Phase != proto.HotReloadPhaseAdopted || st.Adopted != 1 {
		t.Fatalf("state = %+v", st)
	}
}

// TestPrepareHandoverPersistsAdoptedAndReportsHandingOver verifies the
// SIGUSR2 path writes a fresh manifest naming the adopted session and the
// heartbeat state flips to handing_over.
func TestPrepareHandoverPersistsAdoptedAndReportsHandingOver(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, hotreload.ManifestFile)
	s := adoptSession()
	// First boot: adopt from a manifest at the same path.
	writeHandoverManifest(t, dir, s)
	api := newDetachedHerdr(false, map[string]map[string]string{
		"a-adopt": launchLabels("agent-adopt01", "3", "nonce-adopt"),
	})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.HandoverPath = manifestPath })
	held := map[proto.JobEpoch]bool{s.Key(): true}
	if _, err := exec.Adopt(context.Background(), held); err != nil {
		t.Fatal(err)
	}
	if st := exec.HotReloadState(); st == nil || st.Phase != proto.HotReloadPhaseAdopted {
		t.Fatalf("pre-handover state = %+v", st)
	}
	// SIGUSR2: persist the handover manifest (the old one was consumed).
	m, err := exec.PrepareHandover(hotreload.ReasonSIGUSR2, "node-x", "boot-x")
	if err != nil {
		t.Fatal(err)
	}
	if m.Seq != 1 || m.Reason != hotreload.ReasonSIGUSR2 || len(m.Sessions) != 1 {
		t.Fatalf("handover manifest = %+v", m)
	}
	got, err := hotreload.ReadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sessions) != 1 || got.Sessions[0].JobID != "agent-adopt01" || got.Sessions[0].LeaseEpoch != 3 {
		t.Fatalf("persisted handover = %+v", got.Sessions)
	}
	st := exec.HotReloadState()
	if st == nil || st.Phase != proto.HotReloadPhaseHandingOver || st.HandoverSeq != 1 || st.Adopted != 1 {
		t.Fatalf("handing-over state = %+v", st)
	}
}

// fakeSnapshotMaterializer records the snapshot materialization call.
type fakeSnapshotMaterializer struct {
	calls []snapshotCall
	err   error
}
type snapshotCall struct {
	lease   proto.JobEpoch
	digest  string
	destDir string
}

func (f *fakeSnapshotMaterializer) MaterializeSnapshot(_ context.Context, lease proto.JobEpoch, digest, destDir string) error {
	f.calls = append(f.calls, snapshotCall{lease, digest, destDir})
	if f.err != nil {
		return f.err
	}
	return os.MkdirAll(destDir, 0o700)
}

func TestMaterializeSnapshotSeam(t *testing.T) {
	mat := &fakeSnapshotMaterializer{}
	exec := newSettleExec(t, nil, func(c *agentexec.Config) { c.SnapshotMaterializer = mat })
	g := &proto.Grant{JobID: "agent-snap01", LeaseEpoch: 4}
	in := proto.AgentGrantInputs{SnapshotDigest: "sha256:" + strings.Repeat("a", 64)}
	dest := filepath.Join(t.TempDir(), "snapshot")
	if err := exec.MaterializeSnapshot(context.Background(), g, in, dest); err != nil {
		t.Fatal(err)
	}
	if len(mat.calls) != 1 || mat.calls[0].digest != in.SnapshotDigest ||
		mat.calls[0].lease != (proto.JobEpoch{JobID: "agent-snap01", LeaseEpoch: 4}) || mat.calls[0].destDir != dest {
		t.Fatalf("materializer calls = %+v", mat.calls)
	}
	// No snapshot: no call.
	if err := exec.MaterializeSnapshot(context.Background(), g, proto.AgentGrantInputs{}, dest); err != nil {
		t.Fatal(err)
	}
	if len(mat.calls) != 1 {
		t.Fatalf("empty snapshot must not call materializer, calls=%d", len(mat.calls))
	}
	// Snapshot but no materializer wired: refuse.
	plain := newSettleExec(t, nil, nil)
	err := plain.MaterializeSnapshot(context.Background(), g, in, dest)
	if err == nil {
		t.Fatal("expected error when no snapshot materializer is configured")
	}
	// Materializer failure propagates.
	bad := &fakeSnapshotMaterializer{err: errors.New("cas unavailable")}
	exec2 := newSettleExec(t, nil, func(c *agentexec.Config) { c.SnapshotMaterializer = bad })
	if err := exec2.MaterializeSnapshot(context.Background(), g, in, dest); err == nil {
		t.Fatal("expected materializer error to propagate")
	}
}

func TestPrepareHandoverWriteFailureDoesNotSetHandingOver(t *testing.T) {
	exec := newSettleExec(t, nil, func(c *agentexec.Config) {
		c.HandoverPath = filepath.Join(t.TempDir(), "missing-dir", hotreload.ManifestFile)
	})
	if _, err := exec.PrepareHandover(hotreload.ReasonSIGUSR2, "node-x", "boot-x"); err == nil {
		t.Fatal("PrepareHandover succeeded with unwritable path")
	}
	if st := exec.HotReloadState(); st != nil {
		t.Fatalf("failed handover left state: %+v", st)
	}
}

type failingListHerdr struct {
	*detachedHerdr
	err error
}

func (f *failingListHerdr) ListTerminalLabels(context.Context) ([]agentexec.LabeledTerminal, error) {
	return nil, f.err
}

type watchCall struct {
	id     string
	charge int64
}

type recordingWatchdog struct {
	mu        sync.Mutex
	watched   []watchCall
	unwatched []string
}

func (w *recordingWatchdog) Watch(id string, chargeBytes int64, _ func(reason string)) {
	w.mu.Lock()
	w.watched = append(w.watched, watchCall{id: id, charge: chargeBytes})
	w.mu.Unlock()
}

func (w *recordingWatchdog) Unwatch(id string) {
	w.mu.Lock()
	w.unwatched = append(w.unwatched, id)
	w.mu.Unlock()
}

func TestAdoptFailsClosedWhenListTerminalLabelsFails(t *testing.T) {
	dir := t.TempDir()
	manifestPath := writeHandoverManifest(t, dir, adoptSession())
	api := &failingListHerdr{
		detachedHerdr: newDetachedHerdr(false, nil),
		err:           errors.New("spawn-hc temporarily unavailable"),
	}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.HandoverPath = manifestPath })

	rep, err := exec.Adopt(context.Background(), map[proto.JobEpoch]bool{{JobID: "agent-adopt01", LeaseEpoch: 3}: true})
	if err == nil || !strings.Contains(err.Error(), "list spawn-hc panes") {
		t.Fatalf("Adopt = (%+v, %v), want list spawn-hc panes error", rep, err)
	}
	if _, statErr := os.Stat(manifestPath); statErr != nil {
		t.Fatalf("handover manifest must be retained on list error: %v", statErr)
	}
	if st := exec.HotReloadState(); st != nil {
		t.Fatalf("HotReloadState = %+v, want nil", st)
	}
}

func TestAdoptFailsClosedOnHeldLeaseWithoutManifestWhenListingFails(t *testing.T) {
	missingManifest := filepath.Join(t.TempDir(), "absent-handover.json")
	api := &failingListHerdr{
		detachedHerdr: newDetachedHerdr(false, nil),
		err:           errors.New("spawn-hc temporarily unavailable"),
	}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.HandoverPath = missingManifest })

	rep, err := exec.Adopt(context.Background(), map[proto.JobEpoch]bool{{JobID: "agent-held01", LeaseEpoch: 1}: true})
	if err == nil || !strings.Contains(err.Error(), "list spawn-hc panes") {
		t.Fatalf("Adopt = (%+v, %v), want list spawn-hc panes error", rep, err)
	}
}

func TestAdoptRecreatesMissingResultDirAndWritesResult(t *testing.T) {
	dir := t.TempDir()
	resultDir := filepath.Join(dir, "results", "agent-adopt01.3")
	// Simulate leases.Open having removed ResultDir before Adopt runs.
	if _, err := os.Stat(resultDir); !os.IsNotExist(err) {
		t.Fatalf("precondition failed: resultDir should not exist: %v", err)
	}
	s := adoptSession()
	s.ResultDir = resultDir
	s.Engine = "claude"
	s.GrantInputs = `{"engine":"claude","prompt_mode":"oneshot"}`
	manifestPath := writeHandoverManifest(t, dir, s)

	zero := 0
	api := newDetachedHerdr(false, map[string]map[string]string{
		"a-adopt": launchLabels("agent-adopt01", "3", "nonce-adopt"),
	})
	api.scriptedHerdrAPI.getFn = func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
		api.mu.Lock()
		defer api.mu.Unlock()
		if api.ended[addr] {
			return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Exit: &zero}, nil
		}
		return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 5555}, nil
	}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.HandoverPath = manifestPath })

	je := proto.JobEpoch{JobID: "agent-adopt01", LeaseEpoch: 3}
	if _, err := exec.Adopt(context.Background(), map[proto.JobEpoch]bool{je: true}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(resultDir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("recreated resultDir stat = (%v, %v), want dir 0700", fi, err)
	}
	job := exec.AdoptedJob(je)
	if job == nil {
		t.Fatal("expected adopted live job")
	}
	api.endPane("a-adopt")
	waitDone(t, job, 5*time.Second, "adopted job did not finish")

	metaBytes, err := os.ReadFile(filepath.Join(resultDir, "meta.json"))
	if err != nil {
		t.Fatalf("expected meta.json in recreated resultDir: %v", err)
	}
	var meta map[string]any
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		t.Fatalf("invalid meta.json %q: %v", metaBytes, err)
	}
	if _, err := os.Stat(filepath.Join(resultDir, "log")); err != nil {
		t.Fatalf("expected log in recreated resultDir: %v", err)
	}
}

func TestPrepareHandoverWriteErrorDoesNotMarkHandingOver(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(blocker, hotreload.ManifestFile)
	exec := newSettleExec(t, nil, func(c *agentexec.Config) { c.HandoverPath = badPath })

	if m, err := exec.PrepareHandover(hotreload.ReasonSIGUSR2, "node-x", "boot-x"); err == nil {
		t.Fatalf("expected write error, got manifest %+v", m)
	}
	if st := exec.HotReloadState(); st != nil {
		t.Fatalf("failed PrepareHandover must not flip state to handing_over: %+v", st)
	}

	// Repair the parent path and verify retry succeeds with Seq == 1.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	m, err := exec.PrepareHandover(hotreload.ReasonSIGUSR2, "node-x", "boot-x")
	if err != nil {
		t.Fatalf("retry PrepareHandover failed: %v", err)
	}
	if m.Seq != 1 {
		t.Fatalf("retry seq = %d, want 1", m.Seq)
	}
	st := exec.HotReloadState()
	if st == nil || st.Phase != proto.HotReloadPhaseHandingOver || st.HandoverSeq != 1 {
		t.Fatalf("state after retry = %+v", st)
	}
}

func TestAdoptRestoresTierReservationAndWatchdog(t *testing.T) {
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
	}
	for _, tc := range []struct {
		name       string
		tier       string
		mb         int64
		wantCharge int64
	}{
		{name: "l0", tier: "l0", mb: 256, wantCharge: 256 << 20},
		{name: "l1", tier: "l1", mb: 512, wantCharge: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			l1Root := t.TempDir()
			jobDir := filepath.Join(l1Root, "spawn-node", "agent", "agent-adopt01.3")
			if err := os.MkdirAll(jobDir, 0o700); err != nil {
				t.Fatal(err)
			}
			s := adoptSession()
			s.JobDir = jobDir
			s.Tier = tc.tier
			s.ScratchMB = tc.mb
			s.ScratchRoot = l1Root
			s.ResultDir = filepath.Join(dir, "results", "agent-adopt01.3")
			manifestPath := writeHandoverManifest(t, dir, s)

			tr := tiers.New(tiers.Config{
				L0: watchdog.NewBudget(256), NoRAMBound: true, L1CapMB: 512,
				L1Roots: []string{l1Root}, Statfs: statfs, FloorL1: func() uint64 { return 0 },
			})
			wd := &recordingWatchdog{}
			zero := 0
			api := newDetachedHerdr(false, map[string]map[string]string{
				"a-adopt": launchLabels("agent-adopt01", "3", "nonce-adopt"),
			})
			api.scriptedHerdrAPI.getFn = func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
				api.mu.Lock()
				defer api.mu.Unlock()
				if api.ended[addr] {
					return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Exit: &zero}, nil
				}
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 5555}, nil
			}
			exec := newSettleExec(t, api, func(c *agentexec.Config) {
				c.HandoverPath = manifestPath
				c.Tiers = tr
				c.Watchdog = wd
			})

			je := proto.JobEpoch{JobID: "agent-adopt01", LeaseEpoch: 3}
			if _, err := exec.Adopt(context.Background(), map[proto.JobEpoch]bool{je: true}); err != nil {
				t.Fatal(err)
			}
			l0, l1 := tr.Free()
			if tc.tier == "l0" {
				if l0.Free != 0 {
					t.Fatalf("L0 free = %d, want 0 while adopted job holds 256 MiB", l0.Free)
				}
				if _, err := tr.Reserve("other.1", tiers.Ask{Tier: tiers.L0, MB: 1}); err == nil {
					t.Fatal("Reserve double-booked L0 budget held by adopted job")
				}
			} else {
				if l1.Free != 0 {
					t.Fatalf("L1 free = %d, want 0 while adopted job holds 512 MiB", l1.Free)
				}
				if _, err := tr.Reserve("other.1", tiers.Ask{Tier: tiers.L1, MB: 1}); err == nil {
					t.Fatal("Reserve double-booked L1 budget held by adopted job")
				}
			}
			wd.mu.Lock()
			if len(wd.watched) != 1 || wd.watched[0].id != "agent-adopt01.3" || wd.watched[0].charge != tc.wantCharge {
				wd.mu.Unlock()
				t.Fatalf("watchdog Watch calls = %+v, want [{agent-adopt01.3 %d}]", wd.watched, tc.wantCharge)
			}
			wd.mu.Unlock()

			// Round-trip PrepareHandover preserves ScratchRoot.
			m, err := exec.PrepareHandover(hotreload.ReasonSIGUSR2, "node-x", "boot-x")
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Sessions) != 1 || m.Sessions[0].ScratchRoot != l1Root {
				t.Fatalf("handover ScratchRoot = %+v, want %q", m.Sessions, l1Root)
			}

			// Settling the adopted pane releases Tiers and unwatches.
			job := exec.AdoptedJob(je)
			api.endPane("a-adopt")
			waitDone(t, job, 5*time.Second, "adopted job did not settle")

			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				wd.mu.Lock()
				n := len(wd.unwatched)
				wd.mu.Unlock()
				l0, l1 = tr.Free()
				if n == 1 && ((tc.tier == "l0" && l0.Free == 256) || (tc.tier == "l1" && l1.Free == 512)) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			wd.mu.Lock()
			unw := append([]string(nil), wd.unwatched...)
			wd.mu.Unlock()
			t.Fatalf("after settle: L0=%+v L1=%+v unwatched=%v", l0, l1, unw)
		})
	}
}

func TestAdoptRestoresTierHoldsInStartOrder(t *testing.T) {
	dir := t.TempDir()
	l1Root := t.TempDir()
	older := hotreload.Session{
		JobID: "agent-z-older", LeaseEpoch: 1, Launch: "n-old",
		HerdrAddr: "a-old", CgroupScope: hotreload.ScopeHC,
		NativeSessionID: "sess-old", CursorTerminal: "a-old",
		JobDir: filepath.Join(l1Root, "spawn-node", "agent", "agent-z-older.1"),
		Tier:   "l0", ScratchMB: 128, ScratchRoot: l1Root, StartedAtMs: 1000,
	}
	newer := hotreload.Session{
		JobID: "agent-a-newer", LeaseEpoch: 2, Launch: "n-new",
		HerdrAddr: "a-new", CgroupScope: hotreload.ScopeHC,
		NativeSessionID: "sess-new", CursorTerminal: "a-new",
		JobDir: filepath.Join(l1Root, "spawn-node", "agent", "agent-a-newer.2"),
		Tier:   "l0", ScratchMB: 128, ScratchRoot: l1Root, StartedAtMs: 2000,
	}
	manifestPath := filepath.Join(dir, hotreload.ManifestFile)
	if err := hotreload.WriteManifest(manifestPath, &hotreload.Manifest{
		Version: hotreload.ManifestVersion, Seq: 1, CreatedAtMs: 1795600000000,
		NodeID: "node-x", BootID: "boot-x", Reason: hotreload.ReasonSIGUSR2,
		Sessions: []hotreload.Session{newer, older},
	}); err != nil {
		t.Fatal(err)
	}

	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
	}
	tr := tiers.New(tiers.Config{
		L0: watchdog.NewBudget(512), NoRAMBound: true, L1CapMB: 512,
		L1Roots: []string{l1Root}, Statfs: statfs, FloorL1: func() uint64 { return 0 },
	})
	api := newDetachedHerdr(false, map[string]map[string]string{
		"a-old": launchLabels("agent-z-older", "1", "n-old"),
		"a-new": launchLabels("agent-a-newer", "2", "n-new"),
	})
	exec := newSettleExec(t, api, func(c *agentexec.Config) {
		c.Capacities = map[string]int64{"agent_claude": 2}
		c.HandoverPath = manifestPath
		c.Tiers = tr
	})
	held := map[proto.JobEpoch]bool{older.Key(): true, newer.Key(): true}
	if _, err := exec.Adopt(context.Background(), held); err != nil {
		t.Fatal(err)
	}
	byAge := tr.ByAge(tiers.L0)
	if len(byAge) != 2 || byAge[0] != "agent-a-newer.2" || byAge[1] != "agent-z-older.1" {
		t.Fatalf("L0 ByAge = %v, want [agent-a-newer.2 agent-z-older.1]", byAge)
	}
	newest, ok := tr.Newest(tiers.L0)
	if !ok || newest != "agent-a-newer.2" {
		t.Fatalf("L0 Newest = (%q, %v), want agent-a-newer.2", newest, ok)
	}
}

func TestAdoptRejectsSnapshotDirOutsideJobDir(t *testing.T) {
	base := t.TempDir()
	jobDir := filepath.Join(base, "agent-adopt01.3")
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ job, snap string }{
		{jobDir, filepath.Join(base, "outside")},
		{jobDir, jobDir},
		{jobDir, filepath.Join(base, "agent-adopt01.3", "..", "escape")},
		{jobDir, "relative/snap"},
		{jobDir, "/"},
		{"/", filepath.Join(base, "inside")},
		{jobDir + "/", filepath.Join(jobDir, "snap")},
		{base + "/agent-adopt01.3/../agent-adopt01.3", filepath.Join(jobDir, "snap")},
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(jobDir, "escape-link")); err != nil {
		t.Fatal(err)
	}
	cases = append(cases, struct{ job, snap string }{jobDir, filepath.Join(jobDir, "escape-link", "snap")})
	for i, tc := range cases {
		snap := tc.snap
		dir := t.TempDir()
		s := adoptSession()
		s.JobDir = tc.job
		s.SnapshotDir = snap
		manifestPath := writeHandoverManifest(t, dir, s)
		api := newDetachedHerdr(false, map[string]map[string]string{
			"a-adopt": launchLabels("agent-adopt01", "3", "nonce-adopt"),
		})
		exec := newSettleExec(t, api, func(c *agentexec.Config) { c.HandoverPath = manifestPath })
		held := map[proto.JobEpoch]bool{{JobID: "agent-adopt01", LeaseEpoch: 3}: true}
		if _, err := exec.Adopt(context.Background(), held); err == nil {
			t.Fatalf("case %d: snapshot dir %q outside job dir accepted", i, snap)
		}
		if _, err := os.Stat(manifestPath); err != nil {
			t.Fatalf("case %d: manifest consumed despite rejected attach: %v", i, err)
		}
	}
}
