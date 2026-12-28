package agentexec_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/proto"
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

// TestAdoptDetachedReconnectsManifestSession proves Executor.Adopt reconnects
// a held, live labelled spawn-hc session with its cursor, reports Adopted,
// consumes the manifest and never kills the pane.
func TestAdoptDetachedReconnectsManifestSession(t *testing.T) {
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
	rep, err := exec.AdoptDetached(ctx, held)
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

// TestAdoptDetachedDiscoversUnmanifestedPane covers a crash before the
// manifest write: a live labelled pane for a held lease is still adopted.
func TestAdoptDetachedDiscoversUnmanifestedPane(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, hotreload.ManifestFile) // absent
	api := newDetachedHerdr(false, map[string]map[string]string{
		"a-new": launchLabels("agent-disc001", "9", "nonce-new"),
	})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.HandoverPath = manifestPath })
	held := map[proto.JobEpoch]bool{{JobID: "agent-disc001", LeaseEpoch: 9}: true}
	rep, err := exec.AdoptDetached(context.Background(), held)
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
	if _, err := exec.AdoptDetached(context.Background(), held); err != nil {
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
