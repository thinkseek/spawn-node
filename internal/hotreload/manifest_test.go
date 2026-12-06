package hotreload

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

func testSession(job string, epoch uint64) Session {
	return Session{JobID: job, LeaseEpoch: epoch, Launch: "launch-" + job, HerdrAddr: "pane-" + job,
		CgroupScope: ScopeHC, NativeSessionID: "sess-" + job, CursorTerminal: "pane-" + job}
}

func testManifest() *Manifest {
	return &Manifest{Version: ManifestVersion, Seq: 3, CreatedAtMs: 1795600000000,
		NodeID: "node1", BootID: "boot1", Reason: ReasonSIGUSR2,
		Sessions: []Session{testSession("job-aaaaaaaa", 1), testSession("job-bbbbbbbb", 2)}}
}

func TestManifestWriteReadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ManifestFile)
	m := testManifest()
	if err := WriteManifest(path, m); err != nil {
		t.Fatal(err)
	}
	got, err := ReadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Seq != 3 || got.Reason != ReasonSIGUSR2 || len(got.Sessions) != 2 {
		t.Fatalf("manifest round trip = %+v", got)
	}
	// Sorted by job id on write.
	if got.Sessions[0].JobID != "job-aaaaaaaa" {
		t.Fatalf("sessions not sorted: %+v", got.Sessions)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("manifest mode = %o, want 0600", perm)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".hot-reload-handover-") {
			t.Fatalf("temp manifest left behind: %s", e.Name())
		}
	}
}

func TestManifestValidation(t *testing.T) {
	good := testManifest()
	if err := good.Validate(); err != nil {
		t.Fatalf("good manifest: %v", err)
	}
	bad := []*Manifest{
		{Version: 2, Reason: ReasonSIGUSR2},
		{Version: ManifestVersion, Reason: "reboot"},
		{Version: ManifestVersion, Reason: ReasonSIGUSR2, Sessions: []Session{{JobID: "bad", LeaseEpoch: 1}}},
		{Version: ManifestVersion, Reason: ReasonSIGUSR2, Sessions: []Session{{JobID: "job-aaaaaaaa", LeaseEpoch: 0}}},
		{Version: ManifestVersion, Reason: ReasonSIGUSR2, Sessions: []Session{
			testSession("job-aaaaaaaa", 1), testSession("job-aaaaaaaa", 1)}},
		{Version: ManifestVersion, Reason: ReasonSIGUSR2, Sessions: []Session{
			func() Session { s := testSession("job-aaaaaaaa", 1); s.CgroupScope = "weird"; return s }()}},
		{Version: ManifestVersion, Reason: ReasonSIGUSR2, Sessions: []Session{
			func() Session { s := testSession("job-aaaaaaaa", 1); s.SnapshotDigest = "sha256:ZZ"; return s }()}},
	}
	for i, m := range bad {
		if err := m.Validate(); err == nil {
			t.Errorf("bad[%d] %+v: want validation error", i, m)
		}
	}
}

func paneFor(s Session, alive bool) LivePane {
	return LivePane{Address: s.HerdrAddr, Alive: alive, Labels: map[string]string{
		"spawn_job_id":    s.JobID,
		"spawn_job_epoch": strconv.FormatUint(s.LeaseEpoch, 10),
		"spawn_launch":    s.Launch,
	}}
}

func TestPlanAdoptsLiveHeldSessionsWithCursors(t *testing.T) {
	m := testManifest()
	held := map[proto.JobEpoch]bool{
		{JobID: "job-aaaaaaaa", LeaseEpoch: 1}: true,
		{JobID: "job-bbbbbbbb", LeaseEpoch: 2}: true,
	}
	panes := []LivePane{paneFor(m.Sessions[0], true), paneFor(m.Sessions[1], true)}
	cursors := map[string]Cursor{
		"pane-job-aaaaaaaa": {LatestKey: "evt-1", Seq: 9, Offset: 1234},
		// second session has no cursor.
	}
	rep := Plan(m, panes, held, cursors)
	if rep.AdoptedCount() != 2 {
		t.Fatalf("adopted=%d want 2 (adopted=%+v discovered=%+v)", rep.AdoptedCount(), rep.Adopted, rep.Discovered)
	}
	if rep.HCOutside != 2 {
		t.Fatalf("hc outside = %d, want 2", rep.HCOutside)
	}
	if !rep.Adopted[0].CursorResumed && rep.Adopted[0].JobID == "job-aaaaaaaa" {
		// sorted order: job-aaaaaaaa first
		t.Fatal("expected cursor resume for job-aaaaaaaa")
	}
	var withCursor int
	for _, a := range rep.Adopted {
		if a.CursorResumed {
			withCursor++
		}
	}
	if withCursor != 1 {
		t.Fatalf("cursor-resumed count = %d, want 1", withCursor)
	}
	st := rep.ToWireState(proto.HotReloadPhaseAdopted, 3)
	if st.Phase != proto.HotReloadPhaseAdopted || st.Adopted != 2 || st.HandoverSeq != 3 {
		t.Fatalf("wire state = %+v", st)
	}
	if len(st.Sessions) != 2 || st.Sessions[0].Cgroup != ScopeHC {
		t.Fatalf("wire sessions = %+v", st.Sessions)
	}
}

func TestPlanSettlementBranches(t *testing.T) {
	sLive := testSession("job-liveaaaa", 1)
	sDead := testSession("job-deadbbb", 2)
	sGone := testSession("job-goneccc", 3)
	sMissing := testSession("job-missddd", 4)
	m := &Manifest{Version: 1, Reason: ReasonSIGUSR2, Sessions: []Session{sLive, sDead, sGone, sMissing}}
	held := map[proto.JobEpoch]bool{
		sLive.Key(): true, sDead.Key(): true, sGone.Key(): true, sMissing.Key(): true,
	}
	panes := []LivePane{
		paneFor(sLive, true),
		paneFor(sDead, false), // listed but not alive
		// sGone: its address is absent from the listing entirely
	}
	// sGone has a HerdrAddr but no pane; simulate a stale address collision
	// by also omitting it. sMissing likewise.
	rep := Plan(m, panes, held, nil)
	if len(rep.Adopted) != 1 || rep.Adopted[0].JobID != "job-liveaaaa" {
		t.Fatalf("adopted = %+v", rep.Adopted)
	}
	// Only sDead was listed but not alive -> Ended (1); sGone and sMissing
	// had no pane in the listing -> Missing (2).
	if len(rep.Ended) != 1 || rep.Ended[0].JobID != "job-deadbbb" {
		t.Fatalf("ended = %+v", rep.Ended)
	}
	if len(rep.Missing) != 2 { // sGone + sMissing
		t.Fatalf("missing = %+v", rep.Missing)
	}

	// A manifest session whose lease is no longer held is Ended even if the
	// pane is live (ReconcileDetached owns killing it).
	held2 := map[proto.JobEpoch]bool{sLive.Key(): true}
	rep2 := Plan(m, panes, held2, nil)
	for _, a := range rep2.Adopted {
		if a.JobID == "job-deadbbb" {
			t.Fatal("unheld live session must not be adopted")
		}
	}
}

func TestPlanDiscoversUnmanifestedHeldPanes(t *testing.T) {
	// No manifest (crash before write): a live labelled pane for a held
	// lease is discovered and adopted.
	p := LivePane{Address: "pane-new", Alive: true, Labels: map[string]string{
		"spawn_job_id":    "job-discover",
		"spawn_job_epoch": "7",
		"spawn_launch":    "launch-x",
	}}
	held := map[proto.JobEpoch]bool{{JobID: "job-discover", LeaseEpoch: 7}: true}
	rep := Plan(nil, []LivePane{p}, held, map[string]Cursor{"pane-new": {Seq: 1}})
	if len(rep.Discovered) != 1 {
		t.Fatalf("discovered = %+v", rep.Discovered)
	}
	d := rep.Discovered[0]
	if d.JobID != "job-discover" || d.LeaseEpoch != 7 || d.Launch != "launch-x" ||
		d.PaneAddress != "pane-new" || !d.CursorResumed || d.CgroupScope != ScopeHC {
		t.Fatalf("discovered session = %+v", d)
	}
	// An unheld pane is ignored.
	rep2 := Plan(nil, []LivePane{p}, map[proto.JobEpoch]bool{}, nil)
	if rep2.AdoptedCount() != 0 {
		t.Fatalf("unheld pane adopted: %+v", rep2.Discovered)
	}
}

func TestPlanUnheldLivePaneEnded(t *testing.T) {
	// A manifest session with a LIVE pane but a lease the lease table no
	// longer holds is not adopted: ReconcileDetached owns its settlement.
	s := testSession("job-unheld", 1)
	m := &Manifest{Version: 1, Reason: ReasonSIGUSR2, Sessions: []Session{s}}
	rep := Plan(m, []LivePane{paneFor(s, true)}, map[proto.JobEpoch]bool{}, nil)
	if rep.AdoptedCount() != 0 || len(rep.Ended) != 1 {
		t.Fatalf("unheld live session: adopted=%+v ended=%+v", rep.Adopted, rep.Ended)
	}
}

func TestPlanCursorKeyedByTerminalName(t *testing.T) {
	s := testSession("job-cursor", 1)
	s.CursorTerminal = "terminal-name"
	p := paneFor(s, true)
	rep := Plan(&Manifest{Version: 1, Reason: ReasonDrain, Sessions: []Session{s}},
		[]LivePane{p}, map[proto.JobEpoch]bool{s.Key(): true},
		map[string]Cursor{"terminal-name": {Offset: 42}})
	if len(rep.Adopted) != 1 || !rep.Adopted[0].CursorResumed {
		t.Fatalf("cursor by terminal name not resumed: %+v", rep.Adopted)
	}
}

func TestWireStateCapsSessions(t *testing.T) {
	rep := &Report{Adopted: []AdoptedSession{}}
	for i := 0; i < proto.MaxHotReloadSessions+5; i++ {
		s := testSession("job-capaaaa", uint64(i+1))
		rep.Adopted = append(rep.Adopted, AdoptedSession{Session: s, PaneAddress: s.HerdrAddr})
	}
	st := rep.ToWireState(proto.HotReloadPhaseAdopted, 1)
	if st.Adopted != proto.MaxHotReloadSessions+5 {
		t.Fatalf("Adopted count = %d", st.Adopted)
	}
	if len(st.Sessions) != proto.MaxHotReloadSessions {
		t.Fatalf("session refs = %d, cap %d", len(st.Sessions), proto.MaxHotReloadSessions)
	}
	if err := proto.ValidateHotReload(st); err != nil {
		t.Fatalf("capped wire state invalid: %v", err)
	}
}

func TestReadManifestMissing(t *testing.T) {
	if _, err := ReadManifest(filepath.Join(t.TempDir(), ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("missing manifest err = %v, want IsNotExist", err)
	}
}
