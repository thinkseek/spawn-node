package executor

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/tiers"
	"github.com/thinkseek/spawn-node/watchdog"
)

// planCapture is the direct launcher, keeping each plan it starts.
type planCapture struct {
	sandbox.Direct
	mu    sync.Mutex
	plans []sandbox.Plan
}

func (c *planCapture) Start(ctx context.Context, plan *sandbox.Plan, stdout, stderr io.Writer) (*sandbox.Process, error) {
	c.mu.Lock()
	c.plans = append(c.plans, *plan)
	c.mu.Unlock()
	return c.Direct.Start(ctx, plan, stdout, stderr)
}

// TestPrepareShieldsL1GateRootsAndMasksAgentRoots: an L1 gate's plan
// shields (and guards) its slot's parent, every L1 root's gate directory
// and the tmpfs slots (<WorkRoot>/w), so only its own slot is put back;
// and masks every L1 root's agent directory. Both directories exist before
// the gate starts, on a root no job has used yet too.
func TestPrepareShieldsL1GateRootsAndMasksAgentRoots(t *testing.T) {
	h := newHarness(t)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l1a, l1b := filepath.Join(base, "data00"), filepath.Join(base, "data01")
	for _, r := range []string{l1a, l1b} {
		if err := os.MkdirAll(r, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	statfs := func(p string) (hostdisk.Usage, error) {
		u := uint64(1 << 30)
		if p == l1b {
			u = 1 << 40 // the root the job goes to
		}
		return hostdisk.Usage{TotalBytes: u, FreeBytes: u, AvailBytes: u}, nil
	}
	h.exec.cfg.Tiers = tiers.New(tiers.Config{L0: watchdog.NewBudget(65536), NoRAMBound: true,
		L1CapMB: 1 << 20, L1Roots: []string{l1b, l1a}, Statfs: statfs})
	// An L0 agent restored after a restart, its job directory on an L1
	// root since removed (round 27, P1-1): still shielded and masked,
	// nothing made on it (round 30, P1-1).
	removed := filepath.Join(base, "data09")
	h.exec.cfg.Tiers.ForceHold("agent-0ld0000001.2", tiers.Ask{Tier: tiers.L0, MB: 1}, removed)
	lc := &planCapture{}
	h.exec.cfg.Launcher = lc
	ctl := h.controller(fakeGate{}, nil)
	g := h.grant(1, ctl, 60, nil)
	g.Cost = map[string]int64{"gate_sandbox": 1, tiers.KeyL1: 2048}
	jj, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(jj.(*Job))
	lc.mu.Lock()
	plans := slices.Clone(lc.plans)
	lc.mu.Unlock()
	if len(plans) != 1 {
		t.Fatalf("plans: %d\n%s", len(plans), h.logs.String())
	}
	plan := plans[0]
	gate := func(r string) string { return filepath.Join(r, "spawn-node", "gate") }
	agent := func(r string) string { return filepath.Join(r, "spawn-node", "agent") }
	if filepath.Dir(plan.Slot) != gate(l1b) {
		t.Fatalf("slot %s not under %s", plan.Slot, gate(l1b))
	}
	for _, d := range []string{gate(l1a), gate(l1b), gate(removed), filepath.Join(h.exec.cfg.WorkRoot, "w")} {
		if !slices.Contains(plan.Guarded, d) {
			t.Errorf("%s not guarded: %v", d, plan.Guarded)
		}
		if d == gate(removed) {
			// Review round 31 (P1-2): not there, still shielded where it
			// would be (a disk mounted before the namespace is made).
			if !slices.ContainsFunc(plan.Shields, func(sh string) bool { return sandbox.WithinDir(sh, d) }) {
				t.Errorf("%s (not there) not shielded: %v", d, plan.Shields)
			}
			continue
		}
		if !slices.ContainsFunc(plan.Shields, func(sh string) bool { return sandbox.WithinDir(sh, resolved(d)) }) {
			t.Errorf("%s not shielded: %v", d, plan.Shields)
		}
	}
	for _, r := range []string{l1a, l1b, removed} {
		if !slices.Contains(plan.Mask, agent(r)) {
			t.Errorf("%s not masked: %v", agent(r), plan.Mask)
		}
		if r == removed {
			// Review round 30 (P1-1): a root no longer configured (its
			// disk perhaps not mounted) gets nothing made on it.
			if _, err := os.Lstat(r); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("made on the removed root: %v", err)
			}
			continue
		}
		for _, d := range []string{gate(r), agent(r)} {
			if fi, err := os.Stat(d); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
				t.Errorf("%s: %v %v", d, fi, err)
			}
		}
	}
	for _, k := range plan.Keep {
		for _, r := range []string{l1a, l1b} {
			if sandbox.WithinDir(k, gate(r)) || sandbox.WithinDir(k, agent(r)) {
				t.Errorf("kept %s holds %s's job directories", k, r)
			}
		}
	}
}

// TestL1RootsNilSafeSorted: L1Roots is nil on a nil Tiers, and otherwise
// the roots in force and those of leases held, sorted, once each.
func TestL1RootsNilSafeSorted(t *testing.T) {
	var none *tiers.Tiers
	if r := none.L1Roots(); r != nil {
		t.Fatalf("nil tiers: %v", r)
	}
	if r := tiers.New(tiers.Config{}).L1Roots(); r != nil {
		t.Fatalf("no roots: %v", r)
	}
	u := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 40, AvailBytes: 1 << 40}, nil
	}
	tr := tiers.New(tiers.Config{L1CapMB: 4096, L1Roots: []string{"/z", "/a", "/z"}, Statfs: u})
	if got := tr.L1Roots(); !slices.Equal(got, []string{"/a", "/z"}) {
		t.Fatalf("roots: %v", got)
	}
	l, err := tr.Reserve("j.1", tiers.Ask{Tier: tiers.L1, MB: 10})
	if err != nil {
		t.Fatal(err)
	}
	// A reload drops the lease's root: its job is still there.
	tr.SetL1(4096, []string{"/m"})
	want := []string{"/m", l.Root}
	slices.Sort(want)
	if got := tr.L1Roots(); !slices.Equal(got, want) {
		t.Fatalf("roots after a reload: %v, want %v", got, want)
	}
}

// Review round 26 (P1-3): with no L1 roots at all, a gate still masks the
// agent jobs' directory off L1 (agent_work_root, or its fallback), made
// before the gate starts.
func TestPrepareMasksAgentWorkRootWithoutL1(t *testing.T) {
	h := newHarness(t)
	agentWork := filepath.Join(t.TempDir(), "agent-work")
	h.exec.cfg.AgentWorkRoot = agentWork
	lc := &planCapture{}
	h.exec.cfg.Launcher = lc
	ctl := h.controller(fakeGate{}, nil)
	g := h.grant(1, ctl, 60, nil)
	jj, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(jj.(*Job))
	lc.mu.Lock()
	plans := slices.Clone(lc.plans)
	lc.mu.Unlock()
	if len(plans) != 1 {
		t.Fatalf("plans: %d\n%s", len(plans), h.logs.String())
	}
	if h.exec.cfg.Tiers.L1Roots() != nil {
		t.Fatal("L1 roots configured")
	}
	if !slices.Contains(plans[0].Mask, agentWork) {
		t.Fatalf("%s not masked: %v", agentWork, plans[0].Mask)
	}
	if fi, err := os.Stat(agentWork); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%s: %v %v", agentWork, fi, err)
	}
}

// Review round 27 (P2-2): a relative AgentWorkRoot (a direct caller's) is
// masked by its absolute path.
func TestPrepareMasksRelativeAgentWorkRootAbsolute(t *testing.T) {
	h := newHarness(t)
	ctl := h.controller(fakeGate{}, nil) // its fixtures are relative to the package
	t.Chdir(t.TempDir())
	want, err := filepath.Abs("rel-agent-work")
	if err != nil {
		t.Fatal(err)
	}
	h.exec.cfg.AgentWorkRoot = "rel-agent-work"
	lc := &planCapture{}
	h.exec.cfg.Launcher = lc
	g := h.grant(1, ctl, 60, nil)
	jj, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(jj.(*Job))
	lc.mu.Lock()
	plans := slices.Clone(lc.plans)
	lc.mu.Unlock()
	if len(plans) != 1 || !slices.Contains(plans[0].Mask, want) || slices.Contains(plans[0].Mask, "rel-agent-work") {
		t.Fatalf("masks %v, want %s\n%s", plans, want, h.logs.String())
	}
	if fi, err := os.Stat(want); err != nil || !fi.IsDir() {
		t.Fatalf("%s: %v", want, err)
	}
}

// Review round 31 (P1-2): a shield root not there now (a former L1 root's
// gate directory, its disk not mounted) is kept where it would be: its
// deepest existing ancestor as resolved, the rest joined below. One that
// would be below the slot is still left out.
func TestGateShieldsKeepAbsentRoot(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "real"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(base, "slots", "s1")
	if err := os.MkdirAll(slot, 0o700); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(base, "data09", "spawn-node", "gate")
	viaLink := filepath.Join(base, "link", "data08", "spawn-node", "gate")
	got := gateShields([]string{absent, viaLink, filepath.Join(slot, "x", "y")}, slot)
	want := []string{absent, filepath.Join(base, "real", "data08", "spawn-node", "gate")}
	if !slices.Equal(got, want) {
		t.Fatalf("gateShields = %v, want %v", got, want)
	}
}

// Review round 33 (P1-1): a gate's L1 job directories are made through
// EnsureL1JobDirs (the daemon's: only on each root's own disk); when it
// fails (a root off its disk), the gate never launches: nothing planned.
func TestPrepareFailsClosedWhenJobDirsRefused(t *testing.T) {
	h := newHarness(t)
	l1, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 40, AvailBytes: 1 << 40}, nil
	}
	h.exec.cfg.Tiers = tiers.New(tiers.Config{L0: watchdog.NewBudget(65536), NoRAMBound: true, L1CapMB: 1 << 20, L1Roots: []string{l1}, Statfs: statfs})
	var asked []string
	h.exec.cfg.EnsureL1JobDirs = func(roots []string) ([]string, []string, error) {
		asked = roots
		return nil, nil, errors.New("not its disk")
	}
	lc := &planCapture{}
	h.exec.cfg.Launcher = lc
	g := h.grant(1, h.controller(fakeGate{}, nil), 60, nil)
	g.Cost = map[string]int64{"gate_sandbox": 1, tiers.KeyL1: 2048}
	jj, err := h.exec.Start(g, h.dir(g))
	if err == nil {
		h.wait(jj.(*Job))
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if len(lc.plans) != 0 || !slices.Equal(asked, []string{l1}) {
		t.Fatalf("launched %d plans; asked %v", len(lc.plans), asked)
	}
	if _, err := os.Lstat(filepath.Join(l1, "spawn-node")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("made on the root: %v", err)
	}
}

// R33: a stale L1 gate slot (left by a crash) holding a mount below (a
// separate disk, a bind mount) fails the gate before anything launches;
// nothing in the mount is touched (its mode, its contents).
func TestPrepareFailsClosedOnStaleL1SlotWithMount(t *testing.T) {
	h := newHarness(t)
	l1, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 40, AvailBytes: 1 << 40}, nil
	}
	h.exec.cfg.Tiers = tiers.New(tiers.Config{L0: watchdog.NewBudget(65536), NoRAMBound: true, L1CapMB: 1 << 20, L1Roots: []string{l1}, Statfs: statfs})
	g := h.grant(1, h.controller(fakeGate{}, nil), 60, nil)
	g.Cost = map[string]int64{"gate_sandbox": 1, tiers.KeyL1: 2048}
	slot := filepath.Join(l1, "spawn-node", "gate", g.JobID+".1")
	mnt := filepath.Join(slot, "c", "mnt")
	if err := os.MkdirAll(mnt, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mnt, "data"), []byte("the mount's"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mnt, 0o555); err != nil {
		t.Fatal(err)
	}
	// Restore writability and remove the simulated mount subtree ourselves
	// first: under a restrictive umask a read-only (0o555) mountpoint left
	// for t.TempDir's recursive RemoveAll can surface an ENOTEMPTY teardown
	// error on some runners. Cleaning it explicitly makes the fixture's
	// teardown deterministic and leaves the framework cleanup a no-op.
	t.Cleanup(func() {
		_ = os.Chmod(mnt, 0o700)
		_ = os.RemoveAll(mnt)
	})
	h.exec.cfg.fsOf = func(p string, _ *os.Root) (safedir.FSID, error) {
		if p == mnt || strings.HasPrefix(p, mnt+"/") {
			return safedir.FSID{Dev: 1, Mnt: 2}, nil
		}
		return safedir.FSID{Dev: 1, Mnt: 1}, nil
	}
	lc := &planCapture{}
	h.exec.cfg.Launcher = lc
	jj, err := h.exec.Start(g, h.dir(g))
	if err == nil {
		h.wait(jj.(*Job))
	}
	lc.mu.Lock()
	n := len(lc.plans)
	lc.mu.Unlock()
	if n != 0 {
		t.Fatalf("launched %d plans over a stale slot holding a mount", n)
	}
	if !strings.Contains(h.logs.String(), "another filesystem or mount") && (err == nil || !strings.Contains(err.Error(), "another filesystem or mount")) {
		t.Fatalf("not refused for the mount: %v\n%s", err, h.logs.String())
	}
	if fi, err := os.Lstat(mnt); err != nil || fi.Mode().Perm() != 0o555 {
		t.Fatalf("mount changed: %v %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(mnt, "data")); err != nil || string(b) != "the mount's" {
		t.Fatalf("crossed into the mount: %q %v", b, err)
	}
}
