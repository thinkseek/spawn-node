package agentexec_test

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
	"github.com/thinkseek/spawn-node/watchdog"
)

type launchRec struct {
	JobID      string           `json:"job_id"`
	LeaseEpoch uint64           `json:"lease_epoch"`
	Launch     string           `json:"launch"`
	HerdrAddr  string           `json:"herdr_addr"`
	HerdrPID   int              `json:"herdr_pid"`
	Charges    map[string]int64 `json:"charges"`
	Tainted    bool             `json:"tainted"`
}

func readLaunches(t *testing.T, path string) []launchRec {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var recs []launchRec
	if err := json.Unmarshal(b, &recs); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	return recs
}

// P1-5: a launch is recorded durably before terminal.run, with its pane
// once known; a confirmed exit drops it, a tainted one keeps it, marked.
func TestLaunchRecordLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), agentexec.LaunchesFile)
	var (
		mu       sync.Mutex
		atLaunch []launchRec
		killed   bool
	)
	api := &scriptedHerdrAPI{
		runFn: func(agentexec.RunTerminalReq) (string, error) {
			mu.Lock()
			atLaunch = readLaunches(t, path)
			mu.Unlock()
			return "a-rec", nil
		},
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			mu.Lock()
			defer mu.Unlock()
			if killed {
				z := 0
				return agentobs.HerdrTerminalInfo{Address: addr, Exit: &z}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 4141}, nil
		},
		killFn: func(int, string) error { mu.Lock(); killed = true; mu.Unlock(); return nil },
	}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
	job, err := exec.Start(settleGrant("agent-rec01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "pane recorded", func() bool {
		recs := readLaunches(t, path)
		return len(recs) == 1 && recs[0].HerdrAddr == "a-rec" && recs[0].HerdrPID == 4141
	})
	mu.Lock()
	if len(atLaunch) != 1 || atLaunch[0].JobID != "agent-rec01" || atLaunch[0].Launch == "" || atLaunch[0].Charges["agent_claude"] != 1 {
		mu.Unlock()
		t.Fatalf("not recorded before terminal.run: %+v", atLaunch)
	}
	mu.Unlock()
	// Review round 13 (P1-5): a job holding charges is in flight.
	if n := exec.InFlight(); n != 1 {
		t.Fatalf("in flight while running: %d", n)
	}
	job.(leases.Canceler).Cancel(leases.KillFenced)
	waitDone(t, job, 5*time.Second, "job never settled")
	if recs := readLaunches(t, path); len(recs) != 0 {
		t.Fatalf("a confirmed exit kept its record: %+v", recs)
	}
	if n := exec.InFlight(); n != 0 {
		t.Fatalf("in flight after a confirmed exit: %d", n)
	}

	// Tainted: the record stays, marked.
	stuck := &scriptedHerdrAPI{getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
		return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 4242}, nil
	}}
	path2 := filepath.Join(t.TempDir(), agentexec.LaunchesFile)
	exec2 := newSettleExec(t, stuck, func(c *agentexec.Config) {
		c.LaunchesPath = path2
		c.ProcessAlive = func(p int) bool { return p == 4242 }
		c.ProcessStartID = func(p int) (string, bool) { return "s-4242", p == 4242 }
		c.SettleTimeout = 300 * time.Millisecond
	})
	j2, err := exec2.Start(settleGrant("agent-rec02"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	j2.(leases.Canceler).Cancel(leases.KillFenced)
	waitDone(t, j2, 5*time.Second, "settle was not bounded")
	if recs := readLaunches(t, path2); len(recs) != 1 || !recs[0].Tainted || recs[0].HerdrPID != 4242 {
		t.Fatalf("a tainted launch's record: %+v", recs)
	}
	// Review round 13 (P1-5): a tainted job, its lease long gone, is still
	// in flight (it keeps the jail it started in).
	if n := exec2.InFlight(); n != 1 {
		t.Fatalf("a tainted job not in flight: %d", n)
	}
}

// detachedHerdr is spawn-hc after a restart: it still lists the panes of
// the last run, killable or not.
type detachedHerdr struct {
	*scriptedHerdrAPI
	mu        sync.Mutex
	panes     map[string]map[string]string // address: labels
	dies      bool                         // a kill ends the pane (spawn-hc keeps its finished record)
	vanish    bool                         // a pane's record is dropped instead (not_found)
	ended     map[string]bool
	room      []time.Duration // each listing's deadline headroom
	afterList func(n int64)   // after listing n (mu held)
	killed    []string
	removed   []string
	listings  atomic.Int64
}

func newDetachedHerdr(dies bool, panes map[string]map[string]string) *detachedHerdr {
	d := &detachedHerdr{panes: panes, dies: dies, ended: map[string]bool{}}
	d.scriptedHerdrAPI = &scriptedHerdrAPI{
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			if _, ok := d.panes[addr]; !ok {
				return agentobs.HerdrTerminalInfo{}, &agentexec.HerdrRefusedError{Method: "terminal.get", Kind: "not_found", Message: "gone"}
			}
			if d.ended[addr] {
				return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Reason: "killed"}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 5555}, nil
		},
		killFn: func(_ int, addr string) error {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.killed = append(d.killed, addr)
			switch {
			case d.vanish:
				delete(d.panes, addr)
			case d.dies:
				d.ended[addr] = true
			}
			return nil
		},
	}
	return d
}

func (d *detachedHerdr) ListTerminalLabels(ctx context.Context) ([]agentexec.LabeledTerminal, error) {
	d.listings.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	if dl, ok := ctx.Deadline(); ok {
		d.room = append(d.room, time.Until(dl))
	}
	var out []agentexec.LabeledTerminal
	for a, l := range d.panes {
		out = append(out, agentexec.LabeledTerminal{Address: a, Labels: l})
	}
	if d.afterList != nil {
		d.afterList(d.listings.Load())
	}
	return out, nil
}

func (d *detachedHerdr) RemoveTerminal(_ context.Context, addr string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.removed = append(d.removed, addr)
	delete(d.panes, addr)
	return nil
}

// writeDetached is LaunchesFile as the last run left it: one tainted
// launch holding an agent_claude slot, its pane a-old.
func writeDetached(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, agentexec.LaunchesFile)
	b, _ := json.Marshal([]map[string]any{{
		"job_id": "agent-old01", "lease_epoch": 2, "launch": "nonce-old", "herdr_addr": "a-old",
		"charges": map[string]int64{"agent_claude": 1}, "tainted": true,
	}})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// P1-5 (a): an agent the last run left running (tainted) survives the
// restart and cannot be stopped: its slot stays withheld from beats and
// grants, a fault is reported, its job directory held, its record kept.
func TestReconcileDetachedHoldsUnconfirmed(t *testing.T) {
	path := writeDetached(t, t.TempDir())
	api := newDetachedHerdr(false, map[string]map[string]string{"a-old": launchLabels("agent-old01", "2", "nonce-old")})
	var faults atomic.Int64
	exec := newSettleExec(t, api, func(c *agentexec.Config) {
		c.LaunchesPath = path
		c.OnFault = func() { faults.Add(1) }
	})
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	if err := exec.ReconcileDetached(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(api.killed, "a-old") {
		t.Fatal("the detached pane was never killed")
	}
	if w := exec.Withheld(nil); w["agent_claude"] != 1 {
		t.Fatalf("withheld %v", w)
	}
	if f := exec.Faults(); len(f) != 1 || !strings.Contains(f[0], "agent-old01@2") || faults.Load() != 1 {
		t.Fatalf("faults %v", f)
	}
	if !exec.HeldJobDirs()["agent-old01.2"] {
		t.Fatalf("held dirs %v", exec.HeldJobDirs())
	}
	if recs := readLaunches(t, path); len(recs) != 1 || !recs[0].Tainted {
		t.Fatalf("records %+v", recs)
	}
	if _, err := exec.Start(settleGrant("agent-new01"), t.TempDir()); err == nil {
		t.Fatal("the withheld slot was granted")
	}
}

// P1-5 (b): a detached agent the restart stops (its pane ends on the kill,
// no process of it left) is cleared: its record goes, its slot is free, its
// record removed from spawn-hc. A labelled pane no record names (a crash
// before the record was written) is stopped too.
func TestReconcileDetachedClearsConfirmed(t *testing.T) {
	path := writeDetached(t, t.TempDir())
	api := newDetachedHerdr(true, map[string]map[string]string{
		"a-old":     launchLabels("agent-old01", "2", "nonce-old"),
		"a-norec":   launchLabels("agent-norec1", "5", "nonce-x"),
		"a-foreign": {"user": "pane"},
	})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
	if err := exec.ReconcileDetached(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"a-old", "a-norec"} {
		if !slices.Contains(api.killed, a) || !slices.Contains(api.removed, a) {
			t.Fatalf("%s: killed %v removed %v", a, api.killed, api.removed)
		}
	}
	if slices.Contains(api.killed, "a-foreign") {
		t.Fatal("a pane of no launch was killed")
	}
	if recs := readLaunches(t, path); len(recs) != 0 {
		t.Fatalf("records %+v", recs)
	}
	if w := exec.Withheld(nil); len(w) != 0 || len(exec.Faults()) != 0 || len(exec.HeldJobDirs()) != 0 {
		t.Fatalf("withheld %v faults %v held %v", w, exec.Faults(), exec.HeldJobDirs())
	}
	j, err := exec.Start(settleGrant("agent-new02"), t.TempDir())
	if err != nil {
		t.Fatalf("the freed slot: %v", err)
	}
	j.(leases.Canceler).Cancel(leases.KillRevoked)
	waitDone(t, j, 5*time.Second, "job did not stop")
}

// Another spawn-node's labelled pane on the same spawn-hc is never
// settled as a launch left behind; this node's own, and an unowned
// (pre-spawn_node_id) one, still are.
func TestReconcileDetachedLeavesOtherNodesPanes(t *testing.T) {
	owned := func(job, node string) map[string]string {
		l := launchLabels(job, "1", "nonce-"+job)
		if node != "" {
			l["spawn_node_id"] = node
		}
		return l
	}
	api := newDetachedHerdr(true, map[string]map[string]string{
		"a-other":   owned("agent-other1", "node-b"),
		"a-mine":    owned("agent-mine01", "node-a"),
		"a-unowned": owned("agent-legacy", ""),
	})
	exec := newSettleExec(t, api, func(c *agentexec.Config) {
		c.LaunchesPath = filepath.Join(t.TempDir(), agentexec.LaunchesFile)
		c.NodeID = "node-a"
	})
	reconcile(t, exec, 2*time.Second)
	if slices.Contains(api.killed, "a-other") || slices.Contains(api.removed, "a-other") {
		t.Fatalf("another node's pane was settled: killed %v removed %v", api.killed, api.removed)
	}
	for _, a := range []string{"a-mine", "a-unowned"} {
		if !slices.Contains(api.killed, a) {
			t.Fatalf("%s not killed: %v", a, api.killed)
		}
	}
}

// P1-5: a lease still running (leased) is never reconciled as detached.
func TestReconcileDetachedSkipsLeased(t *testing.T) {
	path := writeDetached(t, t.TempDir())
	api := newDetachedHerdr(true, map[string]map[string]string{"a-old": launchLabels("agent-old01", "2", "nonce-old")})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
	leased := func(je proto.JobEpoch) bool { return je == proto.JobEpoch{JobID: "agent-old01", LeaseEpoch: 2} }
	if err := exec.ReconcileDetached(context.Background(), leased); err != nil {
		t.Fatal(err)
	}
	if len(api.killed) != 0 {
		t.Fatalf("a leased launch was killed: %v", api.killed)
	}
	if recs := readLaunches(t, path); len(recs) != 1 {
		t.Fatalf("records %+v", recs)
	}
}

// P1-5: a detached launch whose recorded pane is gone but which another
// labelled pane still carries is not confirmed: it stays held.
func TestReconcileDetachedSeesOtherLabelledPane(t *testing.T) {
	path := writeDetached(t, t.TempDir())
	api := newDetachedHerdr(false, map[string]map[string]string{"a-other": launchLabels("agent-old01", "2", "nonce-old")})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if err := exec.ReconcileDetached(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if w := exec.Withheld(nil); w["agent_claude"] != 1 || len(exec.Faults()) != 1 {
		t.Fatalf("withheld %v faults %v", w, exec.Faults())
	}
}

// writeRecord writes LaunchesFile holding the one launch rec (JSON fields).
func writeRecord(t *testing.T, rec map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), agentexec.LaunchesFile)
	base := map[string]any{"job_id": "agent-old01", "lease_epoch": 2, "launch": "nonce-old",
		"charges": map[string]int64{"agent_claude": 1}, "tainted": true}
	for k, v := range rec {
		base[k] = v
	}
	b, _ := json.Marshal([]map[string]any{base})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func reconcile(t *testing.T, exec *agentexec.Executor, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := exec.ReconcileDetached(ctx, nil); err != nil {
		t.Fatal(err)
	}
}

// Round 7 (P1-5a): a record without a pane address (terminal.run never
// answered) whose pane spawn-hc lists: the pane is adopted (its address
// merged into the record), killed and removed once it ended.
func TestReconcileAdoptsListedPaneOfAddresslessRecord(t *testing.T) {
	path := writeRecord(t, map[string]any{"created_at_ms": time.Now().UnixMilli()})
	api := newDetachedHerdr(true, map[string]map[string]string{"t4": launchLabels("agent-old01", "2", "nonce-old")})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
	reconcile(t, exec, 2*time.Second)
	if !slices.Contains(api.killed, "t4") || !slices.Contains(api.removed, "t4") {
		t.Fatalf("killed %v removed %v", api.killed, api.removed)
	}
	if recs := readLaunches(t, path); len(recs) != 0 || len(exec.Withheld(nil)) != 0 {
		t.Fatalf("records %+v withheld %v", recs, exec.Withheld(nil))
	}
}

// Round 7 (P1-5a): a record without a pane address, recorded within the
// pending window (or at an unknown time), with nothing listed and no
// process found, is not taken as gone: terminal.run may still start its
// pane. Past the window it is.
func TestReconcilePendingLaunchWindow(t *testing.T) {
	for name, tc := range map[string]struct {
		created any
		held    bool
	}{
		"within the window": {time.Now().UnixMilli(), true},
		"unknown time":      {nil, true},
		"past the window":   {time.Now().Add(-time.Minute).UnixMilli(), false},
	} {
		t.Run(name, func(t *testing.T) {
			rec := map[string]any{"job_dir": "/x/agent-old01.2"}
			if tc.created != nil {
				rec["created_at_ms"] = tc.created
			}
			path := writeRecord(t, rec)
			api := newDetachedHerdr(true, map[string]map[string]string{})
			exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
			start := time.Now()
			reconcile(t, exec, 500*time.Millisecond)
			held := exec.Withheld(nil)["agent_claude"] == 1 && exec.HeldJobDirs()["agent-old01.2"]
			if held != tc.held {
				t.Fatalf("held %v (withheld %v dirs %v) want %v", held, exec.Withheld(nil), exec.HeldJobDirs(), tc.held)
			}
			if tc.held && time.Since(start) < 400*time.Millisecond {
				t.Fatalf("gave up after %v: the pane was not looked for", time.Since(start))
			}
			if recs := readLaunches(t, path); (len(recs) == 1) != tc.held {
				t.Fatalf("records %+v", recs)
			}
		})
	}
}

// Round 7 (P1-5b): only this endpoint's panes of this very launch are
// killed or removed: another machine's pane ("machine/t7", even labelled
// like it) and a recorded local address now reused by another launch are
// left alone (t1 runs a lease still held). With neither its pane nor a process of it left past its
// window, the launch is confirmed.
func TestReconcileLeavesRemoteAndReusedPanes(t *testing.T) {
	path := writeRecord(t, map[string]any{"herdr_addr": "t1", "created_at_ms": time.Now().Add(-time.Minute).UnixMilli()})
	api := newDetachedHerdr(true, map[string]map[string]string{
		"machine/t7": launchLabels("agent-old01", "2", "nonce-old"),
		"t1":         launchLabels("agent-other1", "9", "nonce-other"),
	})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
	// t1 now runs a lease still held (the address was reused by it).
	leased := func(je proto.JobEpoch) bool { return je == proto.JobEpoch{JobID: "agent-other1", LeaseEpoch: 9} }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := exec.ReconcileDetached(ctx, leased); err != nil {
		t.Fatal(err)
	}
	if len(api.killed) != 0 || len(api.removed) != 0 {
		t.Fatalf("killed %v removed %v", api.killed, api.removed)
	}
	if recs := readLaunches(t, path); len(recs) != 0 {
		t.Fatalf("records %+v", recs)
	}
}

// Round 7 (P1-5c): a tainted launch restored under a smaller cap and with
// no room keeps its full scratch charged, an L1 one on its own root.
func TestReconcileRestoresScratchUnconditionally(t *testing.T) {
	statfs := func(p string) (hostdisk.Usage, error) {
		if p == "/gone" {
			return hostdisk.Usage{}, errors.New("unmeasurable")
		}
		return hostdisk.Usage{TotalBytes: 1 << 40, AvailBytes: 1 << 30}, nil // 1 GiB: under any ask here
	}
	for name, tc := range map[string]struct {
		rec  map[string]any
		tier tiers.Tier
	}{
		"l0": {map[string]any{"scratch_tier": "l0", "scratch_mb": 4096}, tiers.L0},
		"l1": {map[string]any{"scratch_tier": "l1", "scratch_mb": 8192, "scratch_root": "/data07"}, tiers.L1},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeRecord(t, tc.rec)
			tr := tiers.New(tiers.Config{L0: watchdog.NewBudget(1024), NoRAMBound: true, L1CapMB: 2048,
				L1Roots: []string{"/data01", "/data07"}, Statfs: statfs})
			api := newDetachedHerdr(false, map[string]map[string]string{"t3": launchLabels("agent-old01", "2", "nonce-old")})
			exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path; c.Tiers = tr })
			reconcile(t, exec, 300*time.Millisecond)
			l0, l1 := tr.Free()
			switch tc.tier {
			case tiers.L0:
				if tr.L0().Used() != 4096 || l0.Free != 0 {
					t.Fatalf("L0 used %d free %+v", tr.L0().Used(), l0)
				}
			case tiers.L1:
				if id, ok := tr.NewestL1On([]string{"/data07"}); !ok || id != "agent-old01.2" || l1.Free != 0 {
					t.Fatalf("L1 hold on /data07: %q %v, free %+v", id, ok, l1)
				}
			}
			tr.Exclusive(func(held func(string) bool) {
				if !held("agent-old01.2") {
					t.Error("the job directory is not held")
				}
			})
		})
	}
}

// Round 8 (P1-1): herdr-core registers a labelled pane before its holder
// starts the process and drops the record on a holder timeout, while the
// holder may still spawn. Within the pending window a pane seen, then gone
// (not_found), is no proof: the launch stays held. A pane positively
// reported finished is; past the window, gone is too.
func TestReconcileSeenPaneWithinPendingWindow(t *testing.T) {
	for name, tc := range map[string]struct {
		vanish  bool
		created time.Time
		held    bool
	}{
		"vanished within the window": {true, time.Now(), true},
		"finished within the window": {false, time.Now(), false},
		"vanished past the window":   {true, time.Now().Add(-time.Minute), false},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeRecord(t, map[string]any{"created_at_ms": tc.created.UnixMilli()})
			api := newDetachedHerdr(true, map[string]map[string]string{"t5": launchLabels("agent-old01", "2", "nonce-old")})
			api.vanish = tc.vanish
			exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
			reconcile(t, exec, 600*time.Millisecond)
			if !slices.Contains(api.killed, "t5") {
				t.Fatalf("the pane was never killed: %v", api.killed)
			}
			held := exec.Withheld(nil)["agent_claude"] == 1 && len(exec.Faults()) == 1
			if recs := readLaunches(t, path); held != tc.held || (len(recs) == 1) != tc.held {
				t.Fatalf("held %v records %+v, want held %v", held, recs, tc.held)
			}
		})
	}
}

// Round 8 (P2-4): spawn-hc waits up to 3 s for remote peers before it
// lists: every startup listing allows HerdrListTimeout (5 s).
func TestReconcileListingsAllowSlowPeers(t *testing.T) {
	if agentexec.HerdrListTimeout < 5*time.Second || agentexec.ReconcileTimeout < 2*agentexec.HerdrListTimeout {
		t.Fatalf("HerdrListTimeout %v ReconcileTimeout %v", agentexec.HerdrListTimeout, agentexec.ReconcileTimeout)
	}
	path := writeRecord(t, map[string]any{"herdr_addr": "t6"})
	api := newDetachedHerdr(true, map[string]map[string]string{"t6": launchLabels("agent-old01", "2", "nonce-old")})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
	reconcile(t, exec, time.Minute)
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.room) < 2 {
		t.Fatalf("%d listings", len(api.room))
	}
	for i, r := range api.room {
		if r < agentexec.HerdrListTimeout-time.Second/4 {
			t.Fatalf("listing %d had %v (of %v)", i, r, api.room)
		}
	}
}

// Round 8 (P2-5): a record from before scratch_root (its job directory
// only) is restored on the L1 root that directory is under, not the
// roomiest one: its full charge, the pressure seen on that root.
func TestReconcileRestoresScratchOnJobDirRoot(t *testing.T) {
	rootA, rootB := "/l1a", "/l1b"
	avail := map[string]uint64{rootA: 1 << 40, rootB: 1 << 20} // rootB under its floor
	statfs := func(p string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 41, AvailBytes: avail[p], FreeBytes: avail[p]}, nil
	}
	tr := tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: []string{rootA, rootB}, Statfs: statfs,
		FloorL1: func() uint64 { return 1 << 30 }})
	path := writeRecord(t, map[string]any{"scratch_tier": "l1", "scratch_mb": 4096,
		"job_dir": filepath.Join(rootB, "spawn-node", "agent", "agent-old01.2")})
	api := newDetachedHerdr(false, map[string]map[string]string{"t8": launchLabels("agent-old01", "2", "nonce-old")})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path; c.Tiers = tr })
	_, before := tr.Free()
	reconcile(t, exec, 300*time.Millisecond)
	if id, ok := tr.NewestL1On([]string{rootB}); !ok || id != "agent-old01.2" {
		t.Fatalf("not held on %s: %q %v", rootB, id, ok)
	}
	if p := tr.L1Pressured(); !slices.Equal(p, []string{rootB}) {
		t.Fatalf("pressure on %v", p)
	}
	_, l1 := tr.Free()
	if want := before.Free - 4096; l1.Free != want {
		t.Fatalf("L1 free %d, want %d (the full charge)", l1.Free, want)
	}
}

// Round 9 (P1): the first listing showed two panes of the launch (t1, t2),
// within its pending window. t1 is gone (not_found) before the launch's
// own polls, t2 then finishes: t1 proves nothing, the launch stays held.
func TestReconcileKeepsPanesOfFirstListing(t *testing.T) {
	path := writeRecord(t, map[string]any{"created_at_ms": time.Now().UnixMilli()})
	api := newDetachedHerdr(true, map[string]map[string]string{
		"t1": launchLabels("agent-old01", "2", "nonce-old"),
		"t2": launchLabels("agent-old01", "2", "nonce-old"),
	})
	api.afterList = func(n int64) {
		if n == 1 {
			delete(api.panes, "t1") // dropped right after the first listing
		}
	}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
	reconcile(t, exec, 600*time.Millisecond)
	if !slices.Contains(api.killed, "t2") {
		t.Fatalf("t2 was never killed: %v", api.killed)
	}
	if recs := readLaunches(t, path); len(recs) != 1 || exec.Withheld(nil)["agent_claude"] != 1 {
		t.Fatalf("records %+v withheld %v: released on a pane gone within the window", recs, exec.Withheld(nil))
	}
}

// Round 10 (P2-4): LaunchJobDirs reads each launch's recorded job
// directory; no file is none.
func TestLaunchJobDirs(t *testing.T) {
	path := writeRecord(t, map[string]any{"job_dir": "/removed/spawn-node/agent/agent-old01.2"})
	got, err := agentexec.LaunchJobDirs(path)
	if err != nil || len(got) != 1 || got[proto.JobEpoch{JobID: "agent-old01", LeaseEpoch: 2}] != "/removed/spawn-node/agent/agent-old01.2" {
		t.Fatalf("LaunchJobDirs = %v %v", got, err)
	}
	if got, err := agentexec.LaunchJobDirs(filepath.Join(t.TempDir(), "none.json")); err != nil || len(got) != 0 {
		t.Fatalf("no file: %v %v", got, err)
	}
	// Review rounds 29, 31 and 32 (P2-2, P2-1): one that cannot be
	// decoded, null (never written: none is []), holding a null or
	// non-object record, a record without a valid job id, lease epoch or
	// launch, a job directory not its own, or a job epoch twice, is an
	// error, never none.
	rec := `{"job_id":"agent-old01","lease_epoch":2,"launch":"n"}`
	for _, body := range []string{"{not json", "null", " null\n", `{"job_id":"x"}`, "[null]", "[" + rec + ",null]", `["x"]`, "[[]]",
		"[" + rec + "," + rec + "]", `[{"job_id":"agent-old01","lease_epoch":2}]`, `[{"lease_epoch":2,"launch":"n"}]`,
		`[{"job_id":"Agent-Old01","lease_epoch":2,"launch":"n"}]`, `[{"job_id":"agent-old01","lease_epoch":0,"launch":"n"}]`,
		`[{"job_id":"agent-old01","launch":"n"}]`, `[{"job_id":"agent-old01","lease_epoch":2,"launch":"n","job_dir":"agent-old01.2"}]`,
		`[{"job_id":"agent-old01","lease_epoch":2,"launch":"n","job_dir":"/l1/agent/agent-old01.3"}]`,
		`[{"job_id":"agent-old01","lease_epoch":2,"launch":"n","job_dir":"/l1/agent/../agent-old01.2"}]`} {
		bad := filepath.Join(t.TempDir(), agentexec.LaunchesFile)
		if err := os.WriteFile(bad, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := agentexec.LaunchJobDirs(bad); err == nil {
			t.Errorf("%q read as %v", body, got)
		}
	}
}

// Audit 188 P1-7: malformed spawn-hc pane labels are ignored, never persisted
// as launch records that would brick the next daemon boot's loadLaunches.
func TestReconcileIgnoresMalformedPaneLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), agentexec.LaunchesFile)
	api := newDetachedHerdr(true, map[string]map[string]string{
		"bad-id":      launchLabels("BAD!", "2", "nonce-bad-id"),
		"zero-epoch":  launchLabels("agent-zero01", "0", "nonce-zero"),
		"bad-epoch":   launchLabels("agent-badepoch", "notanumber", "nonce-bad-epoch"),
		"bad-launch":  launchLabels("agent-badlaun", "2", "bad launch"),
		"long-launch": launchLabels("agent-toolong1", "2", strings.Repeat("a", 129)),
	})
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.LaunchesPath = path })
	reconcile(t, exec, 500*time.Millisecond)
	if len(api.killed) != 0 || len(api.removed) != 0 {
		t.Fatalf("malformed panes touched: killed %v removed %v", api.killed, api.removed)
	}
	if recs := readLaunches(t, path); len(recs) != 0 {
		t.Fatalf("malformed panes persisted: %+v", recs)
	}
	if w := exec.Withheld(nil); len(w) != 0 || exec.InFlight() != 0 || len(exec.Faults()) != 0 || len(exec.HeldJobDirs()) != 0 {
		t.Fatalf("withheld %v inflight %d faults %v held %v", w, exec.InFlight(), exec.Faults(), exec.HeldJobDirs())
	}
	if got, err := agentexec.LaunchJobDirs(path); err != nil || len(got) != 0 {
		t.Fatalf("next boot loadLaunches = %v, %v; want empty", got, err)
	}
}
