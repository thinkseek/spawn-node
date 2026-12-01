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
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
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
	job.(leases.Canceler).Cancel(leases.KillFenced)
	waitDone(t, job, 5*time.Second, "job never settled")
	if recs := readLaunches(t, path); len(recs) != 0 {
		t.Fatalf("a confirmed exit kept its record: %+v", recs)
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
}

// detachedHerdr is spawn-hc after a restart: it still lists the panes of
// the last run, killable or not.
type detachedHerdr struct {
	*scriptedHerdrAPI
	mu       sync.Mutex
	panes    map[string]map[string]string // address: labels
	dies     bool                         // a kill ends the pane
	killed   []string
	removed  []string
	listings atomic.Int64
}

func newDetachedHerdr(dies bool, panes map[string]map[string]string) *detachedHerdr {
	d := &detachedHerdr{panes: panes, dies: dies}
	d.scriptedHerdrAPI = &scriptedHerdrAPI{
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			if _, ok := d.panes[addr]; !ok {
				return agentobs.HerdrTerminalInfo{}, &agentexec.HerdrRefusedError{Method: "terminal.get", Kind: "not_found", Message: "gone"}
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 5555}, nil
		},
		killFn: func(_ int, addr string) error {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.killed = append(d.killed, addr)
			if d.dies {
				delete(d.panes, addr)
			}
			return nil
		},
	}
	return d
}

func (d *detachedHerdr) ListTerminalLabels(context.Context) ([]agentexec.LabeledTerminal, error) {
	d.listings.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []agentexec.LabeledTerminal
	for a, l := range d.panes {
		out = append(out, agentexec.LabeledTerminal{Address: a, Labels: l})
	}
	return out, nil
}

func (d *detachedHerdr) RemoveTerminal(_ context.Context, addr string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.removed = append(d.removed, addr)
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
