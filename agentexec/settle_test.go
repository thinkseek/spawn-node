package agentexec_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func settleGrant(id string) *proto.Grant {
	return &proto.Grant{
		V: 1, JobID: id, LeaseEpoch: 3, NodeID: "node1", Kind: proto.JobKindAgent,
		Cost:   map[string]int64{"agent_claude": 1},
		Inputs: json.RawMessage(`{"engine":"claude","terminal":"ts"}`),
	}
}

func noProcs([]string) (int, error) { return 0, nil }

// labeledHerdr is a scripted spawn-hc that also lists panes with labels.
type labeledHerdr struct {
	*scriptedHerdrAPI
	listFn func() ([]agentexec.LabeledTerminal, error)
}

func (l *labeledHerdr) ListTerminalLabels(context.Context) ([]agentexec.LabeledTerminal, error) {
	return l.listFn()
}

func waitDone(t *testing.T, j leases.Job, within time.Duration, what string) {
	t.Helper()
	select {
	case <-j.Done():
	case <-time.After(within):
		t.Fatal(what)
	}
}

// Item 4: a Cancel does not free the slot while the agent survives the
// kill (spawn-hc acknowledges it, the process lives on): the job ends and
// its reservation is released only once the process is confirmed gone,
// and the settle loop escalates to a direct SIGKILL of the recorded pid.
func TestCancelHoldsReservationUntilExitConfirmed(t *testing.T) {
	const pid = 616161
	var (
		alive   atomic.Bool
		sigkill atomic.Int64
	)
	alive.Store(true)
	api := &scriptedHerdrAPI{
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: alive.Load(), PID: pid}, nil
		},
	}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:       t.TempDir(),
		Capacities:     map[string]int64{"agent_claude": 1},
		Engines:        map[string]string{"claude": "claude"},
		Herdr:          api,
		PollInterval:   10 * time.Millisecond,
		ProcessAlive:   func(p int) bool { return p == pid && alive.Load() },
		ProcessStartID: func(p int) (string, bool) { return "start-616161", p == pid },
		KillProcessGroup: func(_ int, _ string, sig syscall.Signal) error {
			if sig == syscall.SIGKILL {
				sigkill.Add(1) // the agent ignores it until the test lets it die
			}
			return nil
		},
		ReapJobProcesses: noProcs,
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := exec.Start(settleGrant("agent-settle01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "pid recorded", func() bool {
		api.mu.Lock()
		defer api.mu.Unlock()
		return api.getCalls >= 2
	})
	held := []leases.Held{{JobEpoch: proto.JobEpoch{JobID: "agent-settle01", LeaseEpoch: 3}}}
	if w := exec.Withheld(held); len(w) != 0 {
		t.Fatalf("a running lease's slot withheld twice: %v", w)
	}
	job.(leases.Canceler).Cancel(leases.KillRevoked)
	waitFor(t, 3*time.Second, "kill escalated to SIGKILL", func() bool { return sigkill.Load() >= 2 })
	select {
	case <-job.Done():
		t.Fatal("job finished while its process still runs")
	default:
	}
	// The lease is gone from the leases (killed), the slot is not free.
	if w := exec.Withheld(nil); w["agent_claude"] != 1 {
		t.Fatalf("withheld while settling = %v", w)
	}
	if _, err := exec.Start(settleGrant("agent-settle02"), t.TempDir()); err == nil {
		t.Fatal("the slot was released while the cancelled agent still runs")
	}
	alive.Store(false)
	waitDone(t, job, 5*time.Second, "job did not finish after its process exited")
	if w := exec.Withheld(nil); len(w) != 0 || len(exec.Faults()) != 0 {
		t.Fatalf("after a confirmed exit: withheld %v faults %v", w, exec.Faults())
	}
	j2, err := exec.Start(settleGrant("agent-settle03"), t.TempDir())
	if err != nil {
		t.Fatalf("slot not released after a confirmed exit: %v", err)
	}
	j2.(leases.Canceler).Cancel(leases.KillRevoked)
}

// P1-3 (a): terminal.run's answer is lost but spawn-hc did start the pane.
// The job finds it by its launch label, kills it, waits for spawn-hc to
// report it exited, and only then frees the slot.
func TestAmbiguousRunReconcilesPaneByLabel(t *testing.T) {
	var (
		mu        sync.Mutex
		launch    string
		killed    bool
		lists     int
		exitAsked atomic.Int64 // terminal.get answers reporting the pane exited
	)
	base := &scriptedHerdrAPI{
		runFn: func(req agentexec.RunTerminalReq) (string, error) {
			mu.Lock()
			launch = req.Labels["spawn_launch"]
			mu.Unlock()
			return "", errors.New("spawn-hc: read: connection reset by peer")
		},
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			mu.Lock()
			defer mu.Unlock()
			if killed {
				exitAsked.Add(1)
				z := 137
				return agentobs.HerdrTerminalInfo{Address: addr, Exit: &z}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 7070}, nil
		},
	}
	api := &labeledHerdr{scriptedHerdrAPI: base, listFn: func() ([]agentexec.LabeledTerminal, error) {
		mu.Lock()
		defer mu.Unlock()
		lists++
		panes := []agentexec.LabeledTerminal{{Address: "a-other", Labels: map[string]string{"spawn_launch": "someone-else"}}}
		if !killed {
			panes = append(panes, agentexec.LabeledTerminal{Address: "a-lost", Labels: map[string]string{"spawn_launch": launch}})
		}
		return panes, nil
	}}
	var killedOther atomic.Bool
	base.killFn = func(_ int, addr string) error {
		mu.Lock()
		defer mu.Unlock()
		switch addr {
		case "a-lost":
			killed = true
		case "a-other":
			killedOther.Store(true)
		}
		return nil
	}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:         t.TempDir(),
		Capacities:       map[string]int64{"agent_claude": 1},
		Engines:          map[string]string{"claude": "claude"},
		Herdr:            api,
		PollInterval:     10 * time.Millisecond,
		ReapJobProcesses: noProcs,
		SettleTimeout:    10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := exec.Start(settleGrant("agent-settle04"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, job, 10*time.Second, "job never settled")
	mu.Lock()
	defer mu.Unlock()
	if launch == "" {
		t.Fatal("terminal.run carried no launch label")
	}
	if !killed {
		t.Fatal("the pane the lost terminal.run started was never killed")
	}
	if killedOther.Load() {
		t.Fatal("another launch's pane was killed")
	}
	if lists < 1 || exitAsked.Load() == 0 {
		t.Fatalf("released without spawn-hc confirming the pane exited (%d listings)", lists)
	}
	if w := exec.Withheld(nil); len(w) != 0 || len(exec.Faults()) != 0 {
		t.Fatalf("withheld %v faults %v", w, exec.Faults())
	}
}

// P1-3 (b) and P1-1: spawn-hc never answers after an ambiguous
// terminal.run (or the agent never dies and the process scan keeps
// failing): settle gives up at its bound and the slot stays withheld from
// the heartbeat and from new grants, with a fault reported.
func TestUnconfirmedExitWithholdsCapacity(t *testing.T) {
	for _, tc := range []struct {
		name string
		api  agentexec.HerdrAPI
		reap func([]string) (int, error)
		kill bool
	}{
		{"spawn-hc unreachable after a lost terminal.run", &labeledHerdr{
			scriptedHerdrAPI: &scriptedHerdrAPI{runFn: func(agentexec.RunTerminalReq) (string, error) {
				return "", errors.New("spawn-hc: i/o timeout")
			}},
			listFn: func() ([]agentexec.LabeledTerminal, error) { return nil, errors.New("dial unix: connection refused") },
		}, noProcs, false},
		{"panes listed without labels", &labeledHerdr{
			scriptedHerdrAPI: &scriptedHerdrAPI{runFn: func(agentexec.RunTerminalReq) (string, error) {
				return "", errors.New("spawn-hc: i/o timeout")
			}},
			listFn: func() ([]agentexec.LabeledTerminal, error) {
				return []agentexec.LabeledTerminal{{Address: "a-x"}}, nil
			},
		}, noProcs, false},
		{"stuck agent, failing process scan", &scriptedHerdrAPI{
			getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 5151}, nil
			},
		}, func([]string) (int, error) { return 0, errors.New("/proc: input/output error") }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var faults atomic.Int64
			exec, err := agentexec.New(agentexec.Config{
				WorkRoot:         t.TempDir(),
				Capacities:       map[string]int64{"agent_claude": 1},
				Engines:          map[string]string{"claude": "claude"},
				Herdr:            tc.api,
				PollInterval:     10 * time.Millisecond,
				ProcessAlive:     func(p int) bool { return p == 5151 }, // in D state: never dies
				ProcessStartID:   func(p int) (string, bool) { return "s-5151", p == 5151 },
				KillProcessGroup: func(int, string, syscall.Signal) error { return nil },
				ReapJobProcesses: tc.reap,
				SettleTimeout:    300 * time.Millisecond,
				OnFault:          func() { faults.Add(1) },
			})
			if err != nil {
				t.Fatal(err)
			}
			job, err := exec.Start(settleGrant("agent-stuck01"), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if tc.kill {
				time.Sleep(50 * time.Millisecond)
				job.(leases.Canceler).Cancel(leases.KillFenced)
			}
			start := time.Now()
			waitDone(t, job, 5*time.Second, "settle was not bounded")
			if took := time.Since(start); took < 250*time.Millisecond && !tc.kill {
				t.Fatalf("gave up after %v, before its bound", took)
			}
			if w := exec.Withheld(nil); w["agent_claude"] != 1 {
				t.Fatalf("withheld = %v, want the slot", w)
			}
			// Withheld even when a lease of the same key is listed again.
			held := []leases.Held{{JobEpoch: proto.JobEpoch{JobID: "agent-stuck01", LeaseEpoch: 3}}}
			if w := exec.Withheld(held); w["agent_claude"] != 1 {
				t.Fatalf("a tainted slot counted as a running lease's: %v", w)
			}
			if f := exec.Faults(); len(f) != 1 || !strings.Contains(f[0], "agent-stuck01@3") || faults.Load() != 1 {
				t.Fatalf("faults %v (%d)", f, faults.Load())
			}
			if _, err := exec.Start(settleGrant("agent-stuck02"), t.TempDir()); err == nil {
				t.Fatal("a withheld slot was granted again")
			}
		})
	}
}

// P1-1: Close (shutdown) ends a settle that would otherwise wait out its
// bound: the job finishes at once and its slot is withheld.
func TestCloseStopsSettling(t *testing.T) {
	api := &scriptedHerdrAPI{
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 5252}, nil
		},
	}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:         t.TempDir(),
		Capacities:       map[string]int64{"agent_claude": 1},
		Engines:          map[string]string{"claude": "claude"},
		Herdr:            api,
		PollInterval:     10 * time.Millisecond,
		ProcessAlive:     func(p int) bool { return p == 5252 },
		ProcessStartID:   func(p int) (string, bool) { return "s-5252", p == 5252 },
		KillProcessGroup: func(int, string, syscall.Signal) error { return nil },
		ReapJobProcesses: noProcs,
		SettleTimeout:    time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := exec.Start(settleGrant("agent-close01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	job.(leases.Canceler).Cancel(leases.KillDrainTimeout)
	time.Sleep(200 * time.Millisecond)
	select {
	case <-job.Done():
		t.Fatal("finished before its agent exited or Close")
	default:
	}
	exec.Close()
	waitDone(t, job, 3*time.Second, "Close did not end the settle")
	if w := exec.Withheld(nil); w["agent_claude"] != 1 || len(exec.Faults()) != 1 {
		t.Fatalf("after Close: withheld %v faults %v", w, exec.Faults())
	}
}

// P1-3: spawn-hc may still be starting the pane when the first listing
// runs: one clean listing is not enough. The pane shows up in the second,
// is adopted and killed; and a spawn-hc that cannot list panes by label
// never confirms an ambiguous start (the slot is withheld).
func TestAmbiguousRunNeedsTwoCleanListings(t *testing.T) {
	var (
		mu     sync.Mutex
		launch string
		lists  int
		killed bool
	)
	base := &scriptedHerdrAPI{
		runFn: func(req agentexec.RunTerminalReq) (string, error) {
			mu.Lock()
			launch = req.Labels["spawn_launch"]
			mu.Unlock()
			return "", errors.New("spawn-hc: i/o timeout")
		},
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			mu.Lock()
			defer mu.Unlock()
			if killed {
				z := 137
				return agentobs.HerdrTerminalInfo{Address: addr, Exit: &z}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 8080}, nil
		},
	}
	base.killFn = func(_ int, addr string) error {
		mu.Lock()
		defer mu.Unlock()
		killed = killed || addr == "a-late"
		return nil
	}
	api := &labeledHerdr{scriptedHerdrAPI: base, listFn: func() ([]agentexec.LabeledTerminal, error) {
		mu.Lock()
		defer mu.Unlock()
		lists++
		if lists == 1 || killed {
			return nil, nil // the first listing races the pane's creation
		}
		return []agentexec.LabeledTerminal{{Address: "a-late", Labels: map[string]string{"spawn_launch": launch}}}, nil
	}}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_claude": 1}, Engines: map[string]string{"claude": "claude"},
		Herdr: api, PollInterval: 10 * time.Millisecond, ReapJobProcesses: noProcs, SettleTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := exec.Start(settleGrant("agent-late01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, job, 10*time.Second, "job never settled")
	mu.Lock()
	if !killed {
		mu.Unlock()
		t.Fatal("released after one clean listing: the late pane was never killed")
	}
	mu.Unlock()
	if len(exec.Faults()) != 0 {
		t.Fatalf("faults %v", exec.Faults())
	}

	// No label listing at all: never confirmed, withheld at the bound.
	plain := &scriptedHerdrAPI{runFn: func(agentexec.RunTerminalReq) (string, error) {
		return "", errors.New("spawn-hc: i/o timeout")
	}}
	exec2, err := agentexec.New(agentexec.Config{
		WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_claude": 1}, Engines: map[string]string{"claude": "claude"},
		Herdr: plain, PollInterval: 10 * time.Millisecond, ReapJobProcesses: noProcs, SettleTimeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	j2, err := exec2.Start(settleGrant("agent-plain01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, j2, 5*time.Second, "settle was not bounded")
	if w := exec2.Withheld(nil); w["agent_claude"] != 1 || len(exec2.Faults()) != 1 {
		t.Fatalf("no label listing: withheld %v faults %v", w, exec2.Faults())
	}
}
