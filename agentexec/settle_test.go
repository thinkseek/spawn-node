package agentexec_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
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
	"github.com/thinkseek/spawn-node/result"
)

func settleGrant(id string) *proto.Grant {
	return &proto.Grant{
		V: 1, JobID: id, LeaseEpoch: 3, NodeID: "node1", Kind: proto.JobKindAgent,
		Cost:   map[string]int64{"agent_claude": 1},
		Inputs: json.RawMessage(`{"engine":"claude","terminal":"ts"}`),
	}
}

func noProcs(agentexec.ReapQuery) (int, error) { return 0, nil }

// labeledHerdr is a scripted spawn-hc that also lists panes with labels.
type labeledHerdr struct {
	*scriptedHerdrAPI
	listFn  func() ([]agentexec.LabeledTerminal, error)
	rmMu    sync.Mutex
	removed []string
}

func (l *labeledHerdr) ListTerminalLabels(context.Context) ([]agentexec.LabeledTerminal, error) {
	return l.listFn()
}

// RemoveTerminal records terminal.rm (only after a confirmed exit).
func (l *labeledHerdr) RemoveTerminal(_ context.Context, addr string) error {
	l.rmMu.Lock()
	defer l.rmMu.Unlock()
	l.removed = append(l.removed, addr)
	return nil
}

func (l *labeledHerdr) removedPanes() []string {
	l.rmMu.Lock()
	defer l.rmMu.Unlock()
	return slices.Clone(l.removed)
}

// launchLabels are the labels terminal.run gives a launch's pane.
func launchLabels(job, epoch, launch string) map[string]string {
	return map[string]string{"spawn_job_id": job, "spawn_job_epoch": epoch, "spawn_launch": launch}
}

// newSettleExec is an executor with one agent_claude slot on api.
func newSettleExec(t *testing.T, api agentexec.HerdrAPI, mod func(*agentexec.Config)) *agentexec.Executor {
	t.Helper()
	cfg := agentexec.Config{
		WorkRoot:         t.TempDir(),
		Capacities:       map[string]int64{"agent_claude": 1},
		Engines:          map[string]string{"claude": "claude"},
		Herdr:            api,
		PollInterval:     10 * time.Millisecond,
		ProcessAlive:     func(int) bool { return false },
		ProcessStartID:   func(int) (string, bool) { return "", false },
		KillProcessGroup: func(int, string, syscall.Signal) error { return nil },
		ReapJobProcesses: noProcs,
		SettleTimeout:    10 * time.Second,
	}
	if mod != nil {
		mod(&cfg)
	}
	e, err := agentexec.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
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
	waitDone(t, j2, 5*time.Second, "the next job did not stop") // before its temp dirs go
}

// P1-3 (b) and P1-1: spawn-hc never answers after an ambiguous
// terminal.run (or the agent never dies and the process scan keeps
// failing): settle gives up at its bound and the slot stays withheld from
// the heartbeat and from new grants, with a fault reported.
func TestUnconfirmedExitWithholdsCapacity(t *testing.T) {
	for _, tc := range []struct {
		name string
		api  agentexec.HerdrAPI
		reap func(agentexec.ReapQuery) (int, error)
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
		}, func(agentexec.ReapQuery) (int, error) { return 0, errors.New("/proc: input/output error") }, true},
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
	time.Sleep(time.Second) // settle is deep in its backoff by now
	select {
	case <-job.Done():
		t.Fatal("finished before its agent exited or Close")
	default:
	}
	closed := time.Now()
	exec.Close()
	waitDone(t, job, 3*time.Second, "Close did not end the settle")
	if took := time.Since(closed); took > 250*time.Millisecond {
		t.Fatalf("settle ended %v after Close, not at once (P2-6)", took)
	}
	if w := exec.Withheld(nil); w["agent_claude"] != 1 || len(exec.Faults()) != 1 {
		t.Fatalf("after Close: withheld %v faults %v", w, exec.Faults())
	}
}

// P1-1: terminal.run fails after it was sent (no ordering guarantee) and
// spawn-hc did start the pane. Only the pane labelled with all three of the
// launch's labels is adopted and killed (not one sharing the nonce with
// another epoch or job, nor one with the nonce alone); its exit is
// confirmed from its finished record, which is removed only after.
func TestAmbiguousRunAdoptsPaneByAllThreeLabels(t *testing.T) {
	var (
		mu     sync.Mutex
		launch string
		killed []string
	)
	isKilled := func(a string) bool { return slices.Contains(killed, a) }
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
			if isKilled(addr) {
				sig := 9
				return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Signal: &sig}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 7070}, nil
		},
	}
	base.killFn = func(_ int, addr string) error {
		mu.Lock()
		defer mu.Unlock()
		killed = append(killed, addr)
		return nil
	}
	api := &labeledHerdr{scriptedHerdrAPI: base, listFn: func() ([]agentexec.LabeledTerminal, error) {
		mu.Lock()
		defer mu.Unlock()
		panes := []agentexec.LabeledTerminal{
			{Address: "a-wrong-epoch", Labels: launchLabels("agent-adopt01", "4", launch)},
			{Address: "a-wrong-job", Labels: launchLabels("agent-other", "3", launch)},
			{Address: "a-nonce-only", Labels: map[string]string{"spawn_launch": launch}},
		}
		if !isKilled("a-lost") {
			panes = append(panes, agentexec.LabeledTerminal{Address: "a-lost", Labels: launchLabels("agent-adopt01", "3", launch)})
		}
		return panes, nil
	}}
	exec := newSettleExec(t, api, nil)
	job, err := exec.Start(settleGrant("agent-adopt01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, job, 10*time.Second, "job never settled")
	mu.Lock()
	defer mu.Unlock()
	if len(killed) == 0 || slices.ContainsFunc(killed, func(a string) bool { return a != "a-lost" }) {
		t.Fatalf("killed %v, want a-lost only", killed)
	}
	if rm := api.removedPanes(); len(rm) != 1 || rm[0] != "a-lost" {
		t.Fatalf("terminal.rm on %v, want a-lost after its exit", rm)
	}
	if w := exec.Withheld(nil); len(w) != 0 || len(exec.Faults()) != 0 {
		t.Fatalf("withheld %v faults %v", w, exec.Faults())
	}
}

// P1-1: after an ambiguous terminal.run failure (a reset after the write,
// or spawn-hc's holder timeout, after which the holder may still spawn)
// clean listings never release the slot: only the bound ends the wait,
// and the slot is withheld.
func TestAmbiguousRunNeverReleasesOnCleanListings(t *testing.T) {
	for name, runErr := range map[string]error{
		"reset after the write": errors.New("herdr terminal.run read: connection reset by peer"),
		"holder timeout": &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "spawn_failed",
			Message: "the holder did not answer within 10000 ms"},
		// P1-1: a failure after the pane started (spawn-hc could not
		// persist it, an internal or I/O error) is no pre-spawn refusal.
		"internal after the start": &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "internal", Message: "flush_saved: disk full"},
		"io after the start":       &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "io", Message: "write registry"},
		// Round 7: herdr-core answers unavailable when flush_saved fails or
		// times out after the pane started, and spawn_failed when the
		// holder exited or the pane was removed while starting.
		"unavailable flush_saved error": &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "unavailable",
			Message: "flush_saved: write registry: no space left on device"},
		"unavailable flush_saved timeout": &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "unavailable",
			Message: "flush_saved timed out"},
		"spawn_failed holder exited":    &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "spawn_failed", Message: "the holder exited"},
		"spawn_failed removed starting": &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "spawn_failed", Message: "removed while starting"},
		"spawn_failed exec error":       &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "spawn_failed", Message: "exec: claude: not found"},
	} {
		t.Run(name, func(t *testing.T) {
			var lists atomic.Int64
			api := &labeledHerdr{
				scriptedHerdrAPI: &scriptedHerdrAPI{runFn: func(agentexec.RunTerminalReq) (string, error) { return "", runErr }},
				listFn: func() ([]agentexec.LabeledTerminal, error) {
					lists.Add(1)
					return []agentexec.LabeledTerminal{{Address: "a-x", Labels: launchLabels("agent-other", "3", "nonce")}}, nil
				},
			}
			exec := newSettleExec(t, api, func(c *agentexec.Config) { c.SettleTimeout = 400 * time.Millisecond })
			start := time.Now()
			job, err := exec.Start(settleGrant("agent-amb01"), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			waitDone(t, job, 5*time.Second, "settle was not bounded")
			if took := time.Since(start); took < 350*time.Millisecond {
				t.Fatalf("released after %v on clean listings", took)
			}
			if lists.Load() < 2 {
				t.Fatalf("%d listings: the pane was not looked for", lists.Load())
			}
			if w := exec.Withheld(nil); w["agent_claude"] != 1 || len(exec.Faults()) != 1 {
				t.Fatalf("withheld %v faults %v", w, exec.Faults())
			}
		})
	}
}

// P1-1: an outcome ordered against the request releases cleanly: spawn-hc
// refused terminal.run once it had finished it (anything but the holder
// timeout), and a listing shows no pane of the launch; or the request never
// left (ErrRequestNotSent), with no listing needed.
func TestOrderedRunOutcomeReleases(t *testing.T) {
	refused := &labeledHerdr{
		scriptedHerdrAPI: &scriptedHerdrAPI{runFn: func(agentexec.RunTerminalReq) (string, error) {
			return "", &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "denied", Message: "not allowed"}
		}},
		listFn: func() ([]agentexec.LabeledTerminal, error) { return nil, nil },
	}
	notSent := &scriptedHerdrAPI{runFn: func(agentexec.RunTerminalReq) (string, error) {
		return "", fmt.Errorf("herdr terminal.run connect: %w", agentexec.ErrRequestNotSent)
	}}
	invalid := &labeledHerdr{
		scriptedHerdrAPI: &scriptedHerdrAPI{runFn: func(agentexec.RunTerminalReq) (string, error) {
			return "", &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "invalid_params", Message: "argv is empty"}
		}},
		listFn: func() ([]agentexec.LabeledTerminal, error) { return nil, nil },
	}
	for name, api := range map[string]agentexec.HerdrAPI{"refused": refused, "invalid params": invalid, "never sent": notSent} {
		t.Run(name, func(t *testing.T) {
			exec := newSettleExec(t, api, nil)
			job, err := exec.Start(settleGrant("agent-ord01"), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			waitDone(t, job, 3*time.Second, "an ordered outcome was not released")
			if w := exec.Withheld(nil); len(w) != 0 || len(exec.Faults()) != 0 {
				t.Fatalf("withheld %v faults %v", w, exec.Faults())
			}
		})
	}
}

// P1-1: a lease ends while terminal.run is in flight. The request goes on
// (its context is its own, not the lease's); clean listings meanwhile do
// not release the slot; when it answers with the pane, the pane is killed
// and its exit confirmed.
func TestRunInFlightOutlivesCancel(t *testing.T) {
	var (
		mu       sync.Mutex
		launch   string
		answered bool
		killed   bool
		ctxErr   error
	)
	release := make(chan struct{})
	base := &scriptedHerdrAPI{
		runCtxFn: func(ctx context.Context, req agentexec.RunTerminalReq) (string, error) {
			mu.Lock()
			launch = req.Labels["spawn_launch"]
			mu.Unlock()
			<-release
			mu.Lock()
			defer mu.Unlock()
			answered, ctxErr = true, ctx.Err()
			return "a-late", nil
		},
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			mu.Lock()
			defer mu.Unlock()
			if killed {
				z := 143
				return agentobs.HerdrTerminalInfo{Address: addr, Exit: &z}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 8181}, nil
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
		if answered && !killed {
			return []agentexec.LabeledTerminal{{Address: "a-late", Labels: launchLabels("agent-fly01", "3", launch)}}, nil
		}
		return nil, nil // spawn-hc has not registered it yet
	}}
	exec := newSettleExec(t, api, nil)
	job, err := exec.Start(settleGrant("agent-fly01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	job.(leases.Canceler).Cancel(leases.KillRevoked)
	time.Sleep(400 * time.Millisecond)
	select {
	case <-job.Done():
		t.Fatal("released while terminal.run was still in flight")
	default:
	}
	if w := exec.Withheld(nil); w["agent_claude"] != 1 {
		t.Fatalf("withheld %v while terminal.run is in flight", w)
	}
	close(release)
	waitDone(t, job, 5*time.Second, "job never settled after terminal.run answered")
	mu.Lock()
	defer mu.Unlock()
	if !killed || ctxErr != nil {
		t.Fatalf("killed=%v; terminal.run's context ended with the lease: %v", killed, ctxErr)
	}
	if w := exec.Withheld(nil); len(w) != 0 || len(exec.Faults()) != 0 {
		t.Fatalf("withheld %v faults %v", w, exec.Faults())
	}
}

// P1-3: spawn-hc reporting the pane finished confirms nothing while a
// process of the launch still runs: the scan comes first, every time.
func TestExitedPaneStillScannedForProcesses(t *testing.T) {
	var reaps, left atomic.Int64
	left.Store(3)
	api := &scriptedHerdrAPI{getFn: func(call int, addr string) (agentobs.HerdrTerminalInfo, error) {
		if call < 3 {
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 9191}, nil
		}
		z := 0
		return agentobs.HerdrTerminalInfo{Address: addr, Exit: &z}, nil
	}}
	exec := newSettleExec(t, api, func(c *agentexec.Config) {
		c.ReapJobProcesses = func(agentexec.ReapQuery) (int, error) {
			reaps.Add(1)
			if left.Load() > 0 {
				left.Add(-1)
				return 1, nil // a child of the launch outlived the pane
			}
			return 0, nil
		}
	})
	job, err := exec.Start(settleGrant("agent-scan01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, job, 10*time.Second, "job never settled")
	if reaps.Load() < 4 || left.Load() != 0 {
		t.Fatalf("released after %d scans with %d still finding processes", reaps.Load(), left.Load())
	}
}

// P1-2: a pane a signal ended reports no exit code: none is made up.
func TestSignalEndedPaneHasNoMadeUpExit(t *testing.T) {
	api := &scriptedHerdrAPI{getFn: func(call int, addr string) (agentobs.HerdrTerminalInfo, error) {
		if call < 3 {
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 9292}, nil
		}
		sig := 9
		return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Signal: &sig}, nil
	}}
	exec := newSettleExec(t, api, nil)
	resDir := t.TempDir()
	job, err := exec.Start(settleGrant("agent-sig01"), resDir)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, job, 10*time.Second, "job never settled")
	m, err := result.ReadMeta(resDir)
	if err != nil {
		t.Fatal(err)
	}
	if m.ExitCode != nil || m.Signal == nil || *m.Signal != 9 {
		t.Fatalf("exit_code %v signal %v, want null and 9", m.ExitCode, m.Signal)
	}
}

// P1-2: once killed, spawn-hc no longer knows the pane (not_found); with no
// pane of the launch in its listing the exit is confirmed.
func TestNotFoundPaneConfirmedByListing(t *testing.T) {
	var killed atomic.Bool
	base := &scriptedHerdrAPI{
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			if killed.Load() {
				return agentobs.HerdrTerminalInfo{}, &agentexec.HerdrRefusedError{Method: "terminal.get", Kind: "not_found", Message: "no such terminal"}
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 6262}, nil
		},
		killFn: func(int, string) error { killed.Store(true); return nil },
	}
	var lists atomic.Int64
	api := &labeledHerdr{scriptedHerdrAPI: base, listFn: func() ([]agentexec.LabeledTerminal, error) {
		lists.Add(1)
		return nil, nil
	}}
	exec := newSettleExec(t, api, nil)
	job, err := exec.Start(settleGrant("agent-nf01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	job.(leases.Canceler).Cancel(leases.KillFenced)
	waitDone(t, job, 5*time.Second, "a not_found pane was never confirmed gone")
	if lists.Load() == 0 {
		t.Fatal("not_found taken as gone without a listing")
	}
	if w := exec.Withheld(nil); len(w) != 0 || len(exec.Faults()) != 0 {
		t.Fatalf("withheld %v faults %v", w, exec.Faults())
	}
}

// P2-6: a spawn-hc that never answers cannot stretch a settle past its
// bound, nor past Close.
func TestSettleBoundedWithBlockingHerdr(t *testing.T) {
	blocking := func() *labeledHerdr {
		var calls atomic.Int64
		return &labeledHerdr{
			scriptedHerdrAPI: &scriptedHerdrAPI{getCtxFn: func(ctx context.Context, _ int, addr string) (agentobs.HerdrTerminalInfo, error) {
				if calls.Add(1) < 3 {
					return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 6363}, nil
				}
				<-ctx.Done() // spawn-hc hangs
				return agentobs.HerdrTerminalInfo{}, ctx.Err()
			}},
			listFn: func() ([]agentexec.LabeledTerminal, error) { select {} },
		}
	}
	for name, tc := range map[string]struct {
		timeout time.Duration
		close   bool
	}{"timeout": {300 * time.Millisecond, false}, "close": {time.Hour, true}} {
		t.Run(name, func(t *testing.T) {
			exec := newSettleExec(t, blocking(), func(c *agentexec.Config) { c.SettleTimeout = tc.timeout })
			job, err := exec.Start(settleGrant("agent-blk01"), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
			job.(leases.Canceler).Cancel(leases.KillFenced)
			if tc.close {
				time.Sleep(time.Second) // settle is deep in its backoff by now
				closed := time.Now()
				exec.Close()
				waitDone(t, job, 3*time.Second, "Close did not end the settle")
				if took := time.Since(closed); took > 250*time.Millisecond {
					t.Fatalf("settle ended %v after Close, not at once", took)
				}
			}
			waitDone(t, job, 3*time.Second, "a hanging spawn-hc held the settle past its bound")
			if w := exec.Withheld(nil); w["agent_claude"] != 1 || len(exec.Faults()) != 1 {
				t.Fatalf("withheld %v faults %v", w, exec.Faults())
			}
		})
	}
}

// P2-6: shutdown closes the executor before the leases: a lease kill
// waiting on a settling agent's Done returns at once.
func TestCloseUnblocksLeaseKill(t *testing.T) {
	api := &scriptedHerdrAPI{getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
		return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 6464}, nil
	}}
	exec := newSettleExec(t, api, func(c *agentexec.Config) {
		c.ProcessAlive = func(p int) bool { return p == 6464 } // never dies
		c.ProcessStartID = func(p int) (string, bool) { return "s-6464", p == 6464 }
		c.SettleTimeout = time.Hour
	})
	job, err := exec.Start(settleGrant("agent-kill01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	job.(leases.Canceler).Cancel(leases.KillFenced) // what the lease kill does first
	killed := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		leases.KillGroup(job, 2*time.Second) // waits up to 5 s for Done
		killed <- time.Since(start)
	}()
	time.Sleep(100 * time.Millisecond)
	exec.Close()
	select {
	case took := <-killed:
		if took > time.Second {
			t.Fatalf("the lease kill waited %v after Close", took)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not unblock the lease kill")
	}
}

// P1-1 (a): a pane adopted while terminal.run was in flight (no pid yet),
// then terminal.run fails with the holder timeout and spawn-hc drops the
// record (not_found) and lists nothing: that proves no exit (the holder
// may still spawn). The slot stays withheld and is tainted at the bound.
func TestAmbiguousDroppedRecordIsNoExit(t *testing.T) {
	var (
		mu       sync.Mutex
		launch   string
		answered bool
	)
	release := make(chan struct{})
	base := &scriptedHerdrAPI{
		runCtxFn: func(_ context.Context, req agentexec.RunTerminalReq) (string, error) {
			mu.Lock()
			launch = req.Labels["spawn_launch"]
			mu.Unlock()
			<-release
			mu.Lock()
			answered = true
			mu.Unlock()
			return "", &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "spawn_failed", Message: "the holder did not answer within 10000 ms"}
		},
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			mu.Lock()
			defer mu.Unlock()
			if answered {
				return agentobs.HerdrTerminalInfo{}, &agentexec.HerdrRefusedError{Method: "terminal.get", Kind: "not_found", Message: "gone"}
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true}, nil // no pid yet
		},
	}
	api := &labeledHerdr{scriptedHerdrAPI: base, listFn: func() ([]agentexec.LabeledTerminal, error) {
		mu.Lock()
		defer mu.Unlock()
		if answered {
			return nil, nil
		}
		return []agentexec.LabeledTerminal{{Address: "a-pending", Labels: launchLabels("agent-drop01", "3", launch)}}, nil
	}}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.SettleTimeout = 700 * time.Millisecond })
	job, err := exec.Start(settleGrant("agent-drop01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	job.(leases.Canceler).Cancel(leases.KillFenced)
	time.Sleep(150 * time.Millisecond) // the pane is adopted meanwhile
	close(release)
	waitDone(t, job, 5*time.Second, "settle was not bounded")
	if w := exec.Withheld(nil); w["agent_claude"] != 1 || len(exec.Faults()) != 1 {
		t.Fatalf("a dropped record released the slot: withheld %v faults %v", w, exec.Faults())
	}
}

// P1-2: a pane of unknown labels earlier in the listing never hides this
// launch's pane after it: that one is adopted, killed and confirmed.
func TestAdoptAfterUnlabelledPane(t *testing.T) {
	var (
		mu     sync.Mutex
		launch string
		killed bool
	)
	base := &scriptedHerdrAPI{
		runFn: func(req agentexec.RunTerminalReq) (string, error) {
			mu.Lock()
			launch = req.Labels["spawn_launch"]
			mu.Unlock()
			return "", errors.New("herdr terminal.run read: connection reset by peer")
		},
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			mu.Lock()
			defer mu.Unlock()
			if killed && addr == "a-mine" {
				z := 137
				return agentobs.HerdrTerminalInfo{Address: addr, Exit: &z}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 7171}, nil
		},
		killFn: func(_ int, addr string) error {
			mu.Lock()
			defer mu.Unlock()
			killed = killed || addr == "a-mine"
			return nil
		},
	}
	api := &labeledHerdr{scriptedHerdrAPI: base, listFn: func() ([]agentexec.LabeledTerminal, error) {
		mu.Lock()
		defer mu.Unlock()
		panes := []agentexec.LabeledTerminal{{Address: "a-unknown"}}
		if !killed {
			panes = append(panes, agentexec.LabeledTerminal{Address: "a-mine", Labels: launchLabels("agent-unk01", "3", launch)})
		}
		return panes, nil
	}}
	exec := newSettleExec(t, api, nil)
	job, err := exec.Start(settleGrant("agent-unk01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, job, 10*time.Second, "job never settled")
	mu.Lock()
	defer mu.Unlock()
	if !killed {
		t.Fatal("the launch's pane behind an unlabelled one was never adopted")
	}
	if w := exec.Withheld(nil); len(w) != 0 || len(exec.Faults()) != 0 {
		t.Fatalf("withheld %v faults %v", w, exec.Faults())
	}
}

// P2-6: a finished record without an exit code reports none (never a
// made-up 0); a pane spawn-hc lost (holder_lost) is a sandbox failure.
// Round 11 (P1-3): one with neither an exit code nor a signal (nor a
// reason) is no outcome at all: a sandbox failure too.
func TestFinishedWithoutExitCode(t *testing.T) {
	for _, tc := range []struct {
		reason, wrap string
	}{{"holder_lost", result.WrapSandboxFailed}, {"", result.WrapSandboxFailed}} {
		api := &scriptedHerdrAPI{getFn: func(call int, addr string) (agentobs.HerdrTerminalInfo, error) {
			if call < 3 {
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 9393}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Reason: tc.reason}, nil
		}}
		exec := newSettleExec(t, api, nil)
		resDir := t.TempDir()
		job, err := exec.Start(settleGrant("agent-fin01"), resDir)
		if err != nil {
			t.Fatal(err)
		}
		waitDone(t, job, 10*time.Second, "job never settled")
		m, err := result.ReadMeta(resDir)
		if err != nil {
			t.Fatal(err)
		}
		if m.ExitCode != nil || m.WrapperError != tc.wrap {
			t.Fatalf("reason %q: exit_code %v wrapper_error %q", tc.reason, m.ExitCode, m.WrapperError)
		}
	}
}

// hangServer accepts connections and reads them, never answering.
func hangServer(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "hc.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(sock, 0o600)
	var conns []net.Conn
	var mu sync.Mutex
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func() { _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	return sock
}

// P2-7: a cancelled context cuts an in-flight spawn-hc call at once, not
// at the client's timeout; and Close ends a settle stuck on a spawn-hc
// that never answers.
func TestHangingSpawnHCCutPromptly(t *testing.T) {
	sock := hangServer(t)
	c := agentexec.NewHerdrClient(sock) // its own timeout: 5 s
	for name, call := range map[string]func(context.Context) error{
		"terminal.get": func(ctx context.Context) error { _, err := c.GetTerminal(ctx, "a-1"); return err },
		"terminal.run": func(ctx context.Context) error {
			_, err := c.RunTerminal(ctx, agentexec.RunTerminalReq{Argv: []string{"x"}})
			return err
		},
		"terminal.rm": func(ctx context.Context) error { return c.RemoveTerminal(ctx, "a-1") },
	} {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		err := call(ctx)
		if took := time.Since(start); err == nil || took > 250*time.Millisecond {
			t.Errorf("%s: returned after %v (%v)", name, took, err)
		}
		cancel()
	}

	exec := newSettleExec(t, c, func(cfg *agentexec.Config) { cfg.SettleTimeout = time.Hour })
	job, err := exec.Start(settleGrant("agent-hang01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	job.(leases.Canceler).Cancel(leases.KillFenced) // terminal.run still hangs
	time.Sleep(300 * time.Millisecond)
	closed := time.Now()
	exec.Close()
	waitDone(t, job, 3*time.Second, "Close did not end the settle")
	if took := time.Since(closed); took > 250*time.Millisecond {
		t.Fatalf("settle ended %v after Close", took)
	}
}

// P2-7: the pauses between refused kills end with the settle: Close
// during one ends the settle at once.
func TestCloseCutsKillRetryPause(t *testing.T) {
	refused := make(chan struct{}, 16)
	api := &scriptedHerdrAPI{
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true}, nil
		},
		killFn: func(int, string) error {
			refused <- struct{}{}
			return &agentexec.HerdrRefusedError{Method: "terminal.kill", Kind: "internal", Message: "busy"}
		},
	}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.SettleTimeout = time.Hour })
	job, err := exec.Start(settleGrant("agent-kill01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	job.(leases.Canceler).Cancel(leases.KillFenced) // its own kills: done on return
	for len(refused) > 0 {
		<-refused
	}
	select {
	case <-refused: // the settle's kill: it now pauses before the next
	case <-time.After(3 * time.Second):
		t.Fatal("no kill")
	}
	closed := time.Now()
	exec.Close()
	waitDone(t, job, 3*time.Second, "Close did not end the settle")
	if took := time.Since(closed); took > 60*time.Millisecond {
		t.Fatalf("settle ended %v after Close", took)
	}
}

// Round 7 (P1-2): an ordinary pane without labels ("labels": {}) is known
// to be no pane of this launch: it never blocks claiming clean absence.
// Only unknown labels (nil) do.
func TestEmptyLabelsAllowCleanAbsence(t *testing.T) {
	for name, tc := range map[string]struct {
		labels   map[string]string
		released bool
	}{"labels {}": {map[string]string{}, true}, "labels unknown": {nil, false}} {
		t.Run(name, func(t *testing.T) {
			var killed atomic.Bool
			api := &labeledHerdr{
				scriptedHerdrAPI: &scriptedHerdrAPI{
					getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
						if killed.Load() {
							return agentobs.HerdrTerminalInfo{}, &agentexec.HerdrRefusedError{Method: "terminal.get", Kind: "not_found", Message: "gone"}
						}
						return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 6464}, nil
					},
					killFn: func(int, string) error { killed.Store(true); return nil },
				},
				listFn: func() ([]agentexec.LabeledTerminal, error) {
					return []agentexec.LabeledTerminal{{Address: "a-user", Labels: tc.labels}}, nil
				},
			}
			exec := newSettleExec(t, api, func(c *agentexec.Config) { c.SettleTimeout = 400 * time.Millisecond })
			job, err := exec.Start(settleGrant("agent-emp01"), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
			job.(leases.Canceler).Cancel(leases.KillFenced)
			waitDone(t, job, 5*time.Second, "settle was not bounded")
			if w := exec.Withheld(nil); (len(w) == 0) != tc.released {
				t.Fatalf("withheld %v (released want %v)", w, tc.released)
			}
		})
	}
}

// Round 7 (P1-5b): a listing names another machine's panes too
// ("machine/t7"): never adopted or killed, even labelled like this launch.
func TestAdoptIgnoresRemotePanes(t *testing.T) {
	var (
		mu     sync.Mutex
		killed []string
		launch string
	)
	api := &labeledHerdr{
		scriptedHerdrAPI: &scriptedHerdrAPI{
			runFn: func(req agentexec.RunTerminalReq) (string, error) {
				mu.Lock()
				launch = req.Labels["spawn_launch"]
				mu.Unlock()
				return "", &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "spawn_failed", Message: "the holder exited"}
			},
			getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 6565}, nil
			},
			killFn: func(_ int, addr string) error { mu.Lock(); killed = append(killed, addr); mu.Unlock(); return nil },
		},
		listFn: func() ([]agentexec.LabeledTerminal, error) {
			mu.Lock()
			defer mu.Unlock()
			return []agentexec.LabeledTerminal{{Address: "machine/t7", Labels: launchLabels("agent-rem01", "3", launch)}}, nil
		},
	}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.SettleTimeout = 300 * time.Millisecond })
	job, err := exec.Start(settleGrant("agent-rem01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, job, 5*time.Second, "settle was not bounded")
	mu.Lock()
	defer mu.Unlock()
	if slices.Contains(killed, "machine/t7") {
		t.Fatalf("a remote pane was killed: %v", killed)
	}
}

// Round 7 (P2-6): herdr-core reports server_stop or host_shutdown with an
// exit code too: the pane was lost, not finished (sandbox_failed). A
// reason that is no loss (killed) keeps its exit code as is.
func TestLostWithExitCode(t *testing.T) {
	for _, tc := range []struct {
		reason, wrap string
	}{{"server_stop", result.WrapSandboxFailed}, {"host_shutdown", result.WrapSandboxFailed}, {"killed", ""}} {
		zero := 0
		api := &scriptedHerdrAPI{getFn: func(call int, addr string) (agentobs.HerdrTerminalInfo, error) {
			if call < 3 {
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 9494}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Exit: &zero, Reason: tc.reason}, nil
		}}
		exec := newSettleExec(t, api, nil)
		resDir := t.TempDir()
		job, err := exec.Start(settleGrant("agent-lst01"), resDir)
		if err != nil {
			t.Fatal(err)
		}
		waitDone(t, job, 10*time.Second, "job never settled")
		m, err := result.ReadMeta(resDir)
		if err != nil {
			t.Fatal(err)
		}
		if m.ExitCode == nil || *m.ExitCode != 0 || m.WrapperError != tc.wrap {
			t.Fatalf("reason %q: exit_code %v wrapper_error %q", tc.reason, m.ExitCode, m.WrapperError)
		}
	}
}

// Round 7 (P2-6): a pane lost while the job drains is no completed drain:
// sandbox_failed, no drain_completed hand-off.
func TestLostWhileDraining(t *testing.T) {
	var lost atomic.Bool
	api := &scriptedHerdrAPI{getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
		if lost.Load() {
			return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Reason: "holder_lost"}, nil
		}
		return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 9595}, nil
	}}
	exec := newSettleExec(t, api, nil)
	resDir := t.TempDir()
	job, err := exec.Start(settleGrant("agent-drn01"), resDir)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	job.(leases.Drainer).RequestDrain(time.Now().Add(time.Minute))
	time.Sleep(100 * time.Millisecond) // the drain timer runs
	lost.Store(true)
	waitDone(t, job, 10*time.Second, "job never settled")
	m, err := result.ReadMeta(resDir)
	if err != nil {
		t.Fatal(err)
	}
	if m.WrapperError != result.WrapSandboxFailed || m.AgentHandoff != nil {
		t.Fatalf("wrapper_error %q handoff %+v", m.WrapperError, m.AgentHandoff)
	}
}

// Round 8 (P2-3): the pane is lost (server_stop, host_shutdown) as the
// drain cutoff fires, spawn-hc saying so only to the settle's
// terminal.get: no agent_drained, no drain hand-off, sandbox_failed.
func TestLostAtDrainCutoff(t *testing.T) {
	for _, reason := range []string{"server_stop", "host_shutdown"} {
		t.Run(reason, func(t *testing.T) {
			var killed atomic.Bool
			api := &scriptedHerdrAPI{
				getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
					if killed.Load() {
						return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Reason: reason}, nil
					}
					return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 9696}, nil
				},
				killFn: func(int, string) error { killed.Store(true); return nil },
			}
			exec := newSettleExec(t, api, nil)
			resDir := t.TempDir()
			job, err := exec.Start(settleGrant("agent-cut01"), resDir)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
			job.(leases.Drainer).RequestDrain(time.Now().Add(150 * time.Millisecond))
			waitDone(t, job, 10*time.Second, "job never settled")
			m, err := result.ReadMeta(resDir)
			if err != nil {
				t.Fatal(err)
			}
			if m.WrapperError != result.WrapSandboxFailed || m.AgentHandoff != nil {
				t.Fatalf("wrapper_error %q handoff %+v", m.WrapperError, m.AgentHandoff)
			}
		})
	}
}

// deadlineLister records the headroom of each listing's deadline.
type deadlineLister struct {
	*scriptedHerdrAPI
	mu     sync.Mutex
	room   []time.Duration
	labels map[string]string
}

func (d *deadlineLister) ListTerminalLabels(ctx context.Context) ([]agentexec.LabeledTerminal, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if dl, ok := ctx.Deadline(); ok {
		d.room = append(d.room, time.Until(dl))
	}
	if d.labels == nil {
		return nil, nil
	}
	return []agentexec.LabeledTerminal{{Address: "a-late", Labels: d.labels}}, nil
}

// Round 8 (P2-4): looking for the pane of an unanswered terminal.run
// allows a listing HerdrListTimeout (spawn-hc waits 3 s for remote peers).
func TestAdoptListingAllowsSlowPeers(t *testing.T) {
	api := &deadlineLister{}
	api.scriptedHerdrAPI = &scriptedHerdrAPI{
		runFn: func(req agentexec.RunTerminalReq) (string, error) {
			api.mu.Lock()
			api.labels = req.Labels
			api.mu.Unlock()
			return "", &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "spawn_failed", Message: "the holder did not answer"}
		},
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Reason: "killed"}, nil
		},
	}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.SettleTimeout = time.Minute })
	job, err := exec.Start(settleGrant("agent-slow01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, job, 10*time.Second, "the adopted pane was never confirmed")
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.room) == 0 {
		t.Fatal("no listing")
	}
	for i, r := range api.room {
		if r < agentexec.HerdrListTimeout-time.Second/4 {
			t.Fatalf("listing %d had %v (of %v)", i, r, api.room)
		}
	}
	if w := exec.Withheld(nil); len(w) != 0 {
		t.Fatalf("withheld %v", w)
	}
}

// Round 8 (P2-3): at the drain cutoff the pane is sampled first: one that
// already finished (here exit 0) completed its drain (drain_completed),
// it is no drain hand-off of a running agent (agent_drained).
func TestFinishedAtDrainCutoff(t *testing.T) {
	var drained atomic.Bool
	zero := 0
	api := &scriptedHerdrAPI{getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
		if drained.Load() {
			return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Exit: &zero}, nil
		}
		return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 9797}, nil
	}}
	exec := newSettleExec(t, api, func(c *agentexec.Config) { c.PollInterval = time.Hour }) // only the cutoff samples
	resDir := t.TempDir()
	job, err := exec.Start(settleGrant("agent-cut02"), resDir)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	drained.Store(true)
	job.(leases.Drainer).RequestDrain(time.Now().Add(150 * time.Millisecond))
	waitDone(t, job, 10*time.Second, "job never settled")
	m, err := result.ReadMeta(resDir)
	if err != nil {
		t.Fatal(err)
	}
	if m.WrapperError != "" || m.ExitCode == nil || *m.ExitCode != 0 || m.AgentHandoff == nil || m.AgentHandoff.HandoffReason != "drain_completed" {
		t.Fatalf("wrapper_error %q exit %v handoff %+v", m.WrapperError, m.ExitCode, m.AgentHandoff)
	}
}

// Round 9 (P2): spawn-hc tells only the settle's terminal.get how the pane
// ended (lost, with an exit code or a signal): the result keeps it.
func TestSettleKeepsExitOfLostPane(t *testing.T) {
	five, nine := 5, 9
	for name, end := range map[string]agentobs.HerdrTerminalInfo{
		"exit code": {State: "finished", Exit: &five, Reason: "holder_lost"},
		"signal":    {State: "finished", Signal: &nine, Reason: "holder_lost"},
	} {
		t.Run(name, func(t *testing.T) {
			var killed atomic.Bool
			api := &scriptedHerdrAPI{
				getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
					if killed.Load() {
						e := end
						e.Address = addr
						return e, nil
					}
					return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 9898}, nil
				},
				killFn: func(int, string) error { killed.Store(true); return nil },
			}
			exec := newSettleExec(t, api, func(c *agentexec.Config) { c.PollInterval = time.Hour }) // only the cutoff samples
			resDir := t.TempDir()
			job, err := exec.Start(settleGrant("agent-end01"), resDir)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
			job.(leases.Drainer).RequestDrain(time.Now().Add(150 * time.Millisecond))
			waitDone(t, job, 10*time.Second, "job never settled")
			m, err := result.ReadMeta(resDir)
			if err != nil {
				t.Fatal(err)
			}
			okExit := (end.Exit != nil && m.ExitCode != nil && *m.ExitCode == 5 && m.Signal == nil) ||
				(end.Signal != nil && m.ExitCode == nil && m.Signal != nil && *m.Signal == 9)
			if !okExit || m.WrapperError != result.WrapSandboxFailed || m.AgentHandoff != nil {
				t.Fatalf("exit %v signal %v wrapper_error %q handoff %+v", m.ExitCode, m.Signal, m.WrapperError, m.AgentHandoff)
			}
		})
	}
}
