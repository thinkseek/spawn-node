package agentexec_test

import (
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
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: pid}, nil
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
		ReapJobProcesses: func(string, string) (int, error) { return 0, nil },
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
	job.(leases.Canceler).Cancel(leases.KillRevoked)
	waitFor(t, 3*time.Second, "kill escalated to SIGKILL", func() bool { return sigkill.Load() >= 2 })
	select {
	case <-job.Done():
		t.Fatal("job finished while its process still runs")
	default:
	}
	if _, err := exec.Start(settleGrant("agent-settle02"), t.TempDir()); err == nil {
		t.Fatal("the slot was released while the cancelled agent still runs")
	}
	alive.Store(false)
	select {
	case <-job.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("job did not finish after its process exited")
	}
	j2, err := exec.Start(settleGrant("agent-settle03"), t.TempDir())
	if err != nil {
		t.Fatalf("slot not released after a confirmed exit: %v", err)
	}
	j2.(leases.Canceler).Cancel(leases.KillRevoked)
}

// Item 4: terminal.run failing ambiguously (the pane may have started)
// keeps the slot while any process carries the job's markers, killing
// them, and frees it only after the markers stayed absent for
// ReconcileQuiet.
func TestAmbiguousRunReconcilesBeforeRelease(t *testing.T) {
	var (
		mu    sync.Mutex
		calls []string
		left  = 3 // scans that still find a marked process
	)
	api := &scriptedHerdrAPI{
		runFn: func(agentexec.RunTerminalReq) (string, error) {
			return "", errors.New("spawn-hc: read: connection reset by peer")
		},
	}
	quiet := 300 * time.Millisecond
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:       t.TempDir(),
		Capacities:     map[string]int64{"agent_claude": 1},
		Engines:        map[string]string{"claude": "claude"},
		Herdr:          api,
		PollInterval:   10 * time.Millisecond,
		ReconcileQuiet: quiet,
		ReapJobProcesses: func(term, epoch string) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, term+"@"+epoch)
			if left > 0 {
				left--
				return 1, nil
			}
			return 0, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	job, err := exec.Start(settleGrant("agent-settle04"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-job.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("job never settled")
	}
	mu.Lock()
	defer mu.Unlock()
	if left != 0 {
		t.Fatalf("released with %d marked scans pending", left)
	}
	if took := time.Since(start); took < quiet {
		t.Fatalf("released after %v, before the quiet period %v", took, quiet)
	}
	want := "ts@3" // the grant's terminal, its deterministic ID
	if len(calls) < 5 || calls[0] != want {
		t.Fatalf("reap calls = %v, want ≥5 calls for %s", calls, want)
	}
	for _, c := range calls {
		if !strings.HasSuffix(c, "@3") {
			t.Fatalf("scan for another epoch: %v", calls)
		}
	}
}
