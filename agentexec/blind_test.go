package agentexec_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

// blindRig is one agent job whose spawn-hc answers are scripted by mode:
// "up" (alive), "down" (no answer: ErrHerdrUnavailable), "refused" (a
// definite JSON-RPC refusal), "hang" (no answer until the call's context
// ends; a call without a deadline fails at once, as the client's own
// timeout would), "slow" (no answer after 80 ms) or "exit" (exited 0).
type blindRig struct {
	api      *scriptedHerdrAPI
	mode     atomic.Value
	alive    atomic.Bool  // kill(pid, 0) for the agent's pid
	startID  atomic.Value // what /proc/<pid>/stat says now
	probes   atomic.Int64 // ProcessStartID calls
	sigCalls atomic.Int64 // KillProcessGroup calls
	logMu    sync.Mutex
	logs     strings.Builder
	hangMu   sync.Mutex
	hangs    []hangCall   // "hang" calls that carried a deadline
	slows    atomic.Int64 // "slow" calls
	hangN    atomic.Int64 // "hang" calls
	resDir   string
	job      interface {
		Done() <-chan struct{}
	}
}

const blindPID = 737373

func newBlindRig(t *testing.T, window time.Duration) *blindRig {
	t.Helper()
	return newBlindRigPoll(t, window, 10*time.Millisecond)
}

// newBlindRigPoll is newBlindRig polling every poll.
func newBlindRigPoll(t *testing.T, window, poll time.Duration) *blindRig {
	t.Helper()
	return newBlindRigStrikes(t, window, poll, 3)
}

// newBlindRigStrikes is newBlindRigPoll striking out after maxErrors.
func newBlindRigStrikes(t *testing.T, window, poll time.Duration, maxErrors int) *blindRig {
	t.Helper()
	r := &blindRig{resDir: t.TempDir()}
	r.mode.Store("up")
	r.alive.Store(true)
	r.startID.Store("linux:1234")
	r.api = &scriptedHerdrAPI{
		getCtxFn: func(ctx context.Context, _ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			switch r.mode.Load().(string) {
			case "down":
				return agentobs.HerdrTerminalInfo{}, fmt.Errorf("%w: dial unix hc.sock: connection refused", agentexec.ErrHerdrUnavailable)
			case "nopid": // what a null result once decoded to
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: true}, nil
			case "refused":
				return agentobs.HerdrTerminalInfo{}, &agentexec.HerdrRefusedError{Method: "terminal.get", Code: -32000, Kind: "not_found", Message: "no such terminal"}
			case "hang":
				r.hangN.Add(1)
				dl, ok := ctx.Deadline()
				if ok {
					<-ctx.Done()
					r.hangMu.Lock()
					r.hangs = append(r.hangs, hangCall{deadline: dl, returned: time.Now()})
					r.hangMu.Unlock()
				}
				return agentobs.HerdrTerminalInfo{}, fmt.Errorf("%w: read: i/o timeout", agentexec.ErrHerdrUnavailable)
			case "slow":
				r.slows.Add(1)
				time.Sleep(80 * time.Millisecond)
				return agentobs.HerdrTerminalInfo{}, fmt.Errorf("%w: read: i/o timeout", agentexec.ErrHerdrUnavailable)
			case "exit":
				z := 0
				r.alive.Store(false) // the agent exited: its pid is gone too
				return agentobs.HerdrTerminalInfo{Address: addr, Exit: &z, PID: blindPID}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: blindPID}, nil
		},
		killFn: func(int, string) error { return errors.New("spawn-hc unreachable") },
	}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:       t.TempDir(),
		Capacities:     map[string]int64{"agent_claude": 1},
		Engines:        map[string]string{"claude": "claude"},
		Herdr:          r.api,
		MaxHerdrErrors: maxErrors,
		// Linux's process table, scanned: nothing of the launch runs.
		ReapJobProcesses: func(agentexec.ReapQuery) (int, error) { return 0, nil },
		PollInterval:     poll,
		BlindWindow:      window,
		ProcessAlive:     func(pid int) bool { return pid == blindPID && r.alive.Load() },
		ProcessStartID: func(pid int) (string, bool) {
			r.probes.Add(1)
			if pid != blindPID || !r.alive.Load() {
				return "", false
			}
			return r.startID.Load().(string), true
		},
		KillProcessGroup: func(_ int, _ string, sig syscall.Signal) error {
			r.sigCalls.Add(1)
			if sig == syscall.SIGKILL {
				r.alive.Store(false) // the agent dies: its exit is confirmed
			}
			return nil
		},
		Logf: func(f string, a ...any) {
			r.logMu.Lock()
			fmt.Fprintf(&r.logs, f+"\n", a...)
			r.logMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := exec.Start(&proto.Grant{
		V: 1, JobID: "agent-blind1", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
		Cost:   map[string]int64{"agent_claude": 1},
		Inputs: json.RawMessage(`{"engine":"claude","terminal":"tb"}`),
	}, r.resDir)
	if err != nil {
		t.Fatal(err)
	}
	r.job = job
	// The first sample records the pid and its start_id.
	waitFor(t, 2*time.Second+3*poll, "first terminal.get", func() bool { return r.gets() >= 2 && r.probes.Load() >= 1 })
	return r
}

type hangCall struct{ deadline, returned time.Time }

// jobLog is the finished job's result log.
func (r *blindRig) jobLog(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.resDir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (r *blindRig) gets() int {
	r.api.mu.Lock()
	defer r.api.mu.Unlock()
	return r.api.getCalls
}

func (r *blindRig) blind() bool { return r.job.(*agentexec.Job).Blind() }

func (r *blindRig) logged(sub string) bool {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	return strings.Contains(r.logs.String(), sub)
}

func (r *blindRig) meta(t *testing.T) result.Meta {
	t.Helper()
	select {
	case <-r.job.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("job did not finish")
	}
	b, err := os.ReadFile(filepath.Join(r.resDir, result.MetaFile))
	if err != nil {
		t.Fatal(err)
	}
	var m result.Meta
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func waitFor(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Within the blind window a live local process (pid + start_id) keeps the
// agent running: far more failed polls than MaxHerdrErrors, zero strikes,
// zero kills; when spawn-hc answers again the job carries on to exit 0.
func TestBlindWithinWindowKeepsLiveAgent(t *testing.T) {
	r := newBlindRig(t, 0) // default: MaxBlindWindow (30 s)
	before := r.gets()
	r.mode.Store("down")
	waitFor(t, 3*time.Second, "20 failed polls", func() bool { return r.gets() >= before+20 })
	select {
	case <-r.job.Done():
		t.Fatal("agent killed during a tolerated spawn-hc outage")
	default:
	}
	if !r.blind() || !r.logged("blind for up to 30s, no strike") {
		t.Fatalf("job not blind: blind=%v logs=%s", r.blind(), r.logs.String())
	}
	if n := r.sigCalls.Load(); n != 0 {
		t.Fatalf("KillProcessGroup called %d times while blind", n)
	}
	r.mode.Store("up")
	waitFor(t, 2*time.Second, "blind cleared", func() bool { return !r.blind() })
	if !r.logged("reachable again") {
		t.Fatalf("recovery not logged: %s", r.logs.String())
	}
	// A second outage shorter than MaxHerdrErrors polls after recovery
	// starts a fresh window and is tolerated too.
	r.mode.Store("down")
	before = r.gets()
	waitFor(t, 2*time.Second, "second outage", func() bool { return r.gets() >= before+6 })
	r.mode.Store("exit")
	m := r.meta(t)
	if m.WrapperError != "" || m.ExitCode == nil || *m.ExitCode != 0 {
		t.Fatalf("meta = %+v, want clean exit 0", m)
	}
	r.api.mu.Lock()
	kills := r.api.killCalls
	r.api.mu.Unlock()
	if kills != 0 || r.sigCalls.Load() != 0 {
		t.Fatalf("kills=%d sigs=%d, want none", kills, r.sigCalls.Load())
	}
	// Entry and recovery reach the job's own log too, both outages.
	log := r.jobLog(t)
	if strings.Count(log, "blind for up to 30s, no strike") != 2 || strings.Count(log, "reachable again after") != 2 {
		t.Fatalf("job log lacks the Blind entry/recovery lines:\n%s", log)
	}
}

// A reused PID (start_id mismatch) or a dead PID ends tolerance at once:
// exactly MaxHerdrErrors failed polls strike the job out.
func TestBlindDeadOrReusedPIDStrikesImmediately(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breakIt func(r *blindRig)
	}{
		{"reused_pid", func(r *blindRig) { r.startID.Store("linux:999999") }},
		{"dead_pid", func(r *blindRig) { r.alive.Store(false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newBlindRig(t, 0)
			tc.breakIt(r)
			before := r.gets()
			start := time.Now()
			r.mode.Store("down")
			m := r.meta(t)
			if m.WrapperError != result.WrapSandboxFailed || m.ExitCode != nil {
				t.Fatalf("meta = %+v, want %s", m, result.WrapSandboxFailed)
			}
			if got := r.gets() - before; got != 3 {
				t.Fatalf("failed polls before abort = %d, want MaxHerdrErrors (3)", got)
			}
			if el := time.Since(start); el > 2*time.Second {
				t.Fatalf("abort took %s: blind tolerance applied to a gone process", el)
			}
			if r.blind() || r.logged("no strike") {
				t.Fatalf("job went blind for a gone process: %s", r.logs.String())
			}
			if r.sigCalls.Load() == 0 {
				t.Fatal("no start_id-guarded process-group fallback after strike-out")
			}
		})
	}
}

// Past the blind window strikes resume and an orphaned run never leaks.
func TestBlindWindowExpiryResumesStrikes(t *testing.T) {
	const window = 150 * time.Millisecond
	r := newBlindRig(t, window)
	start := time.Now()
	r.mode.Store("down")
	waitFor(t, time.Second, "blind", r.blind)
	m := r.meta(t)
	if el := time.Since(start); el < window {
		t.Fatalf("struck out after %s, inside the %s window", el, window)
	}
	if m.WrapperError != result.WrapSandboxFailed || m.ExitCode != nil {
		t.Fatalf("meta = %+v, want %s", m, result.WrapSandboxFailed)
	}
	if !r.logged("blind tolerance ended") || !r.logged("exceeded; no strike, strikes resume from the next sample") {
		t.Fatalf("expiry not logged: %s", r.logs.String())
	}
	if !r.logged("terminal.get failed (3/3)") || r.logged("terminal.get failed (4/3)") {
		t.Fatalf("want exactly 3 strikes after the window: %s", r.logs.String())
	}
	log := r.jobLog(t)
	for _, want := range []string{"blind for up to 150ms, no strike", "blind tolerance ended after", "exceeded; no strike, strikes resume from the next sample"} {
		if !strings.Contains(log, want) {
			t.Fatalf("job log lacks %q:\n%s", want, log)
		}
	}
}

// A definite JSON-RPC refusal (terminal not found, permission denied, a
// protocol error) is never Blind, even with the agent's process alive:
// MaxHerdrErrors polls strike the job out at once. Arriving mid-outage it
// ends the tolerance there.
func TestBlindRefusalStrikesImmediately(t *testing.T) {
	for _, midOutage := range []bool{false, true} {
		t.Run(fmt.Sprintf("mid_outage=%v", midOutage), func(t *testing.T) {
			r := newBlindRig(t, 0)
			if midOutage {
				r.mode.Store("down")
				waitFor(t, 2*time.Second, "blind", r.blind)
			}
			before := r.gets()
			start := time.Now()
			r.mode.Store("refused")
			m := r.meta(t)
			if m.WrapperError != result.WrapSandboxFailed || m.ExitCode != nil {
				t.Fatalf("meta = %+v, want %s", m, result.WrapSandboxFailed)
			}
			if got := r.gets() - before; got > 4 {
				t.Fatalf("%d polls before abort: a refusal was tolerated", got)
			}
			if el := time.Since(start); el > 2*time.Second {
				t.Fatalf("abort took %s", el)
			}
			if r.blind() || !r.logged("terminal.get failed (3/3)") {
				t.Fatalf("refusal not struck: %s", r.logs.String())
			}
			if midOutage != r.logged("definite error; strikes resume") {
				t.Fatalf("mid-outage end-of-tolerance logged=%v: %s", !midOutage, r.logs.String())
			}
			if !midOutage && r.logged("no strike") {
				t.Fatalf("refusal entered Blind: %s", r.logs.String())
			}
		})
	}
}
