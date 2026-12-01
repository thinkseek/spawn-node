package agentexec

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/watchdog"
)

// bareEndHerdr reports the engine's pane, once it ended, as finished with
// neither an exit code nor a signal (nor a reason).
type bareEndHerdr struct{ *procHerdr }

func (h *bareEndHerdr) GetTerminal(ctx context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	info, err := h.procHerdr.GetTerminal(ctx, addr)
	if err == nil && info.Exit != nil {
		return agentobs.HerdrTerminalInfo{Address: addr, State: "finished"}, nil
	}
	return info, err
}

// Round 11 (P1-3): spawn-hc says the pane finished, with neither an exit
// code nor a signal: no outcome is made up (the gateway refuses an
// outcome-less result): sandbox_failed, no agent_return, no usage.acked.
func TestRuntime2FinishedWithoutExitOrSignalIsSandboxFailed(t *testing.T) {
	r2Wrap = func(p *procHerdr) HerdrAPI { return &bareEndHerdr{p} }
	t.Cleanup(func() { r2Wrap = nil })
	var gw r2Gateway
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if !strings.Contains(meta, `"exit_code":null`) || !strings.Contains(meta, `"signal":null`) ||
		!strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) || strings.Contains(meta, `"agent_return"`) || gw.acked {
		t.Fatalf("acked=%v meta=%s", gw.acked, meta)
	}
}

// Round 11 (P2-4): a Cancel that lands right before the completion
// commit point leaves it uncommitted (no usage.acked, no agent_return, the
// kill reason stands); one right after it changes nothing (the completed
// result stands, no reason recorded).
func TestRuntime2CancelAroundCompletionCommit(t *testing.T) {
	for _, after := range []bool{false, true} {
		name := "before"
		if after {
			name = "after"
		}
		t.Run(name, func(t *testing.T) {
			var reason atomic.Value
			r2Config = func(c *Config) {
				c.finalizeHook = func(j *Job, committed bool) {
					if committed == after {
						j.Cancel(leases.KillFenced)
						reason.Store(j.getReason())
					}
				}
			}
			t.Cleanup(func() { r2Config = nil })
			var gw r2Gateway
			meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
				ackPush(push, sign)
			})
			gw.mu.Lock()
			defer gw.mu.Unlock()
			got, _ := reason.Load().(string)
			if after {
				if got != "" || !gw.acked || !strings.Contains(meta, `"agent_return"`) || strings.Contains(meta, `"wrapper_error"`) ||
					!strings.Contains(meta, `"exit_code":3`) {
					t.Fatalf("reason %q acked=%v meta=%s", got, gw.acked, meta)
				}
				return
			}
			if got != leases.KillFenced || gw.acked || strings.Contains(meta, `"agent_return"`) {
				t.Fatalf("reason %q acked=%v meta=%s", got, gw.acked, meta)
			}
		})
	}
}

// Round 11 (P2-5): a drain's cutoff fired, then the watchdog kills the job
// while its usage waits (never delivered): the watchdog's wrapper error
// says why it ended; no drain hand-off, nothing returned.
func TestRuntime2WatchdogAfterDrainWins(t *testing.T) {
	r2EngineExtra = `sleep 3`
	var job atomic.Pointer[Job]
	r2Start = func(j *Job) {
		job.Store(j)
		go func() {
			time.Sleep(400 * time.Millisecond)
			j.RequestDrain(time.Now().Add(150 * time.Millisecond))
		}()
	}
	r2Config = func(c *Config) { onlyPaneKills(c) }
	t.Cleanup(func() { r2EngineExtra, r2Start, r2Config = "", nil, nil })
	var (
		gw     r2Gateway
		killed atomic.Bool
	)
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		w.WriteHeader(http.StatusServiceUnavailable) // the usage endpoint keeps failing
		if j := job.Load(); j != nil && j.Phase() == proto.PhaseCollecting && killed.CompareAndSwap(false, true) {
			go j.Cancel(watchdog.Reason)
		}
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if !killed.Load() || !strings.Contains(meta, `"wrapper_error":"`+result.WrapTmpfsBudgetExceeded+`"`) ||
		strings.Contains(meta, `"agent_handoff"`) || strings.Contains(meta, `"agent_return"`) || gw.acked {
		t.Fatalf("killed=%v acked=%v meta=%s", killed.Load(), gw.acked, meta)
	}
}

// Round 11 (P2-8, P2-5): a usage endpoint that keeps failing never holds
// the slot: past UsageAckTimeout the usage is not delivered and the slot
// is released. A run that ended on its own is then sandbox_failed; one the
// turn timeout ended stays timed_out (no wrapper error over it).
func TestRuntime2UsageAckTimeoutReleasesSlotAndPreservesReason(t *testing.T) {
	for _, timedOut := range []bool{false, true} {
		name := "exited"
		if timedOut {
			name = "timed_out"
		}
		t.Run(name, func(t *testing.T) {
			var job atomic.Pointer[Job]
			r2Start = func(j *Job) { job.Store(j) }
			r2Config = func(c *Config) { c.UsageAckTimeout = 500 * time.Millisecond }
			if timedOut {
				r2EngineExtra = `sleep 3`
				r2Grant = func(g *proto.Grant) { g.TimeoutS = 1 }
			}
			t.Cleanup(func() { r2Start, r2Config, r2EngineExtra, r2Grant = nil, nil, "", nil })
			var gw r2Gateway
			start := time.Now()
			meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, _ proto.AgentEventsPush, _ func(int, []byte), _ func(int, string)) {
				w.WriteHeader(http.StatusServiceUnavailable)
			})
			if took := time.Since(start); took > 20*time.Second {
				t.Fatalf("the slot was held %v", took)
			}
			j := job.Load()
			j.e.mu.Lock()
			live, used := len(j.e.live), j.e.used["agent_claude"]
			j.e.mu.Unlock()
			if live != 0 || used != 0 {
				t.Fatalf("slot not released: live %d used %d", live, used)
			}
			gw.mu.Lock()
			defer gw.mu.Unlock()
			if strings.Contains(meta, `"agent_return"`) || gw.acked {
				t.Fatalf("acked=%v meta=%s", gw.acked, meta)
			}
			if timedOut {
				if !strings.Contains(meta, `"timed_out":true`) || strings.Contains(meta, `"wrapper_error"`) {
					t.Fatalf("meta=%s", meta)
				}
				return
			}
			if !strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) {
				t.Fatalf("meta=%s", meta)
			}
		})
	}
}

// Round 11 (P2-6): an engine a signal ended (here SIGKILL) keeps that
// signal: handoff.json carries engine_signal, the result's exit_code is
// null and its signal 9, its work returned.
func TestRuntime2EngineSignalPreservedInMeta(t *testing.T) {
	r2EngineExtra = `echo sigwork >>a.txt; kill -KILL $$`
	t.Cleanup(func() { r2EngineExtra = "" })
	var gw r2Gateway
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if !strings.Contains(meta, `"exit_code":null`) || !strings.Contains(meta, `"signal":9`) || !strings.Contains(meta, `"agent_return"`) ||
		strings.Contains(meta, `"wrapper_error"`) {
		t.Fatalf("meta=%s", meta)
	}
}

// Round 11 (P2-6): a restart recovers a hand-back whose engine a signal
// ended with that signal (exit_code null, signal 15; leases: -1); a
// handoff.json naming neither an exit status nor a signal, or both, is
// refused.
func TestRecoverHandBackPreservesEngineSignal(t *testing.T) {
	base := strings.Repeat("a", 40)
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent, Inputs: inputs}
	sig, zero := 15, 0
	for name, h := range map[string]Handoff{
		"signal":  {Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineSignal: &sig},
		"neither": {Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex},
		"both":    {Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: &zero, EngineSignal: &sig},
	} {
		t.Run(name, func(t *testing.T) {
			jobDir, resDir := t.TempDir(), filepath.Join(t.TempDir(), "res")
			if err := os.MkdirAll(OutDir(jobDir), 0o700); err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(h)
			if err := os.WriteFile(filepath.Join(OutDir(jobDir), HandoffFile), b, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := markUsageAcked(jobDir); err != nil {
				t.Fatal(err)
			}
			code, err := RecoverHandBack(jobDir, resDir, g, result.Env{})
			if name != "signal" {
				if err == nil {
					t.Fatalf("recovered a hand-back naming %s", name)
				}
				return
			}
			if err != nil || code != -1 {
				t.Fatalf("recover: %d %v", code, err)
			}
			m, err := result.ReadMeta(resDir)
			if err != nil {
				t.Fatal(err)
			}
			if m.ExitCode != nil || m.Signal == nil || *m.Signal != 15 || m.AgentReturn == nil {
				t.Fatalf("meta exit %v signal %v return %v", m.ExitCode, m.Signal, m.AgentReturn)
			}
		})
	}
}

// Round 11 (edge case A): handoff.json is agent-writable; an engine exit
// status outside 0..255 or a signal outside 1..128 is no hand-back.
func TestHandBackRejectsOutOfRangeOutcome(t *testing.T) {
	base := strings.Repeat("a", 40)
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent, Inputs: inputs}
	n := func(v int) *int { return &v }
	for name, h := range map[string]Handoff{
		"exit -1":    {EngineExit: n(-1)},
		"exit 256":   {EngineExit: n(256)},
		"signal 0":   {EngineSignal: n(0)},
		"signal -5":  {EngineSignal: n(-5)},
		"signal 129": {EngineSignal: n(129)},
		"exit 255":   {EngineExit: n(255)},   // in range
		"signal 128": {EngineSignal: n(128)}, // in range
	} {
		t.Run(name, func(t *testing.T) {
			h.Base, h.Head, h.BundleSHA256 = base, base, proto.EmptySHA256Hex
			jobDir, resDir := t.TempDir(), filepath.Join(t.TempDir(), "res")
			_ = os.MkdirAll(OutDir(jobDir), 0o700)
			b, _ := json.Marshal(h)
			_ = os.WriteFile(filepath.Join(OutDir(jobDir), HandoffFile), b, 0o600)
			if err := markUsageAcked(jobDir); err != nil {
				t.Fatal(err)
			}
			_, err := RecoverHandBack(jobDir, resDir, g, result.Env{})
			if inRange := strings.HasSuffix(name, "255") || strings.HasSuffix(name, "128"); (err == nil) != inRange {
				t.Fatalf("recover: %v (in range %v)", err, inRange)
			}
		})
	}
}

// Round 11 (edge case A): a pane outcome the result's wire cannot carry
// (an exit status outside 0..255, a signal <= 0) is no outcome:
// sandbox_failed, neither exit_code nor signal. A pane seen ending on a
// signal and then reporting an exit status keeps one of the two.
func TestOutOfRangeExitIsSandboxFailed(t *testing.T) {
	n := func(v int) *int { return &v }
	for name, api := range map[string]*rangeHerdr{
		"exit 300":  {exit: n(300)},
		"exit -1":   {exit: n(-1)},
		"signal 0":  {sig: n(0)},
		"signal -5": {sig: n(-5)},
		"both":      {sig: n(9), thenExit: n(0)},
	} {
		t.Run(name, func(t *testing.T) {
			exec := newRangeExec(t, api)
			resDir := t.TempDir()
			job, err := exec.Start(&proto.Grant{V: 1, JobID: "agent-rng0000001", LeaseEpoch: 3, NodeID: "node1", Kind: proto.JobKindAgent,
				Cost: map[string]int64{"agent_claude": 1}, Inputs: json.RawMessage(`{"engine":"claude","terminal":"ts"}`)}, resDir)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-job.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("job never settled")
			}
			m, err := result.ReadMeta(resDir)
			if err != nil {
				t.Fatal(err)
			}
			if name == "both" {
				if (m.ExitCode == nil) == (m.Signal == nil) {
					t.Fatalf("exit %v signal %v: want exactly one", m.ExitCode, m.Signal)
				}
				return
			}
			if m.ExitCode != nil || m.Signal != nil || m.WrapperError != result.WrapSandboxFailed {
				t.Fatalf("exit %v signal %v wrapper_error %q", m.ExitCode, m.Signal, m.WrapperError)
			}
		})
	}
}

// rangeHerdr runs no engine: its pane lives two samples, then ends with
// exit or sig (and, when thenExit is set, reports that exit status to
// every later look).
type rangeHerdr struct {
	exit, sig, thenExit *int
	calls               atomic.Int64
}

func (h *rangeHerdr) ServerStatus(context.Context) (ServerStatus, error) { return ServerStatus{}, nil }
func (h *rangeHerdr) ListTerminals(context.Context) ([]string, error)    { return nil, nil }
func (h *rangeHerdr) ReadTerminal(context.Context, string, int) (string, error) {
	return "", nil
}
func (h *rangeHerdr) SendText(context.Context, string, string) error { return nil }
func (h *rangeHerdr) RunTerminal(context.Context, RunTerminalReq) (string, error) {
	return "a-rng", nil
}
func (h *rangeHerdr) KillTerminal(context.Context, string) error { return nil }
func (h *rangeHerdr) GetTerminal(_ context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	switch c := h.calls.Add(1); {
	case c < 3:
		return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 7171}, nil
	case c > 3 && h.thenExit != nil:
		return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Exit: h.thenExit}, nil
	}
	return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Exit: h.exit, Signal: h.sig}, nil
}

func newRangeExec(t *testing.T, api HerdrAPI) *Executor {
	t.Helper()
	e, err := New(Config{
		WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_claude": 1}, Engines: map[string]string{"claude": "claude"},
		Herdr: api, PollInterval: 10 * time.Millisecond,
		ProcessAlive: func(int) bool { return false }, ProcessStartID: func(int) (string, bool) { return "", false },
		KillProcessGroup: func(int, string, syscall.Signal) error { return nil },
		ReapJobProcesses: func(ReapQuery) (int, error) { return 0, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// endAsHerdr reports the engine's pane, once it ended, as end (spawn-hc's
// view of how it ended).
type endAsHerdr struct {
	*procHerdr
	end agentobs.HerdrTerminalInfo
}

func (h *endAsHerdr) GetTerminal(ctx context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	info, err := h.procHerdr.GetTerminal(ctx, addr)
	if err == nil && !info.Alive {
		end := h.end
		end.Address = addr
		return end, nil
	}
	return info, err
}

// r2End runs one runtime-2 job whose pane spawn-hc reports ended as end,
// the usage acknowledged; it returns the metadata and whether usage.acked
// was written.
func r2End(t *testing.T, end agentobs.HerdrTerminalInfo) (string, bool) {
	t.Helper()
	r2Wrap = func(p *procHerdr) HerdrAPI { return &endAsHerdr{procHerdr: p, end: end} }
	t.Cleanup(func() { r2Wrap = nil })
	var gw r2Gateway
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	return meta, gw.acked
}

// Review round 11 (P1-5): spawn-hc's terminal.get answering {"alive":false}
// or {"running":false} with no state, reason, exit or signal (both decode
// to a bare "not alive") is no outcome: no exit code 0 is made up; the run
// is sandbox_failed, with no usage.acked and no agent_return.
func TestRuntime2BareNotAliveIsNoOutcome(t *testing.T) {
	meta, acked := r2End(t, agentobs.HerdrTerminalInfo{Alive: false})
	if !strings.Contains(meta, `"exit_code":null`) || !strings.Contains(meta, `"signal":null`) ||
		!strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) || strings.Contains(meta, `"agent_return"`) || acked {
		t.Fatalf("acked=%v meta=%s", acked, meta)
	}
}

// Review round 11 (P2-6): a pane outcome out of the result's range (an exit
// status outside 0..255, a signal outside 1..128, as the hand-back's) is
// caught before the commit point: sandbox_failed, neither exit_code nor
// signal, no usage.acked, no agent_return.
func TestRuntime2PaneOutcomeOutOfRangeNeverCommits(t *testing.T) {
	n := func(v int) *int { return &v }
	for name, end := range map[string]agentobs.HerdrTerminalInfo{
		"exit 256":   {State: "finished", Exit: n(256)},
		"exit -1":    {State: "finished", Exit: n(-1)},
		"signal 129": {State: "finished", Signal: n(129)},
		"signal 0":   {State: "finished", Signal: n(0)},
	} {
		t.Run(name, func(t *testing.T) {
			meta, acked := r2End(t, end)
			if !strings.Contains(meta, `"exit_code":null`) || !strings.Contains(meta, `"signal":null`) ||
				!strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) || strings.Contains(meta, `"agent_return"`) || acked {
				t.Fatalf("acked=%v meta=%s", acked, meta)
			}
		})
	}
}

// Review round 11 (P2-6): an outcome out of range on a run a kill reason
// ended is dropped, and the reason stands: timed_out stays timed_out (no
// wrapper error), the watchdog's kill stays tmpfs_budget_exceeded.
func TestRuntime2OutOfRangeOutcomeKeepsKillReason(t *testing.T) {
	n := func(v int) *int { return &v }
	for _, name := range []string{"timed_out", "watchdog"} {
		t.Run(name, func(t *testing.T) {
			r2EngineExtra = `sleep 3`
			if name == "timed_out" {
				r2Grant = func(g *proto.Grant) { g.TimeoutS = 1 }
			} else {
				r2Config = onlyPaneKills
				r2Start = func(j *Job) {
					go func() {
						time.Sleep(400 * time.Millisecond)
						j.Cancel(watchdog.Reason)
					}()
				}
			}
			t.Cleanup(func() { r2EngineExtra, r2Grant, r2Config, r2Start = "", nil, nil, nil })
			meta, acked := r2End(t, agentobs.HerdrTerminalInfo{State: "finished", Signal: n(129)})
			if !strings.Contains(meta, `"exit_code":null`) || !strings.Contains(meta, `"signal":null`) ||
				strings.Contains(meta, `"agent_return"`) || acked {
				t.Fatalf("acked=%v meta=%s", acked, meta)
			}
			if name == "timed_out" {
				if !strings.Contains(meta, `"timed_out":true`) || strings.Contains(meta, `"wrapper_error"`) {
					t.Fatalf("meta=%s", meta)
				}
				return
			}
			if !strings.Contains(meta, `"wrapper_error":"`+result.WrapTmpfsBudgetExceeded+`"`) || strings.Contains(meta, `"timed_out":true`) {
				t.Fatalf("meta=%s", meta)
			}
		})
	}
}

// Review round 11 (P2-7): a persisted meta.json whose outcome upstream
// would refuse is no result: PersistedResult rejects it, and recovery
// rebuilds the result from the acknowledged hand-back instead.
func TestPersistedResultRejectsInvalidOutcome(t *testing.T) {
	n := func(v int) *int { return &v }
	logText := []byte("done\n")
	write := func(dir string, m result.Meta) {
		m.V, m.JobID, m.LeaseEpoch = 1, "agent-0123456789", 2
		m.LogBytes, m.StdoutBytes, m.LogSHA256 = int64(len(logText)), int64(len(logText)), proto.SHA256Hex(logText)
		line, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := result.WriteMeta(dir, line); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "log"), logText, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, m := range map[string]result.Meta{
		"exit 300":         {ExitCode: n(300)},
		"signal 129":       {Signal: n(129)},
		"exit and signal":  {ExitCode: n(0), Signal: n(9)},
		"no outcome":       {},
		"timed and fenced": {TimedOut: true, SelfFenced: true},
	} {
		dir := t.TempDir()
		write(dir, m)
		if _, ok := PersistedResult(dir, "agent-0123456789", 2); ok {
			t.Errorf("%s: an invalid persisted result counted", name)
		}
	}
	dir := t.TempDir()
	write(dir, result.Meta{WrapperError: result.WrapSandboxFailed})
	if code, ok := PersistedResult(dir, "agent-0123456789", 2); !ok || code != -1 {
		t.Fatalf("a sandbox_failed result: %d %v", code, ok)
	}

	base := strings.Repeat("a", 40)
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent, Inputs: inputs}
	jobDir, resDir := t.TempDir(), t.TempDir()
	write(resDir, result.Meta{ExitCode: n(300)})
	_ = os.MkdirAll(OutDir(jobDir), 0o700)
	b, _ := json.Marshal(Handoff{EngineExit: n(7), Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex})
	_ = os.WriteFile(filepath.Join(OutDir(jobDir), HandoffFile), b, 0o600)
	if err := markUsageAcked(jobDir); err != nil {
		t.Fatal(err)
	}
	code, err := RecoverHandBack(jobDir, resDir, g, result.Env{})
	if err != nil || code != 7 {
		t.Fatalf("recover over an invalid persisted result: %d %v", code, err)
	}
	if m, err := result.ReadMeta(resDir); err != nil || m.ExitCode == nil || *m.ExitCode != 7 || m.Validate() != nil {
		t.Fatalf("rebuilt meta %+v %v", m, err)
	}
}
