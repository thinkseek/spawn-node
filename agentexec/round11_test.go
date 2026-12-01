package agentexec

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
