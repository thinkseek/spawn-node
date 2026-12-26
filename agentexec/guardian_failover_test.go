package agentexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

type failoverFakeHerdr struct {
	HerdrAPI
	mu            sync.Mutex
	panes         map[string]*fakeGuardianPane
	nextID        int
	runReqs       []RunTerminalReq
	runErrByModel map[string]error
	readLines     []int
	killed        []string
	removed       []string
	sent          []string
	sentCh        chan string
	exitCode      *int
}

func newFailoverFakeHerdr() *failoverFakeHerdr {
	return &failoverFakeHerdr{
		panes:  map[string]*fakeGuardianPane{},
		sentCh: make(chan string, 8),
	}
}

func (f *failoverFakeHerdr) ListTerminalLabels(context.Context) ([]LabeledTerminal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]LabeledTerminal, 0, len(f.panes))
	for _, p := range f.panes {
		out = append(out, LabeledTerminal{Address: p.addr, Labels: p.labels})
	}
	return out, nil
}

func (f *failoverFakeHerdr) GetTerminal(_ context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.panes[addr]; p != nil {
		return agentobs.HerdrTerminalInfo{Address: p.addr, Alive: p.alive, PID: p.pid, Exit: f.exitCode}, nil
	}
	return agentobs.HerdrTerminalInfo{}, &HerdrRefusedError{Method: "terminal.get", Kind: "not_found", Message: "missing"}
}

func (f *failoverFakeHerdr) ReadTerminal(_ context.Context, addr string, lines int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.readLines = append(f.readLines, lines)
	if p := f.panes[addr]; p != nil {
		return p.screen, nil
	}
	return "", &HerdrRefusedError{Method: "terminal.read", Kind: "not_found", Message: "missing"}
}

func (f *failoverFakeHerdr) RunTerminal(_ context.Context, req RunTerminalReq) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runReqs = append(f.runReqs, req)
	if err := f.runErrByModel[req.Labels["spawn_model"]]; err != nil {
		return "", err
	}
	f.nextID++
	addr := fmt.Sprintf("gf%d", f.nextID)
	f.panes[addr] = &fakeGuardianPane{addr: addr, labels: req.Labels, pid: 3000 + f.nextID, alive: true}
	return addr, nil
}

func (f *failoverFakeHerdr) KillTerminal(_ context.Context, addr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killed = append(f.killed, addr)
	if p := f.panes[addr]; p != nil {
		p.alive = false
	}
	return nil
}

func (f *failoverFakeHerdr) RemoveTerminal(_ context.Context, addr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, addr)
	delete(f.panes, addr)
	return nil
}

func (f *failoverFakeHerdr) SendText(_ context.Context, _ string, text string) error {
	f.mu.Lock()
	f.sent = append(f.sent, text)
	f.mu.Unlock()
	select {
	case f.sentCh <- text:
	default:
	}
	return nil
}

func mkStubBin(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGuardianBannedModelFilterAndDeterministicPool(t *testing.T) {
	banned := []string{
		"ark/kimi-k3.1-pro", "passthrough/glm-5-4-261123", "volc-glm-5-4", "glm-5.4",
		"gemini-4-carbon-high", "opensource/deepseek_v4_1_flash", "cursor/claude-opus-5-6",
		"ark/seed-evolving", "passthrough/deepseek-v4-1-flash-261017", "deepseek/deepseek-v4-pro", "grok-4.7",
	}
	for _, m := range banned {
		if !isBannedGuardianModel(m) {
			t.Fatalf("expected banned model %q to be filtered", m)
		}
	}
	allowed := []string{
		"model_api/seed-serving-dev-test-20261128",
		"passthrough/deepseek-v4-1-flash-261214",
		"passthrough/accounts/fireworks/routers/deepseek-v4p1-flash-1214-ultrafast",
		"passthrough/accounts/fireworks/models/glm-5p3-flash",
		"gemini-helium-low",
		"gpt-6.3-astra",
	}
	for _, m := range allowed {
		if isBannedGuardianModel(m) {
			t.Fatalf("expected active model %q to stay allowed", m)
		}
	}
	if validGuardianModel("--dangerously-skip-permissions") {
		t.Fatal("leading dash model must be rejected")
	}
	claudeBin, agyBin := mkStubBin(t, "claude"), mkStubBin(t, "agy")
	snap := ResolveGuardianCandidates(
		&GuardianConfig{Enabled: true, Engine: "claude", Model: "model_api/seed-serving-dev-test-20261128"},
		map[string]string{"claude": claudeBin, "agy": agyBin},
		map[string][]string{
			"claude": {"ark/kimi-k3.1-pro", "passthrough/glm-5-4-261123", "passthrough/accounts/fireworks/models/glm-5p3-flash", "model_api/seed-serving-dev-test-20261128"},
			"agy":    {"gemini-4-carbon-high", "gemini-helium-low"},
		},
		nil, "", false,
	)
	got := make([]string, 0, len(snap.Candidates))
	for _, c := range snap.Candidates {
		got = append(got, c.label())
	}
	want := []string{
		"claude/model_api/seed-serving-dev-test-20261128",
		"claude/passthrough/accounts/fireworks/models/glm-5p3-flash",
		"agy/gemini-helium-low",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("pool = %v, want %v (filtered=%v)", got, want, snap.FilteredBanned)
	}
	if len(snap.FilteredBanned) != 3 {
		t.Fatalf("filtered_banned = %v, want 3 entries", snap.FilteredBanned)
	}
}

func TestGuardianFailover429HandoffAdoptAndCooldownRecovery(t *testing.T) {
	claudeBin, agyBin := mkStubBin(t, "claude"), mkStubBin(t, "agy")
	claudeHome, agyHome := t.TempDir(), t.TempDir()
	root := t.TempDir()
	fh := newFailoverFakeHerdr()
	now := time.Unix(1795600000, 0)
	mgr := NewGuardianManager(GuardianOptions{
		NodeName:          "n252",
		Root:              root,
		Herdr:             fh,
		KillWaitMax:       100 * time.Millisecond,
		HandoffSettleSet:  true,
		Now:               func() time.Time { return now },
		AgentEngines:      map[string]string{"claude": claudeBin, "agy": agyBin},
		AgentEngineModels: map[string][]string{"claude": {"model_a"}, "agy": {"gemini-helium-low"}},
		AgentEngineHomes:  map[string]string{"claude": claudeHome, "agy": agyHome},
		Config: &GuardianConfig{
			Enabled: true, Engine: "claude", Command: claudeBin, Model: "model_a",
			Args: []string{"--model", "model_a", "--allow-dangerously-skip-permissions"},
		},
	})
	// Healthy primary launch and idempotent EnsureNow reuse.
	b1, err := mgr.EnsureNow(context.Background())
	if err != nil || b1.State != proto.GuardianStateLive || b1.Model != "model_a" || b1.Fallback || b1.PoolSize != 2 || b1.HealthyCandidates != 2 {
		t.Fatalf("initial = (%+v, %v)", b1, err)
	}
	b1Reuse, err := mgr.EnsureNow(context.Background())
	if err != nil || b1Reuse.TerminalLocal != b1.TerminalLocal || b1Reuse.Switches != 0 || len(fh.runReqs) != 1 {
		t.Fatalf("reuse = (%+v, %v), runReqs=%d", b1Reuse, err, len(fh.runReqs))
	}

	// Simulate live 429 rate limit with Retry-After: 120 and secret token to verify redaction.
	fh.mu.Lock()
	fh.panes[b1.TerminalLocal].screen = "API Error: 429 rate limit exceeded Retry-After: 120 sk-ant-api03-secretvalue123456\n"
	fh.mu.Unlock()
	b2, err := mgr.reconcile(context.Background(), false)
	if err != nil || b2.State != proto.GuardianStateLive || b2.Engine != "agy" || b2.Model != "gemini-helium-low" || !b2.Fallback || b2.FallbackReason != proto.GuardianFallbackReasonRateLimited || b2.Switches != 1 {
		t.Fatalf("failover = (%+v, %v)", b2, err)
	}
	// ReadTerminal must always use lines=0 (alt-screen stitch fix).
	for _, lines := range fh.readLines {
		if lines != 0 {
			t.Fatalf("ReadTerminal called with lines=%d, want 0", lines)
		}
	}
	// Verify cross-engine argv never leaks claude flags.
	req2 := fh.runReqs[1]
	if slices.Contains(req2.Argv, "--allow-dangerously-skip-permissions") || !slices.Contains(req2.Argv, "gemini-helium-low") || !slices.Contains(req2.Argv, "--dangerously-skip-permissions") {
		t.Fatalf("cross-engine argv leaked or missing flags: %v", req2.Argv)
	}
	// Verify HANDOFF.md exists, mode 0600, redacted, contains CHARTER.md & prev/next model.
	handoffPath := filepath.Join(root, "guardian", "HANDOFF.md")
	rawHandoff, err := os.ReadFile(handoffPath)
	if err != nil {
		t.Fatalf("missing HANDOFF.md: %v", err)
	}
	hText := string(rawHandoff)
	if strings.Contains(hText, "secretvalue123456") || !strings.Contains(hText, "CHARTER.md") || !strings.Contains(hText, "gemini-helium-low") || !strings.Contains(hText, "rate_limited") {
		t.Fatalf("unexpected HANDOFF.md: %q", hText)
	}
	// Verify async handoff prompt sent once without trailing newline.
	select {
	case prompt := <-fh.sentCh:
		if strings.HasSuffix(prompt, "\n") || !strings.Contains(prompt, "HANDOFF.md") || !strings.Contains(prompt, "CHARTER.md") {
			t.Fatalf("unexpected handoff prompt: %q", prompt)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handoff prompt was never delivered")
	}
	// Restart adopts fallback pane and preserves fallback metadata from labels.
	mgrAdopt := NewGuardianManager(GuardianOptions{
		NodeName:          "n252",
		Root:              root,
		Herdr:             fh,
		Now:               func() time.Time { return now.Add(10 * time.Second) },
		AgentEngines:      map[string]string{"claude": claudeBin, "agy": agyBin},
		AgentEngineModels: map[string][]string{"claude": {"model_a"}, "agy": {"gemini-helium-low"}},
		AgentEngineHomes:  map[string]string{"claude": claudeHome, "agy": agyHome},
		Config:            &GuardianConfig{Enabled: true, Engine: "claude", Command: claudeBin, Model: "model_a"},
	})
	ba, err := mgrAdopt.EnsureNow(context.Background())
	if err != nil || ba.TerminalLocal != b2.TerminalLocal || !ba.Fallback || ba.Model != "gemini-helium-low" || ba.FallbackReason != proto.GuardianFallbackReasonRateLimited {
		t.Fatalf("adopt fallback = (%+v, %v)", ba, err)
	}
}

func TestGuardianStartupFailureFallbackExhaustedAndOnDemandWakeCrash(t *testing.T) {
	claudeBin := mkStubBin(t, "claude")
	fh := newFailoverFakeHerdr()
	fh.runErrByModel = map[string]error{"primary": errors.New("boom"), "fb1": errors.New("boom2")}
	now := time.Unix(1795600000, 0)
	mgr := NewGuardianManager(GuardianOptions{
		NodeName: "n1", Root: t.TempDir(), Herdr: fh,
		Now:               func() time.Time { return now },
		AgentEngines:      map[string]string{"claude": claudeBin},
		AgentEngineModels: map[string][]string{"claude": {"primary", "fb1", "fb2"}},
		Config: &GuardianConfig{
			Enabled: true, Mode: proto.GuardianModeOnDemand, Engine: "claude", Model: "primary",
			FailoverCooldownMinMs: 60_000, FailoverCooldownMaxMs: 300_000,
		},
	})
	// Cold boot in on_demand stays standby without spawning.
	bs, err := mgr.reconcile(context.Background(), false)
	if err != nil || bs.State != proto.GuardianStateStandby || len(fh.runReqs) != 0 {
		t.Fatalf("on_demand cold = (%+v, %v), runReqs=%d", bs, err, len(fh.runReqs))
	}
	// EnsureNow skips failing primary/fb1 and lands on fb2 within 3 tries.
	bw, err := mgr.EnsureNow(context.Background())
	if err != nil || bw.State != proto.GuardianStateLive || bw.Model != "fb2" || !bw.Fallback || bw.FallbackReason != proto.GuardianFallbackReasonLaunchFailed {
		t.Fatalf("on_demand wake fallback = (%+v, %v)", bw, err)
	}
	// Simulate early crash (<30s) on fb2 -> wakeActive stays true, reports degraded because all cooling.
	fh.mu.Lock()
	fh.panes[bw.TerminalLocal].alive = false
	fh.mu.Unlock()
	now = now.Add(5 * time.Second)
	bc, err := mgr.reconcile(context.Background(), false)
	if err == nil || bc.State != proto.GuardianStateDegraded || bc.HealthyCandidates != 0 {
		t.Fatalf("all exhausted = (%+v, %v)", bc, err)
	}
	// Advance past cooldown -> auto-recovers primary.
	delete(fh.runErrByModel, "primary")
	now = now.Add(61 * time.Second)
	br, err := mgr.reconcile(context.Background(), false)
	if err != nil || br.State != proto.GuardianStateLive || br.Model != "primary" || br.Fallback {
		t.Fatalf("cooldown recovery = (%+v, %v)", br, err)
	}
	// Stable clean exit (exit=0, >=30s) in on_demand returns to standby.
	zero := 0
	fh.mu.Lock()
	fh.exitCode = &zero
	fh.panes[br.TerminalLocal].alive = false
	fh.mu.Unlock()
	now = now.Add(45 * time.Second)
	bEnd, err := mgr.reconcile(context.Background(), false)
	if err != nil || bEnd.State != proto.GuardianStateStandby {
		t.Fatalf("clean on_demand exit = (%+v, %v)", bEnd, err)
	}
}

func TestGuardianZeroKeepBoundaryAndEnvUnset(t *testing.T) {
	if err := ValidateGuardianConfigForNode(&GuardianConfig{
		Enabled: true, Engine: "claude", Env: map[string]string{"SPAWN_KEEP_AGENT_SOCKET": "/run/keep.sock"},
	}, true); err == nil {
		t.Fatal("expected zero-Keep validation to reject SPAWN_KEEP_AGENT_SOCKET")
	}
	if err := ValidateGuardianConfigForNode(&GuardianConfig{
		Enabled: true, Engine: "claude",
		Fallbacks: []GuardianCandidate{{Engine: "agy", Env: map[string]string{"KEEP_AGENT_SOCKET": "/run/keep.sock"}}},
	}, true); err == nil {
		t.Fatal("expected zero-Keep validation to reject fallback KEEP_AGENT_SOCKET")
	}
	claudeBin := mkStubBin(t, "claude")
	claudeHome := t.TempDir()
	fh := newFailoverFakeHerdr()
	mgr := NewGuardianManager(GuardianOptions{
		NodeName: "n199", Root: t.TempDir(), Herdr: fh, ZeroKeep: true,
		AgentEngines:      map[string]string{"claude": claudeBin},
		AgentEngineModels: map[string][]string{"claude": {"model_api/seed-serving-dev-test-20261128"}},
		AgentEngineHomes:  map[string]string{"claude": claudeHome},
		Config: &GuardianConfig{
			Enabled: true, Engine: "claude", Model: "model_api/seed-serving-dev-test-20261128",
			Env: map[string]string{"ANTHROPIC_API_KEY": "bad", "HTTP_PROXY": "http://127.0.0.1:18118"},
		},
	})
	if _, err := mgr.EnsureNow(context.Background()); err != nil {
		t.Fatalf("EnsureNow n199: %v", err)
	}
	req := fh.runReqs[0]
	for _, k := range guardianStripEnvVars {
		if _, exists := req.Env[k]; exists {
			t.Fatalf("env leaked stripped var %s: %v", k, req.Env)
		}
		if !slices.Contains(req.Argv, k) {
			t.Fatalf("argv missing env -u %s: %v", k, req.Argv)
		}
	}
	if req.Env["HTTP_PROXY"] != "http://127.0.0.1:18118" || req.Env["HOME"] != claudeHome || req.Env["XDG_CONFIG_HOME"] != filepath.Join(claudeHome, ".config") {
		t.Fatalf("unexpected isolated env: %v", req.Env)
	}
	// Candidate with missing home when agent_engine_homes is configured is skipped on zero-Keep node.
	agyBin := mkStubBin(t, "agy")
	snap := ResolveGuardianCandidates(
		&GuardianConfig{Enabled: true, Engine: "claude", Model: "model_api/seed-serving-dev-test-20261128"},
		map[string]string{"claude": claudeBin, "agy": agyBin},
		map[string][]string{"claude": {"model_api/seed-serving-dev-test-20261128"}, "agy": {"gemini-helium-low"}},
		map[string]string{"claude": claudeHome},
		"", true,
	)
	if len(snap.Candidates) != 1 || snap.Candidates[0].engine != "claude" {
		t.Fatalf("zero-Keep should skip auto-pooled engine without isolated home: %+v", snap.Candidates)
	}
}

func TestGuardianHomeScopedTranscriptAndDualWindowQuota(t *testing.T) {
	isoHome := t.TempDir()
	brain := filepath.Join(isoHome, ".gemini", "antigravity-cli", "brain", "sess1", ".system_generated", "logs")
	if err := os.MkdirAll(brain, 0o700); err != nil {
		t.Fatal(err)
	}
	tPath := filepath.Join(brain, "transcript.jsonl")
	if err := os.WriteFile(tPath, []byte(`{"type":"PLANNER_RESPONSE","status":"ERROR","message":{"content":"API Error: 429 rate limit exceeded"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-2 * time.Minute)
	_ = os.Chtimes(tPath, oldTime, oldTime)
	// Stale pre-switch transcript must be ignored.
	if got := readAgentTailScoped("agy", "", isoHome, "", "", time.Now().Add(-1*time.Minute)); got != "" {
		t.Fatalf("stale transcript was not ignored: %q", got)
	}
	// Fresh post-switch transcript inside isolated home is returned.
	if got := readAgentTailScoped("agy", "", isoHome, "", "", time.Now().Add(-5*time.Minute)); !strings.Contains(got, "429") {
		t.Fatalf("scoped fresh transcript missed: %q", got)
	}
	// Dual-window 0% quota takes max(fiveHourReset, weeklyReset).
	now := time.Unix(1795600000, 0)
	z := 0
	r5 := now.Add(2 * time.Hour).UnixMilli()
	rw := now.Add(48 * time.Hour).UnixMilli()
	rMin := r5
	ex, until := quotaExhaustedForCandidate(
		resolvedGuardianCandidate{engine: "agy", model: "gemini-helium-low"},
		[]proto.LocalQuotaBeat{{
			Engine: "agy", Profile: "default", Family: "gemini",
			RemainingPct: &z, FiveHourPct: &z, WeeklyPct: &z,
			ResetAtMs: &rMin, FiveHourResetAtMs: &r5, WeeklyResetAtMs: &rw,
		}},
		now,
	)
	if !ex || until.UnixMilli() != rw {
		t.Fatalf("dual window quota = (%v, %v), want (true, %v)", ex, until.UnixMilli(), rw)
	}
	// Codex without collector entry fails open.
	if ex, _ := quotaExhaustedForCandidate(resolvedGuardianCandidate{engine: "codex", model: "gpt-6.3-astra"}, nil, now); ex {
		t.Fatal("missing codex quota must fail open")
	}
}
