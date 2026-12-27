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
	sentCh        chan string
	exitCode      *int
}

func newFailoverFakeHerdr() *failoverFakeHerdr {
	return &failoverFakeHerdr{panes: map[string]*fakeGuardianPane{}, sentCh: make(chan string, 8)}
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
	if p := f.panes[addr]; p != nil {
		p.alive = false
	}
	f.mu.Unlock()
	return nil
}
func (f *failoverFakeHerdr) RemoveTerminal(_ context.Context, addr string) error {
	f.mu.Lock()
	delete(f.panes, addr)
	f.mu.Unlock()
	return nil
}
func (f *failoverFakeHerdr) SendText(_ context.Context, _, text string) error {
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
	for _, m := range []string{"ark/kimi-k3.1-pro", "passthrough/glm-5-4-261123", "volc-glm-5-4", "glm-5.4", "gemini-4-carbon-high", "opensource/deepseek_v4_1_flash", "cursor/claude-opus-5-6", "ark/seed-evolving", "passthrough/deepseek-v4-1-flash-261017", "deepseek/deepseek-v4-pro", "grok-4.7"} {
		if !isBannedGuardianModel(m) {
			t.Fatalf("banned %q not filtered", m)
		}
	}
	for _, m := range []string{"model_api/seed-serving-dev-test-20261128", "passthrough/deepseek-v4-1-flash-261214", "passthrough/accounts/fireworks/routers/deepseek-v4p1-flash-1214-ultrafast", "passthrough/accounts/fireworks/models/glm-5p3-flash", "gemini-helium-low", "gpt-6.3-astra"} {
		if isBannedGuardianModel(m) {
			t.Fatalf("active %q wrongly filtered", m)
		}
	}
	if validGuardianModel("--dangerously-skip-permissions") {
		t.Fatal("leading dash model accepted")
	}
	snap := ResolveGuardianCandidates(
		&GuardianConfig{Enabled: true, Engine: "claude", Model: "model_api/seed-serving-dev-test-20261128"},
		map[string]string{"claude": mkStubBin(t, "claude"), "agy": mkStubBin(t, "agy")},
		map[string][]string{"claude": {"ark/kimi-k3.1-pro", "passthrough/glm-5-4-261123", "passthrough/accounts/fireworks/models/glm-5p3-flash", "model_api/seed-serving-dev-test-20261128"}, "agy": {"gemini-4-carbon-high", "gemini-helium-low"}},
		nil, "", false,
	)
	got := make([]string, len(snap.Candidates))
	for i, c := range snap.Candidates {
		got[i] = c.label()
	}
	want := []string{"claude/model_api/seed-serving-dev-test-20261128", "claude/passthrough/accounts/fireworks/models/glm-5p3-flash", "agy/gemini-helium-low"}
	if !slices.Equal(got, want) || len(snap.FilteredBanned) != 3 {
		t.Fatalf("pool=%v want=%v banned=%v", got, want, snap.FilteredBanned)
	}
}

func TestGuardianFailover429HandoffAdoptAndCrashReason(t *testing.T) {
	claudeBin, agyBin := mkStubBin(t, "claude"), mkStubBin(t, "agy")
	claudeHome, agyHome, root := t.TempDir(), t.TempDir(), t.TempDir()
	fh, now := newFailoverFakeHerdr(), time.Unix(1795600000, 0)
	opts := GuardianOptions{
		NodeName: "n252", Root: root, Herdr: fh, KillWaitMax: 100 * time.Millisecond, HandoffSettleSet: true,
		Now: func() time.Time { return now }, AgentEngines: map[string]string{"claude": claudeBin, "agy": agyBin},
		AgentEngineModels: map[string][]string{"claude": {"model_a"}, "agy": {"gemini-helium-low"}},
		AgentEngineHomes:  map[string]string{"claude": claudeHome, "agy": agyHome},
		Config:            &GuardianConfig{Enabled: true, Engine: "claude", Command: claudeBin, Model: "model_a", Args: []string{"--model", "model_a", "--allow-dangerously-skip-permissions"}},
	}
	mgr := NewGuardianManager(opts)
	b1, err := mgr.EnsureNow(context.Background())
	if err != nil || b1.State != proto.GuardianStateLive || b1.Model != "model_a" || b1.Fallback || b1.PoolSize != 2 {
		t.Fatalf("initial=(%+v,%v)", b1, err)
	}
	if b1r, rerr := mgr.EnsureNow(context.Background()); rerr != nil || b1r.TerminalLocal != b1.TerminalLocal || len(fh.runReqs) != 1 {
		t.Fatalf("reuse=(%+v,%v) reqs=%d", b1r, rerr, len(fh.runReqs))
	}
	fh.mu.Lock()
	fh.panes[b1.TerminalLocal].screen = "API Error: 429 rate limit exceeded Retry-After: 120 sk-ant-api03-secretvalue123456\n"
	fh.mu.Unlock()
	b2, err := mgr.reconcile(context.Background(), false)
	if err != nil || b2.Engine != "agy" || b2.Model != "gemini-helium-low" || !b2.Fallback || b2.FallbackReason != proto.GuardianFallbackReasonRateLimited || b2.Switches != 1 {
		t.Fatalf("429 failover=(%+v,%v)", b2, err)
	}
	if slices.ContainsFunc(fh.readLines, func(l int) bool { return l != 0 }) {
		t.Fatalf("ReadTerminal lines=%v want all 0", fh.readLines)
	}
	if req2 := fh.runReqs[1]; slices.Contains(req2.Argv, "--allow-dangerously-skip-permissions") || !slices.Contains(req2.Argv, "gemini-helium-low") {
		t.Fatalf("cross-engine argv=%v", req2.Argv)
	}
	if raw, rerr := os.ReadFile(filepath.Join(root, "guardian", "HANDOFF.md")); rerr != nil || strings.Contains(string(raw), "secretvalue123456") || !strings.Contains(string(raw), "CHARTER.md") || !strings.Contains(string(raw), "rate_limited") {
		t.Fatalf("HANDOFF.md err=%v body=%q", rerr, string(raw))
	}
	select {
	case p := <-fh.sentCh:
		if strings.HasSuffix(p, "\n") || !strings.Contains(p, "HANDOFF.md") {
			t.Fatalf("bad handoff prompt=%q", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing handoff prompt")
	}
	opts.Now = func() time.Time { return now.Add(10 * time.Second) }
	if ba, aerr := NewGuardianManager(opts).EnsureNow(context.Background()); aerr != nil || ba.TerminalLocal != b2.TerminalLocal || !ba.Fallback || ba.FallbackReason != proto.GuardianFallbackReasonRateLimited {
		t.Fatalf("adopt=(%+v,%v)", ba, aerr)
	}
	// Early process crash (<30s) with healthy backup must emit process_crashed and increment switches.
	fhCrash := newFailoverFakeHerdr()
	cNow := now
	crashMgr := NewGuardianManager(GuardianOptions{
		NodeName: "n252", Root: t.TempDir(), Herdr: fhCrash, Now: func() time.Time { return cNow },
		AgentEngines: map[string]string{"claude": claudeBin, "agy": agyBin}, AgentEngineModels: map[string][]string{"claude": {"model_a"}, "agy": {"gemini-helium-low"}},
		Config: &GuardianConfig{Enabled: true, Engine: "claude", Model: "model_a"},
	})
	bc1, err := crashMgr.EnsureNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	fhCrash.mu.Lock()
	fhCrash.panes[bc1.TerminalLocal].alive = false
	fhCrash.mu.Unlock()
	cNow = cNow.Add(5 * time.Second)
	bc2, err := crashMgr.reconcile(context.Background(), false)
	if err != nil || bc2.Engine != "agy" || !bc2.Fallback || bc2.FallbackReason != proto.GuardianFallbackReasonProcessCrashed || bc2.Switches != 1 {
		t.Fatalf("crash failover=(%+v,%v)", bc2, err)
	}
}

func TestGuardianStartupFailureExhaustedOnDemandAndRecovery(t *testing.T) {
	fh, now := newFailoverFakeHerdr(), time.Unix(1795600000, 0)
	fh.runErrByModel = map[string]error{"primary": errors.New("boom"), "fb1": errors.New("boom2")}
	mgr := NewGuardianManager(GuardianOptions{
		NodeName: "n1", Root: t.TempDir(), Herdr: fh, Now: func() time.Time { return now },
		AgentEngines: map[string]string{"claude": mkStubBin(t, "claude")}, AgentEngineModels: map[string][]string{"claude": {"primary", "fb1", "fb2"}},
		Config: &GuardianConfig{Enabled: true, Mode: proto.GuardianModeOnDemand, Engine: "claude", Model: "primary", FailoverCooldownMinMs: 60_000, FailoverCooldownMaxMs: 300_000},
	})
	if bs, err := mgr.reconcile(context.Background(), false); err != nil || bs.State != proto.GuardianStateStandby || len(fh.runReqs) != 0 {
		t.Fatalf("cold=(%+v,%v) reqs=%d", bs, err, len(fh.runReqs))
	}
	bw, err := mgr.EnsureNow(context.Background())
	if err != nil || bw.Model != "fb2" || !bw.Fallback || bw.FallbackReason != proto.GuardianFallbackReasonLaunchFailed {
		t.Fatalf("wake=(%+v,%v)", bw, err)
	}
	fh.mu.Lock()
	fh.panes[bw.TerminalLocal].alive = false
	fh.mu.Unlock()
	now = now.Add(5 * time.Second)
	if bc, cerr := mgr.reconcile(context.Background(), false); cerr == nil || bc.State != proto.GuardianStateDegraded || bc.HealthyCandidates != 0 {
		t.Fatalf("exhausted=(%+v,%v)", bc, cerr)
	}
	delete(fh.runErrByModel, "primary")
	now = now.Add(61 * time.Second)
	br, err := mgr.reconcile(context.Background(), false)
	if err != nil || br.State != proto.GuardianStateLive || br.Model != "primary" || br.Fallback {
		t.Fatalf("recovery=(%+v,%v)", br, err)
	}
	zero := 0
	fh.mu.Lock()
	fh.exitCode, fh.panes[br.TerminalLocal].alive = &zero, false
	fh.mu.Unlock()
	now = now.Add(45 * time.Second)
	if bEnd, err := mgr.reconcile(context.Background(), false); err != nil || bEnd.State != proto.GuardianStateStandby {
		t.Fatalf("clean exit=(%+v,%v)", bEnd, err)
	}
}

func TestGuardianZeroKeepTranscriptAndDualWindowQuota(t *testing.T) {
	if err := ValidateGuardianConfigForNode(&GuardianConfig{Enabled: true, Engine: "claude", Env: map[string]string{"SPAWN_KEEP_AGENT_SOCKET": "/run/keep.sock"}}, true); err == nil {
		t.Fatal("zero-Keep must reject SPAWN_KEEP_AGENT_SOCKET")
	}
	if err := ValidateGuardianConfigForNode(&GuardianConfig{Enabled: true, Engine: "claude", Fallbacks: []GuardianCandidate{{Engine: "agy", Env: map[string]string{"KEEP_AGENT_SOCKET": "/run/keep.sock"}}}}, true); err == nil {
		t.Fatal("zero-Keep must reject fallback KEEP_AGENT_SOCKET")
	}
	claudeBin, agyBin, claudeHome, fh := mkStubBin(t, "claude"), mkStubBin(t, "agy"), t.TempDir(), newFailoverFakeHerdr()
	mgr := NewGuardianManager(GuardianOptions{
		NodeName: "n199", Root: t.TempDir(), Herdr: fh, ZeroKeep: true,
		AgentEngines: map[string]string{"claude": claudeBin}, AgentEngineModels: map[string][]string{"claude": {"model_a"}}, AgentEngineHomes: map[string]string{"claude": claudeHome},
		Config: &GuardianConfig{Enabled: true, Engine: "claude", Model: "model_a", Env: map[string]string{"ANTHROPIC_API_KEY": "bad", "HTTP_PROXY": "http://127.0.0.1:18118"}},
	})
	if _, err := mgr.EnsureNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, k := range guardianStripEnvVars {
		if _, ok := fh.runReqs[0].Env[k]; ok || !slices.Contains(fh.runReqs[0].Argv, k) {
			t.Fatalf("strip var %s failed: env=%v argv=%v", k, fh.runReqs[0].Env, fh.runReqs[0].Argv)
		}
	}
	if fh.runReqs[0].Env["HTTP_PROXY"] != "http://127.0.0.1:18118" || fh.runReqs[0].Env["HOME"] != claudeHome {
		t.Fatalf("unexpected isolated env: %v", fh.runReqs[0].Env)
	}
	if snap := ResolveGuardianCandidates(&GuardianConfig{Enabled: true, Engine: "claude", Model: "model_a"}, map[string]string{"claude": claudeBin, "agy": agyBin}, map[string][]string{"claude": {"model_a"}, "agy": {"gemini-helium-low"}}, map[string]string{"claude": claudeHome}, "", true); len(snap.Candidates) != 1 {
		t.Fatalf("zero-Keep should skip auto-pooled engine without home: %+v", snap.Candidates)
	}
	isoHome := t.TempDir()
	brain := filepath.Join(isoHome, ".gemini", "antigravity-cli", "brain", "s1", ".system_generated", "logs")
	if err := os.MkdirAll(brain, 0o700); err != nil {
		t.Fatal(err)
	}
	tPath := filepath.Join(brain, "transcript.jsonl")
	if err := os.WriteFile(tPath, []byte(`{"type":"PLANNER_RESPONSE","status":"ERROR","message":{"content":"API Error: 429 rate limit exceeded"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(tPath, time.Now().Add(-2*time.Minute), time.Now().Add(-2*time.Minute))
	if readAgentTailScoped("agy", "", isoHome, "", "", time.Now().Add(-1*time.Minute)) != "" || !strings.Contains(readAgentTailScoped("agy", "", isoHome, "", "", time.Now().Add(-5*time.Minute)), "429") {
		t.Fatal("scoped transcript minModTime filter failed")
	}
	now, z := time.Unix(1795600000, 0), 0
	r5, rw := now.Add(2*time.Hour).UnixMilli(), now.Add(48*time.Hour).UnixMilli()
	if ex, until := quotaExhaustedForCandidate(resolvedGuardianCandidate{engine: "agy", model: "gemini-helium-low"}, []proto.LocalQuotaBeat{{Engine: "agy", Profile: "default", Family: "gemini", RemainingPct: &z, FiveHourPct: &z, WeeklyPct: &z, ResetAtMs: &r5, FiveHourResetAtMs: &r5, WeeklyResetAtMs: &rw}}, now); !ex || until.UnixMilli() != rw {
		t.Fatalf("dual-window=(%v,%v) want rw=%v", ex, until.UnixMilli(), rw)
	}
	if ex, _ := quotaExhaustedForCandidate(resolvedGuardianCandidate{engine: "codex", model: "gpt-6.3-astra"}, nil, now); ex {
		t.Fatal("codex must fail open")
	}
	// Command-only Guardian emits a valid non-empty printable ASCII candidate label.
	cmdBin := mkStubBin(t, "custom-guard")
	cmdMgr := NewGuardianManager(GuardianOptions{NodeName: "n9", Root: t.TempDir(), Config: &GuardianConfig{Enabled: true, Command: cmdBin}})
	if err := proto.ValidateGuardian(cmdMgr.Beat()); err != nil || len(cmdMgr.Beat().Candidates) != 1 || cmdMgr.Beat().Candidates[0] != "custom-guard" {
		t.Fatalf("cmd-only beat=%+v err=%v", cmdMgr.Beat(), err)
	}
	// Degraded primary exiting clears FallbackReason so restarting beat stays wire-valid.
	cmdMgr.mu.Lock()
	cmdMgr.beat.State, cmdMgr.beat.Fallback, cmdMgr.beat.FallbackReason = proto.GuardianStateDegraded, false, proto.GuardianFallbackReasonRateLimited
	cmdMgr.mu.Unlock()
	cmdMgr.handleExitedPane(cmdMgr.cfg, GuardianPoolSnapshot{}, agentobs.HerdrTerminalInfo{}, now)
	if err := proto.ValidateGuardian(cmdMgr.Beat()); err != nil || cmdMgr.Beat().State != proto.GuardianStateRestarting || cmdMgr.Beat().FallbackReason != "" {
		t.Fatalf("restarting after degraded beat=%+v err=%v", cmdMgr.Beat(), err)
	}
	// Empty command yields "custom" (never "."); spawn_profile label survives adoptPaneState; EnsureNow wakes clean_standby.
	if got := (resolvedGuardianCandidate{}).label(); got != "custom" {
		t.Fatalf("empty candidate label=%q want custom", got)
	}
	altHome, agyHome, fhProf := t.TempDir(), t.TempDir(), newFailoverFakeHerdr()
	profOpts := GuardianOptions{
		NodeName: "np", Root: t.TempDir(), Herdr: fhProf, Now: func() time.Time { return now },
		AgentEngines:      map[string]string{"claude": claudeBin, "agy": agyBin},
		AgentEngineModels: map[string][]string{"claude": {"model_a"}, "agy": {"gemini-helium-low"}},
		AgentEngineHomes:  map[string]string{"claude": claudeHome, "agy:work": altHome},
		Config:            &GuardianConfig{Enabled: true, Mode: proto.GuardianModeOnDemand, Engine: "claude", Model: "model_a", Fallbacks: []GuardianCandidate{{Engine: "agy", Model: "gemini-helium-low", Profile: "work"}}},
	}
	fhProf.runErrByModel = map[string]error{"model_a": errors.New("primary down")}
	pm := NewGuardianManager(profOpts)
	bp, err := pm.EnsureNow(context.Background())
	if err != nil || fhProf.panes[bp.TerminalLocal].labels["spawn_profile"] != "work" {
		t.Fatalf("profile launch=(%+v,%v) labels=%+v", bp, err, fhProf.panes[bp.TerminalLocal].labels)
	}
	pm2 := NewGuardianManager(profOpts)
	pm2.adoptPaneState(profOpts.Config, fhProf.panes[bp.TerminalLocal].labels, profOpts.AgentEngineHomes, now)
	if pm2.activeProfile != "work" || pm2.activeHome != altHome {
		t.Fatalf("adopt profile=%q home=%q want work/%q", pm2.activeProfile, pm2.activeHome, altHome)
	}
	// Legacy fallback pane without spawn_profile must not inherit cfg.Profile.
	pm3 := NewGuardianManager(profOpts)
	cfgWithProf := cloneGuardianCfg(profOpts.Config)
	cfgWithProf.Profile = "primary-prof"
	pm3.adoptPaneState(cfgWithProf, map[string]string{"spawn_engine": "agy", "spawn_model": "gemini-helium-low", "spawn_guardian_fallback": "true"}, map[string]string{"agy": agyHome, "agy:primary-prof": altHome}, now)
	if pm3.activeProfile != "" || pm3.activeHome != agyHome {
		t.Fatalf("legacy fallback adopt profile=%q home=%q want \"\"/%q", pm3.activeProfile, pm3.activeHome, agyHome)
	}
	zero := 0
	fhProf.mu.Lock()
	fhProf.exitCode, fhProf.panes[bp.TerminalLocal].alive = &zero, false
	fhProf.mu.Unlock()
	delete(fhProf.runErrByModel, "model_a")
	profOpts.Now = func() time.Time { return now.Add(45 * time.Second) }
	pm.opts.Now = profOpts.Now
	if bw, werr := pm.reconcile(context.Background(), true); werr != nil || bw.State != proto.GuardianStateLive {
		t.Fatalf("force wake on clean_standby=(%+v,%v) want live", bw, werr)
	}
}
