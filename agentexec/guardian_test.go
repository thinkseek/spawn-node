package agentexec

import (
	"context"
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

type fakeGuardianPane struct {
	addr   string
	labels map[string]string
	pid    int
	alive  bool
	screen string
}

type fakeGuardianHerdr struct {
	HerdrAPI
	mu      sync.Mutex
	panes   map[string]*fakeGuardianPane
	nextID  int
	runReqs []RunTerminalReq
	killed  []string
}

func (f *fakeGuardianHerdr) KillTerminal(_ context.Context, addr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killed = append(f.killed, addr)
	if p := f.panes[addr]; p != nil {
		p.alive = false
	}
	return nil
}

func (f *fakeGuardianHerdr) ListTerminalLabels(context.Context) ([]LabeledTerminal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]LabeledTerminal, 0, len(f.panes))
	for _, p := range f.panes {
		out = append(out, LabeledTerminal{Address: p.addr, Labels: p.labels})
	}
	return out, nil
}

func (f *fakeGuardianHerdr) ReadTerminal(_ context.Context, addr string, _ int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.panes[addr]; p != nil {
		return p.screen, nil
	}
	return "", &HerdrRefusedError{Method: "terminal.read", Kind: "not_found", Message: "missing"}
}

func (f *fakeGuardianHerdr) GetTerminal(_ context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.panes[addr]; p != nil {
		return agentobs.HerdrTerminalInfo{Address: p.addr, Alive: p.alive, PID: p.pid}, nil
	}
	return agentobs.HerdrTerminalInfo{}, &HerdrRefusedError{Method: "terminal.get", Kind: "not_found", Message: "missing"}
}

func (f *fakeGuardianHerdr) RunTerminal(_ context.Context, req RunTerminalReq) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runReqs = append(f.runReqs, req)
	f.nextID++
	addr := fmt.Sprintf("g%d", f.nextID)
	f.panes[addr] = &fakeGuardianPane{addr: addr, labels: req.Labels, pid: 2000 + f.nextID, alive: true}
	return addr, nil
}

func TestGuardianLifecycleAdoptAndEnsureRPC(t *testing.T) {
	mkBin := func(name string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	root, bin, fh := t.TempDir(), mkBin("claude"), &fakeGuardianHerdr{panes: map[string]*fakeGuardianPane{}}
	mgr := NewGuardianManager(GuardianOptions{NodeName: "n252", Root: root, Herdr: fh, Config: &GuardianConfig{Enabled: true, Engine: "claude", Command: bin, Args: []string{"--chat"}, Model: "opus-4"}})
	beat, err := mgr.EnsureNow(context.Background())
	if err != nil || beat.State != proto.GuardianStateLive || beat.TerminalLocal != "g1" || beat.PID == nil || *beat.PID != 2001 || beat.Restarts != 0 {
		t.Fatalf("EnsureNow = (%+v, %v)", beat, err)
	}
	req, workdir := fh.runReqs[0], filepath.Join(root, "guardian")
	if len(fh.runReqs) != 1 || req.Cols != 200 || req.Rows != 50 || req.Cwd != workdir || !slices.Equal(req.Argv, []string{bin, "--chat"}) {
		t.Fatalf("unexpected RunTerminalReq: %+v", req)
	}
	for k, want := range map[string]string{
		"spawn_owner": "spawn", "spawn_role": "node_guardian", "spawn_node": "n252",
		"spawn_agent_id": "agent_guardian_n252", "spawn_session_id": "session_guardian_n252",
		"spawn_terminal": "guardian-n252", "spawn_workspace": "agent_guardian_n252:" + workdir,
	} {
		if req.Labels[k] != want {
			t.Fatalf("label[%s] = %q, want %q", k, req.Labels[k], want)
		}
	}
	if charter, err := os.ReadFile(filepath.Join(workdir, "CHARTER.md")); err != nil || !strings.Contains(string(charter), "n252") || !strings.Contains(string(charter), "spawn-hc") {
		t.Fatalf("CHARTER.md err=%v body=%q", err, charter)
	}
	// Restart adopts live guardian; AdoptSessionID adopts resident workspace (e.g. orb's agent_resident_ops) without spawning.
	mgr2 := NewGuardianManager(GuardianOptions{NodeName: "n252", Root: root, Herdr: fh, Config: &GuardianConfig{Enabled: true, Engine: "claude", Command: bin}})
	if adopted, err := mgr2.EnsureNow(context.Background()); err != nil || adopted.State != proto.GuardianStateLive || adopted.TerminalLocal != "g1" || len(fh.runReqs) != 1 {
		t.Fatalf("restart adopt = (%+v, %v), runReqs=%d", adopted, err, len(fh.runReqs))
	}
	fhOrb := &fakeGuardianHerdr{panes: map[string]*fakeGuardianPane{"ops1": {addr: "ops1", pid: 999, alive: true, labels: map[string]string{"spawn_owner": "spawn", "spawn_terminal": "ops", "spawn_workspace": "agent_resident_ops:/home/orb"}}}}
	orbMgr := NewGuardianManager(GuardianOptions{NodeName: "orb", Root: t.TempDir(), Herdr: fhOrb, Config: &GuardianConfig{Enabled: true, Engine: "agy", AdoptSessionID: "agent_resident_ops"}})
	if ob, err := orbMgr.EnsureNow(context.Background()); err != nil || ob.State != proto.GuardianStateLive || ob.TerminalLocal != "ops1" || ob.SessionID != "agent_resident_ops" || len(fhOrb.runReqs) != 0 {
		t.Fatalf("orb AdoptSessionID = (%+v, %v), runReqs=%d", ob, err, len(fhOrb.runReqs))
	}

	// Backoff, recovery, hot reload, self-heal respawn, and guardian.ensure RPC wire contract.
	root2, bin2, fh2, curTime := t.TempDir(), mkBin("codex"), &fakeGuardianHerdr{panes: map[string]*fakeGuardianPane{}}, time.Unix(1795600000, 0)
	bmgr := NewGuardianManager(GuardianOptions{NodeName: "n1", Root: root2, Herdr: fh2, Now: func() time.Time { return curTime }, Config: &GuardianConfig{Enabled: true, Engine: "codex", Command: filepath.Join(root2, "missing"), BackoffMinMs: 10000, BackoffMaxMs: 60000}})
	if b1, err := bmgr.reconcile(context.Background(), false); err == nil || b1.State != proto.GuardianStateDegraded || b1.LastError == "" {
		t.Fatalf("missing bin = (%+v, %v)", b1, err)
	}
	curTime = curTime.Add(5 * time.Second)
	if b2, err := bmgr.reconcile(context.Background(), false); err != nil || b2.State != proto.GuardianStateDegraded || len(fh2.runReqs) != 0 {
		t.Fatalf("backoff should skip spawn: (%+v, %v)", b2, err)
	}
	bmgr.UpdateConfig(&GuardianConfig{Enabled: true, Engine: "codex", Command: bin2, Model: "gpt-5"}, nil, nil, nil)
	if b3, err := bmgr.EnsureNow(context.Background()); err != nil || b3.State != proto.GuardianStateLive || b3.TerminalLocal != "g1" {
		t.Fatalf("EnsureNow after fix = (%+v, %v)", b3, err)
	}
	bmgr.UpdateConfig(&GuardianConfig{Enabled: true, Engine: "codex", Command: bin2, Model: "gpt-5.2"}, nil, nil, nil)
	if got := bmgr.Beat(); got == nil || got.State != proto.GuardianStateLive || got.Model != "gpt-5.2" || len(fh2.killed) != 0 {
		t.Fatalf("hot-reload disturbed healthy guardian: beat=%+v killed=%v", got, fh2.killed)
	}
	fh2.mu.Lock()
	fh2.panes["g1"].alive = false
	fh2.mu.Unlock()
	if b4, err := bmgr.reconcile(context.Background(), false); err != nil || b4.State != proto.GuardianStateLive || b4.TerminalLocal != "g2" || b4.Restarts != 1 {
		t.Fatalf("self-heal respawn = (%+v, %v)", b4, err)
	}

	be := NewObserveBackendWithOptions(ObserveOptions{DisableHostScan: true, EnsureGuardian: bmgr.EnsureNow})
	for _, local := range []string{proto.GuardianRPCLocal, "", "g2"} {
		for _, scope := range []proto.BridgeScope{proto.BridgeScopeSpawnManagedOnly, proto.BridgeScopeAll} {
			if res, rpcE := be.Rpc(context.Background(), local, scope, proto.BridgeRpcCommand{Method: "guardian.ensure"}); rpcE != nil || res == nil || res.Method != "guardian.ensure" || res.Terminal != "g2" || res.Status == nil || *res.Status != "live" {
				t.Fatalf("Rpc(guardian.ensure, %q, %q) = (%+v, %+v)", local, scope, res, rpcE)
			}
		}
	}
	for _, tc := range []struct {
		local, method, wantKind string
		scope                   proto.BridgeScope
		wantStatus              uint16
	}{
		{proto.GuardianRPCLocal, "terminal.send", "invalid_params", proto.BridgeScopeAll, 400},
		{"../bad", "guardian.ensure", "invalid_params", proto.BridgeScopeAll, 400},
		{proto.GuardianRPCLocal, "guardian.ensure", "forbidden_readonly", "observe_only", 403},
		{proto.GuardianRPCLocal, "guardian.ensure", "invalid_params", "", 400},
	} {
		if _, rpcE := be.Rpc(context.Background(), tc.local, tc.scope, proto.BridgeRpcCommand{Method: tc.method, Text: "hi"}); rpcE == nil || rpcE.Status != tc.wantStatus || rpcE.Kind != tc.wantKind {
			t.Fatalf("Rpc(%+v) = %+v", tc, rpcE)
		}
	}
	noTermBE := NewObserveBackendWithOptions(ObserveOptions{DisableHostScan: true, EnsureGuardian: func(context.Context) (proto.GuardianBeat, error) {
		return proto.GuardianBeat{Enabled: true, State: proto.GuardianStateStarting}, nil
	}})
	if res, rpcE := noTermBE.Rpc(context.Background(), proto.GuardianRPCLocal, proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "guardian.ensure"}); res != nil || rpcE == nil || rpcE.Status != 503 || rpcE.Kind != "guardian_unavailable" {
		t.Fatalf("empty TerminalLocal want 503 guardian_unavailable, got (%+v, %+v)", res, rpcE)
	}
	bmgr.UpdateConfig(&GuardianConfig{Enabled: false, Engine: "codex"}, nil, nil, nil)
	if _, rpcE := be.Rpc(context.Background(), proto.GuardianRPCLocal, proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "guardian.ensure"}); rpcE == nil || rpcE.Kind != "guardian_disabled" {
		t.Fatalf("disabled guardian want guardian_disabled, got %+v", rpcE)
	}
	for _, cfg := range []*GuardianConfig{
		{Enabled: true, Engine: "claude", Env: map[string]string{"DATABASE_URL": "x"}},
		{Enabled: true, Engine: "claude", Env: map[string]string{"SPAWN_TEST_DATABASE_URL": "x"}},
		{Enabled: true, Engine: "claude", Env: map[string]string{"PGPASSWORD": "x"}},
		{Enabled: true, Engine: "claude", Env: map[string]string{"PGPASSFILE": "x"}},
		{Enabled: true, Engine: "claude", BackoffMinMs: 20000, BackoffMaxMs: 5000},
	} {
		if ValidateGuardianConfig(cfg) == nil {
			t.Fatalf("expected ValidateGuardianConfig(%+v) error", cfg)
		}
	}
}

func TestLiveAgentStatusAndActivityExtraction(t *testing.T) {
	procs := newProcIndex([]HostProcess{
		{PID: 101, PPID: 100, Comm: "claude", Agent: "claude", Cwd: "/repo-work"},
		{PID: 102, PPID: 101, Comm: "cargo", Argv: []string{"cargo", "test", "--token", "sk-ant-api03-supersecret123456"}},
		{PID: 201, PPID: 200, Comm: "claude", Agent: "claude", Cwd: "/repo-idle"},
		{PID: 301, PPID: 300, Comm: "node", Argv: []string{"node", "mcp-server.js"}},
	})
	tails := map[string]string{
		"claude:/repo-idle": `{"type":"assistant","message":{"content":[{"type":"text","text":"done"}]}}`,
		"claude:/repo-tool": `{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Edit","input":{"file_path":"/repo/agentexec/guardian.go"}}]}}`,
		"claude:/repo-ask":  `{"type":"assistant","message":{"content":[{"type":"tool_use","name":"AskUserQuestion","input":{}}]}}`,
		"agy:/repo-agy":     `{"type":"PLANNER_RESPONSE","status":"RUNNING","tool_calls":[{"name":"run_command","args":{"toolSummary":"Run go test"}}]}`,
		"codex:/repo-cdx":   `{"type":"event_msg","payload":{"type":"exec_approval_request"}}`,
	}
	readTail := func(agent, cwd string) string { return tails[agent+":"+cwd] }
	for _, tc := range []struct {
		name, wantStatus, wantSub string
		in                        statusInput
	}{
		{"herdr child cmd redacted", "working", "运行: cargo test", statusInput{Alive: true, PID: 100, Argv: []string{"zsh"}, Procs: procs, ReadAgentTail: readTail}},
		{"herdr claude idle", "idle", "待命", statusInput{Alive: true, PID: 200, Argv: []string{"bash"}, Procs: procs, ReadAgentTail: readTail}},
		{"herdr claude tool_use", "working", "Edit: guardian.go", statusInput{Alive: true, PID: 300, Cwd: "/repo-tool", Argv: []string{"claude"}, Procs: procs, ReadAgentTail: readTail}},
		{"herdr claude approval", "blocked", "等待确认", statusInput{Alive: true, PID: 400, Cwd: "/repo-ask", Argv: []string{"claude"}, ReadAgentTail: readTail}},
		{"herdr agy running tool", "working", "run_command: Run go test", statusInput{Alive: true, PID: 401, Cwd: "/repo-agy", Argv: []string{"agy"}, ReadAgentTail: readTail}},
		{"herdr codex approval", "blocked", "等待确认", statusInput{Alive: true, PID: 402, Cwd: "/repo-cdx", Argv: []string{"codex"}, ReadAgentTail: readTail}},
		{"herdr osc blocked", "blocked", "Approve deploy", statusInput{Alive: true, PID: 403, Argv: []string{"claude"}, OSC: &herdrOscRaw{State: "blocked", Msg: "Approve\x00 deploy"}}},
		{"herdr shell idle", "idle", "待命", statusInput{Alive: true, PID: 404, Argv: []string{"zsh"}}},
		{"herdr exited", "unknown", "", statusInput{Alive: false, PID: 405, Argv: []string{"claude"}}},
		{"tmux fg command", "working", "运行: cargo", statusInput{Alive: true, PID: 406, FgCommand: "cargo"}},
		{"tmux idle shell", "idle", "待命", statusInput{Alive: true, PID: 407, FgCommand: "bash"}},
		{"host proc claude idle", "idle", "待命", statusInput{Alive: true, PID: 408, Cwd: "/repo-idle", KnownAgent: "claude", ReadAgentTail: readTail}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, st, act := deriveTerminalStatusAndActivity(tc.in)
			gotAct := ""
			if act != nil {
				gotAct = *act
			}
			if st != tc.wantStatus || strings.Contains(gotAct, "supersecret") || strings.ContainsRune(gotAct, 0) || len([]rune(gotAct)) > proto.MaxGuardianActivityChars || (tc.wantSub != "" && !strings.Contains(gotAct, tc.wantSub)) || (tc.wantSub == "" && gotAct != "") {
				t.Fatalf("got (%q, %q), want (%q, %q)", st, gotAct, tc.wantStatus, tc.wantSub)
			}
		})
	}
}

func TestDefunctZombieProcessFiltering(t *testing.T) {
	procs := newProcIndex([]HostProcess{
		// Only defunct/stub children under PID 500 -> must fall back to clean idle "待命".
		{PID: 501, PPID: 500, Comm: "<defunct>", Argv: []string{"<defunct>"}},
		{PID: 502, PPID: 500, Comm: "(DEFUNCT)"},
		{PID: 503, PPID: 500, Comm: "sh", Argv: []string{"[sh]", "<defunct>"}},
		{PID: 504, PPID: 500, Comm: "[kworker/0:1]"},
		{PID: 505, PPID: 500, Comm: "   "},
		// Defunct sibling alongside a real command under PID 600 -> real command must win.
		{PID: 601, PPID: 600, Comm: "claude", Agent: "claude", Cwd: "/repo"},
		{PID: 602, PPID: 601, Comm: "[foo] <defunct>", Argv: []string{"[foo] <defunct>"}},
		{PID: 603, PPID: 601, Comm: "go", Argv: []string{"go", "test", "-run", "TestDefunct"}},
		{PID: 604, PPID: 601, Comm: "python3", Argv: []string{"python3", "<defunct>"}},
	})
	for _, tc := range []struct {
		name, wantStatus, wantAct string
		in                        statusInput
	}{
		{"only defunct children idle", "idle", "待命", statusInput{Alive: true, PID: 500, Argv: []string{"zsh"}, Procs: procs}},
		{"real sibling beats defunct", "working", "运行: go test -run TestDefunct", statusInput{Alive: true, PID: 600, Argv: []string{"zsh"}, Procs: procs}},
		{"tmux defunct fg falls back idle", "idle", "待命", statusInput{Alive: true, PID: 700, FgCommand: "<defunct>", Argv: []string{"bash"}}},
		{"bare defunct argv stays unknown", "unknown", "", statusInput{Alive: true, PID: 701, Argv: []string{"<defunct>"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, st, act := deriveTerminalStatusAndActivity(tc.in)
			gotAct := ""
			if act != nil {
				gotAct = *act
			}
			if st != tc.wantStatus || gotAct != tc.wantAct {
				t.Fatalf("got (%q, %q), want (%q, %q)", st, gotAct, tc.wantStatus, tc.wantAct)
			}
		})
	}
	for _, bad := range [][]string{nil, {""}, {"<defunct>"}, {"(defunct)"}, {"[foo] <defunct>"}, {"[kworker/0:1]"}, {"sh", "<defunct>"}} {
		if got := formatArgvSummary(bad); got != "" {
			t.Fatalf("formatArgvSummary(%q) = %q, want empty", bad, got)
		}
	}
}

func TestGuardianAndWorkerClaudePromptSuggestionDefault(t *testing.T) {
	mkBin := func(name string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		name    string
		engine  string
		binName string
		cfgEnv  map[string]string
		wantSet bool
		wantVal string
	}{
		{"claude engine default", "claude", "my-wrapper", nil, true, "false"},
		{"claude binary name default", "", "claude", nil, true, "false"},
		{"claude.exe binary name default", "", "claude.exe", nil, true, "false"},
		{"claude explicit override true", "claude", "claude", map[string]string{claudePromptSuggestionEnv: "true"}, true, "true"},
		{"claude explicit override empty", "claude", "claude", map[string]string{claudePromptSuggestionEnv: ""}, true, ""},
		{"non-claude agy untouched", "agy", "agy", nil, false, ""},
	} {
		t.Run("guardian/"+tc.name, func(t *testing.T) {
			fh := &fakeGuardianHerdr{panes: map[string]*fakeGuardianPane{}}
			mgr := NewGuardianManager(GuardianOptions{
				NodeName: "n252",
				Root:     t.TempDir(),
				Herdr:    fh,
				Config:   &GuardianConfig{Enabled: true, Engine: tc.engine, Command: mkBin(tc.binName), Env: tc.cfgEnv},
			})
			if _, err := mgr.EnsureNow(context.Background()); err != nil {
				t.Fatalf("EnsureNow: %v", err)
			}
			if len(fh.runReqs) != 1 {
				t.Fatalf("runReqs = %d, want 1", len(fh.runReqs))
			}
			got, ok := fh.runReqs[0].Env[claudePromptSuggestionEnv]
			if ok != tc.wantSet || got != tc.wantVal {
				t.Fatalf("env[%s] = (%q, %v), want (%q, %v)", claudePromptSuggestionEnv, got, ok, tc.wantVal, tc.wantSet)
			}
		})
	}

	tmpDir := t.TempDir()
	for _, tc := range []struct {
		name      string
		engine    string
		engineBin string
		grantEnv  map[string]string
		wantSet   bool
		wantVal   string
	}{
		{"claude default", "claude", "/usr/bin/claude", nil, true, "false"},
		{"claude explicit override", "claude", "/usr/bin/claude", map[string]string{claudePromptSuggestionEnv: "true"}, true, "true"},
		{"agy untouched", "agy", "/usr/bin/agy", nil, false, ""},
	} {
		t.Run("worker/"+tc.name, func(t *testing.T) {
			j := &Job{
				e:         &Executor{},
				g:         &proto.Grant{JobID: "job-1", LeaseEpoch: 1, Env: tc.grantEnv},
				in:        proto.AgentGrantInputs{Engine: tc.engine},
				engineBin: tc.engineBin,
				localTerm: "t1",
			}
			_, envMap, err := j.buildWorkerEnv(tmpDir)
			if err != nil {
				t.Fatalf("buildWorkerEnv: %v", err)
			}
			got, ok := envMap[claudePromptSuggestionEnv]
			if ok != tc.wantSet || got != tc.wantVal {
				t.Fatalf("env[%s] = (%q, %v), want (%q, %v)", claudePromptSuggestionEnv, got, ok, tc.wantVal, tc.wantSet)
			}
		})
	}
}

func TestDeriveStatusDetectsAPIError502And503(t *testing.T) {
	_, st503, act503 := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: 100, KnownAgent: "claude",
		ScreenText: "❯ graft 有告警修复下\n  ⎿ API Error: 503 no eligible upstream account is currently available\n❯ ",
	})
	if st503 != "blocked" || act503 == nil || !strings.Contains(*act503, "503") {
		t.Fatalf("screen 503 = (%q, %v), want blocked with 503", st503, act503)
	}

	_, st502, act502 := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: 101, KnownAgent: "claude", Cwd: "/repo",
		ReadAgentTail: func(agent, cwd string) string {
			return `{"type":"assistant","isApiErrorMessage":true,"message":{"content":[{"type":"text","text":"API Error: 502 Bad Gateway"}]}}` + "\n"
		},
	})
	if st502 != "blocked" || act502 == nil || !strings.Contains(*act502, "502") {
		t.Fatalf("transcript 502 = (%q, %v), want blocked with 502", st502, act502)
	}

	_, stIdle, _ := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: 102, KnownAgent: "claude",
		ScreenText: "GUARDIAN_HEALTH_OK\n❯ ",
	})
	if stIdle != "idle" {
		t.Fatalf("healthy prompt = %q, want idle", stIdle)
	}

	// Request rejected (429) + upstream account quota usage limit.
	_, st429, act429 := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: 103, KnownAgent: "claude",
		ScreenText: ":: API Error: Request rejected (429) · upstream account quota usage limit",
	})
	if st429 != "blocked" || act429 == nil || !strings.Contains(*act429, "配额") {
		t.Fatalf("429 quota = (%q, %v), want blocked quota", st429, act429)
	}
	reasonQ, _, _ := classifyGuardianAPIFault(":: API Error: Request rejected (429) · upstream account quota usage limit", "", time.Now)
	if reasonQ != proto.GuardianFallbackReasonQuotaExhausted {
		t.Fatalf("quota reason = %q, want quota_exhausted", reasonQ)
	}
	reasonR, _, _ := classifyGuardianAPIFault("Request rejected (429) slow down", "", time.Now)
	if reasonR != proto.GuardianFallbackReasonRateLimited {
		t.Fatalf("rate reason = %q, want rate_limited", reasonR)
	}

	// Codex update modal and Claude onboarding theme picker.
	_, stCodex, actCodex := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: 104, KnownAgent: "codex",
		ScreenText: "Update available · 0.177.3 -> 0.180.0\nenter continue · esc skip",
	})
	if stCodex != "blocked" || actCodex == nil || !strings.Contains(*actCodex, "CLI 更新提示") {
		t.Fatalf("codex modal = (%q, %v), want blocked CLI update", stCodex, actCodex)
	}
	_, stClaude, actClaude := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: 105, KnownAgent: "claude",
		ScreenText: "Choose the text style\nSyntax theme: Monokai Extended (ctrl+t to disable)",
	})
	if stClaude != "blocked" || actClaude == nil || !strings.Contains(*actClaude, "首次引导") {
		t.Fatalf("claude modal = (%q, %v), want blocked onboarding", stClaude, actClaude)
	}
	// Bare footer matches even if "Update available" scrolled off the short tail.
	_, stCodexBare, actCodexBare := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: 106, KnownAgent: "codex",
		ScreenText: "enter continue · esc skip",
	})
	if stCodexBare != "blocked" || actCodexBare == nil || !strings.Contains(*actCodexBare, "CLI 更新提示") {
		t.Fatalf("codex bare footer = (%q, %v), want blocked CLI update", stCodexBare, actCodexBare)
	}
	for _, prose := range []string{
		"We documented the upstream account quota usage limit in the runbook.",
		"Issue #1429 documents the upstream account quota usage limit.",
		"Issue #1429 Too many retries when displaying the quota usage limit",
	} {
		_, stProse, actProse := deriveTerminalStatusAndActivity(statusInput{
			Alive: true, PID: 107, KnownAgent: "claude",
			ScreenText: prose,
		})
		if stProse != "idle" || (actProse != nil && strings.Contains(*actProse, "API 故障")) {
			t.Fatalf("quota prose %q = (%q, %v), want idle", prose, stProse, actProse)
		}
		if r, _, _ := classifyGuardianAPIFault(prose, "", time.Now); r == proto.GuardianFallbackReasonQuotaExhausted {
			t.Fatalf("quota prose %q falsely classified as %q", prose, r)
		}
	}
}

func TestGuardianLaunchInjectsCodexNoUpdateAndClaudeOnboarding(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(t.TempDir(), "codex")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	argv, _, err := buildGuardianLaunch(
		&GuardianConfig{Enabled: true, Engine: "codex", Command: bin},
		resolvedGuardianCandidate{engine: "codex", model: "gpt-6.3-astra", command: bin},
		nil, "", false, "mac24", "/c", "", "a", "s", nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-c check_for_update_on_startup=false") {
		t.Fatalf("codex argv missing update suppression: %s", joined)
	}

	cpath := filepath.Join(home, ".claude.json")
	if err := os.WriteFile(cpath, []byte(`{"existing":"keep","bigId":9007199254740993123,"hasCompletedOnboarding":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureClaudeGuardianOnboarding(home); err != nil {
		t.Fatalf("ensureClaudeGuardianOnboarding: %v", err)
	}
	raw, err := os.ReadFile(cpath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"existing": "keep"`) || !strings.Contains(string(raw), `"bigId": 9007199254740993123`) || !strings.Contains(string(raw), `"theme": "dark"`) || !strings.Contains(string(raw), `"hasCompletedOnboarding": true`) {
		t.Fatalf("unexpected .claude.json: %s", raw)
	}

	// Effective config dir wins over cand.home: CLAUDE_CONFIG_DIR gets written; default primary does not write cand.home.
	claudeBin := filepath.Join(t.TempDir(), "claude")
	if err := os.WriteFile(claudeBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	primaryHome, cfgHome := t.TempDir(), t.TempDir()
	if _, _, err := buildGuardianLaunch(
		&GuardianConfig{Enabled: true, Engine: "claude", Command: claudeBin},
		resolvedGuardianCandidate{primary: true, engine: "claude", command: claudeBin, home: primaryHome},
		nil, "", false, "n252", "/c", "", "a", "s", nil,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(primaryHome, ".claude.json")); !os.IsNotExist(err) {
		t.Fatalf("default primary launch should not write cand.home/.claude.json (err=%v)", err)
	}
	if _, _, err := buildGuardianLaunch(
		&GuardianConfig{Enabled: true, Engine: "claude", Command: claudeBin},
		resolvedGuardianCandidate{primary: true, engine: "claude", command: claudeBin, home: primaryHome, env: map[string]string{"CLAUDE_CONFIG_DIR": cfgHome}},
		nil, "", false, "n252", "/c", "", "a", "s", nil,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cfgHome, ".claude.json")); err != nil {
		t.Fatalf("effective CLAUDE_CONFIG_DIR/.claude.json missing: %v", err)
	}
	// Invalid JSON must return error and not overwrite file.
	badDir := t.TempDir()
	badPath := filepath.Join(badDir, ".claude.json")
	if err := os.WriteFile(badPath, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureClaudeGuardianOnboarding(badDir); err == nil {
		t.Fatalf("expected error on invalid .claude.json")
	}
	if got, _ := os.ReadFile(badPath); string(got) != "{bad" {
		t.Fatalf("invalid .claude.json was overwritten: %q", got)
	}
}

func TestGuardianDegradesOnAPIBlockedAndRecoversWithoutRespawn(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "claude")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	fh := &fakeGuardianHerdr{panes: map[string]*fakeGuardianPane{}}
	changes := 0
	mgr := NewGuardianManager(GuardianOptions{
		NodeName:      "desktop",
		Root:          t.TempDir(),
		Herdr:         fh,
		ReadAgentTail: func(string, string) string { return "" },
		OnChange:      func() { changes++ },
		Config:        &GuardianConfig{Enabled: true, Engine: "claude", Command: bin, Model: "opus"},
	})
	b1, err := mgr.EnsureNow(context.Background())
	if err != nil || b1.State != proto.GuardianStateLive || b1.TerminalLocal != "g1" {
		t.Fatalf("initial EnsureNow = (%+v, %v)", b1, err)
	}

	// Simulate upstream 503 on alive guardian screen: beat must degrade without killing/respawning the pane.
	fh.mu.Lock()
	fh.panes["g1"].screen = "❯ check health\n  ⎿ API Error: 503 no eligible upstream account is currently available\n❯ "
	fh.mu.Unlock()
	b2, err := mgr.reconcile(context.Background(), false)
	if err != nil || b2.State != proto.GuardianStateDegraded || b2.TerminalLocal != "g1" || b2.PID == nil || !strings.Contains(b2.LastError, "503") || len(fh.runReqs) != 1 || len(fh.killed) != 0 {
		t.Fatalf("api blocked reconcile = (%+v, %v), runReqs=%d killed=%v", b2, err, len(fh.runReqs), fh.killed)
	}

	// Simulate recovery: beat returns to live on the same pane with zero restarts.
	fh.mu.Lock()
	fh.panes["g1"].screen = "GUARDIAN_HEALTH_OK\n❯ "
	fh.mu.Unlock()
	b3, err := mgr.reconcile(context.Background(), false)
	if err != nil || b3.State != proto.GuardianStateLive || b3.TerminalLocal != "g1" || b3.LastError != "" || b3.Restarts != 0 || len(fh.runReqs) != 1 {
		t.Fatalf("recovered reconcile = (%+v, %v), runReqs=%d", b3, err, len(fh.runReqs))
	}
	if changes < 3 {
		t.Fatalf("expected OnChange on spawn + degrade + recover, got %d", changes)
	}
}
