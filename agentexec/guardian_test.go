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
	addr, title string
	labels      map[string]string
	pid         int
	alive       bool
}

type fakeGuardianHerdr struct {
	HerdrAPI
	mu      sync.Mutex
	panes   map[string]*fakeGuardianPane
	nextID  int
	runReqs []RunTerminalReq
	killed  []string
	runErr  error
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
func (f *fakeGuardianHerdr) GetTerminal(_ context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.panes[addr]; p != nil {
		return agentobs.HerdrTerminalInfo{Address: p.addr, Alive: p.alive, PID: p.pid, Title: p.title}, nil
	}
	return agentobs.HerdrTerminalInfo{}, &HerdrRefusedError{Method: "terminal.get", Kind: "not_found", Message: "missing"}
}
func (f *fakeGuardianHerdr) RunTerminal(_ context.Context, req RunTerminalReq) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runReqs = append(f.runReqs, req)
	if f.runErr != nil {
		return "", f.runErr
	}
	f.nextID++
	addr := fmt.Sprintf("g%d", f.nextID)
	f.panes[addr] = &fakeGuardianPane{addr: addr, labels: req.Labels, pid: 2000 + f.nextID, alive: true}
	return addr, nil
}

func makeFakeEngineBin(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGuardianSpawnCharterLabelsAndAdopt(t *testing.T) {
	root, bin, fh := t.TempDir(), makeFakeEngineBin(t, "claude"), &fakeGuardianHerdr{panes: map[string]*fakeGuardianPane{}}
	mgr := NewGuardianManager(GuardianOptions{
		NodeName: "n252", Root: root, Herdr: fh,
		Config: &GuardianConfig{Enabled: true, Engine: "claude", Command: bin, Args: []string{"--chat"}, Model: "opus-4"},
	})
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

	// Restart adopts existing live guardian pane without spawning a duplicate.
	mgr2 := NewGuardianManager(GuardianOptions{NodeName: "n252", Root: root, Herdr: fh, Config: &GuardianConfig{Enabled: true, Engine: "claude", Command: bin}})
	if adopted, err := mgr2.EnsureNow(context.Background()); err != nil || adopted.State != proto.GuardianStateLive || adopted.TerminalLocal != "g1" || len(fh.runReqs) != 1 {
		t.Fatalf("restart adopt = (%+v, %v), runReqs=%d", adopted, err, len(fh.runReqs))
	}

	// AdoptSessionID adopts existing resident workspace/session (e.g. orb's agent_resident_ops) without spawning.
	fhOrb := &fakeGuardianHerdr{panes: map[string]*fakeGuardianPane{
		"ops1": {addr: "ops1", pid: 999, alive: true, labels: map[string]string{"spawn_owner": "spawn", "spawn_terminal": "ops", "spawn_workspace": "agent_resident_ops:/home/orb"}},
	}}
	orbMgr := NewGuardianManager(GuardianOptions{NodeName: "orb", Root: t.TempDir(), Herdr: fhOrb, Config: &GuardianConfig{Enabled: true, Engine: "agy", AdoptSessionID: "agent_resident_ops"}})
	if ob, err := orbMgr.EnsureNow(context.Background()); err != nil || ob.State != proto.GuardianStateLive || ob.TerminalLocal != "ops1" || ob.SessionID != "agent_resident_ops" || len(fhOrb.runReqs) != 0 {
		t.Fatalf("orb AdoptSessionID = (%+v, %v), runReqs=%d", ob, err, len(fhOrb.runReqs))
	}
}

func TestGuardianBackoffRecoveryHotReloadAndEnsureRPC(t *testing.T) {
	root, bin, fh := t.TempDir(), makeFakeEngineBin(t, "codex"), &fakeGuardianHerdr{panes: map[string]*fakeGuardianPane{}}
	curTime := time.Unix(1795600000, 0)
	mgr := NewGuardianManager(GuardianOptions{
		NodeName: "n1", Root: root, Herdr: fh, Now: func() time.Time { return curTime },
		Config: &GuardianConfig{Enabled: true, Engine: "codex", Command: filepath.Join(root, "missing"), BackoffMinMs: 10000, BackoffMaxMs: 60000},
	})
	if b1, err := mgr.reconcile(context.Background(), false); err == nil || b1.State != proto.GuardianStateDegraded || b1.LastError == "" {
		t.Fatalf("missing bin = (%+v, %v)", b1, err)
	}
	curTime = curTime.Add(5 * time.Second)
	if b2, err := mgr.reconcile(context.Background(), false); err != nil || b2.State != proto.GuardianStateDegraded || len(fh.runReqs) != 0 {
		t.Fatalf("backoff should skip spawn: (%+v, %v)", b2, err)
	}
	mgr.UpdateConfig(&GuardianConfig{Enabled: true, Engine: "codex", Command: bin, Model: "gpt-5"}, nil)
	if b3, err := mgr.EnsureNow(context.Background()); err != nil || b3.State != proto.GuardianStateLive || b3.TerminalLocal != "g1" {
		t.Fatalf("EnsureNow after fix = (%+v, %v)", b3, err)
	}
	mgr.UpdateConfig(&GuardianConfig{Enabled: true, Engine: "codex", Command: bin, Model: "gpt-5.2"}, nil)
	if got := mgr.Beat(); got == nil || got.State != proto.GuardianStateLive || got.Model != "gpt-5.2" || len(fh.killed) != 0 {
		t.Fatalf("hot-reload disturbed healthy guardian: beat=%+v killed=%v", got, fh.killed)
	}
	fh.mu.Lock()
	fh.panes["g1"].alive = false
	fh.mu.Unlock()
	if b4, err := mgr.reconcile(context.Background(), false); err != nil || b4.State != proto.GuardianStateLive || b4.TerminalLocal != "g2" || b4.Restarts != 1 {
		t.Fatalf("self-heal respawn = (%+v, %v)", b4, err)
	}

	be := NewObserveBackendWithOptions(ObserveOptions{DisableHostScan: true, EnsureGuardian: mgr.EnsureNow})
	for _, scope := range []proto.BridgeScope{proto.BridgeScopeSpawnManagedOnly, proto.BridgeScopeAll} {
		res, rpcE := be.Rpc(context.Background(), "", scope, proto.BridgeRpcCommand{Method: "guardian.ensure"})
		if rpcE != nil || res == nil || res.Method != "guardian.ensure" || res.Terminal != "g2" || res.Status == nil || *res.Status != "live" {
			t.Fatalf("Rpc(guardian.ensure, %q) = (%+v, %+v)", scope, res, rpcE)
		}
	}
	if _, rpcE := be.Rpc(context.Background(), "", "observe_only", proto.BridgeRpcCommand{Method: "guardian.ensure"}); rpcE == nil || rpcE.Status != 403 {
		t.Fatalf("observe_only scope want 403, got %+v", rpcE)
	}
	if _, rpcE := be.Rpc(context.Background(), "", "", proto.BridgeRpcCommand{Method: "guardian.ensure"}); rpcE == nil || rpcE.Status != 400 {
		t.Fatalf("empty scope want 400, got %+v", rpcE)
	}
	mgr.UpdateConfig(&GuardianConfig{Enabled: false, Engine: "codex"}, nil)
	if _, rpcE := be.Rpc(context.Background(), "", proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "guardian.ensure"}); rpcE == nil || rpcE.Kind != "guardian_disabled" {
		t.Fatalf("disabled guardian want guardian_disabled, got %+v", rpcE)
	}
}

func TestValidateGuardianConfigRejectsDBEnv(t *testing.T) {
	for _, k := range []string{"DATABASE_URL", "SPAWN_TEST_DATABASE_URL", "PGPASSWORD", "PGPASSFILE"} {
		if err := ValidateGuardianConfig(&GuardianConfig{Enabled: true, Engine: "claude", Env: map[string]string{k: "x"}}); err == nil {
			t.Fatalf("expected error for forbidden env %s", k)
		}
	}
	if err := ValidateGuardianConfig(&GuardianConfig{Enabled: true, Engine: "claude", BackoffMinMs: 20000, BackoffMaxMs: 5000}); err == nil {
		t.Fatal("expected error for backoff_max < backoff_min")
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
	cases := []struct {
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
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, st, act := deriveTerminalStatusAndActivity(tc.in)
			if st != tc.wantStatus {
				t.Fatalf("status = %q, want %q (act=%v)", st, tc.wantStatus, act)
			}
			gotAct := ""
			if act != nil {
				gotAct = *act
			}
			if strings.Contains(gotAct, "supersecret") || strings.ContainsRune(gotAct, 0) || len([]rune(gotAct)) > proto.MaxGuardianActivityChars {
				t.Fatalf("activity violated safety bounds: %q", gotAct)
			}
			if (tc.wantSub != "" && !strings.Contains(gotAct, tc.wantSub)) || (tc.wantSub == "" && gotAct != "") {
				t.Fatalf("activity = %q, want %q", gotAct, tc.wantSub)
			}
		})
	}
}
