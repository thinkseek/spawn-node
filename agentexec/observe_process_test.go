package agentexec

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func writeFakeProcEnv(t *testing.T, procRoot string, pid uint32, kv map[string]string) {
	t.Helper()
	dir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for k, v := range kv {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
		b.WriteByte(0)
	}
	if err := os.WriteFile(filepath.Join(dir, "environ"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func linkFakeProcFD(t *testing.T, procRoot string, pid uint32, fdName, target string) {
	t.Helper()
	fdDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid), "fd")
	if err := os.MkdirAll(fdDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(fdDir, fdName)); err != nil {
		t.Fatal(err)
	}
}

func TestT3ProviderLogNameMatchesDelegatedAndStandardThreads(t *testing.T) {
	shortID := "mcp:launch:4a0daa61f494bcc7f74d0645e60ef730f965c74113052c7a08f6597fba5f27c9"
	if got, want := t3ProviderLogName(shortID), "events.mcp-launch-4a0daa61f494bcc7f74d0645e60ef730f965c74113052c7a08f6597fba5f27c9.log"; got != want {
		t.Fatalf("t3ProviderLogName(short) = %q, want %q", got, want)
	}
	delegated := "thread:delegated-task:command%3Amcp%3A67ae09af-af6d-47f8-8c2e-77549e86bae1%3Adelegate-task%3Afull-limit-audit-pg-apis-data-01"
	wantDelegated := "events.thread-delegated-task-command-3amcp-3a67ae09af-af6d-47f8-8c2e-77549e86bae1-3adel-ed9d906193427388.log"
	if got := t3ProviderLogName(delegated); got != wantDelegated {
		t.Fatalf("t3ProviderLogName(delegated) = %q, want %q", got, wantDelegated)
	}
}

func TestObserveProcessHeadlessDiscoveryDedupAndRedaction(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	procRoot := filepath.Join(tmp, "proc")
	t3Home := filepath.Join(tmp, "t3")
	t3Logs := filepath.Join(t3Home, "userdata", "logs", "provider")
	claudeHome := filepath.Join(tmp, "claude-home")
	codexDir := filepath.Join(tmp, "codex")
	paDir := filepath.Join(tmp, "pa")
	for _, d := range []string{procRoot, t3Logs, filepath.Join(claudeHome, "projects", claudeProjectSlug("/repo/app")), codexDir, paDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// 1. T3 Code ACP: active steered prompt (2 started, 1 succeeded) with old mtime (>10m) must stay working.
	tidAgyActive := "f6147d91-666b-4071-af53-e5c75748cf08"
	agyActiveLog := filepath.Join(t3Logs, t3ProviderLogName(tidAgyActive))
	writeFile(t, agyActiveLog, strings.Join([]string{
		`[2026-12-24T02:00:00Z] {"event":{"provider":"antigravity","threadId":"` + tidAgyActive + `","kind":"request","payload":{"method":"initialize","status":"succeeded"}}}`,
		`[2026-12-24T02:00:01Z] {"event":{"provider":"antigravity","threadId":"` + tidAgyActive + `","kind":"request","payload":{"method":"session/prompt","status":"started"}}}`,
		`[2026-12-24T02:00:10Z] {"event":{"provider":"antigravity","threadId":"` + tidAgyActive + `","kind":"request","payload":{"method":"session/prompt","status":"started"}}}`,
		`[2026-12-24T02:00:11Z] {"event":{"provider":"antigravity","threadId":"` + tidAgyActive + `","kind":"request","payload":{"method":"session/prompt","status":"succeeded"}}}`,
	}, "\n"))
	oldTime := time.Now().Add(-20 * time.Minute)
	if err := os.Chtimes(agyActiveLog, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	writeFakeProcEnv(t, procRoot, 2001, map[string]string{
		"T3CODE_HOME":       t3Home,
		"T3CODE_THREAD_ID":  tidAgyActive,
		"ANTHROPIC_API_KEY": "sk-ant-api03-envsecret9999999999",
	})

	// 2. T3 Code ACP delegated thread (>80 chars): working.
	tidAgyDel := "thread:delegated-task:command%3Amcp%3A67ae09af-af6d-47f8-8c2e-77549e86bae1%3Adelegate-task%3Afull-limit-audit-pg-apis-data-01"
	writeFile(t, filepath.Join(t3Logs, t3ProviderLogName(tidAgyDel)),
		`[2026-12-24T02:27:00Z] {"event":{"provider":"antigravity","threadId":"`+tidAgyDel+`","kind":"request","payload":{"method":"session/prompt","status":"started"}}}`+"\n")
	writeFakeProcEnv(t, procRoot, 2002, map[string]string{"T3CODE_HOME": t3Home, "T3CODE_THREAD_ID": tidAgyDel})

	// 3. T3 Code ACP idle: balanced started/succeeded -> MUST NOT be reported.
	tidAgyIdle := "idle-agy-thread-0001"
	writeFile(t, filepath.Join(t3Logs, t3ProviderLogName(tidAgyIdle)), strings.Join([]string{
		`[2026-12-24T02:20:00Z] {"event":{"provider":"antigravity","threadId":"` + tidAgyIdle + `","kind":"request","payload":{"method":"session/prompt","status":"started"}}}`,
		`[2026-12-24T02:21:00Z] {"event":{"provider":"antigravity","threadId":"` + tidAgyIdle + `","kind":"request","payload":{"method":"session/prompt","status":"succeeded"}}}`,
	}, "\n"))
	writeFakeProcEnv(t, procRoot, 2003, map[string]string{"T3CODE_HOME": t3Home, "T3CODE_THREAD_ID": tidAgyIdle})

	// 4. T3 Code Claude stream-json: active working + idle counterexample.
	tidClaudeActive := "claude-t3-active-1"
	writeFile(t, filepath.Join(t3Logs, t3ProviderLogName(tidClaudeActive)),
		`[2026-12-24T02:27:00Z] {"provider":"claudeAgent","event":{"payload":{"type":"stream_event"}}}`+"\n")
	writeFakeProcEnv(t, procRoot, 2004, map[string]string{"T3CODE_HOME": t3Home, "T3CODE_THREAD_ID": tidClaudeActive})

	tidClaudeIdle := "claude-t3-idle-1"
	writeFile(t, filepath.Join(t3Logs, t3ProviderLogName(tidClaudeIdle)), strings.Join([]string{
		`[2026-12-24T02:27:00Z] {"provider":"claudeAgent","event":{"payload":{"type":"stream_event"}}}`,
		`[2026-12-24T02:27:01Z] {"provider":"claudeAgent","event":{"payload":{"type":"result","subtype":"success"}}}`,
		`[2026-12-24T02:27:01Z] {"provider":"claudeAgent","event":{"payload":{"type":"command_lifecycle"}}}`,
	}, "\n"))
	writeFakeProcEnv(t, procRoot, 2005, map[string]string{"T3CODE_HOME": t3Home, "T3CODE_THREAD_ID": tidClaudeIdle})

	// 5. T3 Code Codex app-server holding 3 open rollouts (working, blocked, idle) + duplicate fd + child codex-code-mode.
	rWorking := filepath.Join(codexDir, "rollout-2026-12-24T02-27-00-aaa.jsonl")
	rBlocked := filepath.Join(codexDir, "rollout-2026-12-24T02-27-01-bbb.jsonl")
	rIdle := filepath.Join(codexDir, "rollout-2026-12-24T02-27-02-ccc.jsonl")
	writeFile(t, rWorking, `{"type":"response_item","payload":{"type":"reasoning"}}`+"\n")
	writeFile(t, rBlocked, `{"type":"event_msg","payload":{"type":"exec_approval_request"}}`+"\n")
	writeFile(t, rIdle, `{"type":"event_msg","payload":{"type":"task_complete"}}`+"\n")
	linkFakeProcFD(t, procRoot, 2006, "10", rWorking)
	linkFakeProcFD(t, procRoot, 2006, "11", rWorking) // duplicate fd to same rollout
	linkFakeProcFD(t, procRoot, 2006, "12", rBlocked)
	linkFakeProcFD(t, procRoot, 2006, "13", rIdle)

	// 6. Standalone Claude stream-json (not under T3): active thinking-only JSONL + idle counterexample.
	writeFile(t, filepath.Join(claudeHome, "projects", claudeProjectSlug("/repo/app"), "sess-working.jsonl"),
		`{"type":"assistant","message":{"content":[{"type":"thinking","thinking":"secret sk-ant-api03-transcriptsecret123456"}]}}`+"\n")
	writeFakeProcEnv(t, procRoot, 2007, map[string]string{"CLAUDE_CONFIG_DIR": claudeHome})

	writeFile(t, filepath.Join(claudeHome, "projects", claudeProjectSlug("/repo/app"), "sess-idle.jsonl"),
		`{"type":"assistant","message":{"content":[{"type":"text","text":"done"}]}}`+"\n"+`{"type":"system","subtype":"turn_duration"}`+"\n")
	writeFakeProcEnv(t, procRoot, 2008, map[string]string{"CLAUDE_CONFIG_DIR": claudeHome})

	// 7. Standalone Codex app-server (not under T3/PA): working rollout.
	rStandalone := filepath.Join(codexDir, "rollout-2026-12-24T02-27-03-ddd.jsonl")
	writeFile(t, rStandalone, `{"type":"response_item","payload":{"type":"message","role":"assistant","phase":"commentary"}}`+"\n")
	linkFakeProcFD(t, procRoot, 2009, "10", rStandalone)

	// 8. PA (pa-harness serve) with 1 working, 1 blocked, 1 completed session; owns its child codex app-server.
	nowMs := time.Now().UnixMilli()
	walPath := filepath.Join(paDir, "events.wal.jsonl")
	writeFile(t, walPath, strings.Join([]string{
		fmt.Sprintf(`{"kind":"stream_event_appended","event":{"kind":"turn.delta","session_id":"sess_work","at_ms":%d}}`, nowMs),
		fmt.Sprintf(`{"kind":"stream_event_appended","event":{"kind":"approval.requested","session_id":"sess_block","at_ms":%d}}`, nowMs),
		fmt.Sprintf(`{"kind":"stream_event_appended","event":{"kind":"turn.delta","session_id":"sess_done","at_ms":%d}}`, nowMs),
		fmt.Sprintf(`{"kind":"stream_event_appended","event":{"kind":"turn.done","session_id":"sess_done","at_ms":%d}}`, nowMs),
	}, "\n")+"\n")
	linkFakeProcFD(t, procRoot, 2010, "7", walPath)
	// PA's child codex app-server holds a fresh rollout too, but MUST be deduped because PA owns it!
	linkFakeProcFD(t, procRoot, 2011, "10", rWorking)

	// 9. Spawn structured child under spawn-node -> MUST be deduped!
	linkFakeProcFD(t, procRoot, 2021, "10", rWorking)

	// 10. Herdr-owned claude-seed under spawn-hc -> MUST be deduped!
	// 11. Wrapper node -> native codex CLI -> wrapper deduped, only native codex emitted!
	// 12. Native interactive claude --resume with stale transcript -> emitted as idle (not unknown)!
	staleClaude := filepath.Join(claudeHome, "projects", claudeProjectSlug("/repo/app"), "sess-stale.jsonl")
	writeFile(t, staleClaude, `{"type":"user"}`+"\n")
	if err := os.Chtimes(staleClaude, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	writeFakeProcEnv(t, procRoot, 2040, map[string]string{"CLAUDE_CONFIG_DIR": claudeHome})

	be := NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr: func() []string { return nil },
		ListTmux:      func(context.Context) []TmuxPane { return nil },
		// Every transcript fixture is wired through the fake proc table; never
		// fall back to scanning the host's ~/.codex or ~/.claude directories.
		ReadAgentTail: func(string, string) string { return "" },
		ListProcesses: func(context.Context) []HostProcess {
			return []HostProcess{
				{PID: 1000, PPID: 1, Comm: "t3", Argv: []string{"t3", "__process-launcher"}},
				{PID: 2001, PPID: 1000, Comm: "agy", Agent: "agy", Argv: []string{"/home/u/.local/bin/agy", "acp"}},
				{PID: 2002, PPID: 1000, Comm: "agy", Agent: "agy", Argv: []string{"/home/u/.local/bin/agy", "acp"}},
				{PID: 2003, PPID: 1000, Comm: "agy", Agent: "agy", Argv: []string{"/home/u/.local/bin/agy", "acp"}},
				{PID: 2004, PPID: 1000, Comm: "claude", Agent: "claude", Argv: []string{"claude", "--input-format", "stream-json", "--output-format", "stream-json"}},
				{PID: 2005, PPID: 1000, Comm: "claude", Agent: "claude", Argv: []string{"claude", "--input-format", "stream-json", "--output-format", "stream-json"}},
				{PID: 2006, PPID: 1000, Comm: "codex", Agent: "codex", Argv: []string{"codex", "app-server"}},
				{PID: 2066, PPID: 2006, Comm: "codex-code-mode", Agent: "codex", Argv: []string{"codex-code-mode"}},
				{PID: 2007, PPID: 1, Comm: "claude", Agent: "claude", Cwd: "/repo/app", Argv: []string{"claude", "--output-format=stream-json", "--session-id", "sess-working", "--token", "sk-secret-argv-999"}},
				{PID: 2008, PPID: 1, Comm: "claude", Agent: "claude", Cwd: "/repo/app", Argv: []string{"claude", "--output-format=stream-json", "--session-id=sess-idle"}},
				{PID: 2009, PPID: 1, Comm: "codex", Agent: "codex", Argv: []string{"codex", "app-server"}},
				{PID: 2010, PPID: 1, Comm: "pa-harness", Agent: "pa", Argv: []string{"pa-harness", "serve", "--state-dir", paDir}},
				{PID: 2011, PPID: 2010, Comm: "codex", Agent: "codex", Argv: []string{"codex", "app-server"}},
				{PID: 2012, PPID: 2011, Comm: "pa-harness", Argv: []string{"pa-harness", "mcp-bridge"}},
				{PID: 2020, PPID: 1, Comm: "spawn-node", Argv: []string{"spawn-node", "run"}},
				{PID: 2021, PPID: 2020, Comm: "codex", Agent: "codex", Argv: []string{"codex", "app-server"}},
				{PID: 2022, PPID: 2020, Comm: "claude", Agent: "claude", Argv: []string{"claude", "--input-format", "stream-json", "--output-format", "stream-json"}},
				{PID: 2030, PPID: 1, Comm: "spawn-hc", Argv: []string{"spawn-hc", "hold"}},
				{PID: 2031, PPID: 2030, Comm: "claude-seed", Agent: "claude", Argv: []string{"claude-seed"}},
				{PID: 2035, PPID: 1, Comm: "node", Agent: "codex", Argv: []string{"node", "/usr/local/bin/codex"}},
				{PID: 2036, PPID: 2035, Comm: "codex", Agent: "codex", Argv: []string{"/usr/local/bin/codex"}},
				{PID: 2040, PPID: 1, Comm: "claude", Agent: "claude", Cwd: "/repo/app", Argv: []string{"claude", "--resume", "sess-stale"}},
			}
		},
	})
	be.procRoot = procRoot

	ctx := context.Background()
	rows, err := be.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	// Expected rows:
	// 1. T3 agy active (2001) - working
	// 2. T3 agy delegated (2002) - working
	// 3. T3 claude active (2004) - working
	// 4. T3 codex working (2006) - working
	// 5. T3 codex blocked (2006) - blocked
	// 6. Standalone claude stream (2007) - working
	// 7. Standalone codex app-server (2009) - working
	// 8. PA sess_work (2010) - working
	// 9. PA sess_block (2010) - blocked
	// 10. Native codex CLI (2036) - idle
	// 11. Native claude CLI stale resume (2040) - idle
	if len(rows) != 11 {
		for _, r := range rows {
			t.Logf("row: local=%s pid=%v agent=%v source=%s status=%s title=%q", r.Local, r.State.PID, *r.Agent, r.Labels[sourceLabelKey], r.AgentStatus, r.Title)
		}
		t.Fatalf("got %d rows, want 11", len(rows))
	}

	titles := map[string]bool{}
	counts := map[string]int{}
	for _, r := range rows {
		if r.Labels[carrierLabelKey] != "process" || r.Labels[controlLabelKey] != "observe_only" {
			t.Fatalf("row %s missing process/observe_only labels: %v", r.Local, r.Labels)
		}
		if len(r.Argv) != 0 || r.Cwd != "" {
			t.Fatalf("row %s leaked argv=%v or cwd=%q", r.Local, r.Argv, r.Cwd)
		}
		if titles[r.Title] {
			t.Fatalf("duplicate title %q", r.Title)
		}
		titles[r.Title] = true
		counts[r.Labels[sourceLabelKey]+":"+*r.Agent+":"+r.AgentStatus]++

		// Ensure no raw threadId/sessionId/secrets leak into Title, Local, or Snapshot.
		snap, rpcE := be.Snapshot(ctx, r.Local, proto.BridgeScopeAll)
		if rpcE != nil || snap == nil || snap.RawText == nil || snap.How == nil || *snap.How != "process" || snap.Complete {
			t.Fatalf("Snapshot(%s) = (%+v, %+v)", r.Local, snap, rpcE)
		}
		if snap.AgentStatus != r.AgentStatus {
			t.Fatalf("Snapshot(%s).AgentStatus = %q, want %q", r.Local, snap.AgentStatus, r.AgentStatus)
		}
		blob := r.Local + " " + r.Title + " " + *snap.RawText
		for _, forbidden := range []string{tidAgyActive, tidAgyDel, "sess_work", "sess-working", "sk-ant-api03", "sk-secret-argv"} {
			if strings.Contains(blob, forbidden) {
				t.Fatalf("row %s leaked sensitive token %q in %q", r.Local, forbidden, blob)
			}
		}
		// Viewer scope and write/attach channels must remain closed.
		if _, rpcE := be.Snapshot(ctx, r.Local, proto.BridgeScopeSpawnManagedOnly); rpcE == nil || rpcE.Status != 403 {
			t.Fatalf("Snapshot(%s, SpawnManagedOnly) = %+v, want 403", r.Local, rpcE)
		}
		if _, rpcE := be.Rpc(ctx, r.Local, proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.send", Text: "x"}); rpcE == nil || rpcE.Status != 409 {
			t.Fatalf("Rpc(%s) = %+v, want 409", r.Local, rpcE)
		}
		if _, _, rpcE := be.Attach(ctx, r.Local, proto.BridgeScopeAll, true, 80, 24, nil); rpcE == nil || rpcE.Status != 409 || rpcE.Kind != "unobservable_or_readonly" {
			t.Fatalf("Attach(%s, interactive) = %+v, want 409 unobservable_or_readonly", r.Local, rpcE)
		}
		if _, _, rpcE := be.Attach(ctx, r.Local, proto.BridgeScopeAll, false, 80, 24, nil); rpcE == nil || rpcE.Status != 409 || rpcE.Kind != "observe_only" {
			t.Fatalf("Attach(%s, observe) = %+v, want 409 observe_only", r.Local, rpcE)
		}
	}

	wantCounts := map[string]int{
		"t3_code:agy:working":            2,
		"t3_code:claude:working":         1,
		"t3_code:codex:working":          1,
		"t3_code:codex:blocked":          1,
		"claude_stream:claude:working":   1,
		"codex_app_server:codex:working": 1,
		"pa_wal:pa:working":              1,
		"pa_wal:pa:blocked":              1,
		"codex_cli:codex:idle":           1,
		"claude_cli:claude:idle":         1,
	}
	for k, want := range wantCounts {
		if counts[k] != want {
			t.Errorf("count[%s] = %d, want %d (all=%v)", k, counts[k], want, counts)
		}
	}
}

func TestObserveProcessIdlePAAndIdleHeadlessSuppressed(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	procRoot := filepath.Join(tmp, "proc")
	paDir := filepath.Join(tmp, "pa")
	if err := os.MkdirAll(paDir, 0o700); err != nil {
		t.Fatal(err)
	}
	walPath := filepath.Join(paDir, "events.wal.jsonl")
	nowMs := time.Now().UnixMilli()
	writeFile(t, walPath, fmt.Sprintf(
		`{"kind":"stream_event_appended","event":{"kind":"turn.delta","session_id":"s1","at_ms":%d}}`+"\n"+
			`{"kind":"stream_event_appended","event":{"kind":"turn.done","session_id":"s1","at_ms":%d}}`+"\n",
		nowMs, nowMs))
	linkFakeProcFD(t, procRoot, 3001, "7", walPath)

	be := NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr: func() []string { return nil },
		ListTmux:      func(context.Context) []TmuxPane { return nil },
		ReadAgentTail: func(string, string) string { return "" },
		ListProcesses: func(context.Context) []HostProcess {
			return []HostProcess{
				{PID: 3001, PPID: 1, Comm: "pa-harness", Agent: "pa", Argv: []string{"pa-harness", "serve"}},
				{PID: 3002, PPID: 3001, Comm: "codex", Agent: "codex", Argv: []string{"codex", "app-server"}},
				{PID: 3003, PPID: 1, Comm: "agy", Agent: "agy", Argv: []string{"agy", "acp"}},
				{PID: 3004, PPID: 1, Comm: "codex", Agent: "codex", Argv: []string{"codex", "app-server"}},
				{PID: 3005, PPID: 1, Comm: "claude", Agent: "claude", Argv: []string{"claude", "--output-format", "stream-json"}},
			}
		},
	})
	be.procRoot = procRoot

	rows, err := be.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("expected 0 rows for idle headless services, got %d: %+v", len(rows), rows)
	}
}

func TestObserveProcessBlockedT3ClaudeAndPAResolved(t *testing.T) {
	tail := `[2026-12-24T02:27:00Z] {"provider":"claudeAgent","event":{"payload":{"type":"assistant","message":{"content":[{"type":"tool_use","name":"AskUserQuestion"}]}}}}` + "\n"
	if got := t3TurnStatus(tail, "t1", "claude"); got != "blocked" {
		t.Fatalf("t3TurnStatus(AskUserQuestion) = %q, want blocked", got)
	}
	nowMs := time.Now().UnixMilli()
	wal := fmt.Sprintf(
		`{"kind":"stream_event_appended","event":{"kind":"approval.requested","session_id":"s1","at_ms":%d}}`+"\n"+
			`{"kind":"stream_event_appended","event":{"kind":"approval.resolved","session_id":"s1","at_ms":%d}}`+"\n",
		nowMs, nowMs)
	if turns := paTurns(wal); len(turns) != 0 {
		t.Fatalf("paTurns(approval.resolved) = %+v, want empty", turns)
	}
}

func TestObserveProcessDarwinHelpers(t *testing.T) {
	line := `/Users/flora/.local/bin/agy acp --gemini-dir /Users/flora/.t3/userdata SECRET_TOKEN=sk-never-keep HOME=/Users/flora T3CODE_HOME=/Users/flora/.t3 T3CODE_THREAD_ID=mcp:launch:abc123 CLAUDE_CONFIG_DIR=/Users/flora/My Config/.claude`
	got := parseDarwinPsEnv(line)
	if got["HOME"] != "/Users/flora" || got["T3CODE_HOME"] != "/Users/flora/.t3" ||
		got["T3CODE_THREAD_ID"] != "mcp:launch:abc123" || got["CLAUDE_CONFIG_DIR"] != "/Users/flora/My Config/.claude" {
		t.Fatalf("parseDarwinPsEnv = %+v", got)
	}
	if _, leaked := got["SECRET_TOKEN"]; leaked {
		t.Fatalf("parseDarwinPsEnv must ignore non-allowlisted keys: %+v", got)
	}

	tmp := t.TempDir()
	rollout := filepath.Join(tmp, "rollout-2026-12-24T11-28-40-abc.jsonl")
	writeFile(t, rollout, `{"type":"event_msg","payload":{"type":"task_started"}}`+"\n")
	lsofOut := fmt.Sprintf("p1234\nf1\nn/dev/null\nf9\nn%s\nf10\nn%s\n", rollout, rollout)
	paths := parseLsofPaths(lsofOut)
	turns := turnsFromOpenPaths(paths, "codex", "t3_code")
	if len(turns) != 1 || turns[0].status != "working" || turns[0].source != "t3_code" {
		t.Fatalf("turnsFromOpenPaths(lsof) = %+v, want 1 working t3_code turn", turns)
	}
}

func TestT3CodeControllableBridgeSendAndSnapshot(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	procRoot := filepath.Join(root, "proc")
	t3Home := filepath.Join(root, "t3")
	sentFile := filepath.Join(root, "sent.txt")
	argsFile := filepath.Join(root, "args.txt")

	t3Bin := filepath.Join(t3Home, "runtime", "versions", "0.1.16", "t3")
	if err := os.MkdirAll(filepath.Dir(t3Bin), 0o755); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" > %q
if [ "$1" = "thread" ] && [ "$2" = "send" ]; then
  cat > %q
  exit 0
fi
if [ "$1" = "thread" ] && [ "$2" = "show" ]; then
  echo "Thread: agy live"
  echo "Assistant: ready to take commands"
  exit 0
fi
exit 1
`, argsFile, sentFile)
	if err := os.WriteFile(t3Bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	threadID := "thread-live-agy-01"
	logDir := filepath.Join(t3Home, "userdata", "logs", "provider")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(logDir, t3ProviderLogName(threadID)),
		`[2026-12-24T02:27:00Z] {"event":{"provider":"antigravity","threadId":"`+threadID+`","kind":"request","payload":{"method":"session/prompt","status":"started"}}}`+"\n")

	pidDir := filepath.Join(procRoot, "3001")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(pidDir, "environ"), "T3CODE_HOME="+t3Home+"\x00T3CODE_THREAD_ID="+threadID+"\x00")

	be := NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr: func() []string { return nil },
		ListTmux:      func(context.Context) []TmuxPane { return nil },
		ReadAgentTail: func(string, string) string { return "" },
		ListProcesses: func(context.Context) []HostProcess {
			return []HostProcess{
				{PID: 3000, PPID: 1, Comm: "t3", Argv: []string{"t3", "serve"}},
				{PID: 3001, PPID: 3000, Comm: "agy", Agent: "agy", Argv: []string{"agy", "acp"}},
			}
		},
	})
	be.procRoot = procRoot

	ctx := context.Background()
	rows, err := be.List(ctx)
	if err != nil || len(rows) != 1 {
		t.Fatalf("List = (%+v, %v), want 1 controllable t3_code row", rows, err)
	}
	row := rows[0]
	if row.Labels[carrierLabelKey] != "t3_code" || row.Labels[controlLabelKey] == "observe_only" {
		t.Fatalf("expected controllable t3_code labels (no observe_only), got %v", row.Labels)
	}

	snap, rpcE := be.Snapshot(ctx, row.Local, proto.BridgeScopeAll)
	if rpcE != nil || snap == nil || snap.How == nil || *snap.How != "t3_code" || snap.RawText == nil || !strings.Contains(*snap.RawText, "ready to take commands") {
		t.Fatalf("Snapshot = (%+v, %+v), want t3 thread show output", snap, rpcE)
	}

	res, rpcE := be.Rpc(ctx, row.Local, proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.send", Text: "check status now"})
	if rpcE != nil || res == nil || res.Method != "terminal.send" || res.Turn == nil {
		t.Fatalf("Rpc(terminal.send) = (%+v, %+v)", res, rpcE)
	}
	gotBody, err := os.ReadFile(sentFile)
	if err != nil || string(gotBody) != "check status now" {
		t.Fatalf("sent stdin = (%q, %v), want %q", string(gotBody), err, "check status now")
	}
	gotArgs, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(gotArgs), "thread send --base-dir "+t3Home+" "+threadID+" -") {
		t.Fatalf("args = %q", string(gotArgs))
	}

	// Read-only viewer scope must still be rejected with 403 forbidden_external.
	if _, rpcE := be.Rpc(ctx, row.Local, proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{Method: "terminal.send", Text: "nope"}); rpcE == nil || rpcE.Status != 403 {
		t.Fatalf("viewer Rpc = %+v, want 403", rpcE)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
