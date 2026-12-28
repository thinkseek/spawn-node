package agentexec

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func startFakeHerdrSocket(t *testing.T) string {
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
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeHerdrConn(c)
		}
	}()
	return sock
}

func serveFakeHerdrConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params map[string]any  `json:"params"`
	}
	if json.Unmarshal(line, &req) != nil {
		return
	}
	var res any
	switch req.Method {
	case "terminal.list":
		res = map[string]any{"terminals": []map[string]any{
			{
				"address": "m1", "pid": 100, "cols": 120, "rows": 40,
				"labels": map[string]string{"spawn_owner": "loop1", "spawn_terminal": "main"},
				"argv":   []string{"claude", "--api-key", "sk-secret-value"},
				"status": map[string]any{"state": "working"},
			},
			{
				"address": "e1", "pid": 200, "cols": 80, "rows": 24,
				"labels": map[string]string{},
				"argv":   []string{"codex"},
			},
		}}
	case "terminal.get":
		term, _ := req.Params["terminal"].(string)
		switch term {
		case "m1":
			res = map[string]any{"address": "m1", "pid": 100, "cols": 120, "rows": 40,
				"labels": map[string]string{"spawn_owner": "loop1", "spawn_terminal": "main"}, "alive": true}
		case "e1":
			res = map[string]any{"address": "e1", "pid": 200, "cols": 80, "rows": 24, "labels": map[string]string{}, "alive": true}
		default:
			_, _ = c.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"error":{"code":-32004,"message":"missing","data":{"kind":"not_found"}}}` + "\n"))
			return
		}
	case "terminal.read":
		res = map[string]any{"text": "assistant screen output", "how": "screen", "complete": true}
	case "terminal.send":
		res = map[string]any{"status": "working", "turn": 3, "started": true}
	}
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
	_, _ = c.Write(append(out, '\n'))
}

func TestObserveBackendDiscoveryScopeAndRedaction(t *testing.T) {
	sock := startFakeHerdrSocket(t)
	var sentText []string
	var sentKeys [][]string
	var resized [][2]uint16
	be := NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr: func() []string { return []string{sock} },
		ListTmux: func(context.Context) []TmuxPane {
			return []TmuxPane{{Local: "tmux-p9", PaneID: "%9", Session: "dev:0.0", PID: 300, Cwd: "/repo", Cols: 100, Rows: 30, Command: "codex"}}
		},
		CaptureTmux: func(context.Context, TmuxPane) (string, error) { return "\x1b[32mhello\x1b[0m\n", nil },
		SendTmuxText: func(_ context.Context, _ TmuxPane, text string) error {
			sentText = append(sentText, text)
			return nil
		},
		SendTmuxKeys: func(_ context.Context, _ TmuxPane, keys []string) error {
			sentKeys = append(sentKeys, keys)
			return nil
		},
		ResizeTmux: func(_ context.Context, _ TmuxPane, cols, rows uint16) error {
			resized = append(resized, [2]uint16{cols, rows})
			return nil
		},
		ListProcesses: func(context.Context) []HostProcess {
			return []HostProcess{
				{PID: 101, PPID: 100, Agent: "claude", Argv: []string{"claude"}}, // owned by Herdr m1 PID 100 -> deduped
				{PID: 301, PPID: 300, Agent: "codex", Argv: []string{"codex"}},   // owned by tmux-p9 PID 300 -> deduped
				{PID: 500, PPID: 1, RSSKB: 2048, Agent: "claude", Cwd: "/work", Argv: redactArgv([]string{"claude", "--token", "secret123", "Authorization: Bearer abcdef1234567890"})},
			}
		},
		ReadClaudeTail: func(string) string { return "bearer sk-ant-api03-secretvalue1234567890" },
	})

	list, err := be.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 4 {
		t.Fatalf("expected 4 carriers (m1, e1, tmux-p9, proc-500), got %d: %+v", len(list), list)
	}
	byLocal := map[string]proto.NodeTerminalSummary{}
	for _, item := range list {
		byLocal[item.Local] = item
	}
	if got := strings.Join(byLocal["m1"].Argv, " "); strings.Contains(got, "sk-secret-value") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("m1 argv secret leak: %q", got)
	}
	if got := strings.Join(byLocal["proc-500"].Argv, " "); strings.Contains(got, "secret123") || strings.Contains(got, "abcdef1234567890") {
		t.Fatalf("proc-500 argv secret leak: %q", got)
	}
	if byLocal["tmux-p9"].Labels[carrierLabelKey] != "tmux" || byLocal["tmux-p9"].Labels[controlLabelKey] != "" {
		t.Fatalf("tmux-p9 must be controllable (no observe_only): %v", byLocal["tmux-p9"].Labels)
	}
	if byLocal["proc-500"].Labels[carrierLabelKey] != "process" || byLocal["proc-500"].Labels[controlLabelKey] != "observe_only" {
		t.Fatalf("unexpected proc-500 labels: %v", byLocal["proc-500"].Labels)
	}

	// Viewer scope enforces SpawnManagedOnly across Herdr external, tmux, and proc.
	for _, local := range []string{"e1", "tmux-p9", "proc-500"} {
		if _, rpcE := be.Snapshot(context.Background(), local, proto.BridgeScopeSpawnManagedOnly); rpcE == nil || rpcE.Status != 403 {
			t.Fatalf("Snapshot(%s, SpawnManagedOnly) = %+v, want 403", local, rpcE)
		}
		if _, rpcE := be.Rpc(context.Background(), local, proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{Method: "terminal.send", Text: "hi"}); rpcE == nil || rpcE.Status != 403 {
			t.Fatalf("Rpc(%s, SpawnManagedOnly) = %+v, want 403", local, rpcE)
		}
	}
	snapM1, rpcE := be.Snapshot(context.Background(), "m1", proto.BridgeScopeSpawnManagedOnly)
	if rpcE != nil || snapM1.RawText == nil || *snapM1.RawText != "assistant screen output" {
		t.Fatalf("Snapshot(m1) = (%+v, %+v)", snapM1, rpcE)
	}

	// Snapshot tmux & proc under All scope; tmux supports full RPC control while proc stays 409 observe_only.
	snapTmux, rpcE := be.Snapshot(context.Background(), "tmux-p9", proto.BridgeScopeAll)
	if rpcE != nil || snapTmux.RawText == nil || strings.Contains(*snapTmux.RawText, "\x1b[32m") || !strings.Contains(*snapTmux.RawText, "hello") {
		t.Fatalf("Snapshot(tmux-p9) = (%+v, %+v)", snapTmux, rpcE)
	}
	snapProc, rpcE := be.Snapshot(context.Background(), "proc-500", proto.BridgeScopeAll)
	if rpcE != nil || snapProc.RawText == nil || strings.Contains(*snapProc.RawText, "secretvalue") {
		t.Fatalf("Snapshot(proc-500) = (%+v, %+v)", snapProc, rpcE)
	}
	if _, rpcE := be.Rpc(context.Background(), "proc-500", proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.send", Text: "hi"}); rpcE == nil || rpcE.Status != 409 {
		t.Fatalf("Rpc(proc-500) = %+v, want 409 observe_only", rpcE)
	}

	tSend, rpcE := be.Rpc(context.Background(), "tmux-p9", proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.send", Text: "echo hi"})
	if rpcE != nil || tSend.Started == nil || !*tSend.Started || len(sentText) != 1 || sentText[0] != "echo hi" {
		t.Fatalf("Rpc(tmux-p9 send) = (%+v, %+v, %v)", tSend, rpcE, sentText)
	}
	keys := []string{"ctrl+c", "shift+tab", "enter", "a"}
	if tKeys, rpcE := be.Rpc(context.Background(), "tmux-p9", proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.keys", Keys: keys}); rpcE != nil || tKeys.Method != "terminal.keys" || len(sentKeys) != 1 || len(sentKeys[0]) != 4 {
		t.Fatalf("Rpc(tmux-p9 keys) = (%+v, %+v, %v)", tKeys, rpcE, sentKeys)
	}
	if tInt, rpcE := be.Rpc(context.Background(), "tmux-p9", proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.interrupt"}); rpcE != nil || tInt.Outcome != "stopped" || len(sentKeys) != 2 || sentKeys[1][0] != "ctrl+c" {
		t.Fatalf("Rpc(tmux-p9 interrupt) = (%+v, %+v, %v)", tInt, rpcE, sentKeys)
	}
	needle := "hello"
	if tWait, rpcE := be.Rpc(context.Background(), "tmux-p9", proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.wait", OutputContains: &needle}); rpcE != nil || tWait.Reason != "output" || tWait.Ended == nil || !*tWait.Ended {
		t.Fatalf("Rpc(tmux-p9 wait output) = (%+v, %+v)", tWait, rpcE)
	}
	miss := "never_matches"
	shortMs := uint64(50)
	if tWait, rpcE := be.Rpc(context.Background(), "tmux-p9", proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.wait", OutputContains: &miss, TimeoutMs: &shortMs}); rpcE != nil || tWait.Reason != "timeout" || tWait.Ended == nil || *tWait.Ended {
		t.Fatalf("Rpc(tmux-p9 wait timeout) = (%+v, %+v)", tWait, rpcE)
	}

	_ = resized // ResizeTmux exercised via attachTmux when Attached == 0
	res, rpcE := be.Rpc(context.Background(), "m1", proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.send", Text: "hi"})
	if rpcE != nil || res.Method != "terminal.send" || res.Turn == nil || *res.Turn != 3 {
		t.Fatalf("Rpc(m1) = (%+v, %+v)", res, rpcE)
	}
}

func TestHerdrKeyToTmux(t *testing.T) {
	cases := []struct {
		spec    string
		want    string
		wantLit bool
		wantErr bool
	}{
		{spec: "ctrl+c", want: "C-c"},
		{spec: "shift+tab", want: "BTab"},
		{spec: "alt+enter", want: "M-Enter"},
		{spec: "f5", want: "F5"},
		{spec: "enter", want: "Enter"},
		{spec: "esc", want: "Escape"},
		{spec: "a", want: "a", wantLit: true},
		{spec: "shift+a", want: "A", wantLit: true},
		{spec: "ctrl+ctrl+c", wantErr: true},
		{spec: "bad key", wantErr: true},
		{spec: "", wantErr: true},
	}
	for _, tc := range cases {
		got, lit, err := herdrKeyToTmux(tc.spec)
		if (err != nil) != tc.wantErr {
			t.Fatalf("herdrKeyToTmux(%q) err=%v wantErr=%v", tc.spec, err, tc.wantErr)
		}
		if !tc.wantErr && (got != tc.want || lit != tc.wantLit) {
			t.Fatalf("herdrKeyToTmux(%q) = (%q, %v), want (%q, %v)", tc.spec, got, lit, tc.want, tc.wantLit)
		}
	}
}

func TestMatchAgentNameStrictBoundaries(t *testing.T) {
	positive := map[string]string{
		"claude":                                "claude",
		"Claude":                                "claude",
		"/usr/local/bin/claude":                 "claude",
		"/home/tiger/.local/bin/claude":         "claude",
		"claude-code":                           "claude",
		"claude --dangerously-skip-permissions": "claude",
		"codex":                                 "codex",
		"/usr/bin/codex":                        "codex",
		"codex-cli":                             "codex",
		"gemini":                                "gemini",
		"/opt/gemini/gemini":                    "gemini",
		"gemini-cli":                            "gemini",
		"opencode":                              "opencode",
		"/usr/local/bin/opencode":               "opencode",
		"aider":                                 "aider",
		"/usr/bin/aider":                        "aider",
		"cline":                                 "cline",
		"/usr/local/bin/cline":                  "cline",
		"goose":                                 "goose",
		"/usr/local/bin/goose":                  "goose",
		"/opt/goose/bin/goose":                  "goose",
		"cursor-agent":                          "cursor-agent",
		"/usr/local/bin/cursor-agent":           "cursor-agent",
		"cursor-agent --model x":                "cursor-agent",
		"agy":                                   "agy",
		"/usr/local/bin/agy":                    "agy",
		"agy acp":                               "agy",
		"antigravity":                           "antigravity",
		"/Applications/Antigravity.app/Contents/MacOS/antigravity": "antigravity",
		"title: goose is running":                                  "goose",
	}
	for in, want := range positive {
		if got := matchAgentName(in); got != want {
			t.Errorf("matchAgentName(%q) = %q, want %q", in, got, want)
		}
	}

	negative := []string{
		// The production false positive: goose is a substring of "mongoose".
		"/etc/sysop/mongoosev3-agent/mongoosev3-agent",
		"mongoosev3-agent",
		"mongoosev3agent",
		"xgoose",
		"goosey",
		"mygooseapp",
		"goose123",
		"agycli",
		"agy1",
		"claudex",
		"claude2",
		"cursoragent",
		"codexx",
		"geminicli", // "gemini-cli" matches via the hyphen boundary; the alnum suffix here must not
	}
	for _, in := range negative {
		if got := matchAgentName(in); got != "" {
			t.Errorf("matchAgentName(%q) = %q, want no runtime name (strict boundary)", in, got)
		}
	}
}

func TestIsActionableHostProcess(t *testing.T) {
	cases := []struct {
		name string
		p    HostProcess
		want bool
	}{
		{"interactive claude", HostProcess{PID: 1, Comm: "claude", Argv: []string{"claude"}}, true},
		{"interactive claude path", HostProcess{Comm: "claude", Argv: []string{"/home/tiger/.local/bin/claude"}}, true},
		{"interactive goose path", HostProcess{Comm: "goose", Argv: []string{"/usr/local/bin/goose"}}, true},
		{"interactive agy", HostProcess{Comm: "agy", Argv: []string{"agy"}}, true},
		{"interactive agy with model flag", HostProcess{Comm: "agy", Argv: []string{"agy", "--model", "gemini"}}, true},
		{"interactive codex", HostProcess{Comm: "codex", Argv: []string{"codex"}}, true},
		{"interactive gemini", HostProcess{Comm: "gemini", Argv: []string{"/usr/bin/gemini"}}, true},
		{"claude with token flag stays actionable", HostProcess{Comm: "claude", Argv: redactArgv([]string{"claude", "--token", "secret123"})}, true},
		{"unrelated node server", HostProcess{Comm: "node", Argv: []string{"node", "server.js"}}, true},
		{"empty argv stays actionable", HostProcess{Comm: "?"}, true},

		{"sysop /etc path", HostProcess{Comm: "mongoosev3-agen", Argv: []string{"/etc/sysop/mongoosev3-agent/mongoosev3-agent"}}, false},
		{"sysop /usr/libexec path", HostProcess{Comm: "sysop-helper", Argv: []string{"/usr/libexec/sysop-agent-helper"}}, false},
		{"sysop /sbin path", HostProcess{Comm: "svc", Argv: []string{"/sbin/sysop-service"}}, false},
		{"sysop /usr/sbin path", HostProcess{Comm: "svc", Argv: []string{"/usr/sbin/sysop-service"}}, false},
		{"agy acp space form", HostProcess{Comm: "agy", Argv: []string{"agy", "acp", "--gemini-dir", "/tmp/gemini"}}, false},
		{"agy acp with path exe", HostProcess{Comm: "agy", Argv: []string{"/usr/local/bin/agy", "acp"}}, false},
		{"claude stream-json both flags space form", HostProcess{Comm: "claude", Argv: []string{"claude", "--output-format", "stream-json", "--input-format", "stream-json"}}, false},
		{"claude input stream-json equals form", HostProcess{Comm: "claude", Argv: []string{"claude", "--input-format=stream-json"}}, false},
		{"claude output stream-json equals form path exe", HostProcess{Comm: "claude", Argv: []string{"/usr/local/bin/claude", "--output-format=stream-json"}}, false},
		{"codex app-server headless", HostProcess{Comm: "codex", Argv: []string{"/usr/local/bin/codex", "app-server"}}, false},
		{"opencode serve daemon", HostProcess{Comm: "opencode", Argv: []string{"/usr/local/bin/opencode.exe", "serve", "--port", "4096"}}, false},
		{"astergate tls proxy", HostProcess{Comm: "astergate-codex", Argv: []string{"/astergate-codex-tls"}}, false},
		{"codex code-mode helper", HostProcess{Comm: "codex-code-mode", Agent: "codex", Argv: []string{"/usr/local/bin/codex-code-mode"}}, false},
		{"opencode bridge script", HostProcess{Comm: "python3", Argv: []string{"/usr/bin/python3", "/home/ckl/.local/bin/opencode-bridge.py"}}, false},
		{"pa mcp-bridge daemon", HostProcess{Comm: "pa-harness", Argv: []string{"pa-harness", "mcp-bridge", "--socket", "/tmp/pa.sock"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := !isInfrastructure(tc.p) && !isHeadlessAgent(tc.p); got != tc.want {
				t.Fatalf("actionable(%+v) = %v, want %v", tc.p, got, tc.want)
			}
		})
	}
}

// TestObserveDiscoveryFiltersUnactionableHostProcesses drives the full List
// path with injected listers: sysop executables, headless agy ACP adapters
// and stream-json claude RPC subprocesses must not become proc-* carriers,
// while interactive agents plus all herdr and tmux carriers remain.
func TestObserveDiscoveryFiltersUnactionableHostProcesses(t *testing.T) {
	sock := startFakeHerdrSocket(t)
	be := NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr: func() []string { return []string{sock} },
		ListTmux: func(context.Context) []TmuxPane {
			return []TmuxPane{{Local: "tmux-p7", PaneID: "%7", Session: "dev:0.0", SessionName: "dev", PID: 800, Cwd: "/repo", Cols: 100, Rows: 30, Command: "claude", Title: "claude"}}
		},
		ListProcesses: func(context.Context) []HostProcess {
			return []HostProcess{
				// Unactionable: must be filtered even though Agent was
				// classified (the old substring matcher tagged the sysop
				// mongoose binary as goose).
				{PID: 601, PPID: 1, Comm: "mongoosev3-agen", Agent: "goose", Argv: []string{"/etc/sysop/mongoosev3-agent/mongoosev3-agent"}},
				{PID: 602, PPID: 1, Comm: "sysop-helper", Agent: "claude", Argv: []string{"/usr/libexec/sysop-agent-helper"}},
				{PID: 603, PPID: 1, Comm: "agy", Agent: "agy", Argv: []string{"agy", "acp", "--gemini-dir", "/tmp/gemini"}},
				{PID: 604, PPID: 1, Comm: "claude", Agent: "claude", Argv: []string{"claude", "--output-format", "stream-json", "--input-format", "stream-json"}},
				{PID: 605, PPID: 1, Comm: "claude", Agent: "claude", Argv: []string{"/usr/local/bin/claude", "--input-format=stream-json"}},
				// Actionable interactive agents: all must survive.
				{PID: 701, PPID: 1, RSSKB: 1024, Comm: "claude", Agent: "claude", Cwd: "/work", Argv: []string{"claude"}},
				{PID: 702, PPID: 1, RSSKB: 2048, Comm: "goose", Agent: "goose", Cwd: "/work", Argv: []string{"/usr/local/bin/goose"}},
				{PID: 703, PPID: 1, RSSKB: 512, Comm: "agy", Agent: "agy", Cwd: "/work", Argv: []string{"agy"}},
				{PID: 704, PPID: 1, RSSKB: 768, Comm: "codex", Agent: "codex", Cwd: "/work", Argv: []string{"codex"}},
				{PID: 705, PPID: 1, RSSKB: 768, Comm: "gemini", Agent: "gemini", Cwd: "/work", Argv: []string{"/usr/bin/gemini"}},
			}
		},
	})

	list, err := be.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	locals := map[string]bool{}
	for _, s := range list {
		locals[s.Local] = true
	}
	for _, want := range []string{"m1", "e1", "tmux-p7", "proc-701", "proc-702", "proc-703", "proc-704", "proc-705"} {
		if !locals[want] {
			t.Errorf("List missing expected carrier %q; got %v", want, locals)
		}
	}
	for _, banned := range []string{"proc-601", "proc-602", "proc-603", "proc-604", "proc-605"} {
		if locals[banned] {
			t.Errorf("List must not surface unactionable carrier %q; got %v", banned, locals)
		}
	}

	// A filtered process is also not resolvable through the proc snapshot lookup.
	if _, rpcE := be.Snapshot(context.Background(), "proc-601", proto.BridgeScopeAll); rpcE == nil || rpcE.Status != 404 {
		t.Fatalf("Snapshot(proc-601 filtered) = %+v, want 404 not_found", rpcE)
	}
	// The surviving interactive proc still snapshots.
	if snap, rpcE := be.Snapshot(context.Background(), "proc-702", proto.BridgeScopeAll); rpcE != nil || snap == nil || snap.Agent == nil || *snap.Agent != "goose" {
		t.Fatalf("Snapshot(proc-702) = (%+v, %+v), want goose snapshot", snap, rpcE)
	}
}

func TestDiscoverHerdrSocketsHCSocketAndInternalSockets(t *testing.T) {
	// HC_SOCKET is honored as an explicit endpoint, like the spawn-specific
	// socket env vars.
	hcSock := startFakeHerdrSocket(t)
	if got := DiscoverHerdrSockets([]string{"HC_SOCKET=" + hcSock}); !slices.Contains(got, hcSock) {
		t.Fatalf("DiscoverHerdrSockets(HC_SOCKET) = %v, want to contain %q", got, hcSock)
	}

	// Directory scans keep real *.sock endpoints but skip internal holder
	// sockets (*.holder.*.sock) and temporary binds (*.tmp.sock).
	tmp, err := os.MkdirTemp("/tmp", "sp-hcdisc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	hDir := filepath.Join(tmp, "xdg", "herdr-core")
	if err := os.MkdirAll(hDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hDir, 0o700); err != nil {
		t.Fatal(err)
	}
	listenNamedSock := func(name string) string {
		t.Helper()
		p := filepath.Join(hDir, name)
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatalf("listen unix %s: %v", name, err)
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return p
	}
	liveSock := listenNamedSock("core-live.sock")
	holderSock := listenNamedSock("core-abc.holder.sock")
	tmpSock := listenNamedSock("core-def.tmp.sock")
	// A non-socket file with a .sock name fails the socket-type check and is
	// ignored just like any other non-endpoint entry.
	regularFile := filepath.Join(hDir, "notasock.sock")
	if err := os.WriteFile(regularFile, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := DiscoverHerdrSockets([]string{"XDG_RUNTIME_DIR=" + filepath.Join(tmp, "xdg")})
	if !slices.Contains(got, liveSock) {
		t.Fatalf("DiscoverHerdrSockets(dir) = %v, want live socket %q", got, liveSock)
	}
	for _, skipped := range []string{holderSock, tmpSock, regularFile} {
		if slices.Contains(got, skipped) {
			t.Fatalf("DiscoverHerdrSockets(dir) included skipped socket %q in %v", skipped, got)
		}
	}
}

func TestDeriveOriginSpawnManagedParity(t *testing.T) {
	ws := "/repo/ws"
	cases := []struct {
		name   string
		labels map[string]string
		want   proto.TerminalOrigin
	}{
		{
			name:   "explicit owner and terminal with workspace",
			labels: map[string]string{"spawn_owner": "loop1", "spawn_terminal": "t1", "spawn_workspace": ws},
			want:   proto.TerminalOrigin{Kind: "spawn_managed", OwnerSession: "loop1", TerminalName: "t1", Workspace: &ws},
		},
		{
			name:   "job id fallback without spawn_owner",
			labels: map[string]string{"spawn_job_id": "job-123", "spawn_terminal": "a-job-123", "spawn_workspace": ws},
			want:   proto.TerminalOrigin{Kind: "spawn_managed", OwnerSession: "spawn", TerminalName: "a-job-123", Workspace: &ws},
		},
		{
			name:   "explicit owner wins over job id fallback",
			labels: map[string]string{"spawn_owner": "sess-9", "spawn_job_id": "job-123", "spawn_terminal": "a-job-123"},
			want:   proto.TerminalOrigin{Kind: "spawn_managed", OwnerSession: "sess-9", TerminalName: "a-job-123"},
		},
		{
			name:   "blank job id stays external",
			labels: map[string]string{"spawn_job_id": "   ", "spawn_terminal": "a-job-123"},
			want:   proto.TerminalOrigin{Kind: "external"},
		},
		{
			name:   "missing terminal stays external",
			labels: map[string]string{"spawn_owner": "spawn", "spawn_job_id": "job-123"},
			want:   proto.TerminalOrigin{Kind: "external"},
		},
		{
			name:   "empty labels stay external",
			labels: map[string]string{},
			want:   proto.TerminalOrigin{Kind: "external"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := deriveOrigin(tc.labels)
			if got.Kind != tc.want.Kind || got.OwnerSession != tc.want.OwnerSession || got.TerminalName != tc.want.TerminalName {
				t.Fatalf("deriveOrigin(%v) = %+v, want %+v", tc.labels, got, tc.want)
			}
			gotWS := ""
			if got.Workspace != nil {
				gotWS = *got.Workspace
			}
			wantWS := ""
			if tc.want.Workspace != nil {
				wantWS = *tc.want.Workspace
			}
			if gotWS != wantWS {
				t.Fatalf("deriveOrigin(%v).Workspace = %q, want %q", tc.labels, gotWS, wantWS)
			}
		})
	}
}

func TestHerdrListScreenPreviewRedactionAndTimeout(t *testing.T) {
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
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	stopCh := make(chan struct{})
	t.Cleanup(func() {
		close(stopCh)
		_ = ln.Close()
	})

	var deadReads atomic.Int32
	var liveReadLines atomic.Int32
	liveReadLines.Store(-1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
					Params map[string]any  `json:"params"`
				}
				if json.Unmarshal(line, &req) != nil {
					return
				}
				switch req.Method {
				case "terminal.list":
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"terminals": []map[string]any{
						{"address": "live1", "pid": 101, "state": "live", "argv": []string{"claude"}},
						{"address": "slow1", "pid": 102, "state": "live", "argv": []string{"codex"}},
						{"address": "err1", "pid": 103, "argv": []string{"zsh"}},
						{"address": "dead1", "pid": 104, "state": "finished", "exit_code": 0, "argv": []string{"zsh"}},
					}}})
					_, _ = conn.Write(append(out, '\n'))
				case "terminal.read":
					term, _ := req.Params["terminal"].(string)
					switch term {
					case "live1":
						if raw, ok := req.Params["lines"].(float64); ok {
							liveReadLines.Store(int32(raw))
						}
						screen := strings.Join([]string{
							"old1", "old2", "old3",
							"────────────",
							"line1", "line2", "line3", "line4", "line5", "line6",
							"\x1b[31msk-ant-api03-coloredsecret987654\x1b[0m\x00",
							strings.Repeat("x", 85) + " sk-ant-api03-tailsecret1234567890",
						}, "\n")
						out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"text": screen}})
						_, _ = conn.Write(append(out, '\n'))
					case "slow1":
						select {
						case <-time.After(600 * time.Millisecond):
						case <-stopCh:
						}
					case "err1":
						_, _ = conn.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"error":{"code":-32000,"message":"boom","data":{"kind":"internal"}}}` + "\n"))
					case "dead1":
						deadReads.Add(1)
					}
				}
			}(c)
		}
	}()

	be := NewObserveBackendWithOptions(ObserveOptions{
		DisableHostScan: true,
		DiscoverHerdr:   func() []string { return []string{sock} },
	})
	start := time.Now()
	list, err := be.List(context.Background())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if elapsed >= 550*time.Millisecond {
		t.Fatalf("slow pane blocked List for %s, expected ~150ms bound", elapsed)
	}
	if deadReads.Load() != 0 {
		t.Fatalf("exited pane must not trigger ReadTerminal, got %d reads", deadReads.Load())
	}
	if got := liveReadLines.Load(); got != 0 {
		t.Fatalf("live preview must read screen only (lines=0) to avoid herdr stitch lockups, got lines=%d", got)
	}
	byLocal := map[string]proto.NodeTerminalSummary{}
	for _, s := range list {
		byLocal[s.Local] = s
	}
	prev := byLocal["live1"].ScreenPreview
	if len(prev) != proto.MaxScreenPreviewLines {
		t.Fatalf("live1 preview lines = %d (%#v), want %d", len(prev), prev, proto.MaxScreenPreviewLines)
	}
	joined := strings.Join(prev, "\n")
	if strings.Contains(joined, "coloredsecret") || strings.Contains(joined, "tailsecret") || strings.Contains(joined, "sk-ant") || strings.Contains(joined, "\x1b") || strings.ContainsRune(joined, 0) {
		t.Fatalf("live1 preview leaked secret/control: %q", joined)
	}
	if prev[6] != "[REDACTED]" || !strings.HasSuffix(prev[7], "[REDACTED]") || len([]rune(prev[7])) != proto.MaxScreenPreviewLineChars {
		t.Fatalf("live1 redacted lines = (%q, %q, len=%d)", prev[6], prev[7], len([]rune(prev[7])))
	}
	for _, local := range []string{"slow1", "err1", "dead1"} {
		if byLocal[local].ScreenPreview != nil {
			t.Fatalf("%s ScreenPreview = %#v, want nil", local, byLocal[local].ScreenPreview)
		}
	}
}
