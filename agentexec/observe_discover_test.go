package agentexec

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
