package agentexec

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

func TestClassifyAgentProcessAndStrictAllowlist(t *testing.T) {
	cases := []struct {
		name  string
		proc  HostProc
		wantA string
		wantE string
		ok    bool
	}{
		{
			name:  "direct claude.exe",
			proc:  HostProc{PID: 100, Argv: []string{"/Users/flora/.local/bin/claude.exe", "--resume"}, AllowEnv: map[string]string{"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"}},
			wantA: "claude", wantE: "claude-vscode", ok: true,
		},
		{
			name:  "codex app-server under node",
			proc:  HostProc{PID: 101, Argv: []string{"node", "--no-warnings", "/usr/local/bin/codex", "app-server"}},
			wantA: "codex", wantE: "app-server", ok: true,
		},
		{
			name:  "agy acp",
			proc:  HostProc{PID: 102, Argv: []string{"/usr/local/bin/agy", "acp", "--stdio"}},
			wantA: "agy", wantE: "acp", ok: true,
		},
		{
			name:  "gemini cli",
			proc:  HostProc{PID: 103, Argv: []string{"npx", "-y", "@google/gemini-cli"}},
			wantA: "gemini", wantE: "cli", ok: true,
		},
		{
			name: "reject shell -c wrapper",
			proc: HostProc{PID: 104, Argv: []string{"bash", "-c", "claude --version"}},
			ok:   false,
		},
		{
			name: "reject node -e inline code",
			proc: HostProc{PID: 105, Argv: []string{"node", "-e", "console.log('claude')"}},
			ok:   false,
		},
		{
			name: "reject ttyd self/helper",
			proc: HostProc{PID: 106, Argv: []string{"ttyd", "-i", "/tmp/t.sock", "tmux", "attach"}},
			ok:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ag, ep, ok := ClassifyAgentProcess(tc.proc)
			if ok != tc.ok || ag != tc.wantA || ep != tc.wantE {
				t.Fatalf("got (%q, %q, %v), want (%q, %q, %v)", ag, ep, ok, tc.wantA, tc.wantE, tc.ok)
			}
		})
	}
}

func TestStrictHostEnvAllowlistDropsSecrets(t *testing.T) {
	if _, ok := strictHostEnvAllowlist["ANTHROPIC_API_KEY"]; ok {
		t.Fatal("secret env var must never be allowlisted")
	}
	if _, ok := strictHostEnvAllowlist["OPENAI_API_KEY"]; ok {
		t.Fatal("secret env var must never be allowlisted")
	}
	if _, ok := strictHostEnvAllowlist["TMUX"]; !ok {
		t.Fatal("TMUX must be allowlisted for socket discovery")
	}
}

func TestClaudeSessionsVerificationAndSymlinkRefusal(t *testing.T) {
	tmp := t.TempDir()
	sessDir := filepath.Join(tmp, "sessions")
	projCwd := "/tmp/myproj"
	projDir := filepath.Join(tmp, "projects", strings.ReplaceAll(projCwd, "/", "-"))
	if err := os.MkdirAll(sessDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Valid live claude session with recent transcript => working.
	sidLive := "sess-live-123"
	_ = os.WriteFile(filepath.Join(sessDir, "201.json"), []byte(fmt.Sprintf(`{"pid":201,"sessionId":%q,"cwd":%q,"entrypoint":"cli"}`, sidLive, projCwd)), 0o600)
	_ = os.WriteFile(filepath.Join(projDir, sidLive+".jsonl"), []byte("{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"hello\"}}\n"), 0o600)

	// 2. Reused PID now running vim => ignored.
	_ = os.WriteFile(filepath.Join(sessDir, "202.json"), []byte(`{"pid":202,"sessionId":"sess-reused","cwd":"/tmp"}`), 0o600)

	// 3. Symlink session file => ignored.
	secretTarget := filepath.Join(tmp, "secret.json")
	_ = os.WriteFile(secretTarget, []byte(`{"pid":203,"sessionId":"sess-sym","cwd":"/tmp"}`), 0o600)
	_ = os.Symlink(secretTarget, filepath.Join(sessDir, "203.json"))

	now := time.Now()
	snap := NewHostProcSnapshot([]HostProc{
		{PID: 201, PPID: 1, StartID: "s201", Comm: "claude", Argv: []string{"claude"}},
		{PID: 202, PPID: 1, StartID: "s202", Comm: "vim", Argv: []string{"vim"}},
		{PID: 203, PPID: 1, StartID: "s203", Comm: "claude", Argv: []string{"claude"}},
	}, now)

	got := scanClaudeSessionsAt(tmp, snap, now)
	if len(got) != 1 {
		t.Fatalf("expected 1 verified claude session, got %+v", got)
	}
	info, ok := got[201]
	if !ok || info.SessionID != sidLive || info.AgentStatus != proto.AgentStatusWorking {
		t.Fatalf("unexpected claude session info: %+v", info)
	}
}

func TestParseTmuxListPanesAndLocalIDs(t *testing.T) {
	raw := strings.Join([]string{
		"$0\thostcc\t@1\t0\t%4\t0\t500\t120\t40\t1\t/Users/flora/repo\tclaude.exe\tClaude sk-ant-api03-SECRETTOKENVALUE",
		"bad\thostcc\t@1\t0\t%4\t0\t500\t120\t40\t1\t/tmp\tclaude\tbad session id",
		"$1\tevil\t@2\t0\t%9;rm\t0\t501\t80\t24\t1\t/tmp\tclaude\tbad pane id",
	}, "\n")
	panes := parseTmuxListPanes(raw, "")
	if len(panes) != 1 || panes[0].PaneID != "%4" || panes[0].Cols != 120 || panes[0].Rows != 40 {
		t.Fatalf("unexpected parsed tmux panes: %+v", panes)
	}
	if got := tmuxLocalID("", "%4"); got != "tmux-default-p4" || !proto.IsSafeLocalTerminal(got) {
		t.Fatalf("unexpected default tmux local id: %q", got)
	}
	if got := tmuxLocalID("/tmp/custom-tmux.sock", "%12"); !strings.HasPrefix(got, "tmux-") || !proto.IsSafeLocalTerminal(got) {
		t.Fatalf("unexpected custom tmux local id: %q", got)
	}

	// Ensure title & cwd redaction via buildTmuxSummary.
	snap := NewHostProcSnapshot([]HostProc{
		{PID: 500, PPID: 1, Comm: "zsh", Argv: []string{"zsh"}},
		{PID: 501, PPID: 500, Comm: "claude.exe", Argv: []string{"claude.exe", "--token", "ghp_123456789012345678901234567890123456"}},
	}, time.Now())
	summary, _, claimed, ok := buildTmuxSummary("", panes[0], snap, nil, "/opt/homebrew/bin/ttyd")
	if !ok {
		t.Fatal("expected buildTmuxSummary to match claude child")
	}
	if _, has501 := claimed[501]; !has501 {
		t.Fatal("expected claimed PIDs to include subtree child 501")
	}
	if summary.Carrier.Kind != "tmux_pane" || summary.ControlMode.Mode != "observe_with_ttyd" || summary.ControlMode.TargetKind != "tmux_attach" {
		t.Fatalf("unexpected carrier/control_mode: %+v / %+v", summary.Carrier, summary.ControlMode)
	}
	if strings.Contains(summary.Title, "SECRETTOKENVALUE") || strings.Contains(strings.Join(summary.Argv, " "), "ghp_123456") {
		t.Fatalf("secret leaked in tmux summary: title=%q argv=%v", summary.Title, summary.Argv)
	}
}

func TestT3DetectorLoopbackMCPAndContentFormats(t *testing.T) {
	if _, err := validateLoopbackT3URL("http://192.168.1.10:3333"); err == nil {
		t.Fatal("expected non-loopback T3 URL to be rejected")
	}
	if u, err := validateLoopbackT3URL("http://127.0.0.1:3333"); err != nil || u != "http://127.0.0.1:3333" {
		t.Fatalf("expected valid loopback URL, got (%q, %v)", u, err)
	}

	var modeStructured bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer t3-ro-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "mcp-s1")
		switch req.Method {
		case "initialize":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}`)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/call":
			switch req.Params.Name {
			case "t3_thread_list":
				threadsPayload := `{"threads":[{"threadId":"thr-abc-1","title":"Review T3 bearer sk-ant-api03-ABCDEF123456","status":"running","model":"claude-sonnet-4","link":"https://app.t3.codes/threads/p/thr-abc-1"}]}`
				if modeStructured {
					_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":2,"result":{"structuredContent":%s}}`, threadsPayload)
				} else {
					rawText, _ := json.Marshal(threadsPayload)
					_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":%s}]}}`, rawText)
				}
			case "t3_thread_read":
				readPayload := `{"items":[{"type":"user_message","text":"Check bearer secret sk-ant-api03-XYZ987"},{"type":"assistant_message","text":"Done safely"}]}`
				rawText, _ := json.Marshal(readPayload)
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":%s}]}}`, rawText)
			}
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	rtPath := filepath.Join(tmp, "server-runtime.json")
	_ = os.WriteFile(rtPath, []byte(fmt.Sprintf(`{"pid":900,"origin":%q,"port":3333}`, srv.URL)), 0o600)

	procSnap := NewHostProcSnapshot([]HostProc{
		{PID: 900, PPID: 1, Comm: "t3", Argv: []string{"t3", "serve"}},
		{PID: 901, PPID: 900, Comm: "codex", Argv: []string{"codex", "app-server"}},
		{PID: 999, PPID: 1, Comm: "codex", Argv: []string{"codex"}},
	}, time.Now())

	det := newT3DetectorWith("/bin/echo", []t3RuntimeCandidate{{runtimeFile: rtPath}}, srv.Client())
	det.issueAuthFn = func(_ context.Context, _, _ string) (string, string, time.Time, error) {
		return "sid-1", "t3-ro-tok", time.Now().Add(30 * time.Minute), nil
	}

	for _, structured := range []bool{false, true} {
		modeStructured = structured
		res := det.Discover(context.Background(), procSnap)
		if len(res.Summaries) != 1 {
			t.Fatalf("structured=%v: expected 1 T3 thread, got %+v", structured, res.Summaries)
		}
		th := res.Summaries[0]
		if th.Local != "t3-thr-abc-1" || th.Carrier.Kind != "t3_thread" || th.ControlMode.Mode != "observe_only" || th.AgentStatus != proto.AgentStatusWorking {
			t.Fatalf("unexpected T3 summary: %+v", th)
		}
		if strings.Contains(th.Title, "ABCDEF123456") {
			t.Fatalf("secret leaked in T3 title: %q", th.Title)
		}
		if _, hasChild := res.ClaimedPID[901]; !hasChild {
			t.Fatal("expected T3 detector to claim child PID 901")
		}
		if _, hasStandalone := res.ClaimedPID[999]; hasStandalone {
			t.Fatal("standalone codex PID 999 must not be claimed by T3")
		}
		snap, rpcErr := det.Snapshot(context.Background(), res.Targets[th.Local])
		if rpcErr != nil || snap == nil || snap.RawText == nil {
			t.Fatalf("unexpected T3 snapshot err=%v snap=%+v", rpcErr, snap)
		}
		if strings.Contains(*snap.RawText, "XYZ987") || !strings.Contains(*snap.RawText, "Done safely") {
			t.Fatalf("unexpected T3 snapshot text: %q", *snap.RawText)
		}
	}
}

func TestCompositeExecuteRPCFailsClosedAndDedupPriority(t *testing.T) {
	now := time.Now()
	procSnap := NewHostProcSnapshot([]HostProc{
		{PID: 1001, PPID: 1, StartID: "st1", Comm: "claude", Argv: []string{"claude"}, Cwd: "/tmp/c1"},
		{PID: 1002, PPID: 1, StartID: "st2", Comm: "codex", Argv: []string{"codex"}, Cwd: "/tmp/c2"},
	}, now)

	comp := &CompositeDiscovery{
		procs: NewHostProcCache(time.Minute, func(context.Context) ([]HostProc, error) {
			return procSnap.Procs, nil
		}),
		containers: &containerDiscoverCache{
			ttl:   time.Minute,
			nowFn: func() time.Time { return now },
			scanFn: func(context.Context) containerDiscoverResult {
				ag := "gemini"
				reason := "container process (observe-only)"
				return containerDiscoverResult{
					Summaries: []proto.NodeTerminalSummary{{
						Local:       "ctr-docker-1234-10",
						Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
						Carrier:     proto.BridgeAgentCarrier{Kind: "container_process", Runtime: "docker", Container: "web-agent"},
						ControlMode: proto.BridgeAgentControlMode{Mode: "observe_only", Reason: &reason},
						State:       proto.BridgeTerminalLiveState{State: "live"},
						Argv:        []string{"gemini"},
						Labels:      map[string]string{},
						Cols:        80,
						Rows:        24,
						Agent:       &ag,
						AgentStatus: proto.AgentStatusUnknown,
					}},
					Targets: map[string]containerProcTarget{
						"ctr-docker-1234-10": {Local: "ctr-docker-1234-10", Runtime: "docker", Container: "web-agent", PID: 10, Agent: "gemini", Argv: []string{"gemini"}},
					},
				}
			},
		},
		routes: map[string]universalRoute{},
	}

	items, err := comp.ListTerminals(context.Background())
	if err != nil {
		t.Fatalf("ListTerminals: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 unmanaged agents (2 bare + 1 container), got %d: %+v", len(items), items)
	}

	// Non-Herdr RPC must fail closed with 409 read_only under Owner scope, and 403 under SpawnManagedOnly.
	for _, item := range items {
		_, rpcErr := comp.ExecuteRPC(context.Background(), item.Local, proto.BridgeScopeAll, proto.BridgeRpcCommand{Method: "terminal.interrupt"})
		if rpcErr == nil || rpcErr.Status != 409 || rpcErr.Kind != "read_only" {
			t.Fatalf("expected 409 read_only for %s, got %+v", item.Local, rpcErr)
		}
		_, scopeErr := comp.ExecuteRPC(context.Background(), item.Local, proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{Method: "terminal.interrupt"})
		if scopeErr == nil || scopeErr.Status != 403 || scopeErr.Kind != "forbidden_external" {
			t.Fatalf("expected 403 forbidden_external for %s under narrow scope, got %+v", item.Local, scopeErr)
		}
		_, _, intErr := comp.OpenInteractiveAttach(context.Background(), item.Local, proto.BridgeScopeAll, 80, 24)
		if intErr == nil || intErr.Status != 409 || intErr.Kind != "unsupported_interactive" {
			t.Fatalf("expected 409 unsupported_interactive for %s, got %+v", item.Local, intErr)
		}
	}
}

func TestTtydUDSWebSocketBridgeRoundTrip(t *testing.T) {
	tmpDir, err := os.MkdirTemp("/tmp", "sntt-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)
	sockPath := filepath.Join(tmpDir, "t.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotInit := make(chan string, 1)
	gotInput := make(chan string, 1)
	gotResize := make(chan string, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		tp := textproto.NewReader(br)
		reqLine, _ := tp.ReadLine()
		hdrs, _ := tp.ReadMIMEHeader()
		if !strings.HasPrefix(reqLine, "GET /ws ") || http.Header(hdrs).Get("Sec-WebSocket-Protocol") != "tty" {
			return
		}
		sum := sha1.Sum([]byte(http.Header(hdrs).Get("Sec-WebSocket-Key") + ttydWSGUID))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: tty\r\n\r\n", accept)

		readMasked := func() (byte, []byte, error) {
			var h [2]byte
			if _, err := io.ReadFull(br, h[:]); err != nil {
				return 0, nil, err
			}
			op := h[0] & 0x0f
			ln := int(h[1] & 0x7f)
			var mask [4]byte
			_, _ = io.ReadFull(br, mask[:])
			pl := make([]byte, ln)
			_, _ = io.ReadFull(br, pl)
			for i := range pl {
				pl[i] ^= mask[i%4]
			}
			return op, pl, nil
		}
		writeUnmasked := func(pl []byte) {
			hdr := []byte{0x82, byte(len(pl))}
			_, _ = conn.Write(append(hdr, pl...))
		}

		// Expect initial AuthToken/columns/rows binary JSON.
		_, initPl, err := readMasked()
		if err != nil {
			return
		}
		gotInit <- string(initPl)
		writeUnmasked([]byte("0HELLO_TTYD"))

		for {
			op, pl, err := readMasked()
			if err != nil || op == 0x8 {
				return
			}
			if len(pl) == 0 {
				continue
			}
			switch pl[0] {
			case '0':
				gotInput <- string(pl[1:])
				writeUnmasked(append([]byte{'0'}, pl[1:]...))
			case '1':
				gotResize <- string(pl[1:])
			}
		}
	}()

	conn, br, err := dialAndUpgradeTtydWS(context.Background(), sockPath, 90, 30)
	if err != nil {
		t.Fatalf("dialAndUpgradeTtydWS: %v", err)
	}
	st := &ttydInteractiveStream{
		conn:     conn,
		br:       br,
		tmpDir:   tmpDir,
		frames:   make(chan agentobs.ObserveFrame, 16),
		closedCh: make(chan struct{}),
	}
	go st.readLoop()
	defer st.Close()

	if initMsg := <-gotInit; !strings.Contains(initMsg, `"columns":90`) || !strings.Contains(initMsg, `"rows":30`) {
		t.Fatalf("unexpected ttyd init frame: %s", initMsg)
	}
	f1, err := st.NextFrame(context.Background())
	if err != nil || f1.WireType != proto.WireData || string(f1.Payload) != "HELLO_TTYD" {
		t.Fatalf("expected HELLO_TTYD data frame, got (%+v, %v)", f1, err)
	}
	if err := st.WriteInput([]byte("pwd\n")); err != nil {
		t.Fatalf("WriteInput: %v", err)
	}
	if in := <-gotInput; in != "pwd\n" {
		t.Fatalf("gotInput = %q", in)
	}
	if err := st.Resize(120, 42); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	if rs := <-gotResize; !strings.Contains(rs, `"columns":120`) || !strings.Contains(rs, `"rows":42`) {
		t.Fatalf("gotResize = %s", rs)
	}
}

func TestLiveSmokeUniversalDiscoveryAndTtyd(t *testing.T) {
	if os.Getenv("SPAWN_LIVE_SMOKE") != "1" {
		t.Skip("set SPAWN_LIVE_SMOKE=1 to run live host discovery + ephemeral ttyd smoke check")
	}
	comp := NewCompositeDiscovery("")
	defer comp.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	items, err := comp.ListTerminals(ctx)
	if err != nil {
		t.Fatalf("live ListTerminals failed: %v", err)
	}
	t.Logf("live discovered %d agent(s)", len(items))
	for _, it := range items {
		t.Logf("  - local=%s carrier=%s mode=%s agent=%v status=%s title=%q",
			it.Local, it.Carrier.Kind, it.ControlMode.Mode, derefStr(it.Agent), it.AgentStatus, it.Title)
	}
	if len(items) == 0 {
		t.Fatal("expected at least 1 live unmanaged agent on this host")
	}

	// Verify tmux + ephemeral ttyd roundtrip on a throwaway private tmux socket.
	if comp.tmuxBin == "" || comp.ttydBin == "" {
		t.Skip("tmux or ttyd not installed for live ttyd smoke test")
	}
	smokeDir, err := os.MkdirTemp("/tmp", "sntsmk-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(smokeDir)
	tmuxSock := filepath.Join(smokeDir, "tmux.sock")
	_ = exec.Command(comp.tmuxBin, "-S", tmuxSock, "new-session", "-d", "-s", "smoke", "-x", "80", "-y", "24", "/bin/sh").Run()
	defer func() {
		_ = exec.Command(comp.tmuxBin, "-S", tmuxSock, "kill-server").Run()
	}()

	panes, err := listTmuxPanes(ctx, comp.tmuxBin, tmuxSock)
	if err != nil || len(panes) == 0 {
		t.Fatalf("failed to list smoke tmux pane: err=%v len=%d", err, len(panes))
	}
	target := panes[0]
	target.Socket = tmuxSock

	stream, resizeOK, rpcErr := openTtydTmuxStream(ctx, comp.ttydBin, comp.tmuxBin, target, 80, 24)
	if rpcErr != nil {
		t.Fatalf("openTtydTmuxStream failed: %+v", rpcErr)
	}
	if !resizeOK {
		t.Fatal("expected resizeNotifications=true for ttyd stream")
	}
	ts, _ := stream.(*ttydInteractiveStream)
	socketDirCreated := ""
	if ts != nil {
		socketDirCreated = ts.tmpDir
	}

	// Send tmux prefix Ctrl-b % before echo to prove send-keys -H delivers raw
	// bytes directly to the pinned pane while ttyd remains read-only (window stays 1 pane).
	if err := stream.WriteInput([]byte("\x02%echo SPAWN_TTYD_SMOKE_OK\r")); err != nil {
		_ = stream.Close()
		t.Fatalf("WriteInput: %v", err)
	}
	deadline := time.Now().Add(4 * time.Second)
	var seenOutput strings.Builder
	foundMarker := false
	for time.Now().Before(deadline) {
		f, fErr := stream.NextFrame(ctx)
		if fErr != nil {
			break
		}
		if f.WireType == proto.WireData {
			seenOutput.Write(f.Payload)
			if strings.Contains(seenOutput.String(), "SPAWN_TTYD_SMOKE_OK") {
				foundMarker = true
				break
			}
		}
	}
	_ = stream.Close()
	if !foundMarker {
		t.Fatalf("did not observe SPAWN_TTYD_SMOKE_OK in ttyd output: %q", seenOutput.String())
	}
	afterCtrlBPanes, err := listTmuxPanes(ctx, comp.tmuxBin, tmuxSock)
	if err != nil || len(afterCtrlBPanes) != 1 {
		t.Fatalf("expected Ctrl-b %% NOT to split tmux window (1 pane), err=%v len=%d", err, len(afterCtrlBPanes))
	}
	if socketDirCreated != "" {
		if _, statErr := os.Stat(socketDirCreated); !os.IsNotExist(statErr) {
			t.Fatalf("expected temporary ttyd dir %s to be removed on Close", socketDirCreated)
		}
	}
	lsOut, lsErr := exec.Command(comp.tmuxBin, "-S", tmuxSock, "list-sessions", "-F", "#{session_name}").CombinedOutput()
	if lsErr == nil && strings.Contains(string(lsOut), ephemeralTtydTmuxSessionPrefix) {
		t.Fatalf("expected ephemeral grouped tmux session to be cleaned up on Close, got sessions:\n%s", string(lsOut))
	}

	// Verify live split-window teardown without touching shared window hooks:
	// arm a user hook first, attach ttyd, split the window, confirm WriteInput
	// refuses immediately and the stream closes cleanly, user hook survives, and
	// re-opening ttyd fails closed with 409 pane_not_isolated.
	if err := exec.Command(comp.tmuxBin, "-S", tmuxSock, "set-hook", "-w", "-t", target.WindowID, "window-layout-changed", "display-message keep-user-hook").Run(); err != nil {
		t.Fatalf("arm user window-layout-changed hook failed: %v", err)
	}
	st2, _, splitOpenErr := openTtydTmuxStream(ctx, comp.ttydBin, comp.tmuxBin, target, 80, 24)
	if splitOpenErr != nil {
		t.Fatalf("openTtydTmuxStream before split failed: %+v", splitOpenErr)
	}
	if err := exec.Command(comp.tmuxBin, "-S", tmuxSock, "split-window", "-t", target.WindowID, "/bin/sh").Run(); err != nil {
		_ = st2.Close()
		t.Fatalf("split-window failed: %v", err)
	}
	if wErr := st2.WriteInput([]byte("SHOULD_NOT_SEND\n")); wErr == nil {
		_ = st2.Close()
		t.Fatal("expected WriteInput to fail closed immediately after tmux split-window")
	}
	splitClosed := make(chan bool, 1)
	go func() {
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer drainCancel()
		for {
			_, fErr := st2.NextFrame(drainCtx)
			if fErr != nil {
				splitClosed <- (drainCtx.Err() == nil)
				return
			}
		}
	}()
	select {
	case cleanEOF := <-splitClosed:
		if !cleanEOF {
			_ = st2.Close()
			t.Fatal("ephemeral ttyd stream timed out waiting for split-window teardown")
		}
	case <-time.After(3500 * time.Millisecond):
		_ = st2.Close()
		t.Fatal("expected ephemeral ttyd stream to close immediately after tmux split-window")
	}
	_ = st2.Close()

	hooksOut, hooksErr := exec.Command(comp.tmuxBin, "-S", tmuxSock, "show-hooks", "-w", "-t", target.WindowID).CombinedOutput()
	if hooksErr != nil || !strings.Contains(string(hooksOut), "keep-user-hook") {
		t.Fatalf("expected user window-layout-changed hook to remain intact after ttyd teardown, err=%v out=%q", hooksErr, string(hooksOut))
	}

	_, _, multiErr := openTtydTmuxStream(ctx, comp.ttydBin, comp.tmuxBin, target, 80, 24)
	if multiErr == nil || multiErr.Status != 409 || multiErr.Kind != "pane_not_isolated" {
		t.Fatalf("expected openTtydTmuxStream on multi-pane window to fail with 409 pane_not_isolated, got %+v", multiErr)
	}

	// Verify remain-on-exit dead pane is rejected with 404 not_found rather than passing preflight.
	deadMeta, err := exec.Command(comp.tmuxBin, "-S", tmuxSock, "new-window", "-P", "-F", "#{session_id}\t#{window_id}\t#{pane_id}", "-t", target.SessionID, "/bin/sh").CombinedOutput()
	if err != nil {
		t.Fatalf("new-window for remain-on-exit test failed: %v (%s)", err, string(deadMeta))
	}
	deadCols := strings.SplitN(strings.TrimSpace(string(deadMeta)), "\t", 3)
	if len(deadCols) != 3 {
		t.Fatalf("unexpected dead window metadata: %q", string(deadMeta))
	}
	deadTarget := tmuxPaneTarget{Socket: tmuxSock, SessionID: deadCols[0], WindowID: deadCols[1], PaneID: deadCols[2]}
	if err := exec.Command(comp.tmuxBin, "-S", tmuxSock, "set-option", "-w", "-t", deadTarget.WindowID, "remain-on-exit", "on").Run(); err != nil {
		t.Fatalf("set remain-on-exit on failed: %v", err)
	}
	if err := exec.Command(comp.tmuxBin, "-S", tmuxSock, "send-keys", "-t", deadTarget.PaneID, "exit", "Enter").Run(); err != nil {
		t.Fatalf("send exit to dead-pane candidate failed: %v", err)
	}
	deadReady := false
	for i := 0; i < 40; i++ {
		stOut, stErr := exec.Command(comp.tmuxBin, "-S", tmuxSock, "display-message", "-p", "-t", deadTarget.PaneID, "#{pane_dead}").Output()
		if stErr == nil && strings.TrimSpace(string(stOut)) == "1" {
			deadReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !deadReady {
		t.Fatal("pane did not transition to pane_dead=1 under remain-on-exit")
	}
	if deadErr := verifySinglePaneTmuxTarget(ctx, comp.tmuxBin, deadTarget); deadErr == nil || deadErr.Status != 404 || deadErr.Kind != "not_found" {
		t.Fatalf("expected 404 not_found on remain-on-exit dead pane, got %+v", deadErr)
	}

	// Verify sole pane migrated out of a vanishing session returns 409 pane_not_isolated (not 404).
	moverMeta, err := exec.Command(comp.tmuxBin, "-S", tmuxSock, "new-session", "-d", "-P", "-F", "#{session_id}\t#{window_id}\t#{pane_id}", "-s", "mover", "/bin/sh").CombinedOutput()
	if err != nil {
		t.Fatalf("new-session mover failed: %v (%s)", err, string(moverMeta))
	}
	moverCols := strings.SplitN(strings.TrimSpace(string(moverMeta)), "\t", 3)
	if len(moverCols) != 3 {
		t.Fatalf("unexpected mover metadata: %q", string(moverMeta))
	}
	moverTarget := tmuxPaneTarget{Socket: tmuxSock, SessionID: moverCols[0], WindowID: moverCols[1], PaneID: moverCols[2]}
	if err := exec.Command(comp.tmuxBin, "-S", tmuxSock, "join-pane", "-s", moverTarget.PaneID, "-t", target.WindowID).Run(); err != nil {
		t.Fatalf("join-pane mover failed: %v", err)
	}
	if migErr := verifySinglePaneTmuxTarget(ctx, comp.tmuxBin, moverTarget); migErr == nil || migErr.Status != 409 || migErr.Kind != "pane_not_isolated" {
		t.Fatalf("expected 409 pane_not_isolated when pane migrated out of vanished session, got %+v", migErr)
	}
}

func TestBareProcessRedactsSplitPasswordArgv(t *testing.T) {
	snap := NewHostProcSnapshot([]HostProc{
		{
			PID:     4242,
			PPID:    1,
			UID:     os.Getuid(),
			Comm:    "codex",
			Argv:    []string{"/usr/local/bin/codex", "--password", "plain-secret-999", "--api-key", "opaqueKeyABC123"},
			StartID: "12345",
		},
	}, time.Now())
	res := discoverBareProcesses(snap, nil, nil)
	if len(res.Summaries) != 1 {
		t.Fatalf("expected 1 bare process, got %d", len(res.Summaries))
	}
	joined := strings.Join(res.Summaries[0].Argv, " ")
	if strings.Contains(joined, "plain-secret-999") || strings.Contains(joined, "opaqueKeyABC123") {
		t.Fatalf("split secret survived into inventory argv: %q", res.Summaries[0].Argv)
	}
	if !strings.Contains(joined, agentobs.Redacted) {
		t.Fatalf("expected redaction marker in argv: %q", res.Summaries[0].Argv)
	}
}

func TestValidateSafeTmuxSocketPath(t *testing.T) {
	uid := os.Getuid()
	safeParent, err := os.MkdirTemp("/tmp", "sntsafe-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(safeParent)
	_ = os.Chmod(safeParent, 0o700)

	realSock := filepath.Join(safeParent, "real.sock")
	ln, err := net.Listen("unix", realSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	canon, err := validateSafeTmuxSocketPath(realSock, uid)
	if err != nil {
		t.Fatalf("expected safe 0700 socket dir to validate, got error: %v", err)
	}
	if canon == "" {
		t.Fatal("expected canonical socket path")
	}

	// Non-sticky 0777 directory under safeParent must be rejected.
	worldDir := filepath.Join(safeParent, "world")
	if err := os.Mkdir(worldDir, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(worldDir, 0o777)
	worldSock := filepath.Join(worldDir, "w.sock")
	if lnW, err := net.Listen("unix", worldSock); err == nil {
		defer lnW.Close()
		if _, vErr := validateSafeTmuxSocketPath(worldSock, uid); vErr == nil {
			t.Fatalf("expected world-writable non-sticky ancestor %s to be rejected", worldDir)
		}
	}

	// Symlink ancestor below `/` must be rejected, and openTtydTmuxStream must refuse it too.
	symDir := filepath.Join(safeParent, "sym")
	if err := os.Symlink(safeParent, symDir); err != nil {
		t.Fatal(err)
	}
	swappedSock := filepath.Join(symDir, "real.sock")
	if _, vErr := validateSafeTmuxSocketPath(swappedSock, uid); vErr == nil {
		t.Fatalf("expected symlink ancestor %s to be rejected", swappedSock)
	}
	_, _, rpcErr := openTtydTmuxStream(context.Background(), "/nonexistent/ttyd", "/nonexistent/tmux", tmuxPaneTarget{
		Socket:    swappedSock,
		SessionID: "$0",
		WindowID:  "@0",
		PaneID:    "%0",
	}, 80, 24)
	if rpcErr == nil || rpcErr.Kind != "unsafe_socket" {
		t.Fatalf("expected openTtydTmuxStream to reject symlinked socket with unsafe_socket, got %+v", rpcErr)
	}

	// Symlink pointing directly at the socket must be rejected.
	symSock := filepath.Join(safeParent, "link.sock")
	if err := os.Symlink(realSock, symSock); err != nil {
		t.Fatal(err)
	}
	if _, vErr := validateSafeTmuxSocketPath(symSock, uid); vErr == nil {
		t.Fatalf("expected symlink socket %s to be rejected", symSock)
	}
}

func TestTmuxGroupedSessionArgsAndWindowLease(t *testing.T) {
	args := buildSafeTmuxAttachArgs("/usr/bin/tmux", tmuxPaneTarget{
		Socket:    "/tmp/custom.sock",
		SessionID: "$1",
		WindowID:  "@2",
		PaneID:    "%3",
	}, "spawn-ttyd-deadbeef")
	joined := strings.Join(args, " ")
	for _, forbidden := range []string{
		"select-pane",
		"window-layout-changed",
		"window-pane-changed",
		"session-window-changed",
	} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("grouped attach args must NOT contain %q: %q", forbidden, joined)
		}
	}
	for _, want := range []string{
		"new-session -d -t $1 -s spawn-ttyd-deadbeef",
		"select-window -t spawn-ttyd-deadbeef:@2",
		"client-attached",
		"destroy-unattached on",
		"attach-session -t spawn-ttyd-deadbeef",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("grouped attach args missing %q: %q", want, joined)
		}
	}

	// parseTmuxListPanes skips ephemeral grouped sessions, deduplicates pane IDs, and records window_panes.
	raw := strings.Join([]string{
		"$1\tmain\t@1\t0\t%0\t0\t9999\t80\t24\t2\t/tmp\tcodex\tpane0",
		"$2\t" + ephemeralTtydTmuxSessionPrefix + "1234\t@1\t0\t%0\t0\t9999\t80\t24\t2\t/tmp\tcodex\tpane0",
		"$3\tuser-grouped\t@1\t0\t%0\t0\t9999\t80\t24\t2\t/tmp\tcodex\tpane0",
		"$1\tmain\t@1\t0\t%1\t1\t9998\t80\t24\t2\t/tmp\tbash\tpane1",
		"$1\tmain\t@2\t1\t%2\t0\t9997\t80\t24\t1\t/tmp\tcodex\tpane2",
	}, "\n")
	parsed := parseTmuxListPanes(raw, "")
	if len(parsed) != 3 || parsed[0].PaneID != "%0" || parsed[0].WindowPanes != 2 || parsed[2].WindowPanes != 1 {
		t.Fatalf("expected 3 unique non-ephemeral panes with window_panes, got %+v", parsed)
	}

	// Discovery marks multi-pane tmux windows ObserveOnly and single-pane windows ObserveWithTtyd.
	emptySnap := NewHostProcSnapshot(nil, time.Now())
	multiSum, _, _, okMulti := buildTmuxSummary("", parsed[0], emptySnap, nil, "/usr/bin/ttyd")
	if !okMulti || multiSum.ControlMode.Mode != "observe_only" {
		t.Fatalf("expected multi-pane window to downgrade to observe_only, got ok=%v mode=%+v", okMulti, multiSum.ControlMode)
	}
	singleSum, _, _, okSingle := buildTmuxSummary("", parsed[2], emptySnap, nil, "/usr/bin/ttyd")
	if !okSingle || singleSum.ControlMode.Mode != "observe_with_ttyd" {
		t.Fatalf("expected single-pane window to enable observe_with_ttyd, got ok=%v mode=%+v", okSingle, singleSum.ControlMode)
	}

	comp := NewCompositeDiscovery("")
	defer comp.Close()
	relA, rpcErr := comp.acquireTtydWindowLease("/tmp/s", "@0", "%0")
	if rpcErr != nil {
		t.Fatalf("unexpected conflict on first pane lease: %+v", rpcErr)
	}
	// Same pane in same window is allowed; different pane in same window is rejected.
	relSame, rpcErrSame := comp.acquireTtydWindowLease("/tmp/s", "@0", "%0")
	if rpcErrSame != nil {
		t.Fatalf("unexpected conflict attaching same pane: %+v", rpcErrSame)
	}
	if _, rpcErrDiff := comp.acquireTtydWindowLease("/tmp/s", "@0", "%1"); rpcErrDiff == nil || rpcErrDiff.Kind != "pane_conflict" {
		t.Fatalf("expected pane_conflict for different pane in same window, got %+v", rpcErrDiff)
	}
	// Different window is allowed concurrently.
	relWin2, rpcErrWin2 := comp.acquireTtydWindowLease("/tmp/s", "@1", "%2")
	if rpcErrWin2 != nil {
		t.Fatalf("unexpected conflict for different window: %+v", rpcErrWin2)
	}
	relWin2()
	relA()
	// Still held by relSame on %0 until both release.
	if _, rpcErrStill := comp.acquireTtydWindowLease("/tmp/s", "@0", "%1"); rpcErrStill == nil {
		t.Fatal("expected pane_conflict until all leases on %0 release")
	}
	relSame()
	relB, rpcErrAfter := comp.acquireTtydWindowLease("/tmp/s", "@0", "%1")
	if rpcErrAfter != nil {
		t.Fatalf("expected %%1 to succeed after %%0 released, got %+v", rpcErrAfter)
	}
	relB()
}

func TestTtydCloseDoesNotBlockOnStalledPeer(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()

	tmpDir, err := os.MkdirTemp("/tmp", "snt-stall-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(tmpDir, 0o700)

	st := &ttydInteractiveStream{
		conn:     clientConn,
		tmpDir:   tmpDir,
		frames:   make(chan agentobs.ObserveFrame, 4),
		closedCh: make(chan struct{}),
	}

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- st.WriteInput([]byte("stalled-input"))
	}()
	// Give WriteInput a moment to enter writeMu and block on unbuffered net.Pipe write.
	time.Sleep(30 * time.Millisecond)

	start := time.Now()
	if err := st.Close(); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Close took too long (%v) on stalled peer", elapsed)
	}
	if err := <-writeDone; err == nil {
		t.Fatal("expected stalled WriteInput to fail after Close")
	}
	if _, statErr := os.Stat(tmpDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected tmpDir %s to be deleted by Close", tmpDir)
	}
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
