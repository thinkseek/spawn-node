package agentexec

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

type mockT3WSServer struct {
	ln         net.Listener
	mu         sync.Mutex
	commands   []map[string]any
	forceStops []map[string]any
	projReqs   []map[string]any
	projValue  map[string]any
	failStop   bool
	authHdr    string
	protoVer   string
}

func startMockT3WSServer(t *testing.T) *mockT3WSServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &mockT3WSServer{ln: ln}
	go s.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockT3WSServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *mockT3WSServer) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

func writeServerTextFrame(c net.Conn, payload []byte) error {
	var hdr [10]byte
	hdr[0] = 0x81
	idx := 2
	switch n := len(payload); {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 0xffff:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}
	if _, err := c.Write(hdr[:idx]); err != nil {
		return err
	}
	_, err := c.Write(payload)
	return err
}

func readClientTextFrame(br *bufio.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return nil, err
	}
	op := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	n := uint64(h[1] & 0x7f)
	if n == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if n == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, err
	}
	if masked {
		for i := range buf {
			buf[i] ^= mask[i&3]
		}
	}
	if op == 0x8 {
		return nil, io.EOF
	}
	return buf, nil
}

func (s *mockT3WSServer) handleConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.authHdr = req.Header.Get("Authorization")
	s.protoVer = req.URL.Query().Get("orchestrationProtocol")
	s.mu.Unlock()
	sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	_, _ = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)

	for {
		raw, err := readClientTextFrame(br)
		if err != nil {
			return
		}
		var rpc struct {
			Tag     string          `json:"_tag"`
			ID      string          `json:"id"`
			Method  string          `json:"tag"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(raw, &rpc) != nil || rpc.Tag != "Request" {
			continue
		}
		switch rpc.Method {
		case "orchestration.subscribeShell":
			chunk, _ := json.Marshal(map[string]any{
				"_tag":      "Chunk",
				"requestId": rpc.ID,
				"values": []any{
					map[string]any{
						"kind": "snapshot",
						"snapshot": map[string]any{
							"threads": []any{
								map[string]any{
									"id":                 "t3-active-1",
									"title":              "Ship T3 WS Adapter",
									"status":             "running",
									"providerInstanceId": "ano",
									"modelSelection":     map[string]any{"instanceId": "ano", "model": "gemini-4-neon"},
									"itemCount":          7,
									"updatedAt":          "2026-12-26T04:40:00Z",
								},
								map[string]any{
									"id":                    "t3-waiting-2",
									"title":                 "Needs Owner Decision",
									"status":                "idle",
									"providerInstanceId":    "codex",
									"modelSelection":        map[string]any{"instanceId": "codex", "model": "gpt-6.3-astra"},
									"pendingRuntimeRequest": map[string]any{"id": "req-1", "kind": "permission"},
									"updatedAt":             "2026-12-26T04:39:00Z",
								},
								map[string]any{
									"id":         "t3-archived-3",
									"title":      "Old Archived",
									"status":     "idle",
									"archivedAt": "2026-12-20T00:00:00Z",
								},
							},
						},
					},
					map[string]any{
						"kind":                            "snapshot",
						"resolvedRepositoryIdentityRoots": map[string]any{},
						"snapshot":                        map[string]any{"threads": []any{}},
					},
				},
			})
			_ = writeServerTextFrame(c, chunk)

		case "orchestration.getThreadProjection":
			var reqPayload map[string]any
			_ = json.Unmarshal(rpc.Payload, &reqPayload)
			s.mu.Lock()
			s.projReqs = append(s.projReqs, reqPayload)
			customProj := s.projValue
			s.mu.Unlock()
			val := customProj
			if val == nil {
				val = map[string]any{
					"thread": map[string]any{
						"id":                 "t3-active-1",
						"title":              "Ship T3 WS Adapter",
						"status":             "running",
						"providerInstanceId": "ano",
						"modelSelection":     map[string]any{"instanceId": "ano", "model": "gemini-4-neon"},
						"itemCount":          7,
					},
					"messages": []any{
						map[string]any{"id": "m1", "role": "user", "text": "推进推进"},
						map[string]any{"id": "m2", "role": "assistant", "text": "正在接通 T3 /ws 通道"},
					},
					"runtimeRequests": []any{
						map[string]any{"id": "req-1", "kind": "permission", "status": "pending"},
						map[string]any{"id": "req-2", "kind": "user_input", "status": "pending"},
					},
					"turnItems": []any{
						map[string]any{
							"type":        "approval_request",
							"requestId":   "req-1",
							"requestKind": "command",
							"prompt":      "Allow git push?",
							"reason":      "Pushing PR branch",
							"options": []any{
								map[string]any{"decision": "accept", "label": "Allow once password=e2esecret999"},
								map[string]any{"decision": "decline", "label": "Deny"},
							},
						},
						map[string]any{
							"type":      "user_input_request",
							"requestId": "req-2",
							"questions": []any{
								map[string]any{
									"id":                "q1",
									"header":            "Deploy",
									"question":          "Roll out now? password=e2esecret999",
									"allowCustomAnswer": true,
									"options": []any{
										map[string]any{"label": "Yes", "description": "Roll out immediately"},
										map[string]any{"label": "Later", "description": "Wait for nightly"},
									},
								},
							},
						},
					},
				}
			}
			reply, _ := json.Marshal(map[string]any{
				"_tag":      "Exit",
				"requestId": rpc.ID,
				"exit": map[string]any{
					"_tag":  "Success",
					"value": val,
				},
			})
			_ = writeServerTextFrame(c, reply)

		case "orchestration.dispatchCommand":
			var cmd map[string]any
			_ = json.Unmarshal(rpc.Payload, &cmd)
			s.mu.Lock()
			s.commands = append(s.commands, cmd)
			failStop := s.failStop && cmd["type"] == "thread.stop"
			s.mu.Unlock()
			var exitObj map[string]any
			if failStop {
				exitObj = map[string]any{"_tag": "Failure", "cause": map[string]any{"message": "thread.stop unsupported"}}
			} else {
				exitObj = map[string]any{"_tag": "Success", "value": map[string]any{"ok": true}}
			}
			reply, _ := json.Marshal(map[string]any{
				"_tag":      "Exit",
				"requestId": rpc.ID,
				"exit":      exitObj,
			})
			_ = writeServerTextFrame(c, reply)

		case "orchestration.forceStopThread":
			var payload map[string]any
			_ = json.Unmarshal(rpc.Payload, &payload)
			s.mu.Lock()
			s.forceStops = append(s.forceStops, payload)
			s.mu.Unlock()
			reply, _ := json.Marshal(map[string]any{
				"_tag":      "Exit",
				"requestId": rpc.ID,
				"exit":      map[string]any{"_tag": "Success", "value": map[string]any{"outcome": "killed"}},
			})
			_ = writeServerTextFrame(c, reply)
		}
	}
}

func TestT3WSAdapterDiscoveryProjectionSendAndInterrupt(t *testing.T) {
	srv := startMockT3WSServer(t)
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "userdata"), 0o700); err != nil {
		t.Fatal(err)
	}
	rtJSON, _ := json.Marshal(map[string]any{
		"version": 1,
		"pid":     os.Getpid(),
		"port":    srv.port(),
		"origin":  fmt.Sprintf("http://127.0.0.1:%d", srv.port()),
	})
	if err := os.WriteFile(filepath.Join(home, "userdata", "server-runtime.json"), rtJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("T3CODE_HOME", home)

	be := NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr:   func() []string { return nil },
		ListTmux:        func(context.Context) []TmuxPane { return nil },
		ListProcesses:   func(context.Context) []HostProcess { return nil }, // procRoot == "" (macOS simulation)
		DiscoverT3Homes: func() []string { return []string{home} },
		ResolveT3Binary: func(string) string { return "/fake/t3" },
		RunT3Command: func(_ context.Context, _ string, args []string, _ string) ([]byte, error) {
			if len(args) >= 3 && args[0] == "auth" && args[1] == "session" && args[2] == "issue" {
				return []byte("mock-bearer-tok\n"), nil
			}
			return nil, fmt.Errorf("unexpected CLI call %v", args)
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rows, err := be.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("want 2 active/waiting T3 threads via WS (archived filtered), got %d: %+v", len(rows), rows)
	}
	srv.mu.Lock()
	authHdr, protoVer := srv.authHdr, srv.protoVer
	srv.mu.Unlock()
	if authHdr != "Bearer mock-bearer-tok" || protoVer != "2" {
		t.Fatalf("WS headers/query mismatch: auth=%q proto=%q", authHdr, protoVer)
	}

	var activeLocal string
	for _, r := range rows {
		if r.Labels[t3ThreadLabelKey] == "t3-active-1" {
			activeLocal = r.Local
			if r.Labels[carrierLabelKey] != "t3_code" || r.Labels[controlLabelKey] == "observe_only" {
				t.Fatalf("expected controllable t3_code labels, got %v", r.Labels)
			}
		}
		if r.Labels[t3ThreadLabelKey] == "t3-waiting-2" && r.AgentStatus != "blocked" {
			t.Fatalf("pendingRuntimeRequest should mark waiting thread blocked, got %q", r.AgentStatus)
		}
	}
	if activeLocal == "" {
		t.Fatal("missing t3-active-1")
	}

	snap, rpcE := be.Snapshot(ctx, activeLocal, proto.BridgeScopeAll)
	if rpcE != nil || snap == nil || snap.RawText == nil {
		t.Fatalf("Snapshot failed: %+v", rpcE)
	}
	if !strings.Contains(*snap.RawText, "正在接通 T3 /ws 通道") || !strings.Contains(*snap.RawText, "Allow git push?") {
		t.Fatalf("Snapshot missing projection messages or pending request:\n%s", *snap.RawText)
	}
	if snap.T3JSON == nil || !strings.Contains(*snap.T3JSON, `"Allow git push?"`) || !strings.Contains(*snap.T3JSON, `Roll out now?`) {
		t.Fatalf("Snapshot missing structured t3_json: %v", snap.T3JSON)
	}
	if snap.RawVT != nil {
		t.Fatalf("Snapshot should omit redundant RawVT when t3_json is populated")
	}
	if strings.Contains(*snap.T3JSON, "[待确认") || strings.Contains(*snap.T3JSON, "[待回答") {
		t.Fatalf("t3_json.messages must NOT inject duplicate synthetic pending request messages: %s", *snap.T3JSON)
	}
	if strings.Contains(*snap.T3JSON, "e2esecret999") {
		t.Fatalf("Snapshot t3_json leaked unredacted secret in pending_requests: %s", *snap.T3JSON)
	}

	if res, rpcE := be.Rpc(ctx, activeLocal, proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method: "terminal.send",
		Text:   "继续执行",
	}); rpcE != nil || res == nil {
		t.Fatalf("terminal.send via WS failed: %+v", rpcE)
	}

	if res, rpcE := be.Rpc(ctx, activeLocal, proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method: "terminal.interrupt",
	}); rpcE != nil || res == nil || res.Outcome != "stopped" {
		t.Fatalf("terminal.interrupt via WS failed: res=%+v err=%+v", res, rpcE)
	}

	if res, rpcE := be.Rpc(ctx, activeLocal, proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method:    "terminal.respond",
		RequestID: "req-1",
		Decision:  "accept",
		Feedback:  "looks good",
	}); rpcE != nil || res == nil || res.Outcome != "responded" || res.RequestID != "req-1" {
		t.Fatalf("terminal.respond approval failed: res=%+v err=%+v", res, rpcE)
	}

	if res, rpcE := be.Rpc(ctx, activeLocal, proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method:    "terminal.respond",
		RequestID: "req-2",
		Answers:   map[string]string{"q1": "Yes"},
	}); rpcE != nil || res == nil || res.Outcome != "responded" {
		t.Fatalf("terminal.respond user_input failed: res=%+v err=%+v", res, rpcE)
	}

	if res, rpcE := be.Rpc(ctx, activeLocal, proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method:    "terminal.respond",
		RequestID: "req-2",
		Decision:  "dismiss",
	}); rpcE != nil || res == nil || res.Outcome != "dismissed" {
		t.Fatalf("terminal.respond dismiss failed: res=%+v err=%+v", res, rpcE)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.commands) != 5 {
		t.Fatalf("want 5 dispatchCommands, got %d: %+v", len(srv.commands), srv.commands)
	}
	if srv.commands[0]["type"] != "message.dispatch" || srv.commands[0]["text"] != "继续执行" {
		t.Fatalf("cmd[0] = %+v, want message.dispatch", srv.commands[0])
	}
	if srv.commands[0]["createdBy"] != "user" || srv.commands[0]["creationSource"] != "web" {
		t.Fatalf("cmd[0] missing V2 createdBy/creationSource: %+v", srv.commands[0])
	}
	dm, _ := srv.commands[0]["dispatchMode"].(map[string]any)
	if dm == nil || dm["type"] != "start_immediately" {
		t.Fatalf("cmd[0] missing V2 dispatchMode start_immediately: %+v", srv.commands[0])
	}
	if srv.commands[1]["type"] != "thread.stop" || srv.commands[1]["threadId"] != "t3-active-1" {
		t.Fatalf("cmd[1] = %+v, want thread.stop", srv.commands[1])
	}
	if srv.commands[2]["type"] != "runtime-request.respond" || srv.commands[2]["requestId"] != "req-1" || srv.commands[2]["decision"] != "accept" || srv.commands[2]["feedback"] != "looks good" {
		t.Fatalf("cmd[2] = %+v, want runtime-request.respond approval", srv.commands[2])
	}
	if srv.commands[3]["type"] != "runtime-request.respond" || srv.commands[3]["requestId"] != "req-2" {
		t.Fatalf("cmd[3] = %+v, want runtime-request.respond user_input", srv.commands[3])
	}
	if srv.commands[4]["type"] != "thread.user-input.dismiss" || srv.commands[4]["requestId"] != "req-2" {
		t.Fatalf("cmd[4] = %+v, want thread.user-input.dismiss", srv.commands[4])
	}
}

func setupMockT3Backend(t *testing.T, srv *mockT3WSServer) (*ObserveBackend, string) {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "userdata"), 0o700); err != nil {
		t.Fatal(err)
	}
	rtJSON, _ := json.Marshal(map[string]any{
		"version": 1,
		"pid":     os.Getpid(),
		"port":    srv.port(),
		"origin":  fmt.Sprintf("http://127.0.0.1:%d", srv.port()),
	})
	if err := os.WriteFile(filepath.Join(home, "userdata", "server-runtime.json"), rtJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	be := NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr:   func() []string { return nil },
		ListTmux:        func(context.Context) []TmuxPane { return nil },
		ListProcesses:   func(context.Context) []HostProcess { return nil },
		DiscoverT3Homes: func() []string { return []string{home} },
		ResolveT3Binary: func(string) string { return "/fake/t3" },
		RunT3Command: func(_ context.Context, _ string, args []string, _ string) ([]byte, error) {
			if len(args) >= 3 && args[0] == "auth" && args[1] == "session" && args[2] == "issue" {
				return []byte("mock-v2-tok\n"), nil
			}
			return nil, fmt.Errorf("unexpected CLI call %v", args)
		},
	})
	return be, home
}

func TestT3WSV2ApplyShellChunks(t *testing.T) {
	c := newT3WSClient(nil, "/tmp", "/fake/t3")
	ready := false
	markReady := func() { ready = true }

	rawChunks := func(objs ...any) []json.RawMessage {
		out := make([]json.RawMessage, 0, len(objs))
		for _, o := range objs {
			b, _ := json.Marshal(o)
			out = append(out, b)
		}
		return out
	}

	c.applyShellChunks(rawChunks(
		map[string]any{
			"kind":     "thread.updated",
			"location": "active",
			"thread": map[string]any{
				"id":          "th-1",
				"title":       "Initial Title",
				"status":      "running",
				"branch":      "main",
				"activeRunId": "run-10",
			},
		},
		map[string]any{
			"kind":     "thread.patched",
			"location": "active",
			"threadId": "th-1",
			"patch": map[string]any{
				"title":                 "Patched Title",
				"status":                "waiting",
				"branch":                "feat/v2",
				"pendingRuntimeRequest": map[string]any{"id": "req-1"},
			},
		},
		map[string]any{
			"kind":     "thread.updated",
			"location": "archive",
			"thread":   map[string]any{"id": "th-arch", "title": "Archived One"},
		},
		map[string]any{"kind": "synchronized"},
	), markReady)

	if !ready {
		t.Fatal("synchronized did not mark ready")
	}
	th1, ok := c.cachedThread("th-1")
	if !ok || th1.Title != "Patched Title" || th1.Status != "waiting" || th1.Branch != "feat/v2" || !th1.WaitingForInput || th1.ActiveRunID != "run-10" {
		t.Fatalf("th-1 after thread.updated + thread.patched = %+v", th1)
	}
	if arch, ok := c.cachedThread("th-arch"); !ok || !arch.Archived {
		t.Fatalf("th-arch should be archived: %+v", arch)
	}

	// Patch clearing nullable fields and removing thread.
	c.applyShellChunks(rawChunks(
		map[string]any{
			"kind":     "thread.patched",
			"location": "active",
			"threadId": "th-1",
			"patch": map[string]any{
				"activeRunId":           nil,
				"pendingRuntimeRequest": nil,
				"status":                "idle",
			},
		},
		map[string]any{
			"kind":     "thread.removed",
			"location": "archive",
			"threadId": "th-arch",
		},
	), markReady)

	th1, _ = c.cachedThread("th-1")
	if th1.ActiveRunID != "" || th1.WaitingForInput || th1.Status != "idle" {
		t.Fatalf("th-1 after null patch = %+v", th1)
	}
	if _, exists := c.cachedThread("th-arch"); exists {
		t.Fatal("th-arch should have been removed by thread.removed")
	}
}

func TestT3WSV2StopThreadFallbackAndForce(t *testing.T) {
	srv := startMockT3WSServer(t)
	srv.failStop = true
	srv.projValue = map[string]any{
		"thread": map[string]any{"id": "t3-active-1", "title": "Active"},
		"runs":   []any{map[string]any{"id": "run-live-77", "status": "running"}},
	}
	be, home := setupMockT3Backend(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := be.t3WSClientFor(home, "/fake/t3")

	// Normal StopThread fails thread.stop and falls back to run.interrupt with run-live-77.
	if err := client.StopThread(ctx, "t3-active-1"); err != nil {
		t.Fatalf("StopThread fallback failed: %v", err)
	}
	// Force stop calls orchestration.forceStopThread directly with cached run-live-77.
	if err := client.StopThreadWithOptions(ctx, "t3-active-1", true); err != nil {
		t.Fatalf("StopThreadWithOptions(force=true) failed: %v", err)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.commands) != 2 || srv.commands[0]["type"] != "thread.stop" || srv.commands[1]["type"] != "run.interrupt" || srv.commands[1]["runId"] != "run-live-77" {
		t.Fatalf("unexpected stop fallback commands: %+v", srv.commands)
	}
	if len(srv.forceStops) != 1 || srv.forceStops[0]["threadId"] != "t3-active-1" || srv.forceStops[0]["runId"] != "run-live-77" {
		t.Fatalf("unexpected forceStopThread calls: %+v", srv.forceStops)
	}
}

func TestTruncateMarkdownFenceSafe(t *testing.T) {
	backtickDoc := "Intro\n```go\nfunc main() {\n\tfmt.Println(\"hello\")\n\tfmt.Println(\"world\")\n}\n```\nAfter"
	out := TruncateMarkdownFenceSafe(backtickDoc, 52)
	if len(out) > 52 {
		t.Fatalf("len=%d exceeds 52: %q", len(out), out)
	}
	if !strings.HasSuffix(out, "\n…(truncated)\n```") {
		t.Fatalf("backtick fence not closed cleanly: %q", out)
	}

	tildeDoc := "Diff:\n~~~diff\n+line 1\n+line 2\n+line 3\n+line 4\n~~~"
	outTilde := TruncateMarkdownFenceSafe(tildeDoc, 45)
	if len(outTilde) > 45 || !strings.HasSuffix(outTilde, "\n…(truncated)\n~~~") {
		t.Fatalf("tilde fence not closed cleanly (len=%d): %q", len(outTilde), outTilde)
	}

	fourTickDoc := "Outer:\n````md\n```go\nx := 1\n```\nmore text line 1\nmore text line 2\n````"
	out4 := TruncateMarkdownFenceSafe(fourTickDoc, 52)
	if len(out4) > 52 || !strings.HasSuffix(out4, "\n…(truncated)\n````") {
		t.Fatalf("4-backtick fence not closed cleanly (len=%d): %q", len(out4), out4)
	}

	// UTF-8 multi-byte safety + single huge line inside open fence.
	utf8Doc := "```txt\n" + strings.Repeat("中文🚀", 40) + "\n```"
	outUTF8 := TruncateMarkdownFenceSafe(utf8Doc, 64)
	if len(outUTF8) > 64 || !strings.HasSuffix(outUTF8, "\n…(truncated)\n```") {
		t.Fatalf("UTF-8 single-line fence truncation failed (len=%d): %q", len(outUTF8), outUTF8)
	}
	for i := 0; i < len(outUTF8); {
		r, size := []rune(outUTF8[i:])[0], len(string([]rune(outUTF8[i:])[0]))
		if r == '\uFFFD' {
			t.Fatalf("invalid UTF-8 rune at %d in %q", i, outUTF8)
		}
		i += size
	}
}

func TestT3SnapshotJSONRedactionAllFields(t *testing.T) {
	errStr := "boom password=sec_err_001"
	resp := t3ThreadShowResponse{
		Thread: t3ThreadEntry{
			ThreadID:           "th-sec",
			Title:              "Title password=sec_title_002",
			Status:             "running",
			ProviderInstanceID: "codex",
			Model:              "gpt-6.3",
		},
		Error: &errStr,
		Messages: []t3ThreadMessage{
			{
				ID:   "m1",
				Role: "assistant",
				Text: "key sk-proj-secret1234567890abcdef012345",
			},
		},
		PendingRequests: []t3PendingRequest{
			{
				ID:     "req-1",
				Kind:   "permission",
				Prompt: "Allow password=sec_prprompt_016",
				Reason: "Reason password=sec_prreason_017",
				Options: []t3ApprovalOption{
					{Decision: "accept", Label: "Yes password=sec_propt_018", Warning: "Warn password=sec_prwarn_019"},
				},
				Questions: []t3UserInputQuestion{
					{
						ID:       "q1",
						Header:   "Hdr password=sec_qhdr_020",
						Question: "Q password=sec_qtxt_021",
						Options:  []t3UserInputOption{{Label: "L password=sec_qopt_022", Description: "D password=sec_qdesc_023"}},
					},
				},
			},
		},
	}

	got := buildT3SnapshotJSON(resp)
	if got == nil {
		t.Fatal("buildT3SnapshotJSON returned nil")
	}
	leaks := []string{
		"sec_err_001", "sec_title_002", "sk-proj-secret1234567890abcdef012345",
		"sec_prprompt_016", "sec_prreason_017", "sec_propt_018",
		"sec_prwarn_019", "sec_qhdr_020", "sec_qtxt_021", "sec_qopt_022", "sec_qdesc_023",
	}
	for _, s := range leaks {
		if strings.Contains(*got, s) {
			t.Fatalf("t3_json leaked unredacted secret %q", s)
		}
	}
}

func TestT3SnapshotCompactionLadderAndBridgeFrameLimit(t *testing.T) {
	// Huge thread: 45 messages + pending request + streaming message.
	resp := t3ThreadShowResponse{
		Thread: t3ThreadEntry{
			ThreadID:    "th-huge",
			Title:       "Huge Thread",
			Status:      "running",
			ActiveRunID: "run-latest",
		},
		PendingRequests: []t3PendingRequest{
			{ID: "req-keep", Kind: "permission", Prompt: "MUST_SURVIVE_PENDING_REQUEST"},
		},
	}
	for i := 0; i < 44; i++ {
		resp.Messages = append(resp.Messages, t3ThreadMessage{
			ID:    fmt.Sprintf("m-%d", i),
			RunID: fmt.Sprintf("run-%d", i),
			Role:  "assistant",
			Text:  fmt.Sprintf("msg %d\n```go\n%s\n```", i, strings.Repeat("x := 1\n", 400)),
		})
	}
	resp.Messages = append(resp.Messages, t3ThreadMessage{
		ID:        "m-stream",
		RunID:     "run-latest",
		Role:      "assistant",
		Streaming: true,
		Text:      "LATEST_STREAMING_MARKER\n```go\n" + strings.Repeat("line := true\n", 100) + "\n```",
	})

	got := buildT3SnapshotJSON(resp)
	if got == nil {
		t.Fatal("compaction ladder returned nil instead of compacting")
	}
	if len(*got) > t3SnapshotJSONMaxBytes {
		t.Fatalf("len(t3_json) = %d exceeds %d", len(*got), t3SnapshotJSONMaxBytes)
	}
	if !strings.Contains(*got, "MUST_SURVIVE_PENDING_REQUEST") {
		t.Fatal("compaction dropped pending_requests")
	}
	if !strings.Contains(*got, "LATEST_STREAMING_MARKER") {
		t.Fatal("compaction dropped active streaming message")
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(*got), &parsed); err != nil {
		t.Fatalf("unmarshal compacted t3_json: %v", err)
	}
	if omitted, _ := parsed["omitted_messages"].(float64); omitted <= 0 {
		t.Fatalf("expected omitted_messages > 0 after dropping old messages, got %v", parsed["omitted_messages"])
	}

	// Adversarial JSON-escaping case: payload filled with quotes and newlines that expand when double-encoded inside BridgeFrame.
	quoteResp := t3ThreadShowResponse{
		Thread: t3ThreadEntry{ThreadID: "th-quotes", Title: "Quotes", Status: "completed"},
	}
	for i := 0; i < 16; i++ {
		quoteResp.Messages = append(quoteResp.Messages, t3ThreadMessage{
			ID:   fmt.Sprintf("q-%d", i),
			Role: "assistant",
			Text: strings.Repeat(`"quoted\"line"`+"\n", 500),
		})
	}
	be := NewObserveBackendWithOptions(ObserveOptions{
		RunT3Command: func(_ context.Context, _ string, _ []string, _ string) ([]byte, error) {
			return json.Marshal(quoteResp)
		},
	})
	row := proto.NodeTerminalSummary{
		Local: "proc-t3-quotes", Origin: proto.TerminalOrigin{Kind: "external"},
		State: proto.TerminalLiveState{State: "live"}, Title: "Quotes", Cols: 120, Rows: 40, AgentStatus: "idle",
	}
	snap := be.snapshotT3Thread(context.Background(), row, t3ControlTarget{bin: "t3", home: "/tmp", threadID: "th-quotes"})
	if snap == nil || snap.T3JSON == nil {
		t.Fatalf("snapshotT3Thread failed on quote-heavy thread: %+v", snap)
	}
	if snap.RawVT != nil {
		t.Fatal("expected RawVT == nil when T3JSON != nil")
	}
	if snap.RawText != nil && len(*snap.RawText) > t3SnapshotRawTextWithJSONMaxBytes {
		t.Fatalf("RawText len=%d exceeds cap %d", len(*snap.RawText), t3SnapshotRawTextWithJSONMaxBytes)
	}
	frameRaw, err := json.Marshal(proto.BridgeFrame{Kind: "snapshot_resp", ID: strings.Repeat("z", proto.MaxStreamIDLen), Snapshot: snap})
	if err != nil {
		t.Fatalf("marshal snapshot_resp: %v", err)
	}
	if len(frameRaw) > proto.MaxBridgeWSPayload {
		t.Fatalf("full snapshot_resp BridgeFrame len=%d exceeds 256 KiB cap (%d)", len(frameRaw), proto.MaxBridgeWSPayload)
	}
}
