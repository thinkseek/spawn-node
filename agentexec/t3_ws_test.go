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

	"github.com/thinkseek/spawn-node/agentbackend"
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
		Answers: map[string]proto.RespondAnswerValue{
			"q1": proto.SingleAnswer("Yes"),
			"q2": proto.MultiAnswer([]string{"opt-a", "opt-b"}),
		},
	}); rpcE != nil || res == nil || res.Outcome != "responded" {
		t.Fatalf("terminal.respond user_input failed: res=%+v err=%+v", res, rpcE)
	}

	if _, rpcE := be.Rpc(ctx, activeLocal, proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method:    "terminal.respond",
		RequestID: "req-bad",
		Answers:   map[string]proto.RespondAnswerValue{"q1": proto.SingleAnswer("bad\x00val")},
	}); rpcE == nil || rpcE.Status != 400 {
		t.Fatalf("expected 400 invalid_params on NUL answer, got %+v", rpcE)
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
	ansMap, _ := srv.commands[3]["answers"].(map[string]any)
	if ansMap == nil || ansMap["q1"] != "Yes" {
		t.Fatalf("cmd[3].answers.q1 = %#v, want string Yes", ansMap)
	}
	if q2, ok := ansMap["q2"].([]any); !ok || len(q2) != 2 || q2[0] != "opt-a" || q2[1] != "opt-b" {
		t.Fatalf("cmd[3].answers.q2 = %#v, want [opt-a opt-b]", ansMap["q2"])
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

func TestT3WSV2ProjectionRichSchemaAndDerivation(t *testing.T) {
	srv := startMockT3WSServer(t)
	exitZero := 0
	srv.projValue = map[string]any{
		// V2 proj.Thread intentionally omits status/lastError/itemCount.
		"thread": map[string]any{
			"id":                 "t3-active-1",
			"title":              "Rich V2 Thread",
			"providerInstanceId": "codex",
			"modelSelection":     map[string]any{"instanceId": "codex", "model": "gpt-6.3-astra"},
			"branch":             "feat/t3-rich",
			"worktreePath":       "/data01/wt-rich",
			"runtimeMode":        "full-access",
			"interactionMode":    "default",
		},
		"runs": []any{
			map[string]any{"id": "run-1", "status": "completed", "startedAt": "2026-12-26T04:00:00Z"},
			map[string]any{"id": "run-2", "status": "running", "workStartedAt": "2026-12-26T04:45:00Z"},
		},
		"messages": []any{
			map[string]any{
				"id": "m1", "runId": "run-1", "role": "user", "text": "Inspect the codebase",
				"createdAt": "2026-12-26T04:00:00Z", "updatedAt": "2026-12-26T04:00:00Z",
				"attachments": []any{map[string]any{"type": "image", "name": "shot.png", "mimeType": "image/png"}},
			},
			map[string]any{
				"id": "m2", "runId": "run-2", "role": "assistant", "text": "Working on it", "streaming": true,
				"createdAt": "2026-12-26T04:45:01Z", "updatedAt": "2026-12-26T04:45:05Z",
			},
		},
		"plans": []any{
			map[string]any{
				"id": "plan-1", "runId": "run-1", "kind": "proposed_plan", "status": "active",
				"markdown": "## Plan\n- Step 1",
			},
			map[string]any{
				"id": "plan-2", "runId": "run-2", "kind": "todo_list", "status": "active", "explanation": "Checklist",
				"steps": []any{
					map[string]any{"id": "s1", "text": "Parse V2", "status": "completed"},
					map[string]any{"id": "s2", "text": "Run tests", "status": "running"},
				},
			},
		},
		"checkpoints": []any{
			map[string]any{
				"id": "cp-1", "runId": "run-1", "status": "ready",
				"files":      []any{map[string]any{"path": "agentexec/t3_ws.go", "additions": 42, "deletions": 7}},
				"filesTotal": map[string]any{"count": 2, "additions": 50, "deletions": 10},
			},
		},
		"turnItems": []any{
			map[string]any{
				"id": "wi-1", "runId": "run-1", "type": "reasoning", "status": "completed",
				"title": "Analyze schema", "text": "Checking fields",
			},
			map[string]any{
				"id": "wi-2", "runId": "run-1", "type": "command_execution", "status": "completed",
				"title": "Run tests", "input": "go test ./...", "output": "ok all", "exitCode": exitZero,
			},
			map[string]any{
				"id": "wi-3", "runId": "run-1", "type": "file_change", "status": "completed",
				"fileName": "agentexec/t3_ws.go", "additions": 10, "deletions": 2, "diffStr": "+ok",
			},
			map[string]any{
				"id": "wi-4", "runId": "run-2", "type": "dynamic_tool", "status": "running",
				"title": "Running tool search", "toolName": "grep_search",
				"input": map[string]any{"query": "getThreadProjection"},
			},
			map[string]any{
				"id": "wi-5", "runId": "run-1", "type": "subagent", "status": "completed",
				"providerInstanceId": "codex", "result": "subagent done",
			},
		},
		"runtimeRequests": []any{
			map[string]any{"id": "req-9", "kind": "permission", "status": "pending", "prompt": "Allow push?"},
		},
	}

	be, home := setupMockT3Backend(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Test snapshot via ObserveBackend so live_activity + t3_json + frame size are all exercised.
	rows, err := be.List(ctx)
	if err != nil || len(rows) == 0 {
		t.Fatalf("List = (%d, %v)", len(rows), err)
	}
	var local string
	for _, r := range rows {
		if r.Labels[t3ThreadLabelKey] == "t3-active-1" {
			local = r.Local
		}
	}
	snap, rpcE := be.Snapshot(ctx, local, proto.BridgeScopeAll)
	if rpcE != nil || snap == nil || snap.T3JSON == nil {
		t.Fatalf("Snapshot failed: %+v %+v", snap, rpcE)
	}

	// Verify getThreadProjection sent explicit V2 fields + flags.
	srv.mu.Lock()
	if len(srv.projReqs) == 0 {
		srv.mu.Unlock()
		t.Fatal("expected getThreadProjection request")
	}
	req := srv.projReqs[len(srv.projReqs)-1]
	srv.mu.Unlock()
	if req["acceptPrunedOffWindowMessages"] != true || req["omitCheckpointFiles"] != true {
		t.Fatalf("getThreadProjection missing V2 flags: %+v", req)
	}
	fields, _ := req["fields"].([]any)
	if len(fields) != len(t3ProjectionFields) {
		t.Fatalf("getThreadProjection fields = %v, want %v", fields, t3ProjectionFields)
	}

	var got map[string]any
	if err := json.Unmarshal([]byte(*snap.T3JSON), &got); err != nil {
		t.Fatalf("unmarshal t3_json: %v", err)
	}
	if got["schema_version"] != float64(2) {
		t.Fatalf("schema_version = %v, want 2", got["schema_version"])
	}
	if got["status"] != "waiting" { // active run + pending runtimeRequest => waiting
		t.Fatalf("status = %v, want waiting", got["status"])
	}
	if got["active_run_started_at"] != "2026-12-26T04:45:00Z" {
		t.Fatalf("active_run_started_at = %v", got["active_run_started_at"])
	}
	if got["branch"] != "feat/t3-rich" || got["worktree_path"] != "/data01/wt-rich" || got["runtime_mode"] != "full-access" || got["interaction_mode"] != "default" {
		t.Fatalf("missing V2 metadata fields: %+v", got)
	}
	msgs, _ := got["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("want exactly 2 real messages (no synthetic pending_request system message), got %d: %+v", len(msgs), msgs)
	}
	m0, _ := msgs[0].(map[string]any)
	if m0["run_id"] != "run-1" || m0["created_at"] != "2026-12-26T04:00:00Z" {
		t.Fatalf("message[0] metadata mismatch: %+v", m0)
	}
	atts, _ := m0["attachments"].([]any)
	if len(atts) != 1 || atts[0].(map[string]any)["kind"] != "image" {
		t.Fatalf("message[0] attachments mismatch: %+v", atts)
	}
	wis, _ := got["work_items"].([]any)
	if len(wis) != 5 {
		t.Fatalf("work_items len = %d, want 5: %+v", len(wis), wis)
	}
	cmdItem := wis[1].(map[string]any)
	if cmdItem["type"] != "command_execution" || cmdItem["command"] != "go test ./..." || cmdItem["exit_code"] != float64(0) {
		t.Fatalf("command_execution work_item mismatch: %+v", cmdItem)
	}
	subItem := wis[3].(map[string]any)
	if subItem["type"] != "subagent" || subItem["run_id"] != "run-1" {
		t.Fatalf("run-1 subagent work_item mismatch: %+v", subItem)
	}
	dynItem := wis[4].(map[string]any)
	if dynItem["type"] != "dynamic_tool" || dynItem["tool_name"] != "grep_search" {
		t.Fatalf("dynamic_tool work_item mismatch: %+v", dynItem)
	}
	plans, _ := got["plans"].([]any)
	if len(plans) != 2 {
		t.Fatalf("plans len = %d, want 2", len(plans))
	}
	diffs, _ := got["turn_diffs"].([]any)
	if len(diffs) != 1 || diffs[0].(map[string]any)["files_count"] != float64(2) || diffs[0].(map[string]any)["additions"] != float64(50) {
		t.Fatalf("turn_diffs mismatch: %+v", diffs)
	}

	// Verify failed run derives status="failed" and error from turnItems error failure.message,
	// and running without pending requests populates live_activity from running work_item.
	srv.mu.Lock()
	srv.projValue["runtimeRequests"] = []any{}
	srv.mu.Unlock()
	snapRun, rpcE := be.Snapshot(ctx, local, proto.BridgeScopeAll)
	if rpcE != nil || snapRun == nil || snapRun.T3JSON == nil {
		t.Fatalf("Snapshot running failed: %+v", rpcE)
	}
	var gotRun map[string]any
	_ = json.Unmarshal([]byte(*snapRun.T3JSON), &gotRun)
	if gotRun["status"] != "running" || gotRun["live_activity"] != "Running tool search" {
		t.Fatalf("expected status=running & live_activity='Running tool search', got status=%v live_activity=%v", gotRun["status"], gotRun["live_activity"])
	}

	srv.mu.Lock()
	srv.projValue["runs"] = []any{map[string]any{"id": "run-3", "status": "failed"}}
	srv.projValue["turnItems"] = []any{
		map[string]any{
			"id": "err-1", "runId": "run-3", "type": "error", "status": "failed",
			"failure": map[string]any{"class": "provider_error", "message": "upstream boom password=secretfail"},
		},
	}
	srv.mu.Unlock()
	respFail, err := be.t3WSClientFor(home, "/fake/t3").GetThreadProjection(ctx, "t3-active-1")
	if err != nil {
		t.Fatalf("GetThreadProjection failed run: %v", err)
	}
	if respFail.Thread.Status != "failed" || respFail.Error == nil || !strings.Contains(*respFail.Error, "upstream boom") {
		t.Fatalf("failed run derivation mismatch: status=%q err=%v", respFail.Thread.Status, respFail.Error)
	}
	failJSON := buildT3SnapshotJSON(respFail)
	if failJSON == nil || strings.Contains(*failJSON, "secretfail") {
		t.Fatalf("failed run error leaked secret or nil json: %v", failJSON)
	}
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
			Branch:             "feat/password=sec_branch_003",
			WorktreePath:       "/tmp/wt/token=sec_wt_004",
		},
		LiveActivity: "running password=sec_act_005",
		Error:        &errStr,
		Messages: []t3ThreadMessage{
			{
				ID:   "m1",
				Role: "assistant",
				Text: "key sk-proj-secret1234567890abcdef012345",
				Attachments: []t3WireAttachment{
					{Name: "file_password=sec_att_006.txt", Type: "file", MimeType: "text/plain"},
				},
			},
		},
		WorkItems: []t3WorkItem{
			{
				ID:       "w1",
				Type:     "command_execution",
				Status:   "completed",
				Title:    "run password=sec_wititle_007",
				ToolName: "tool password=sec_witool_008",
				Command:  "curl -H 'Authorization: Bearer sec_wicmd_009'",
				FilePath: "/etc/password=sec_wipath_010",
				Detail:   "output password=sec_widetail_011",
			},
		},
		Plans: []t3Plan{
			{
				ID:       "p1",
				Kind:     "todo_list",
				Status:   "active",
				Title:    "plan password=sec_ptitle_012",
				Markdown: "md password=sec_pmd_013",
				Steps:    []t3PlanStep{{ID: "s1", Text: "step password=sec_pstep_014", Status: "running"}},
			},
		},
		TurnDiffs: []t3TurnDiff{
			{
				RunID:      "r1",
				FilesCount: 1,
				Files:      []t3TurnDiffFile{{Path: "dir/password=sec_diff_015.go", Additions: 1}},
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
		"sec_err_001", "sec_title_002", "sec_branch_003", "sec_wt_004", "sec_act_005",
		"sk-proj-secret1234567890abcdef012345", "sec_att_006", "sec_wititle_007", "sec_witool_008",
		"sec_wicmd_009", "sec_wipath_010", "sec_widetail_011", "sec_ptitle_012", "sec_pmd_013",
		"sec_pstep_014", "sec_diff_015", "sec_prprompt_016", "sec_prreason_017", "sec_propt_018",
		"sec_prwarn_019", "sec_qhdr_020", "sec_qtxt_021", "sec_qopt_022", "sec_qdesc_023",
	}
	for _, s := range leaks {
		if strings.Contains(*got, s) {
			t.Fatalf("t3_json leaked unredacted secret %q", s)
		}
	}
}

func TestT3SnapshotCompactionLadderAndBridgeFrameLimit(t *testing.T) {
	// Huge thread: 45 messages + 45 work items + 8 plans + 12 diffs + pending request + streaming message.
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
	for i := 0; i < 45; i++ {
		runID := fmt.Sprintf("run-%d", i)
		if i >= 42 {
			runID = "run-latest"
		}
		resp.WorkItems = append(resp.WorkItems, t3WorkItem{
			ID:     fmt.Sprintf("wi-%d", i),
			RunID:  runID,
			Type:   "command_execution",
			Status: "completed",
			Title:  fmt.Sprintf("cmd %d", i),
			Detail: "```sh\n" + strings.Repeat("echo line\n", 300) + "\n```",
		})
	}
	for i := 0; i < 8; i++ {
		resp.Plans = append(resp.Plans, t3Plan{
			ID:       fmt.Sprintf("p-%d", i),
			RunID:    fmt.Sprintf("run-%d", i),
			Kind:     "proposed_plan",
			Status:   "active",
			Markdown: "## Plan\n" + strings.Repeat("- item\n", 600),
		})
	}
	for i := 0; i < 12; i++ {
		resp.TurnDiffs = append(resp.TurnDiffs, t3TurnDiff{
			RunID:      fmt.Sprintf("run-%d", i),
			FilesCount: 3,
			Additions:  30,
			Files:      []t3TurnDiffFile{{Path: fmt.Sprintf("pkg/f%d.go", i), Additions: 30}},
		})
	}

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

func TestSevenStateAgentPhaseDerivation(t *testing.T) {
	t3Cases := []struct {
		name string
		th   t3ThreadEntry
		want agentbackend.AgentPhase
	}{
		{"approval", t3ThreadEntry{WaitingForInput: true, PendingRequestKind: "command_execution_approval"}, agentbackend.PhaseWaitingApproval},
		{"user_input", t3ThreadEntry{WaitingForInput: true, PendingRequestKind: "user_input"}, agentbackend.PhaseWaitingInput},
		{"rate_limit", t3ThreadEntry{Status: "failed", LastError: "HTTP 429 quota_exhausted"}, agentbackend.PhaseRateLimited},
		{"error", t3ThreadEntry{Status: "failed", LastError: "connection refused"}, agentbackend.PhaseError},
		{"working", t3ThreadEntry{ActiveRunID: "run-1", Status: "running"}, agentbackend.PhaseWorking},
		{"idle", t3ThreadEntry{Status: "idle"}, agentbackend.PhaseIdle},
	}
	for _, tc := range t3Cases {
		ph, st, _ := t3EntryToAgentPhase(tc.th)
		if ph != tc.want || st != ph.CompatLegacyStatus() {
			t.Errorf("t3 %s: got (%q,%q), want (%q,%q)", tc.name, ph, st, tc.want, tc.want.CompatLegacyStatus())
		}
	}

	termCases := []struct {
		name string
		in   statusInput
		want agentbackend.AgentPhase
	}{
		{"dead", statusInput{Alive: false}, agentbackend.PhaseUnknown},
		{"osc_approval", statusInput{Alive: true, OSC: &herdrOscRaw{State: "needs_approval", Msg: "allow bash"}}, agentbackend.PhaseWaitingApproval},
		{"osc_input", statusInput{Alive: true, OSC: &herdrOscRaw{State: "input", Msg: "answer"}}, agentbackend.PhaseWaitingInput},
		{"codex_approval", statusInput{Alive: true, KnownAgent: "codex", ReadAgentTail: func(string, string) string {
			return `{"type":"event_msg","payload":{"type":"exec_approval_request"}}`
		}}, agentbackend.PhaseWaitingApproval},
		{"codex_input", statusInput{Alive: true, KnownAgent: "codex", ReadAgentTail: func(string, string) string {
			return `{"type":"event_msg","payload":{"type":"request_user_input"}}`
		}}, agentbackend.PhaseWaitingInput},
		{"screen_429", statusInput{Alive: true, ScreenText: "API Error: 429 too many requests"}, agentbackend.PhaseRateLimited},
		{"screen_500", statusInput{Alive: true, ScreenText: "API Error: 500 internal_server_error"}, agentbackend.PhaseError},
		{"cli_update", statusInput{Alive: true, ScreenText: "Update available\nEnter continue · Esc skip"}, agentbackend.PhaseWaitingInput},
	}
	for _, tc := range termCases {
		_, ph, st, _ := deriveTerminalPhaseAndActivity(tc.in)
		if ph != tc.want || st != ph.CompatLegacyStatus() {
			t.Errorf("term %s: got (%q,%q), want (%q,%q)", tc.name, ph, st, tc.want, tc.want.CompatLegacyStatus())
		}
	}
}
