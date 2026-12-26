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
	ln       net.Listener
	mu       sync.Mutex
	commands []map[string]any
	authHdr  string
	protoVer string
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
			reply, _ := json.Marshal(map[string]any{
				"_tag":      "Exit",
				"requestId": rpc.ID,
				"exit": map[string]any{
					"_tag": "Success",
					"value": map[string]any{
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
					},
				},
			})
			_ = writeServerTextFrame(c, reply)

		case "orchestration.dispatchCommand":
			var cmd map[string]any
			_ = json.Unmarshal(rpc.Payload, &cmd)
			s.mu.Lock()
			s.commands = append(s.commands, cmd)
			s.mu.Unlock()
			reply, _ := json.Marshal(map[string]any{
				"_tag":      "Exit",
				"requestId": rpc.ID,
				"exit":      map[string]any{"_tag": "Success", "value": map[string]any{"ok": true}},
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
