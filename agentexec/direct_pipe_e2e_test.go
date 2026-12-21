package agentexec

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

// fakeACPEngine is the test-binary role behind `spawn-node acp ...`. It
// speaks just enough ACP to drive one turn, optionally performs an MCP
// tools/call over the runtime UDS, writes a workspace file for the bundle,
// and can emit a disguised quota refusal.
func fakeACPEngine() int {
	mode := os.Getenv("FAKE_ACP_MODE")
	if mode == "stderr" || mode == "" {
		fmt.Fprintln(os.Stderr, "fake-acp stderr marker")
	}
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 4096), 4<<20)
	var mcpDir string
	write := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(b, '\n'))
	}
	for scan.Scan() {
		var m map[string]any
		if json.Unmarshal(scan.Bytes(), &m) != nil {
			continue
		}
		id := m["id"]
		method, _ := m["method"].(string)
		switch method {
		case "initialize":
			write(object{"jsonrpc": "2.0", "id": id, "result": object{"protocolVersion": 1}})
		case "session/new":
			if params, ok := m["params"].(map[string]any); ok {
				if servers, ok := params["mcpServers"].([]any); ok && len(servers) > 0 {
					if srv, ok := servers[0].(map[string]any); ok {
						if args, ok := srv["args"].([]any); ok && len(args) >= 2 {
							mcpDir, _ = args[1].(string)
						}
					}
				}
			}
			if mode != "quota" && mcpDir != "" {
				if err := fakeACPMPCCall(mcpDir); err != nil {
					fmt.Fprintln(os.Stderr, "fake-acp mcp: "+err.Error())
				}
			}
			write(object{"jsonrpc": "2.0", "id": id, "result": object{"sessionId": "s1"}})
		case "session/set_model":
			write(object{"jsonrpc": "2.0", "id": id, "result": object{}})
		case "session/prompt":
			if mode == "quota" {
				write(object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
					"sessionUpdate": "agent_message_chunk",
					"content":       object{"text": acpQuotaChunk},
				}}})
				write(object{"jsonrpc": "2.0", "id": id, "result": object{"stopReason": "end_turn"}})
				continue
			}
			_ = os.WriteFile("fake-output.txt", []byte("hello from fake acp\n"), 0o644)
			write(object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
				"sessionUpdate": "tool_call", "toolCallId": "c1", "title": "write_file",
			}}})
			write(object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
				"sessionUpdate": "agent_message_chunk",
				"content":       object{"text": "fake acp completed"},
			}}})
			write(object{"jsonrpc": "2.0", "id": id, "result": object{"stopReason": "end_turn"}})
		}
	}
	return 0
}

func fakeACPMPCCall(dir string) error {
	c, err := net.DialTimeout("unix", filepath.Join(dir, "mcp"), 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	enc := json.NewEncoder(c)
	dec := json.NewDecoder(c)
	if err := enc.Encode(object{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": object{}}); err != nil {
		return err
	}
	var resp object
	if err := dec.Decode(&resp); err != nil {
		return err
	}
	_ = enc.Encode(object{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if err := enc.Encode(object{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": object{"name": "spawn_report", "arguments": object{"status": "progress"}}}); err != nil {
		return err
	}
	for range 3 {
		if err := dec.Decode(&resp); err != nil {
			return err
		}
		if fmt.Sprint(resp["id"]) == "2" {
			return nil
		}
	}
	return fmt.Errorf("no tools/call response")
}

func init() { testHelpers["acp"] = func([]string) int { return fakeACPEngine() } }

// --- minimal signed WS bridge harness for the direct-pipe E2E ---

type e2eSigner struct {
	priv   ed25519.PrivateKey
	nodeID string
	boot   string
	seq    uint64
	mu     sync.Mutex
}

func (s *e2eSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	return proto.NewSignedRequest(s.priv, method, target, s.nodeID, s.boot, seq, 1795600000000, body)
}

type e2eEmptyBackend struct{}

func (e2eEmptyBackend) List(context.Context) ([]proto.NodeTerminalSummary, error) {
	return []proto.NodeTerminalSummary{}, nil
}
func (e2eEmptyBackend) Snapshot(context.Context, string, proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found"}
}
func (e2eEmptyBackend) Rpc(context.Context, string, proto.BridgeScope, proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	return nil, &proto.BridgeRpcError{Status: 404}
}
func (e2eEmptyBackend) Attach(context.Context, string, proto.BridgeScope, bool, uint16, uint16, func(byte, []byte) bool) (agentobs.BridgeAttachStream, bool, *proto.BridgeRpcError) {
	return nil, false, &proto.BridgeRpcError{Status: 404}
}

type e2EBridgeHarness struct {
	br        *agentobs.TerminalBridge
	mcpReqs   []map[string]any
	mcpMu     sync.Mutex
	inventory []string
	invMu     sync.Mutex
}

func startE2EBridge(t *testing.T) *e2EBridgeHarness {
	t.Helper()
	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	mustOK(t, err)
	gwPub, gwPriv, err := ed25519.GenerateKey(rand.Reader)
	mustOK(t, err)
	h := &e2EBridgeHarness{}
	signer := &e2eSigner{priv: nodePriv, nodeID: proto.SHA256Hex(nodePub), boot: strings.Repeat("b", 32)}
	connected := make(chan struct{})
	var once sync.Once
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq := &proto.RawRequest{Method: r.Method, Target: r.RequestURI, Header: r.Header}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		conn, rw, ok := e2EHijack(w, r, gwPub, gwPriv, env)
		if !ok {
			return
		}
		defer conn.Close()
		once.Do(func() { close(connected) })
		for {
			op, pl, rerr := e2EReadFrame(rw.Reader)
			if rerr != nil {
				return
			}
			if op != 1 {
				continue
			}
			var f map[string]any
			if json.Unmarshal(pl, &f) != nil {
				continue
			}
			if f["kind"] == "inventory" {
				h.invMu.Lock()
				h.inventory = append(h.inventory, string(pl))
				h.invMu.Unlock()
			}
			switch f["type"] {
			case "mcp.request":
				h.mcpMu.Lock()
				h.mcpReqs = append(h.mcpReqs, f)
				h.mcpMu.Unlock()
				resp := map[string]any{
					"type": "mcp.response", "session_id": f["session_id"], "call_id": f["call_id"],
					"ok": true, "result": map[string]any{"ok": true, "status": "progress"}, "error": nil,
				}
				b, _ := json.Marshal(resp)
				e2EWriteFrame(rw, 1, b)
			}
		}
	}))
	t.Cleanup(srv.Close)
	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	mustOK(t, err)
	br, err := agentobs.NewTerminalBridge(agentobs.BridgeConfig{
		Gateway: gw, Signer: signer, Primary: gwPub, Backend: e2eEmptyBackend{},
	})
	mustOK(t, err)
	h.br = br
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go br.Run(ctx)
	select {
	case <-connected:
	case <-time.After(5 * time.Second):
		t.Fatal("bridge WS did not connect")
	}
	return h
}

func (h *e2EBridgeHarness) mcpCount() int {
	h.mcpMu.Lock()
	defer h.mcpMu.Unlock()
	return len(h.mcpReqs)
}

func e2EHijack(w http.ResponseWriter, r *http.Request, gwPub ed25519.PublicKey, gwPriv ed25519.PrivateKey, env proto.Envelope) (net.Conn, *bufio.ReadWriter, bool) {
	sig, _ := (proto.RespInput{Status: 101, NodeID: env.NodeID, BootID: env.BootID, Seq: env.Seq, ServerTimeMs: 1795600000123, BodySHA256Hex: proto.EmptySHA256Hex}).Sign(gwPriv)
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, false
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, false
	}
	h := make(http.Header)
	h.Set("Upgrade", "websocket")
	h.Set("Connection", "Upgrade")
	h.Set("Sec-WebSocket-Accept", proto.WSAcceptKey(r.Header.Get("Sec-WebSocket-Key")))
	h.Set("Sec-WebSocket-Protocol", proto.BridgeWSSubprotocol)
	h.Set(proto.HeaderPrimaryKey, proto.KeyID(gwPub))
	h.Set(proto.HeaderPrimarySig, sig)
	h.Set(proto.HeaderServerTimeMs, "1795600000123")
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	_ = h.Write(rw)
	_, _ = rw.WriteString("\r\n")
	_ = rw.Flush()
	return conn, rw, true
}

func e2EReadFrame(br *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(hdr[1] & 0x7f)
	if n == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	}
	var mask [4]byte
	if _, err := io.ReadFull(br, mask[:]); err != nil {
		return 0, nil, err
	}
	pl := make([]byte, n)
	if _, err := io.ReadFull(br, pl); err != nil {
		return 0, nil, err
	}
	for i := range pl {
		pl[i] ^= mask[i%4]
	}
	return hdr[0] & 0x0f, pl, nil
}

func e2EWriteFrame(rw *bufio.ReadWriter, op byte, payload []byte) {
	n := len(payload)
	if n < 126 {
		_, _ = rw.Write([]byte{0x80 | op, byte(n)})
	} else {
		var h [4]byte
		h[0], h[1] = 0x80|op, 126
		binary.BigEndian.PutUint16(h[2:4], uint16(n))
		_, _ = rw.Write(h[:])
	}
	_, _ = rw.Write(payload)
	_ = rw.Flush()
}

// runDirectStructuredE2E builds a real bare mirror + executor + job and runs
// one structured attempt over direct pipes with Herdr unset.
func runDirectStructuredE2E(t *testing.T, h *e2EBridgeHarness, mode string, keepSock string, routes map[string]string) (*Job, *Executor, *proto.Grant, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("direct-pipe E2E uses the Linux process group/pipe path")
	}
	mirror, base := wrapMirror(t)
	jobDir := t.TempDir()
	mustOK(t, os.MkdirAll(OutDir(jobDir), 0o700))
	scratch := ScratchDir(jobDir, tiers.L1)
	mustOK(t, os.MkdirAll(scratch, 0o700))
	resultDir := t.TempDir()
	self, err := os.Executable()
	mustOK(t, err)
	cfg := Config{
		WorkRoot:        t.TempDir(),
		Capacities:      map[string]int64{"agent_agy": 1},
		Engines:         map[string]string{"agy": self},
		Bridge:          h.br,
		Mirrors:         fixedMirror{dir: mirror},
		Self:            self,
		PollInterval:    10 * time.Millisecond,
		MaxLogBytes:     1 << 20,
		NodeID:          "node-e2e",
		KeepAgentSocket: keepSock,
		KeepRoutes:      routes,
	}
	ex, err := New(cfg)
	mustOK(t, err)
	t.Cleanup(func() { ex.Close() })
	g := &proto.Grant{JobID: "agent-e2e-" + strings.ReplaceAll(t.Name(), "/", "-"), LeaseEpoch: 1, Kind: proto.JobKindAgent}
	in := proto.AgentGrantInputs{
		Engine: "agy", DriverKind: "acp", StructuredDriver: true,
		PromptMode: "oneshot", InitialPrompt: "do the thing",
		SessionID: "sess-e2e", Terminal: "term-e2e",
		Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base},
	}
	if mode != "" {
		g.Env = map[string]string{"FAKE_ACP_MODE": mode}
	}
	charges := map[string]int64{"agent_agy": 1}
	j := ex.newJob(g, in, resultDir, scratch, charges, self)
	j.r2 = &r2{dir: jobDir, unattended: true, ask: tiers.Ask{Tier: tiers.L1}}
	return j, ex, g, base
}

func TestDirectPipeACPE2EWithMCPAndBundle(t *testing.T) {
	h := startE2EBridge(t)
	j, _, _, base := runDirectStructuredE2E(t, h, "", "", nil)
	tmpDir := filepath.Join(j.workDir, ".tmp")
	mustOK(t, os.MkdirAll(tmpDir, 0o700))
	code, wrapErr, _, done := j.runAttempt(tmpDir)
	if done {
		t.Fatalf("attempt reported done=true early: wrap=%q", wrapErr)
	}
	if code == nil || *code != 0 {
		t.Fatalf("exit code=%v wrap=%q", code, wrapErr)
	}
	j.mu.Lock()
	log := string(j.logBuf.buf)
	j.mu.Unlock()
	if !strings.Contains(log, "fake-acp stderr marker") {
		t.Fatalf("stderr not captured in job log: %q", log)
	}
	if !strings.Contains(log, "started direct structured agy (acp)") {
		t.Fatalf("missing direct start log: %q", log)
	}
	if h.mcpCount() != 1 {
		t.Fatalf("MCP tool calls via bridge = %d, want 1", h.mcpCount())
	}
	if len(h.mcpReqs) > 0 && h.mcpReqs[0]["tool"] != "spawn_report" {
		t.Fatalf("unexpected MCP tool: %v", h.mcpReqs[0]["tool"])
	}
	// Inventory carried the direct terminal even though Backend.List is empty.
	h.invMu.Lock()
	var sawDirect bool
	for _, inv := range h.inventory {
		if strings.Contains(inv, `"local":"term-e2e"`) && strings.Contains(inv, `"structured_driver":true`) {
			sawDirect = true
		}
	}
	h.invMu.Unlock()
	if !sawDirect {
		t.Fatalf("direct terminal missing from inventory pushes: %v", h.inventory)
	}
	// Valid handoff + bundle produced by real agent-wrap.
	hbBytes, err := os.ReadFile(filepath.Join(j.r2.dir, "out", HandoffFile))
	mustOK(t, err)
	var hb Handoff
	mustOK(t, json.Unmarshal(hbBytes, &hb))
	if hb.Head == "" || hb.Head == base {
		t.Fatalf("handoff head=%q base=%q: no commit", hb.Head, base)
	}
	if hb.BundleBytes == 0 || hb.BundleSHA256 == "" {
		t.Fatalf("bundle metadata missing: %+v", hb)
	}
	bundlePath := filepath.Join(j.r2.dir, "out", BundleFile)
	fi, err := os.Stat(bundlePath)
	mustOK(t, err)
	if fi.Size() != hb.BundleBytes {
		t.Fatalf("bundle size %d != handoff %d", fi.Size(), hb.BundleBytes)
	}
	sum := sha256.Sum256(mustReadFile(t, bundlePath))
	if hex.EncodeToString(sum[:]) != hb.BundleSHA256 {
		t.Fatal("bundle sha256 mismatch")
	}
}

func TestDirectPipeACPQuotaRefusalFailover(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.leases = []KeepLease{
		{LeaseID: "l-e1", EntryID: "e1", Kind: "agy_cli", Home: filepath.Join(srv.dir, "l-e1", "home")},
		{LeaseID: "l-e2", EntryID: "e2", Kind: "agy_cli", Home: filepath.Join(srv.dir, "l-e2", "home")},
	}
	h := startE2EBridge(t)
	j, ex, g, _ := runDirectStructuredE2E(t, h, "quota", srv.sock, map[string]string{"agy": "agy-main"})
	in := j.in
	ks, _, err := ex.acquireKeepForJob(g, in, "agy-main", j.r2.dir)
	mustOK(t, err)
	j.r2.keep = ks
	t.Cleanup(func() { j.finishKeepLease() })

	tmpDir := filepath.Join(j.workDir, ".tmp")
	mustOK(t, os.MkdirAll(tmpDir, 0o700))
	code, wrapErr, _, done := j.runAttempt(tmpDir)
	if done {
		t.Fatalf("quota attempt done early: %q", wrapErr)
	}
	if code == nil || *code != 1 {
		t.Fatalf("quota exit code=%v, want flipped 1", code)
	}
	j.mu.Lock()
	log := string(j.logBuf.buf)
	j.mu.Unlock()
	if !strings.Contains(log, strings.TrimSpace(acpQuotaChunk)) {
		t.Fatalf("quota text missing from log: %q", log)
	}
	// The direct-pipe refusal classifies and Keep failover leases backup e2.
	code2 := 1
	if !j.keepFailover(&code2, "", time.Second) {
		t.Fatal("expected Keep failover to backup entry")
	}
	if j.r2.keep == nil || j.r2.keep.lease.EntryID != "e2" {
		t.Fatalf("backup lease not active: %+v", j.r2.keep)
	}
	if len(srv.reports) != 1 || srv.reports[0].Outcome != "quota_exhausted" {
		t.Fatalf("keep reports %+v", srv.reports)
	}
}

func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	mustOK(t, err)
	return b
}
