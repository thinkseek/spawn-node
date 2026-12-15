package agentobs

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

type stubSigner struct {
	priv         ed25519.PrivateKey
	nodeID, boot string
	seq          atomic.Uint64
}

func (s *stubSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	return proto.NewSignedRequest(s.priv, method, target, s.nodeID, s.boot, s.seq.Add(1), 1795600000000, body)
}

type fakeAttach struct {
	mu       sync.Mutex
	credits  []uint32
	writes   [][]byte
	resizes  [][2]uint16
	closed   bool
	writeErr error
}

func (f *fakeAttach) Credit(n uint32) error {
	f.mu.Lock()
	f.credits = append(f.credits, n)
	f.mu.Unlock()
	return nil
}
func (f *fakeAttach) Write(data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	f.writes = append(f.writes, append([]byte(nil), data...))
	return nil
}
func (f *fakeAttach) Resize(cols, rows uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resizes = append(f.resizes, [2]uint16{cols, rows})
	return nil
}
func (f *fakeAttach) Close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
}

type stubBackend struct {
	attach *fakeAttach
	listFn func() []proto.NodeTerminalSummary
	rpcFn  func(proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError)
}

func (b *stubBackend) List(context.Context) ([]proto.NodeTerminalSummary, error) {
	if b.listFn != nil {
		return b.listFn(), nil
	}
	return []proto.NodeTerminalSummary{{Local: "t1", Origin: proto.TerminalOrigin{Kind: "external"}, State: proto.TerminalLiveState{State: "live"}, AgentStatus: "unknown"}}, nil
}

func (b *stubBackend) Snapshot(context.Context, string, proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	txt := "ok"
	return &proto.RemoteRawSnapshot{Local: "t1", Origin: proto.TerminalOrigin{Kind: "external"}, State: proto.TerminalLiveState{State: "live"}, Cols: 80, Rows: 24, RawText: &txt, AgentStatus: "unknown"}, nil
}

func (b *stubBackend) Rpc(_ context.Context, _ string, _ proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	if b.rpcFn != nil {
		return b.rpcFn(cmd)
	}
	turn := uint64(1)
	return &proto.BridgeRpcResult{Method: "terminal.send", Turn: &turn}, nil
}

func (b *stubBackend) Attach(_ context.Context, _ string, _ proto.BridgeScope, _ bool, _, _ uint16, emit func(byte, []byte) bool) (BridgeAttachStream, bool, *proto.BridgeRpcError) {
	go func() {
		time.Sleep(15 * time.Millisecond)
		emit(proto.WireData, []byte("stream-bytes"))
	}()
	return b.attach, false, nil
}

func TestTerminalBridgeSessionFlow(t *testing.T) {
	nodePub, nodePriv, _ := ed25519.GenerateKey(nil)
	gwPub, gwPriv, _ := ed25519.GenerateKey(nil)
	signer := &stubSigner{priv: nodePriv, nodeID: proto.SHA256Hex(nodePub), boot: strings.Repeat("b", 32)}
	backend := &stubBackend{attach: &fakeAttach{}}

	doneCh := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, ok := hijackBridgeWS(t, w, r, nodePub, gwPub, gwPriv)
		if !ok {
			return
		}
		defer conn.Close()

		op, inv, err := readMaskedClientFrame(rw.Reader)
		if err != nil || op != wsOpText || !strings.Contains(string(inv), `"kind":"inventory"`) {
			t.Errorf("initial frame = (%d, %q, %v)", op, inv, err)
			return
		}
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"snapshot_req","id":"r1","local":"t1","scope":"all"}`))
		op, snapResp, err := readMaskedClientFrame(rw.Reader)
		if err != nil || op != wsOpText || !strings.Contains(string(snapResp), `"snapshot"`) {
			t.Errorf("snapshot resp = (%d, %q, %v)", op, snapResp, err)
			return
		}
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"rpc_req","id":"rpc1","local":"t1","scope":"all","command":{"method":"terminal.send","text":"hi"}}`))
		op, rpcResp, err := readMaskedClientFrame(rw.Reader)
		if err != nil || op != wsOpText || !strings.Contains(string(rpcResp), `"rpc_resp"`) || !strings.Contains(string(rpcResp), `"turn":1`) {
			t.Errorf("rpc resp = (%d, %q, %v)", op, rpcResp, err)
			return
		}
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"ping","ts_ms":42}`))
		op, pongResp, err := readMaskedClientFrame(rw.Reader)
		if err != nil || op != wsOpText || !strings.Contains(string(pongResp), `"pong"`) || !strings.Contains(string(pongResp), `"ts_ms":42`) {
			t.Errorf("pong resp = (%d, %q, %v)", op, pongResp, err)
			return
		}
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"attach_open","stream_id":"s1","local":"t1","scope":"all","cols":80,"rows":24}`))
		_, readyRaw, _ := readMaskedClientFrame(rw.Reader)
		if !strings.Contains(string(readyRaw), `"attach_ready"`) {
			t.Errorf("expected attach_ready, got %q", readyRaw)
		}
		op, binRaw, _ := readMaskedClientFrame(rw.Reader)
		sid, wt, pl, err := proto.DecodeBridgeBinaryFrame(binRaw)
		if op != wsOpBinary || err != nil || sid != "s1" || wt != proto.WireData || string(pl) != "stream-bytes" {
			t.Errorf("binary frame = (%d, %q, %d, %q, %v)", op, sid, wt, pl, err)
		}
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"attach_credit","stream_id":"s1","bytes":64}`))
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"attach_close","stream_id":"s1","reason":"done"}`))
		time.Sleep(30 * time.Millisecond)
		close(doneCh)
	}))
	defer srv.Close()

	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	br, err := NewTerminalBridge(BridgeConfig{Gateway: gw, Signer: signer, Primary: gwPub, Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go br.Run(ctx)
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("bridge test timed out")
	}
	cancel()
	backend.attach.mu.Lock()
	defer backend.attach.mu.Unlock()
	if len(backend.attach.credits) != 1 || backend.attach.credits[0] != 64 || !backend.attach.closed {
		t.Fatalf("attach credits/close mismatch: credits=%v closed=%v", backend.attach.credits, backend.attach.closed)
	}
}

func TestTerminalBridge409BeatFirstWakesOnNotify(t *testing.T) {
	nodePub, nodePriv, _ := ed25519.GenerateKey(nil)
	gwPub, gwPriv, _ := ed25519.GenerateKey(nil)
	signer := &stubSigner{priv: nodePriv, nodeID: proto.SHA256Hex(nodePub), boot: strings.Repeat("b", 32)}
	backend := &stubBackend{attach: &fakeAttach{}}

	var attempts atomic.Int32
	beatFirstSeen := make(chan struct{}, 1)
	connectedCh := make(chan struct{})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq := &proto.RawRequest{Method: r.Method, Target: r.RequestURI, Header: r.Header}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			t.Errorf("CheckRequest: %v", err)
			w.WriteHeader(400)
			return
		}
		n := attempts.Add(1)
		st := uint64(1795600000123)
		if n == 1 {
			body := []byte(`{"error":"beat_first"}`)
			sig, _ := (proto.RespInput{Status: 409, NodeID: env.NodeID, BootID: env.BootID, Seq: env.Seq, ServerTimeMs: st, BodySHA256Hex: proto.SHA256Hex(body)}).Sign(gwPriv)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(proto.HeaderPrimaryKey, proto.KeyID(gwPub))
			w.Header().Set(proto.HeaderPrimarySig, sig)
			w.Header().Set(proto.HeaderServerTimeMs, "1795600000123")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write(body)
			return
		}
		conn, rw, ok := hijackBridgeWS(t, w, r, nodePub, gwPub, gwPriv)
		if !ok {
			return
		}
		defer conn.Close()
		op, inv, err := readMaskedClientFrame(rw.Reader)
		if err != nil || op != wsOpText || !strings.Contains(string(inv), `"kind":"inventory"`) {
			t.Errorf("initial frame after 409 recovery = (%d, %q, %v)", op, inv, err)
			return
		}
		close(connectedCh)
	}))
	defer srv.Close()

	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	br, err := NewTerminalBridge(BridgeConfig{
		Gateway: gw,
		Signer:  signer,
		Primary: gwPub,
		Backend: backend,
		// Deliberately huge backoff so only Notify() can recover in time.
		Backoff: transport.BackoffPolicy{Base: 30 * time.Second, Cap: 60 * time.Second, MaxShift: 2},
		OnBeatFirst: func() {
			select {
			case beatFirstSeen <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go br.Run(ctx)

	select {
	case <-beatFirstSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("OnBeatFirst was not called after 409 beat_first")
	}
	// Simulate Loop.OnAck firing right after heartbeat refreshes gateway KeyCache.
	br.Notify()
	select {
	case <-connectedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("bridge did not reconnect immediately after Notify()")
	}
}

func hijackBridgeWS(t *testing.T, w http.ResponseWriter, r *http.Request, nodePub, gwPub ed25519.PublicKey, gwPriv ed25519.PrivateKey) (io.Closer, *bufio.ReadWriter, bool) {
	t.Helper()
	env, err := proto.CheckRequest(&proto.RawRequest{Method: r.Method, Target: r.RequestURI, Header: r.Header}, nodePub)
	if err != nil {
		t.Errorf("CheckRequest: %v", err)
		w.WriteHeader(400)
		return nil, nil, false
	}
	sig, _ := (proto.RespInput{Status: 101, NodeID: env.NodeID, BootID: env.BootID, Seq: env.Seq, ServerTimeMs: 1795600000123, BodySHA256Hex: proto.EmptySHA256Hex}).Sign(gwPriv)
	h := w.Header()
	h.Set("Upgrade", "websocket")
	h.Set("Connection", "Upgrade")
	h.Set("Sec-WebSocket-Accept", proto.WSAcceptKey(r.Header.Get("Sec-WebSocket-Key")))
	h.Set("Sec-WebSocket-Protocol", proto.BridgeWSSubprotocol)
	h.Set(proto.HeaderPrimaryKey, proto.KeyID(gwPub))
	h.Set(proto.HeaderPrimarySig, sig)
	h.Set(proto.HeaderServerTimeMs, "1795600000123")
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return nil, nil, false
	}
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	_ = h.Write(rw)
	_, _ = rw.WriteString("\r\n")
	_ = rw.Flush()
	return conn, rw, true
}

func TestTerminalBridgeGuardianEnsureRefreshesInventory(t *testing.T) {
	nodePub, nodePriv, _ := ed25519.GenerateKey(nil)
	gwPub, gwPriv, _ := ed25519.GenerateKey(nil)
	signer := &stubSigner{priv: nodePriv, nodeID: proto.SHA256Hex(nodePub), boot: strings.Repeat("b", 32)}
	var ensured atomic.Bool
	backend := &stubBackend{
		listFn: func() []proto.NodeTerminalSummary {
			if !ensured.Load() {
				return []proto.NodeTerminalSummary{}
			}
			act := "待命"
			return []proto.NodeTerminalSummary{{Local: "g1", Origin: proto.TerminalOrigin{Kind: "spawn_managed", OwnerSession: "spawn", TerminalName: "guardian-n1"}, State: proto.TerminalLiveState{State: "live"}, AgentStatus: "idle", CurrentActivity: &act}}
		},
		rpcFn: func(cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
			ensured.Store(true)
			st := proto.GuardianStateLive
			return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: "g1", Status: &st}, nil
		},
	}
	doneCh := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, ok := hijackBridgeWS(t, w, r, nodePub, gwPub, gwPriv)
		if !ok {
			return
		}
		defer conn.Close()
		_, inv1, _ := readMaskedClientFrame(rw.Reader)
		if !strings.Contains(string(inv1), `"terminals":[]`) {
			t.Errorf("initial inventory = %s", inv1)
			return
		}
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"rpc_req","id":"ge1","local":"","scope":"spawn_managed_only","command":{"method":"guardian.ensure"}}`))
		_, inv2, err := readMaskedClientFrame(rw.Reader)
		if err != nil || !strings.Contains(string(inv2), `"kind":"inventory"`) || !strings.Contains(string(inv2), `"local":"g1"`) || !strings.Contains(string(inv2), `"current_activity":"待命"`) {
			t.Errorf("expected refreshed inventory before rpc_resp, got %q (%v)", inv2, err)
			return
		}
		_, resp, err := readMaskedClientFrame(rw.Reader)
		if err != nil || !strings.Contains(string(resp), `"rpc_resp"`) || !strings.Contains(string(resp), `"terminal":"g1"`) || !strings.Contains(string(resp), `"status":"live"`) {
			t.Errorf("guardian.ensure rpc_resp = %q (%v)", resp, err)
			return
		}
		close(doneCh)
	}))
	defer srv.Close()

	gw, _ := transport.ParseGateway(srv.URL, srv.Client())
	br, err := NewTerminalBridge(BridgeConfig{Gateway: gw, Signer: signer, Primary: gwPub, Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go br.Run(ctx)
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("guardian.ensure bridge test timed out")
	}
}

func readMaskedClientFrame(br *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[1]&0x80 == 0 {
		return 0, nil, io.ErrUnexpectedEOF // client frame MUST be masked
	}
	n := int(hdr[1] & 0x7f)
	if n == 126 {
		var ext [2]byte
		_, _ = io.ReadFull(br, ext[:])
		n = int(binary.BigEndian.Uint16(ext[:]))
	}
	var mask [4]byte
	_, _ = io.ReadFull(br, mask[:])
	pl := make([]byte, n)
	if _, err := io.ReadFull(br, pl); err != nil {
		return 0, nil, err
	}
	for i := range pl {
		pl[i] ^= mask[i%4]
	}
	return hdr[0] & 0x0f, pl, nil
}

func writeServerFrame(rw *bufio.ReadWriter, op byte, payload []byte) {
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
