package agentobs

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

type testSigner struct {
	priv   ed25519.PrivateKey
	nodeID string
	bootID string
	seq    atomic.Uint64
}

func (s *testSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	seq := s.seq.Add(1)
	return proto.NewSignedRequest(s.priv, method, target, s.nodeID, s.bootID, seq, uint64(time.Now().UnixMilli()), body)
}

type fakeObserveStream struct {
	frames  chan ObserveFrame
	credits chan uint32
	closed  atomic.Bool
	onClose func()
}

func newFakeObserveStream() *fakeObserveStream {
	return &fakeObserveStream{
		frames:  make(chan ObserveFrame, 16),
		credits: make(chan uint32, 16),
	}
}

func (f *fakeObserveStream) NextFrame(ctx context.Context) (ObserveFrame, error) {
	select {
	case <-ctx.Done():
		return ObserveFrame{}, io.EOF
	case pkt, ok := <-f.frames:
		if !ok {
			return ObserveFrame{}, io.EOF
		}
		return pkt, nil
	}
}

func (f *fakeObserveStream) SendCredit(bytes uint32) error {
	f.credits <- bytes
	return nil
}

func (f *fakeObserveStream) Close() error {
	if f.closed.CompareAndSwap(false, true) {
		close(f.frames)
		if f.onClose != nil {
			f.onClose()
		}
	}
	return nil
}

type fakeBridgeBackend struct {
	mu      sync.Mutex
	listed  []proto.NodeTerminalSummary
	obs     *fakeObserveStream
	lastRPC *proto.BridgeRpcCommand
}

func (b *fakeBridgeBackend) ListTerminals(context.Context) ([]proto.NodeTerminalSummary, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]proto.NodeTerminalSummary, len(b.listed))
	copy(out, b.listed)
	return out, nil
}

func (b *fakeBridgeBackend) Snapshot(_ context.Context, local string, scope proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	if local == "ext1" && scope == proto.BridgeScopeSpawnManagedOnly {
		return nil, &proto.BridgeRpcError{Status: 403, Kind: "forbidden_external", Message: "external terminal requires full access"}
	}
	vt := "hello\x1b[?9001l"
	return &proto.RemoteRawSnapshot{
		Local:       local,
		Origin:      proto.BridgeTerminalOrigin{Kind: "spawn_managed", OwnerSession: "supervisor", TerminalName: local},
		State:       proto.BridgeTerminalLiveState{State: "live"},
		Cols:        80,
		Rows:        24,
		RawVT:       &vt,
		AgentStatus: proto.AgentStatusIdle,
		Turn:        2,
	}, nil
}

func (b *fakeBridgeBackend) ExecuteRPC(_ context.Context, local string, scope proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	if local == "ext1" && scope == proto.BridgeScopeSpawnManagedOnly {
		return nil, &proto.BridgeRpcError{Status: 403, Kind: "forbidden_external", Message: "external denied"}
	}
	b.mu.Lock()
	cp := cmd
	b.lastRPC = &cp
	b.mu.Unlock()
	st := "idle"
	return &proto.BridgeRpcResult{Method: "terminal.keys", Status: &st, Turn: 4}, nil
}

func (b *fakeBridgeBackend) OpenObserveAttach(_ context.Context, local string, scope proto.BridgeScope, _ uint16, _ uint16) (ObserveStream, bool, *proto.BridgeRpcError) {
	if local == "ext1" && scope == proto.BridgeScopeSpawnManagedOnly {
		return nil, false, &proto.BridgeRpcError{Status: 403, Kind: "forbidden_external", Message: "external denied"}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.obs = newFakeObserveStream()
	return b.obs, true, nil
}

func serverReadMaskedWSFrame(t *testing.T, br *bufio.Reader) (byte, []byte) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read ws header: %v", err)
	}
	op := hdr[0] & 0x0F
	if hdr[1]&0x80 == 0 {
		t.Fatalf("client ws frame must be masked")
	}
	var length int
	switch n := int(hdr[1] & 0x7F); n {
	case 126:
		var ext [2]byte
		_, _ = io.ReadFull(br, ext[:])
		length = int(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		_, _ = io.ReadFull(br, ext[:])
		length = int(binary.BigEndian.Uint64(ext[:]))
	default:
		length = n
	}
	var mask [4]byte
	_, _ = io.ReadFull(br, mask[:])
	payload := make([]byte, length)
	_, _ = io.ReadFull(br, payload)
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return op, payload
}

func serverWriteUnmaskedWSFrame(c net.Conn, op byte, payload []byte) error {
	var buf []byte
	buf = append(buf, 0x80|op)
	if len(payload) <= 125 {
		buf = append(buf, byte(len(payload)))
	} else {
		buf = append(buf, 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(len(payload)))
		buf = append(buf, ext[:]...)
	}
	buf = append(buf, payload...)
	_, err := c.Write(buf)
	return err
}

func TestBridgeTLSUpgradeInventoryRPCSnapshotAndObserveAttach(t *testing.T) {
	primarySeed := make([]byte, 32)
	nodeSeed := make([]byte, 32)
	for i := range primarySeed {
		primarySeed[i] = byte(i + 1)
		nodeSeed[i] = byte(i + 33)
	}
	primaryPriv := ed25519.NewKeyFromSeed(primarySeed)
	primaryPub := primaryPriv.Public().(ed25519.PublicKey)
	nodePriv := ed25519.NewKeyFromSeed(nodeSeed)
	nodePub := nodePriv.Public().(ed25519.PublicKey)

	signer := &testSigner{
		priv:   nodePriv,
		nodeID: proto.SHA256Hex(nodePub),
		bootID: "0123456789abcdef0123456789abcdef",
	}

	var backend fakeBridgeBackend
	pid := uint32(777)
	agent := "claude"
	backend.listed = []proto.NodeTerminalSummary{
		{
			Local:       "t1",
			Origin:      proto.BridgeTerminalOrigin{Kind: "spawn_managed", OwnerSession: "supervisor", TerminalName: "t1"},
			State:       proto.BridgeTerminalLiveState{State: "live", PID: &pid},
			Argv:        []string{"claude"},
			Labels:      map[string]string{"spawn_owner": "supervisor", "spawn_terminal": "t1"},
			Cols:        80,
			Rows:        24,
			Agent:       &agent,
			AgentStatus: proto.AgentStatusIdle,
			Turn:        1,
		},
	}

	var handlerMu sync.Mutex
	var connCount int
	var testDone atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq := &proto.RawRequest{
			Method: r.Method,
			Target: r.URL.RequestURI(),
			Header: r.Header,
		}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Sec-WebSocket-Protocol") != proto.BridgeWSSubprotocol {
			http.Error(w, "bad subprotocol", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()

		handlerMu.Lock()
		connCount++
		n := connCount
		handlerMu.Unlock()

		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + wsGUID))
		accept := base64.StdEncoding.EncodeToString(sum[:])

		// First attempt returns unsigned/tampered 101 to verify node fails closed and retries.
		stMs := uint64(time.Now().UnixMilli())
		sigHdrs, _ := proto.SignResponse(primaryPriv, env, 101, stMs, nil)
		sigTime := stMs
		if n == 1 {
			sigTime = stMs + 1 // break signature intentionally on attempt 1
		}
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: %s\r\nSpawn-Primary-Key: %s\r\nSpawn-Primary-Sig: %s\r\nSpawn-Server-Time-Ms: %d\r\n\r\n",
			accept, proto.BridgeWSSubprotocol, sigHdrs.Get(proto.HeaderPrimaryKey), sigHdrs.Get(proto.HeaderPrimarySig), sigTime)
		_ = brw.Flush()
		if n == 1 {
			return
		}

		// Expect HTTP/1.1 negotiated over TLS NextProtos=["http/1.1"].
		if r.ProtoMajor != 1 || r.ProtoMinor != 1 {
			t.Errorf("expected HTTP/1.1 upgrade, got %s", r.Proto)
		}
		// Consume initial Inventory push.
		op, invRaw := serverReadMaskedWSFrame(t, brw.Reader)
		if op != wsOpcodeText {
			t.Fatalf("expected inventory text frame, got op=%d", op)
		}
		var invMap map[string]any
		_ = json.Unmarshal(invRaw, &invMap)
		if invMap["kind"] != "inventory" {
			t.Fatalf("expected kind=inventory, got %v", invMap)
		}

		// 1. Send SnapshotReq for external terminal under spawn_managed_only -> 403.
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"snapshot_req","id":"s_ext","local":"ext1","scope":"spawn_managed_only"}`))
		op, extRaw := serverReadMaskedWSFrame(t, brw.Reader)
		if op != wsOpcodeText || !containsBytes(extRaw, []byte(`"status":403`)) {
			t.Fatalf("expected 403 snapshot_resp, got %s", extRaw)
		}

		// 2. Send SnapshotReq for t1 -> styled raw_vt.
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"snapshot_req","id":"s_t1","local":"t1","scope":"spawn_managed_only"}`))
		_, t1Raw := serverReadMaskedWSFrame(t, brw.Reader)
		if !containsBytes(t1Raw, []byte(`"local":"t1"`)) {
			t.Fatalf("expected t1 snapshot, got %s", t1Raw)
		}

		// 3. Send RpcReq terminal.keys -> result.turn == 4.
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"rpc_req","id":"r_1","local":"t1","scope":"all","command":{"method":"terminal.keys","keys":["Enter"]}}`))
		_, rpcRaw := serverReadMaskedWSFrame(t, brw.Reader)
		if !containsBytes(rpcRaw, []byte(`"turn":4`)) {
			t.Fatalf("expected rpc turn 4, got %s", rpcRaw)
		}

		// 4. Send AttachOpen -> expect AttachReady before binary DATA frame, then send AttachCredit and AttachClose.
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"attach_open","stream_id":"att_1","local":"t1","scope":"spawn_managed_only","cols":80,"rows":24}`))
		_, readyRaw := serverReadMaskedWSFrame(t, brw.Reader)
		if !containsBytes(readyRaw, []byte(`"kind":"attach_ready"`)) || !containsBytes(readyRaw, []byte(`"resize_notifications":true`)) {
			t.Fatalf("expected attach_ready first, got %s", readyRaw)
		}

		backend.mu.Lock()
		obs := backend.obs
		backend.mu.Unlock()
		obs.frames <- ObserveFrame{WireType: proto.WireData, Payload: []byte("pane-vt")}

		op, binRaw := serverReadMaskedWSFrame(t, brw.Reader)
		if op != wsOpcodeBinary {
			t.Fatalf("expected binary frame, got op=%d", op)
		}
		sid, wt, pl, decErr := proto.DecodeBridgeBinaryFrame(binRaw)
		if decErr != nil || sid != "att_1" || wt != proto.WireData || string(pl) != "pane-vt" {
			t.Fatalf("unexpected binary frame: sid=%q wt=%d pl=%q err=%v", sid, wt, string(pl), decErr)
		}

		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"attach_credit","stream_id":"att_1","bytes":7}`))
		select {
		case got := <-obs.credits:
			if got != 7 {
				t.Fatalf("credit=%d want 7", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for forwarded credit")
		}

		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"attach_close","stream_id":"att_1","reason":"done"}`))
		for i := 0; i < 50 && !obs.closed.Load(); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if !obs.closed.Load() {
			t.Fatal("attach_close did not close ObserveStream")
		}
		testDone.Store(true)
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeClose, nil)
		// Drain TP just to silence unused import checks if any.
		_ = textproto.NewReader
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	httpClient := srv.Client()
	// Ensure client TLS config trusts srv's ephemeral cert while dialAndUpgrade forces HTTP/1.1 ALPN.
	if tr, ok := httpClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: tr.TLSClientConfig.RootCAs}
	}
	gw, err := transport.ParseGateway(srv.URL, httpClient)
	if err != nil {
		t.Fatalf("ParseGateway: %v", err)
	}

	bridge, err := NewBridge(BridgeConfig{
		Gateway:           gw,
		Signer:            signer,
		Primary:           primaryPub,
		Backend:           &backend,
		InventoryInterval: 2 * time.Second,
		PingInterval:      5 * time.Second,
		StaleTimeout:      10 * time.Second,
		BackoffMin:        20 * time.Millisecond,
		BackoffMax:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var runWG sync.WaitGroup
	runWG.Add(1)
	go func() {
		defer runWG.Done()
		bridge.Run(ctx)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for !testDone.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	runWG.Wait()
	if !testDone.Load() {
		t.Fatal("bridge test flow did not complete before timeout")
	}
}

func containsBytes(haystack, needle []byte) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && errors.New("") != nil && indexBytes(haystack, needle) >= 0)
}

func indexBytes(haystack, needle []byte) int {
	for i := 0; i <= len(haystack)-len(needle); i++ {
		if string(haystack[i:i+len(needle)]) == string(needle) {
			return i
		}
	}
	return -1
}

type blockingAttachBackend struct {
	entered chan struct{}
	release chan struct{}
	obs     *fakeObserveStream
	once    sync.Once
}

func (b *blockingAttachBackend) ListTerminals(context.Context) ([]proto.NodeTerminalSummary, error) {
	return []proto.NodeTerminalSummary{}, nil
}

func (b *blockingAttachBackend) Snapshot(context.Context, string, proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: "none"}
}

func (b *blockingAttachBackend) ExecuteRPC(context.Context, string, proto.BridgeScope, proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: "none"}
}

func (b *blockingAttachBackend) OpenObserveAttach(context.Context, string, proto.BridgeScope, uint16, uint16) (ObserveStream, bool, *proto.BridgeRpcError) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return b.obs, true, nil
}

func TestBridgeDisconnectDuringAttachSetupDoesNotPanic(t *testing.T) {
	primaryPriv, primaryPub, nodePub, signer := testBridgeKeys(t)
	obs := newFakeObserveStream()
	backend := &blockingAttachBackend{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		obs:     obs,
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq := &proto.RawRequest{Method: r.Method, Target: r.URL.RequestURI(), Header: r.Header}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		hj := w.(http.Hijacker)
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		writeSigned101(brw, primaryPriv, env, r.Header.Get("Sec-WebSocket-Key"))
		_, _ = serverReadMaskedWSFrame(t, brw.Reader) // initial inventory
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"attach_open","stream_id":"att_race","local":"t1","scope":"all","cols":80,"rows":24}`))
		<-backend.entered
		_ = conn.Close()
	}))
	defer srv.Close()

	gw := testGatewayForTLSServer(t, srv)
	bridge, err := NewBridge(BridgeConfig{
		Gateway:           gw,
		Signer:            signer,
		Primary:           primaryPub,
		Backend:           backend,
		InventoryInterval: time.Second,
		PingInterval:      time.Second,
		StaleTimeout:      5 * time.Second,
		BackoffMin:        10 * time.Millisecond,
		BackoffMax:        20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var runWG sync.WaitGroup
	runWG.Add(1)
	go func() {
		defer runWG.Done()
		bridge.Run(ctx)
	}()

	<-backend.entered
	cancel()
	close(backend.release)
	runWG.Wait()
	if !obs.closed.Load() {
		t.Fatal("expected late ObserveStream to be closed without panic on disconnect")
	}
}

func TestBridgeWSFragmentationAcrossPingAndInvalidLength(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	bc := &bridgeConn{conn: c1, br: bufio.NewReader(c1)}

	writeRaw := func(fin bool, op byte, pl []byte) {
		var hdr [2]byte
		if fin {
			hdr[0] = 0x80
		}
		hdr[0] |= op
		hdr[1] = byte(len(pl))
		_, _ = c2.Write(append(hdr[:], pl...))
	}

	go func() {
		writeRaw(false, wsOpcodeText, []byte("hello "))
		writeRaw(true, wsOpcodePing, []byte("p1"))
		writeRaw(true, wsOpcodeContinuation, []byte("world"))

		// Start another fragment, then send invalid MSB 64-bit length 0xFFFFFFFFFFFFFFFF.
		writeRaw(false, wsOpcodeText, []byte("x"))
		bad := []byte{0x80 | wsOpcodeContinuation, 127, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
		_, _ = c2.Write(bad)
	}()

	op1, p1, err := bc.readMessage(2 * time.Second)
	if err != nil || op1 != wsOpcodePing || string(p1) != "p1" {
		t.Fatalf("expected interleaved ping first, got op=%d pl=%q err=%v", op1, string(p1), err)
	}
	op2, p2, err := bc.readMessage(2 * time.Second)
	if err != nil || op2 != wsOpcodeText || string(p2) != "hello world" {
		t.Fatalf("expected reassembled fragmented text, got op=%d pl=%q err=%v", op2, string(p2), err)
	}
	if _, _, err := bc.readMessage(2 * time.Second); err == nil {
		t.Fatal("expected error for invalid 64-bit MSB length")
	}

	// Standalone oversized non-MSB 64-bit length must fail before allocation.
	pA, pB := net.Pipe()
	defer pA.Close()
	defer pB.Close()
	bc2 := &bridgeConn{conn: pA, br: bufio.NewReader(pA)}
	go func() {
		bad2 := []byte{0x80 | wsOpcodeText, 127, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
		_, _ = pB.Write(bad2)
	}()
	if _, _, err := bc2.readMessage(2 * time.Second); err == nil {
		t.Fatal("expected error for oversized 64-bit payload length")
	}
}

type oversizedBackend struct {
	mu      sync.Mutex
	listed  []proto.NodeTerminalSummary
	obs     *fakeObserveStream
	rpcSeen atomic.Int32
}

func (b *oversizedBackend) ListTerminals(context.Context) ([]proto.NodeTerminalSummary, error) {
	return b.listed, nil
}

func (b *oversizedBackend) Snapshot(context.Context, string, proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	huge := strings.Repeat("Z", proto.MaxBridgeWSPayload+4096)
	return &proto.RemoteRawSnapshot{
		Local:       "t1",
		Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
		State:       proto.BridgeTerminalLiveState{State: "live"},
		Cols:        80,
		Rows:        24,
		RawText:     &huge,
		Complete:    true,
		AgentStatus: proto.AgentStatusIdle,
		Turn:        1,
	}, nil
}

func (b *oversizedBackend) ExecuteRPC(context.Context, string, proto.BridgeScope, proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	b.rpcSeen.Add(1)
	st := "idle"
	return &proto.BridgeRpcResult{Method: "terminal.keys", Status: &st, Turn: 9}, nil
}

func (b *oversizedBackend) OpenObserveAttach(context.Context, string, proto.BridgeScope, uint16, uint16) (ObserveStream, bool, *proto.BridgeRpcError) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.obs = newFakeObserveStream()
	return b.obs, true, nil
}

func TestBridgeOversizedInventoryAndSnapshotKeepSessionAlive(t *testing.T) {
	bulky := make([]proto.NodeTerminalSummary, 40)
	for i := range bulky {
		bulky[i] = proto.NodeTerminalSummary{
			Local:       fmt.Sprintf("t%d", i),
			Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
			State:       proto.BridgeTerminalLiveState{State: "live"},
			Title:       strings.Repeat("A", 8*1024),
			Argv:        []string{"bash"},
			Labels:      map[string]string{},
			Cols:        80,
			Rows:        24,
			AgentStatus: proto.AgentStatusIdle,
		}
	}
	rawInv, kept, err := fitInventoryFrame(1, bulky)
	if err != nil || len(rawInv) > proto.MaxBridgeWSPayload || kept == 0 || kept >= len(bulky) {
		t.Fatalf("fitInventoryFrame failed: kept=%d len=%d err=%v", kept, len(rawInv), err)
	}
	// First item > 256 KiB outlier must be skipped while second normal item survives.
	outlier := []proto.NodeTerminalSummary{bulky[0], bulky[1]}
	outlier[0].Title = strings.Repeat("Q", 270*1024)
	outlier[1].Title = "small"
	raw2, kept2, err2 := fitInventoryFrame(2, outlier)
	if err2 != nil || kept2 != 1 || !containsBytes(raw2, []byte(`"small"`)) {
		t.Fatalf("expected outlier skip keeping t1: kept=%d err=%v", kept2, err2)
	}

	primaryPriv, primaryPub, nodePub, signer := testBridgeKeys(t)
	backend := &oversizedBackend{listed: bulky}
	var sessionOK atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq := &proto.RawRequest{Method: r.Method, Target: r.URL.RequestURI(), Header: r.Header}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		hj := w.(http.Hijacker)
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		writeSigned101(brw, primaryPriv, env, r.Header.Get("Sec-WebSocket-Key"))

		// Initial oversized inventory succeeds cleanly within 256 KiB.
		if op, invRaw := serverReadMaskedWSFrame(t, brw.Reader); op != wsOpcodeText || len(invRaw) > proto.MaxBridgeWSPayload {
			t.Fatalf("bad initial inventory: op=%d len=%d", op, len(invRaw))
		}
		// Oversized snapshot stays bounded and does NOT disconnect session.
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"snapshot_req","id":"s_big","local":"t1","scope":"all"}`))
		if _, snapRaw := serverReadMaskedWSFrame(t, brw.Reader); len(snapRaw) > proto.MaxBridgeWSPayload || !containsBytes(snapRaw, []byte(`"complete":false`)) {
			t.Fatalf("expected bounded incomplete snapshot_resp, len=%d", len(snapRaw))
		}
		// Session remains healthy for subsequent RPC.
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"rpc_req","id":"r_ok","local":"t1","scope":"all","command":{"method":"terminal.keys","keys":["Enter"]}}`))
		if _, rpcRaw := serverReadMaskedWSFrame(t, brw.Reader); !containsBytes(rpcRaw, []byte(`"turn":9`)) {
			t.Fatalf("expected turn 9 rpc_resp after oversized snapshot, got %s", rpcRaw)
		}
		sessionOK.Store(true)
	}))
	defer srv.Close()

	gw := testGatewayForTLSServer(t, srv)
	bridge, err := NewBridge(BridgeConfig{
		Gateway:           gw,
		Signer:            signer,
		Primary:           primaryPub,
		Backend:           backend,
		InventoryInterval: time.Second,
		PingInterval:      time.Second,
		StaleTimeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var runWG sync.WaitGroup
	runWG.Add(1)
	go func() {
		defer runWG.Done()
		bridge.Run(ctx)
	}()
	deadline := time.Now().Add(4 * time.Second)
	for !sessionOK.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	runWG.Wait()
	if !sessionOK.Load() {
		t.Fatal("oversized inventory or snapshot dropped session")
	}
}

func testBridgeKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey, ed25519.PublicKey, *testSigner) {
	t.Helper()
	primarySeed := make([]byte, 32)
	nodeSeed := make([]byte, 32)
	for i := range primarySeed {
		primarySeed[i] = byte(i + 1)
		nodeSeed[i] = byte(i + 33)
	}
	primaryPriv := ed25519.NewKeyFromSeed(primarySeed)
	primaryPub := primaryPriv.Public().(ed25519.PublicKey)
	nodePriv := ed25519.NewKeyFromSeed(nodeSeed)
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	return primaryPriv, primaryPub, nodePub, &testSigner{
		priv:   nodePriv,
		nodeID: proto.SHA256Hex(nodePub),
		bootID: "0123456789abcdef0123456789abcdef",
	}
}

func writeSigned101(brw *bufio.ReadWriter, primaryPriv ed25519.PrivateKey, env proto.Envelope, wsKey string) {
	sum := sha1.Sum([]byte(wsKey + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	stMs := uint64(time.Now().UnixMilli())
	sigHdrs, _ := proto.SignResponse(primaryPriv, env, 101, stMs, nil)
	fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: %s\r\nSpawn-Primary-Key: %s\r\nSpawn-Primary-Sig: %s\r\nSpawn-Server-Time-Ms: %d\r\n\r\n",
		accept, proto.BridgeWSSubprotocol, sigHdrs.Get(proto.HeaderPrimaryKey), sigHdrs.Get(proto.HeaderPrimarySig), stMs)
	_ = brw.Flush()
}

func testGatewayForTLSServer(t *testing.T, srv *httptest.Server) *transport.Gateway {
	t.Helper()
	httpClient := srv.Client()
	if tr, ok := httpClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: tr.TLSClientConfig.RootCAs}
	}
	gw, err := transport.ParseGateway(srv.URL, httpClient)
	if err != nil {
		t.Fatalf("ParseGateway: %v", err)
	}
	return gw
}

type attachRaceBackend struct {
	openCalls   atomic.Int32
	liveCount   atomic.Int32
	closedCount atomic.Int32
	openGate    chan struct{}
	onGateHit   chan struct{}
	gateArmed   atomic.Bool
}

func (b *attachRaceBackend) ListTerminals(context.Context) ([]proto.NodeTerminalSummary, error) {
	return []proto.NodeTerminalSummary{}, nil
}

func (b *attachRaceBackend) Snapshot(context.Context, string, proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: "unused"}
}

func (b *attachRaceBackend) ExecuteRPC(context.Context, string, proto.BridgeScope, proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: "unused"}
}

func (b *attachRaceBackend) OpenObserveAttach(ctx context.Context, local string, _ proto.BridgeScope, _ uint16, _ uint16) (ObserveStream, bool, *proto.BridgeRpcError) {
	b.openCalls.Add(1)
	if local == "slow-race" && b.gateArmed.Load() {
		select {
		case b.onGateHit <- struct{}{}:
		default:
		}
		// Intentionally ignore ctx cancellation to exercise post-handshake slot/cancel guard in bridge.go.
		<-b.openGate
	} else if ctx.Err() != nil {
		return nil, false, &proto.BridgeRpcError{Status: 499, Kind: "canceled", Message: "attach canceled"}
	}
	b.liveCount.Add(1)
	st := newFakeObserveStream()
	st.onClose = func() {
		b.liveCount.Add(-1)
		b.closedCount.Add(1)
	}
	return st, false, nil
}

type testOutboundFrame struct {
	Kind   string `json:"kind"`
	TsMs   uint64 `json:"ts_ms"`
	Reason string `json:"reason"`
	proto.BridgeAttachReady
}

func readOutboundControlFrame(t *testing.T, br *bufio.Reader) testOutboundFrame {
	t.Helper()
	for {
		op, pl := serverReadMaskedWSFrame(t, br)
		if op != wsOpcodeText {
			continue
		}
		var f testOutboundFrame
		if err := json.Unmarshal(pl, &f); err != nil {
			t.Fatalf("unmarshal bridge frame: %v", err)
		}
		if f.Kind == "inventory" || f.Kind == "ping" {
			continue
		}
		return f
	}
}

func TestBridgeAttachCloseImmediatelyAfterOpenPreventsLiveObserverAndEnforcesCap(t *testing.T) {
	backend := &attachRaceBackend{
		openGate:  make(chan struct{}),
		onGateHit: make(chan struct{}, 2),
	}
	backend.gateArmed.Store(true)

	primaryPriv, primaryPub, nodePub, signer := testBridgeKeys(t)
	errCh := make(chan error, 1)
	var done atomic.Bool
	var closeGateOnce sync.Once

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq := &proto.RawRequest{Method: r.Method, Target: r.URL.RequestURI(), Header: r.Header}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		writeSigned101(brw, primaryPriv, env, r.Header.Get("Sec-WebSocket-Key"))

		// Drain initial inventory.
		if op, _ := serverReadMaskedWSFrame(t, brw.Reader); op != wsOpcodeText {
			errCh <- fmt.Errorf("expected initial inventory text frame, got op=%d", op)
			return
		}

		// Case 1: attach_open + attach_close back-to-back in one TCP write + ping sync barrier.
		var burst []byte
		f1 := func(op byte, pl []byte) []byte {
			var b []byte
			b = append(b, 0x80|op)
			if len(pl) < 126 {
				b = append(b, byte(len(pl)))
			} else {
				var ext [2]byte
				binary.BigEndian.PutUint16(ext[:], uint16(len(pl)))
				b = append(b, 126, ext[0], ext[1])
			}
			return append(b, pl...)
		}
		burst = append(burst, f1(wsOpcodeText, []byte(`{"kind":"attach_open","stream_id":"st_burst","local":"t1","scope":"all","cols":80,"rows":24}`))...)
		burst = append(burst, f1(wsOpcodeText, []byte(`{"kind":"attach_close","stream_id":"st_burst","reason":"client_gone"}`))...)
		burst = append(burst, f1(wsOpcodeText, []byte(`{"kind":"ping","ts_ms":100}`))...)
		if _, err := conn.Write(burst); err != nil {
			errCh <- err
			return
		}
		for {
			f := readOutboundControlFrame(t, brw.Reader)
			if f.Kind == "pong" && f.TsMs == 100 {
				break
			}
			if (f.Kind != "attach_ready" && f.Kind != "attach_close") || f.StreamID != "st_burst" {
				errCh <- fmt.Errorf("unexpected frame before pong(100): %+v", f)
				return
			}
		}
		burstDeadline := time.Now().Add(2 * time.Second)
		for backend.liveCount.Load() != 0 && time.Now().Before(burstDeadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if live := backend.liveCount.Load(); live != 0 {
			errCh <- fmt.Errorf("st_burst leaked live observer: live=%d", live)
			return
		}

		// Case 2: attach_open enters OpenObserveAttach and waits on openGate. Send attach_close + ping(101)
		// and wait for pong(101) so we know handleInboundText already processed attach_close before openGate opens.
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"attach_open","stream_id":"st_mid","local":"slow-race","scope":"all","cols":80,"rows":24}`))
		select {
		case <-backend.onGateHit:
		case <-time.After(2 * time.Second):
			errCh <- errors.New("timed out waiting for slow-race OpenObserveAttach")
			return
		}
		closedBeforeMid := backend.closedCount.Load()
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"attach_close","stream_id":"st_mid","reason":"canceled"}`))
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"ping","ts_ms":101}`))
		for {
			f := readOutboundControlFrame(t, brw.Reader)
			if f.Kind == "pong" && f.TsMs == 101 {
				break
			}
			errCh <- fmt.Errorf("unexpected frame while st_mid still blocked: %+v", f)
			return
		}
		closeGateOnce.Do(func() { close(backend.openGate) })
		midDeadline := time.Now().Add(2 * time.Second)
		for backend.closedCount.Load() == closedBeforeMid && time.Now().Before(midDeadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if backend.closedCount.Load() == closedBeforeMid || backend.liveCount.Load() != 0 {
			errCh <- fmt.Errorf("st_mid observer was not immediately closed after attach_close (closed=%d->%d live=%d)", closedBeforeMid, backend.closedCount.Load(), backend.liveCount.Load())
			return
		}

		// Fill all maxConcurrentStreams slots cleanly; if st_burst or st_mid leaked a slot or emitted late attach_ready,
		// st_31 will fail with 503 or StreamID mismatch will fail immediately.
		for i := 0; i < maxConcurrentStreams; i++ {
			msg := fmt.Sprintf(`{"kind":"attach_open","stream_id":"st_%d","local":"t1","scope":"all","cols":80,"rows":24}`, i)
			_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(msg))
			resp := readOutboundControlFrame(t, brw.Reader)
			if resp.Kind != "attach_ready" {
				errCh <- fmt.Errorf("expected attach_ready for st_%d, got kind=%q (%+v)", i, resp.Kind, resp)
				return
			}
			if resp.Error != nil {
				errCh <- fmt.Errorf("unexpected error on slot st_%d (slot leak?): %+v", i, resp.Error)
				return
			}
			if resp.StreamID != fmt.Sprintf("st_%d", i) {
				errCh <- fmt.Errorf("expected st_%d attach_ready next, got unexpected %q (late st_burst/st_mid?)", i, resp.StreamID)
				return
			}
		}
		if live := backend.liveCount.Load(); live != maxConcurrentStreams {
			errCh <- fmt.Errorf("expected exactly %d live streams, got %d", maxConcurrentStreams, live)
			return
		}

		// Duplicate active stream ID and 33rd stream must both fail synchronously with 503 without calling backend.
		callsBeforeCap := backend.openCalls.Load()
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"attach_open","stream_id":"st_0","local":"t1","scope":"all","cols":80,"rows":24}`))
		dupResp := readOutboundControlFrame(t, brw.Reader)
		if dupResp.Kind != "attach_ready" || dupResp.Error == nil || dupResp.Error.Status != 503 {
			errCh <- fmt.Errorf("expected 503 for duplicate st_0, got %+v", dupResp)
			return
		}
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(`{"kind":"attach_open","stream_id":"st_overflow","local":"t1","scope":"all","cols":80,"rows":24}`))
		capResp := readOutboundControlFrame(t, brw.Reader)
		if capResp.Kind != "attach_ready" || capResp.Error == nil || capResp.Error.Status != 503 {
			errCh <- fmt.Errorf("expected 503 for 33rd st_overflow, got %+v", capResp)
			return
		}
		if callsAfterCap := backend.openCalls.Load(); callsAfterCap != callsBeforeCap {
			errCh <- fmt.Errorf("rejected attach_open still invoked OpenObserveAttach (%d -> %d)", callsBeforeCap, callsAfterCap)
			return
		}

		// Close all 32 active streams and verify zero live observers remain.
		for i := 0; i < maxConcurrentStreams; i++ {
			msg := fmt.Sprintf(`{"kind":"attach_close","stream_id":"st_%d","reason":"done"}`, i)
			_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, []byte(msg))
		}
		deadline := time.Now().Add(2 * time.Second)
		for backend.liveCount.Load() != 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if live := backend.liveCount.Load(); live != 0 {
			errCh <- fmt.Errorf("expected 0 live streams after closing all 32, got %d", live)
			return
		}
		done.Store(true)
	}))
	defer srv.Close()

	gw := testGatewayForTLSServer(t, srv)
	bridge, err := NewBridge(BridgeConfig{
		Gateway:           gw,
		Signer:            signer,
		Primary:           primaryPub,
		Backend:           backend,
		InventoryInterval: 30 * time.Second,
		PingInterval:      30 * time.Second,
		StaleTimeout:      35 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var runWG sync.WaitGroup
	runWG.Add(1)
	go func() {
		defer runWG.Done()
		bridge.Run(ctx)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for !done.Load() && len(errCh) == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	runWG.Wait()

	select {
	case srvErr := <-errCh:
		t.Fatal(srvErr)
	default:
	}
	if !done.Load() {
		t.Fatal("timed out waiting for attach close race & cap test to finish")
	}
}

func TestFitInventoryFrameSkipsMiddleOutlierAndPacksTrailingEntries(t *testing.T) {
	makeItem := func(local, title string) proto.NodeTerminalSummary {
		return proto.NodeTerminalSummary{
			Local:       local,
			Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
			State:       proto.BridgeTerminalLiveState{State: "live"},
			Title:       title,
			Argv:        []string{"bash"},
			Labels:      map[string]string{},
			Cols:        80,
			Rows:        24,
			AgentStatus: proto.AgentStatusIdle,
		}
	}

	// Case 1: small, >256KiB outlier, small, small -> all three small items must survive.
	in1 := []proto.NodeTerminalSummary{
		makeItem("t1", "ok-first"),
		makeItem("t2", strings.Repeat("X", 270*1024)),
		makeItem("t3", "ok-third"),
		makeItem("t4", "ok-fourth"),
	}
	raw1, kept1, err := fitInventoryFrame(1, in1)
	if err != nil || kept1 != 3 || len(raw1) > proto.MaxBridgeWSPayload {
		t.Fatalf("fitInventoryFrame middle outlier failed: kept=%d len=%d err=%v", kept1, len(raw1), err)
	}
	var parsed1 proto.TerminalInventoryPush
	if err := json.Unmarshal(raw1, &parsed1); err != nil || len(parsed1.Terminals) != 3 {
		t.Fatalf("invalid parsed inventory frame: err=%v frame=%+v", err, parsed1)
	}
	if parsed1.Terminals[0].Local != "t1" || parsed1.Terminals[1].Local != "t3" || parsed1.Terminals[2].Local != "t4" {
		t.Fatalf("expected t1,t3,t4; got %+v", parsed1.Terminals)
	}

	// Case 2: aggregate overflow after prefix: [140KiB, 140KiB, small_tail] -> [140KiB, small_tail].
	in2 := []proto.NodeTerminalSummary{
		makeItem("a", strings.Repeat("A", 140*1024)),
		makeItem("b", strings.Repeat("B", 140*1024)),
		makeItem("c", "tail-ok"),
	}
	raw2, kept2, err := fitInventoryFrame(2, in2)
	if err != nil || kept2 != 2 || len(raw2) > proto.MaxBridgeWSPayload {
		t.Fatalf("fitInventoryFrame aggregate overflow failed: kept=%d len=%d err=%v", kept2, len(raw2), err)
	}
	var parsed2 proto.TerminalInventoryPush
	if err := json.Unmarshal(raw2, &parsed2); err != nil || len(parsed2.Terminals) != 2 {
		t.Fatalf("invalid parsed inventory2: err=%v", err)
	}
	if parsed2.Terminals[0].Local != "a" || parsed2.Terminals[1].Local != "c" {
		t.Fatalf("expected a,c; got %+v", parsed2.Terminals)
	}
}

func TestRpcWaitBudgetDefaultInterruptIncludesHerdrDefault(t *testing.T) {
	if got := rpcWaitBudget(proto.BridgeRpcCommand{Method: "terminal.interrupt"}); got != 20*time.Second {
		t.Fatalf("default terminal.interrupt budget = %v, want 20s", got)
	}
	ms := uint64(30_000)
	if got := rpcWaitBudget(proto.BridgeRpcCommand{Method: "terminal.interrupt", InterruptTimeoutMs: &ms}); got != 40*time.Second {
		t.Fatalf("explicit 30s terminal.interrupt budget = %v, want 40s", got)
	}
	over := uint64(999_999)
	if got := rpcWaitBudget(proto.BridgeRpcCommand{Method: "terminal.interrupt", InterruptTimeoutMs: &over}); got != 130*time.Second {
		t.Fatalf("clamped terminal.interrupt budget = %v, want 130s", got)
	}
}

type fakeInteractiveStream struct {
	*fakeObserveStream
	inputs  chan []byte
	resizes chan [2]uint16
}

func newFakeInteractiveStream() *fakeInteractiveStream {
	return &fakeInteractiveStream{
		fakeObserveStream: newFakeObserveStream(),
		inputs:            make(chan []byte, 16),
		resizes:           make(chan [2]uint16, 16),
	}
}

func (f *fakeInteractiveStream) WriteInput(data []byte) error {
	cp := append([]byte(nil), data...)
	f.inputs <- cp
	return nil
}

func (f *fakeInteractiveStream) Resize(cols, rows uint16) error {
	f.resizes <- [2]uint16{cols, rows}
	return nil
}

type interactiveBridgeBackend struct {
	fakeBridgeBackend
	ist *fakeInteractiveStream
}

func (b *interactiveBridgeBackend) OpenInteractiveAttach(_ context.Context, local string, scope proto.BridgeScope, _ uint16, _ uint16) (InteractiveStream, bool, *proto.BridgeRpcError) {
	if scope != proto.BridgeScopeAll {
		return nil, false, &proto.BridgeRpcError{Status: 403, Kind: "forbidden_external", Message: "denied"}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ist = newFakeInteractiveStream()
	return b.ist, true, nil
}

func TestBridgeInteractiveAttachAndObserveBinaryRejection(t *testing.T) {
	primaryPriv, primaryPub, nodePub, signer := testBridgeKeys(t)
	backend := &interactiveBridgeBackend{}

	var done atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq := &proto.RawRequest{Method: r.Method, Target: r.URL.RequestURI(), Header: r.Header}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		hj, _ := w.(http.Hijacker)
		conn, brw, _ := hj.Hijack()
		defer conn.Close()
		writeSigned101(brw, primaryPriv, env, r.Header.Get("Sec-WebSocket-Key"))

		// Drain initial inventory.
		op, pl := serverReadMaskedWSFrame(t, brw.Reader)
		if op != wsOpcodeText || !strings.Contains(string(pl), `"kind":"inventory"`) {
			t.Fatalf("expected inventory, got %s", pl)
		}

		// 1. Open interactive stream with narrow scope -> 403.
		badOpen, _ := (&proto.BridgeFrame{
			Kind:       "attach_open",
			AttachOpen: &proto.BridgeAttachOpen{StreamID: "s_deny", Local: "tmux1", Scope: proto.BridgeScopeSpawnManagedOnly, Cols: 80, Rows: 24, Interactive: true},
		}).Encode()
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, badOpen)
		r1 := readOutboundControlFrame(t, brw.Reader)
		if r1.Error == nil || r1.Error.Status != 403 {
			t.Fatalf("expected 403 on interactive spawn_managed_only, got %+v", r1)
		}

		// 2. Open passive stream and try sending WireInput -> aborted with protocol_error.
		obsOpen, _ := (&proto.BridgeFrame{
			Kind:       "attach_open",
			AttachOpen: &proto.BridgeAttachOpen{StreamID: "s_obs", Local: "t1", Scope: proto.BridgeScopeAll, Cols: 80, Rows: 24, Interactive: false},
		}).Encode()
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, obsOpen)
		r2 := readOutboundControlFrame(t, brw.Reader)
		if r2.Error != nil || r2.StreamID != "s_obs" {
			t.Fatalf("expected attach_ready for s_obs, got %+v", r2)
		}
		badIn, _ := proto.EncodeBridgeBinaryFrame("s_obs", proto.WireInput, []byte("rm"))
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeBinary, badIn)
		cl := readOutboundControlFrame(t, brw.Reader)
		if cl.Kind != "attach_close" || !strings.Contains(cl.StreamID, "s_obs") || !strings.Contains(cl.Reason, "protocol_error") {
			t.Fatalf("expected attach_close with protocol_error on observe WireInput, got %+v", cl)
		}

		// 3. Open interactive stream and send WireInput + WireResize.
		intOpen, _ := (&proto.BridgeFrame{
			Kind:       "attach_open",
			AttachOpen: &proto.BridgeAttachOpen{StreamID: "s_int", Local: "tmux1", Scope: proto.BridgeScopeAll, Cols: 80, Rows: 24, Interactive: true},
		}).Encode()
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeText, intOpen)
		r3 := readOutboundControlFrame(t, brw.Reader)
		if r3.Error != nil || r3.StreamID != "s_int" {
			t.Fatalf("expected attach_ready for s_int, got %+v", r3)
		}
		inBin, _ := proto.EncodeBridgeBinaryFrame("s_int", proto.WireInput, []byte("hi\n"))
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeBinary, inBin)
		var sz [4]byte
		binary.LittleEndian.PutUint16(sz[0:2], 120)
		binary.LittleEndian.PutUint16(sz[2:4], 40)
		rsBin, _ := proto.EncodeBridgeBinaryFrame("s_int", proto.WireResize, sz[:])
		_ = serverWriteUnmaskedWSFrame(conn, wsOpcodeBinary, rsBin)

		backend.mu.Lock()
		ist := backend.ist
		backend.mu.Unlock()
		gotIn := <-ist.inputs
		gotSz := <-ist.resizes
		if string(gotIn) != "hi\n" || gotSz != [2]uint16{120, 40} {
			t.Fatalf("unexpected interactive input=%q resize=%v", gotIn, gotSz)
		}
		done.Store(true)
	}))
	defer srv.Close()

	gw := testGatewayForTLSServer(t, srv)
	bridge, err := NewBridge(BridgeConfig{
		Gateway:    gw,
		Signer:     signer,
		Primary:    primaryPub,
		Backend:    backend,
		BackoffMin: 20 * time.Millisecond,
		BackoffMax: 50 * time.Millisecond,
		Logf:       t.Logf,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var runWG sync.WaitGroup
	runWG.Add(1)
	go func() {
		defer runWG.Done()
		bridge.Run(ctx)
	}()
	deadline := time.Now().Add(4 * time.Second)
	for !done.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	runWG.Wait()
	if !done.Load() {
		t.Fatal("interactive bridge test did not finish before timeout")
	}
}
