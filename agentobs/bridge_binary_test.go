package agentobs

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// resizeBytes returns the 4-byte u16le resize payload as a slice (the
// array returned by proto.EncodeBridgeResizePayload is not addressable).
func resizeBytes(cols, rows uint16) []byte {
	p := proto.EncodeBridgeResizePayload(cols, rows)
	return p[:]
}

// TestBridgeBinaryFrameDispatchFailClosed exercises handleBinaryFrame
// directly: only registered interactive streams receive validated writes and
// resizes; observe streams, unknown streams and malformed/oversized frames
// are strictly ignored.
func TestBridgeBinaryFrameDispatchFailClosed(t *testing.T) {
	br, err := NewTerminalBridge(BridgeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	obs := &fakeAttach{}
	inter := &fakeAttach{}
	s := &bridgeSession{
		b: br,
		streams: map[string]*bridgeStreamEntry{
			"obs": {st: obs, interactive: false},
			"int": {st: inter, interactive: true},
		},
	}
	send := func(sid string, wt byte, payload []byte) {
		t.Helper()
		raw, err := proto.EncodeBridgeBinaryFrame(sid, wt, payload)
		if err != nil {
			t.Fatalf("encode %s/%d: %v", sid, wt, err)
		}
		s.handleBinaryFrame(raw)
	}

	// Unknown stream: ignored, no panic.
	send("ghost", proto.WireData, []byte("x"))
	send("ghost", proto.WireResize, resizeBytes(80, 24))

	// Observe stream: every input/resize must be dropped.
	send("obs", proto.WireData, []byte("OBS-SECRET-KEYS"))
	send("obs", proto.WireResize, resizeBytes(100, 30))
	send("obs", proto.WireData, nil)

	// Interactive stream: valid data and resize pass through.
	send("int", proto.WireData, []byte("hello-keys"))
	send("int", proto.WireResize, resizeBytes(120, 40))

	// Invalid data frames for the interactive stream are dropped.
	send("int", proto.WireData, nil) // empty
	big := make([]byte, proto.MaxBridgeInteractiveDataPayload+1)
	for i := range big {
		big[i] = 'A'
	}
	send("int", proto.WireData, big) // over 64 KiB

	// Invalid resize frames are dropped.
	send("int", proto.WireResize, []byte{1, 2, 3})       // wrong length
	send("int", proto.WireResize, resizeBytes(1, 1))     // below bounds
	send("int", proto.WireResize, resizeBytes(501, 201)) // above bounds

	// Non-input wire types are not dispatched.
	send("int", proto.WireCredit, []byte{1, 0, 0, 0})
	send("int", proto.WireClose, nil)

	// Malformed binary frame must not panic.
	s.handleBinaryFrame([]byte{proto.BinaryFrameVersion, 99, 'x'})
	s.handleBinaryFrame(nil)

	obs.mu.Lock()
	obsWrites, obsResizes := append([][]byte(nil), obs.writes...), append([][2]uint16(nil), obs.resizes...)
	obs.mu.Unlock()
	if len(obsWrites) != 0 || len(obsResizes) != 0 {
		t.Fatalf("observe stream received writes=%v resizes=%v", obsWrites, obsResizes)
	}

	inter.mu.Lock()
	interWrites := append([][]byte(nil), inter.writes...)
	interResizes := append([][2]uint16(nil), inter.resizes...)
	inter.mu.Unlock()
	if len(interWrites) != 1 || string(interWrites[0]) != "hello-keys" {
		t.Fatalf("interactive writes = %q, want exactly [hello-keys]", interWrites)
	}
	if len(interResizes) != 1 || interResizes[0] != [2]uint16{120, 40} {
		t.Fatalf("interactive resizes = %v, want exactly [[120 40]]", interResizes)
	}
}

type binModeAttachCall struct {
	local       string
	scope       proto.BridgeScope
	interactive bool
	cols, rows  uint16
}

type binModeBackend struct {
	mu      sync.Mutex
	calls   []binModeAttachCall
	streams []*fakeAttach
}

func (b *binModeBackend) List(context.Context) ([]proto.NodeTerminalSummary, error) {
	return []proto.NodeTerminalSummary{{Local: "t1", Origin: proto.TerminalOrigin{Kind: "external"}, State: proto.TerminalLiveState{State: "live"}, AgentStatus: "unknown"}}, nil
}
func (b *binModeBackend) Snapshot(context.Context, string, proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	return nil, nil
}
func (b *binModeBackend) Rpc(context.Context, string, proto.BridgeScope, proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	return nil, nil
}
func (b *binModeBackend) Attach(_ context.Context, local string, scope proto.BridgeScope, interactive bool, cols, rows uint16, _ func(byte, []byte) bool) (BridgeAttachStream, bool, *proto.BridgeRpcError) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, binModeAttachCall{local: local, scope: scope, interactive: interactive, cols: cols, rows: rows})
	st := &fakeAttach{}
	b.streams = append(b.streams, st)
	return st, true, nil
}

func (b *binModeBackend) snapshot() ([]binModeAttachCall, []*fakeAttach) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]binModeAttachCall(nil), b.calls...), append([]*fakeAttach(nil), b.streams...)
}

// TestBridgeAttachModeOverWS drives the real runOnce WebSocket loop: an
// invalid Mode gets 400, default/observe attaches stay fail-closed, and
// Mode=interactive reaches the backend with interactive=true and forwards
// validated binary data/resize frames to the stream.
func TestBridgeAttachModeOverWS(t *testing.T) {
	nodePub, nodePriv, _ := ed25519.GenerateKey(nil)
	gwPub, gwPriv, _ := ed25519.GenerateKey(nil)
	signer := &stubSigner{priv: nodePriv, nodeID: proto.SHA256Hex(nodePub), boot: strings.Repeat("b", 32)}
	backend := &binModeBackend{}

	doneCh := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq := &proto.RawRequest{Method: r.Method, Target: r.RequestURI, Header: r.Header}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			t.Errorf("CheckRequest: %v", err)
			w.WriteHeader(400)
			return
		}
		st := uint64(1795600000123)
		sig, _ := (proto.RespInput{Status: 101, NodeID: env.NodeID, BootID: env.BootID, Seq: env.Seq, ServerTimeMs: st, BodySHA256Hex: proto.EmptySHA256Hex}).Sign(gwPriv)
		h := w.Header()
		h.Set("Upgrade", "websocket")
		h.Set("Connection", "Upgrade")
		h.Set("Sec-WebSocket-Accept", proto.WSAcceptKey(r.Header.Get("Sec-WebSocket-Key")))
		h.Set("Sec-WebSocket-Protocol", proto.BridgeWSSubprotocol)
		h.Set(proto.HeaderPrimaryKey, proto.KeyID(gwPub))
		h.Set(proto.HeaderPrimarySig, sig)
		h.Set(proto.HeaderServerTimeMs, "1795600000123")
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
		_ = h.Write(rw)
		_, _ = rw.WriteString("\r\n")
		_ = rw.Flush()

		op, inv, err := readMaskedClientFrame(rw.Reader)
		if err != nil || op != wsOpText || !strings.Contains(string(inv), `"kind":"inventory"`) {
			t.Errorf("initial frame = (%d, %q, %v)", op, inv, err)
			return
		}

		// 1. Invalid mode must be rejected with 400 and never reach Attach.
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"attach_open","stream_id":"bad1","local":"t1","scope":"all","mode":"bogus","cols":80,"rows":24}`))
		_, readyBad, err := readMaskedClientFrame(rw.Reader)
		if err != nil {
			t.Errorf("read bad ready: %v", err)
			return
		}
		if !strings.Contains(string(readyBad), `"stream_id":"bad1"`) ||
			!strings.Contains(string(readyBad), `"status":400`) ||
			!strings.Contains(string(readyBad), `"kind":"invalid_params"`) {
			t.Errorf("bad-mode ready = %q", readyBad)
		}

		// 2. Default (no mode) attach is observe and must ignore binary input.
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"attach_open","stream_id":"obs1","local":"t1","scope":"all","cols":80,"rows":24}`))
		_, readyObs, err := readMaskedClientFrame(rw.Reader)
		if err != nil {
			t.Errorf("read obs ready: %v", err)
			return
		}
		if !strings.Contains(string(readyObs), `"kind":"attach_ready"`) || strings.Contains(string(readyObs), `"error"`) {
			t.Errorf("observe ready = %q", readyObs)
		}
		obsData, _ := proto.EncodeBridgeBinaryFrame("obs1", proto.WireData, []byte("OBS-SECRET"))
		writeServerFrame(rw, wsOpBinary, obsData)
		obsResize, _ := proto.EncodeBridgeBinaryFrame("obs1", proto.WireResize, resizeBytes(100, 30))
		writeServerFrame(rw, wsOpBinary, obsResize)
		time.Sleep(200 * time.Millisecond)

		// 3. Explicit interactive attach forwards frames.
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"attach_open","stream_id":"int1","local":"t1","scope":"all","mode":"interactive","cols":100,"rows":24}`))
		_, readyInt, err := readMaskedClientFrame(rw.Reader)
		if err != nil {
			t.Errorf("read int ready: %v", err)
			return
		}
		if !strings.Contains(string(readyInt), `"kind":"attach_ready"`) || strings.Contains(string(readyInt), `"error"`) {
			t.Errorf("interactive ready = %q", readyInt)
		}
		intData, _ := proto.EncodeBridgeBinaryFrame("int1", proto.WireData, []byte("hello-keys"))
		writeServerFrame(rw, wsOpBinary, intData)
		intResize, _ := proto.EncodeBridgeBinaryFrame("int1", proto.WireResize, resizeBytes(120, 40))
		writeServerFrame(rw, wsOpBinary, intResize)
		badLen, _ := proto.EncodeBridgeBinaryFrame("int1", proto.WireResize, []byte{1, 2, 3})
		writeServerFrame(rw, wsOpBinary, badLen)
		badRange, _ := proto.EncodeBridgeBinaryFrame("int1", proto.WireResize, resizeBytes(1, 1))
		writeServerFrame(rw, wsOpBinary, badRange)
		time.Sleep(250 * time.Millisecond)

		// 4. Close both streams.
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"attach_close","stream_id":"obs1"}`))
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"attach_close","stream_id":"int1"}`))
		time.Sleep(200 * time.Millisecond)
		close(doneCh)
	}))
	defer srv.Close()

	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	br, err := NewTerminalBridge(BridgeConfig{
		Gateway: gw, Signer: signer, Primary: gwPub, Backend: backend,
		PollInterval: time.Hour, RefreshInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go br.Run(ctx)

	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("WS mode scenario timed out")
	}
	cancel()

	calls, streams := backend.snapshot()
	if len(calls) != 2 {
		t.Fatalf("Attach calls = %+v, want exactly 2 (bad mode rejected)", calls)
	}
	if calls[0] != (binModeAttachCall{local: "t1", scope: proto.BridgeScopeAll, interactive: false, cols: 80, rows: 24}) {
		t.Fatalf("observe Attach call = %+v", calls[0])
	}
	if calls[1] != (binModeAttachCall{local: "t1", scope: proto.BridgeScopeAll, interactive: true, cols: 100, rows: 24}) {
		t.Fatalf("interactive Attach call = %+v", calls[1])
	}
	if len(streams) != 2 {
		t.Fatalf("streams = %d, want 2", len(streams))
	}
	obs, inter := streams[0], streams[1]

	obs.mu.Lock()
	obsWrites := len(obs.writes)
	obsResizes := len(obs.resizes)
	obsClosed := obs.closed
	obs.mu.Unlock()
	if obsWrites != 0 || obsResizes != 0 {
		t.Fatalf("observe stream got writes=%d resizes=%d", obsWrites, obsResizes)
	}
	if !obsClosed {
		t.Fatal("observe stream not closed after attach_close")
	}

	inter.mu.Lock()
	interWrites := append([][]byte(nil), inter.writes...)
	interResizes := append([][2]uint16(nil), inter.resizes...)
	interClosed := inter.closed
	inter.mu.Unlock()
	if len(interWrites) != 1 || string(interWrites[0]) != "hello-keys" {
		t.Fatalf("interactive writes = %q, want [hello-keys]", interWrites)
	}
	if len(interResizes) != 1 || interResizes[0] != [2]uint16{120, 40} {
		t.Fatalf("interactive resizes = %v, want [[120 40]] (bad frames must be dropped)", interResizes)
	}
	if !interClosed {
		t.Fatal("interactive stream not closed after attach_close")
	}
}
