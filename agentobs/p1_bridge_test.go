package agentobs

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

type blockBackend struct {
	started chan struct{}
	once    sync.Once
	ctxCh   chan context.Context
	calls   atomic.Int32
	st      *fakeAttach
}

func (b *blockBackend) List(context.Context) ([]proto.NodeTerminalSummary, error) { return nil, nil }
func (b *blockBackend) Snapshot(context.Context, string, proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	return nil, nil
}
func (b *blockBackend) Rpc(context.Context, string, proto.BridgeScope, proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	return nil, nil
}
func (b *blockBackend) Attach(ctx context.Context, _ string, _ proto.BridgeScope, _ bool, _, _ uint16, _ func(byte, []byte) bool) (BridgeAttachStream, bool, *proto.BridgeRpcError) {
	b.calls.Add(1)
	if b.ctxCh != nil {
		b.ctxCh <- ctx
	}
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	return b.st, false, nil
}

func startAttach(t *testing.T, ctxCh chan context.Context) (*bridgeSession, *blockBackend, context.Context, chan struct{}) {
	backend := &blockBackend{started: make(chan struct{}), ctxCh: ctxCh, st: &fakeAttach{}}
	b, err := NewTerminalBridge(BridgeConfig{Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	s := &bridgeSession{b: b, streams: map[string]*bridgeStreamEntry{}, pending: map[string]*pendingAttach{}}
	cols, rows := uint16(80), uint16(24)
	frame := proto.BridgeFrame{Kind: "attach_open", StreamID: "s1", Local: "t1", Scope: proto.BridgeScopeAll, Cols: &cols, Rows: &rows}
	done := make(chan struct{})
	go func() { s.handleAttachOpen(context.Background(), frame); close(done) }()
	<-backend.started
	var ctx context.Context
	if ctxCh != nil {
		ctx = <-ctxCh
	}
	return s, backend, ctx, done
}

func TestBridgeAttachCloseRaces(t *testing.T) {
	t.Run("session close", func(t *testing.T) {
		s, backend, _, done := startAttach(t, nil)
		s.closeAllStreams()
		<-done
		s.streamMu.Lock()
		_, hasStream := s.streams["s1"]
		_, hasPending := s.pending["s1"]
		s.streamMu.Unlock()
		backend.st.mu.Lock()
		closed := backend.st.closed
		backend.st.mu.Unlock()
		if !s.closed || hasStream || hasPending || !closed {
			t.Fatalf("closed session leaked attach: closed=%v stream=%v pending=%v streamClosed=%v", s.closed, hasStream, hasPending, closed)
		}
		cols, rows := uint16(80), uint16(24)
		s.handleAttachOpen(context.Background(), proto.BridgeFrame{Kind: "attach_open", StreamID: "s2", Local: "t1", Scope: proto.BridgeScopeAll, Cols: &cols, Rows: &rows})
		if backend.calls.Load() != 1 {
			t.Fatal("closed session invoked Backend.Attach")
		}
	})
	t.Run("early attach_close", func(t *testing.T) {
		ctxCh := make(chan context.Context, 1)
		s, backend, attachCtx, done := startAttach(t, ctxCh)
		s.removeStream("s1")
		select {
		case <-attachCtx.Done():
		case <-time.After(time.Second):
			t.Fatal("early attach_close did not cancel pending Attach")
		}
		<-done
		s.streamMu.Lock()
		_, hasStream := s.streams["s1"]
		_, hasPending := s.pending["s1"]
		s.streamMu.Unlock()
		backend.st.mu.Lock()
		closed := backend.st.closed
		backend.st.mu.Unlock()
		if !closed || hasStream || hasPending {
			t.Fatalf("canceled attach leaked: closed=%v stream=%v pending=%v", closed, hasStream, hasPending)
		}
	})
}

type fakeNetConn struct {
	mu     sync.Mutex
	writes [][]byte
	closed bool
}

type fakeNetAddr string

func (a fakeNetAddr) Network() string { return "test" }
func (a fakeNetAddr) String() string  { return string(a) }

func (c *fakeNetConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *fakeNetConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}
func (c *fakeNetConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}
func (c *fakeNetConn) LocalAddr() net.Addr              { return fakeNetAddr("local") }
func (c *fakeNetConn) RemoteAddr() net.Addr             { return fakeNetAddr("remote") }
func (c *fakeNetConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeNetConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeNetConn) SetWriteDeadline(time.Time) error { return nil }
func (c *fakeNetConn) writeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.writes)
}

func newTestBridgeSession(t *testing.T, backend BridgeBackend) *bridgeSession {
	t.Helper()
	b, err := NewTerminalBridge(BridgeConfig{Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	return &bridgeSession{b: b, ws: &wsConn{conn: &fakeNetConn{}}, streams: map[string]*bridgeStreamEntry{}, pending: map[string]*pendingAttach{}}
}

type ctxCaptureBackend struct {
	st      *fakeAttach
	started chan context.Context
}

func (b *ctxCaptureBackend) List(context.Context) ([]proto.NodeTerminalSummary, error) {
	return nil, nil
}
func (b *ctxCaptureBackend) Snapshot(context.Context, string, proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	return nil, nil
}
func (b *ctxCaptureBackend) Rpc(context.Context, string, proto.BridgeScope, proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	return nil, nil
}
func (b *ctxCaptureBackend) Attach(ctx context.Context, _ string, _ proto.BridgeScope, _ bool, _, _ uint16, _ func(byte, []byte) bool) (BridgeAttachStream, bool, *proto.BridgeRpcError) {
	b.started <- ctx
	return b.st, false, nil
}

// A successfully stored attach stream keeps its context alive until the
// parent session is torn down (regression: the deferred cancel used to
// kill live attach streams as soon as attach_open returned).
func TestBridgeAttachSuccessKeepsContextAlive(t *testing.T) {
	backend := &ctxCaptureBackend{st: &fakeAttach{}, started: make(chan context.Context, 1)}
	s := newTestBridgeSession(t, backend)
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	cols, rows := uint16(80), uint16(24)
	frame := proto.BridgeFrame{Kind: "attach_open", StreamID: "s1", Local: "t1", Scope: proto.BridgeScopeAll, Cols: &cols, Rows: &rows}
	done := make(chan struct{})
	go func() { s.handleAttachOpen(parent, frame); close(done) }()
	attachCtx := <-backend.started
	<-done
	if err := attachCtx.Err(); err != nil {
		t.Fatalf("successful attach context was canceled: %v", err)
	}
	s.streamMu.Lock()
	entry := s.streams["s1"]
	_, pending := s.pending["s1"]
	s.streamMu.Unlock()
	if entry == nil || pending {
		t.Fatalf("attach not stored cleanly: entry=%v pending=%v", entry != nil, pending)
	}
	cancel()
	select {
	case <-attachCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("parent cancel did not cancel attach context")
	}
	s.streamMu.Lock()
	delete(s.streams, "s1")
	s.streamMu.Unlock()
}

type seqAttachBackend struct {
	stubBackend
	mu      sync.Mutex
	emits   []func(byte, []byte) bool
	streams []*fakeAttach
}

func (b *seqAttachBackend) Attach(_ context.Context, _ string, _ proto.BridgeScope, _ bool, _, _ uint16, emit func(byte, []byte) bool) (BridgeAttachStream, bool, *proto.BridgeRpcError) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := &fakeAttach{}
	b.emits = append(b.emits, emit)
	b.streams = append(b.streams, st)
	return st, false, nil
}

func TestBridgeStreamGenerationRejectsStaleEmitAndClose(t *testing.T) {
	backend := &seqAttachBackend{}
	s := newTestBridgeSession(t, backend)
	conn := s.ws.conn.(*fakeNetConn)
	cols, rows := uint16(80), uint16(24)
	open := func() {
		s.handleAttachOpen(context.Background(), proto.BridgeFrame{Kind: "attach_open", StreamID: "s1", Local: "t1", Scope: proto.BridgeScopeAll, Cols: &cols, Rows: &rows})
	}
	open()
	backend.mu.Lock()
	oldEmit, oldStream := backend.emits[0], backend.streams[0]
	backend.mu.Unlock()
	s.removeStream("s1")
	open()
	backend.mu.Lock()
	newEmit, newStream := backend.emits[1], backend.streams[1]
	backend.mu.Unlock()

	writesBefore := conn.writeCount()
	if oldEmit(proto.WireData, []byte("stale")) {
		t.Fatal("stale stream emit accepted")
	}
	if oldEmit(proto.WireClose, nil) {
		t.Fatal("stale stream close emit accepted")
	}
	if got := conn.writeCount(); got != writesBefore {
		t.Fatalf("stale emit wrote %d frames", got-writesBefore)
	}
	s.streamMu.Lock()
	entry := s.streams["s1"]
	s.streamMu.Unlock()
	if entry == nil || entry.st != newStream {
		t.Fatal("stale WireClose removed the newly attached stream")
	}
	oldStream.mu.Lock()
	oldClosed := oldStream.closed
	oldStream.mu.Unlock()
	if !oldClosed {
		t.Fatal("old stream was not closed")
	}
	if !newEmit(proto.WireData, []byte("fresh")) {
		t.Fatal("current stream emit rejected")
	}
	if got := conn.writeCount(); got != writesBefore+1 {
		t.Fatalf("current emit wrote %d frames, want 1", got-writesBefore)
	}
	if !newEmit(proto.WireClose, nil) {
		t.Fatal("current stream close emit rejected")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		s.streamMu.Lock()
		_, still := s.streams["s1"]
		s.streamMu.Unlock()
		if !still {
			newStream.mu.Lock()
			closed := newStream.closed
			newStream.mu.Unlock()
			if !closed {
				t.Fatal("new stream not closed after WireClose")
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("current stream WireClose did not remove stream")
}
