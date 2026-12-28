package agentobs

import (
	"context"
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
