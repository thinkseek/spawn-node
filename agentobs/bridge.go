package agentobs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	defaultBridgePollInterval    = 3 * time.Second
	defaultBridgeRefreshInterval = 8 * time.Second
	defaultBridgePingInterval    = 20 * time.Second
	maxBridgeStreams             = 32
	maxBinaryChunkBytes          = 192 * 1024
)

type BridgeAttachStream interface {
	Credit(bytes uint32) error
	Close()
}

type BridgeBackend interface {
	List(ctx context.Context) ([]proto.NodeTerminalSummary, error)
	Snapshot(ctx context.Context, local string, scope proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError)
	Rpc(ctx context.Context, local string, scope proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError)
	Attach(ctx context.Context, local string, scope proto.BridgeScope, cols, rows uint16, emit func(wireType byte, payload []byte) bool) (BridgeAttachStream, bool, *proto.BridgeRpcError)
}

type BridgeConfig struct {
	Gateway         *transport.Gateway
	Signer          Signer
	Primary         ed25519.PublicKey
	Backend         BridgeBackend
	PollInterval    time.Duration
	RefreshInterval time.Duration
	Backoff         transport.BackoffPolicy
	Logf            func(format string, a ...any)
}

type TerminalBridge struct{ cfg BridgeConfig }

func NewTerminalBridge(cfg BridgeConfig) (*TerminalBridge, error) {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultBridgePollInterval
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = defaultBridgeRefreshInterval
	}
	if cfg.Backoff == (transport.BackoffPolicy{}) {
		cfg.Backoff = transport.DefaultBackoffPolicy()
	} else if err := cfg.Backoff.Validate(); err != nil {
		return nil, fmt.Errorf("agentobs bridge: backoff: %w", err)
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &TerminalBridge{cfg: cfg}, nil
}

func (b *TerminalBridge) Run(ctx context.Context) {
	if b == nil || b.cfg.Gateway == nil || b.cfg.Signer == nil || len(b.cfg.Primary) == 0 || b.cfg.Backend == nil {
		<-ctx.Done()
		return
	}
	for failures := 0; ctx.Err() == nil; {
		connectedAt := time.Now()
		err := b.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(connectedAt) >= 15*time.Second {
			failures = 0
		}
		failures++
		wait := b.cfg.Backoff.Delay(failures-1, nil)
		b.cfg.Logf("terminal-bridge disconnected (%v); reconnecting in %s", err, wait.Round(time.Millisecond))
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func (b *TerminalBridge) runOnce(ctx context.Context) error {
	ws, err := dialBridgeWS(ctx, b.cfg.Gateway, b.cfg.Signer, b.cfg.Primary)
	if err != nil {
		return err
	}
	s := &bridgeSession{b: b, ws: ws, streams: map[string]BridgeAttachStream{}}
	defer s.closeAllStreams()
	sCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	doneCh := make(chan struct{})
	defer close(doneCh)
	go func() {
		select {
		case <-sCtx.Done():
			ws.Close()
		case <-doneCh:
		}
	}()
	initFrame, err := s.pushInventory(sCtx, 1)
	if err != nil {
		return err
	}
	go s.inventoryAndPingLoop(sCtx, initFrame)
	for {
		op, pl, err := ws.ReadMessage(proto.MaxBridgeWSPayload)
		if err != nil {
			return err
		}
		if op != wsOpText {
			continue
		}
		var frame proto.BridgeFrame
		if err := json.Unmarshal(pl, &frame); err != nil {
			return err
		}
		s.handleFrame(sCtx, frame)
	}
}

type bridgeSession struct {
	b        *TerminalBridge
	ws       *wsConn
	streamMu sync.Mutex
	streams  map[string]BridgeAttachStream
}

func (s *bridgeSession) closeAllStreams() {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	for id, st := range s.streams {
		st.Close()
		delete(s.streams, id)
	}
}

func (s *bridgeSession) removeStream(id string) {
	s.streamMu.Lock()
	st, ok := s.streams[id]
	if ok {
		delete(s.streams, id)
	}
	s.streamMu.Unlock()
	if ok {
		st.Close()
	}
}

func (s *bridgeSession) inventoryAndPingLoop(ctx context.Context, lastRaw []byte) {
	pollT, pingT := time.NewTicker(s.b.cfg.PollInterval), time.NewTicker(defaultBridgePingInterval)
	defer pollT.Stop()
	defer pingT.Stop()
	var seq uint64 = 1
	lastTerms := termsBody(lastRaw)
	lastPush := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-pollT.C:
			list, err := s.b.cfg.Backend.List(ctx)
			if err != nil {
				continue
			}
			seq++
			next, err := proto.EncodeInventoryFrame(seq, list)
			if err != nil {
				continue
			}
			nextTerms := termsBody(next)
			if time.Since(lastPush) < s.b.cfg.RefreshInterval && bytes.Equal(lastTerms, nextTerms) {
				seq--
				continue
			}
			if s.ws.WriteText(next) != nil {
				return
			}
			lastTerms, lastPush = nextTerms, time.Now()
		case <-pingT.C:
			ts := uint64(time.Now().UnixMilli())
			s.sendJSON(proto.BridgeFrame{Kind: "ping", TsMs: &ts})
		}
	}
}

func termsBody(raw []byte) []byte {
	var v struct {
		Terminals json.RawMessage `json:"terminals"`
	}
	_ = json.Unmarshal(raw, &v)
	return v.Terminals
}

func (s *bridgeSession) pushInventory(ctx context.Context, seq uint64) ([]byte, error) {
	list, err := s.b.cfg.Backend.List(ctx)
	if err != nil {
		list = []proto.NodeTerminalSummary{}
	}
	raw, err := proto.EncodeInventoryFrame(seq, list)
	if err != nil {
		return nil, err
	}
	return raw, s.ws.WriteText(raw)
}

func (s *bridgeSession) sendJSON(frame proto.BridgeFrame) {
	if raw, err := json.Marshal(frame); err == nil && len(raw) <= proto.MaxBridgeWSPayload {
		_ = s.ws.WriteText(raw)
	}
}

func (s *bridgeSession) handleFrame(ctx context.Context, f proto.BridgeFrame) {
	switch f.Kind {
	case "snapshot_req":
		go func() {
			if !proto.IsSafeStreamID(f.ID) || !proto.IsSafeLocalTerminal(f.Local) {
				s.sendJSON(proto.BridgeFrame{Kind: "snapshot_resp", ID: f.ID, Error: &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid snapshot id"}})
				return
			}
			snap, rpcErr := s.b.cfg.Backend.Snapshot(ctx, f.Local, f.Scope)
			s.sendJSON(proto.BridgeFrame{Kind: "snapshot_resp", ID: f.ID, Snapshot: snap, Error: rpcErr})
		}()
	case "rpc_req":
		go func() {
			if !proto.IsSafeStreamID(f.ID) || !proto.IsSafeLocalTerminal(f.Local) || f.Command == nil {
				s.sendJSON(proto.BridgeFrame{Kind: "rpc_resp", ID: f.ID, Error: &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid rpc request"}})
				return
			}
			res, rpcErr := s.b.cfg.Backend.Rpc(ctx, f.Local, f.Scope, *f.Command)
			s.sendJSON(proto.BridgeFrame{Kind: "rpc_resp", ID: f.ID, Result: res, Error: rpcErr})
		}()
	case "attach_open":
		go s.handleAttachOpen(ctx, f)
	case "attach_credit":
		if f.Bytes != nil && *f.Bytes > 0 {
			s.streamMu.Lock()
			st := s.streams[f.StreamID]
			s.streamMu.Unlock()
			if st != nil {
				_ = st.Credit(*f.Bytes)
			}
		}
	case "attach_close":
		s.removeStream(f.StreamID)
	case "ping":
		if f.TsMs != nil {
			ts := *f.TsMs
			s.sendJSON(proto.BridgeFrame{Kind: "pong", TsMs: &ts})
		}
	}
}

func (s *bridgeSession) handleAttachOpen(ctx context.Context, f proto.BridgeFrame) {
	if !proto.IsSafeStreamID(f.StreamID) || !proto.IsSafeLocalTerminal(f.Local) || f.Cols == nil || f.Rows == nil {
		s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: f.StreamID, Error: &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid attach request"}})
		return
	}
	s.streamMu.Lock()
	tooMany := len(s.streams) >= maxBridgeStreams
	s.streamMu.Unlock()
	if tooMany {
		s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: f.StreamID, Error: &proto.BridgeRpcError{Status: 429, Kind: "too_many_streams", Message: "node stream limit reached"}})
		return
	}
	sid := f.StreamID
	emit := func(wt byte, payload []byte) bool {
		if wt == proto.WireData && len(payload) > maxBinaryChunkBytes {
			for len(payload) > 0 {
				n := min(len(payload), maxBinaryChunkBytes)
				raw, err := proto.EncodeBridgeBinaryFrame(sid, wt, payload[:n])
				if err != nil || s.ws.WriteBinary(raw) != nil {
					return false
				}
				payload = payload[n:]
			}
			return true
		}
		raw, err := proto.EncodeBridgeBinaryFrame(sid, wt, payload)
		ok := err == nil && s.ws.WriteBinary(raw) == nil
		if wt == proto.WireClose {
			go s.removeStream(sid)
		}
		return ok
	}
	st, rn, rpcErr := s.b.cfg.Backend.Attach(ctx, f.Local, f.Scope, *f.Cols, *f.Rows, emit)
	if rpcErr != nil {
		s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: sid, Error: rpcErr})
		return
	}
	s.streamMu.Lock()
	if _, dup := s.streams[sid]; dup {
		s.streamMu.Unlock()
		st.Close()
		s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: sid, Error: &proto.BridgeRpcError{Status: 409, Kind: "conflict", Message: "duplicate stream_id"}})
		return
	}
	s.streams[sid] = st
	s.streamMu.Unlock()
	s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: sid, ResizeNotifications: &rn})
}
