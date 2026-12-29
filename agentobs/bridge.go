package agentobs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	defaultBridgePollInterval    = 3 * time.Second
	defaultBridgeRefreshInterval = 8 * time.Second
	defaultBridgePingInterval    = 20 * time.Second
	defaultBridgeInitInvTimeout  = 5 * time.Second
	maxBridgeStreams             = 32
	maxBinaryChunkBytes          = 192 * 1024
)

type BridgeAttachStream interface {
	Credit(bytes uint32) error
	// Write forwards raw gateway→node keyboard/input bytes into the
	// attached terminal. Implementations MUST reject writes on
	// observe-only streams; the session only calls Write for streams
	// opened with Mode=interactive (fail-closed).
	Write(data []byte) error
	// Resize applies a new terminal geometry (u16le cols/rows contract).
	// Implementations MUST reject resizes on observe-only streams.
	Resize(cols, rows uint16) error
	Close()
}

type BridgeBackend interface {
	List(ctx context.Context) ([]proto.NodeTerminalSummary, error)
	Snapshot(ctx context.Context, local string, scope proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError)
	Rpc(ctx context.Context, local string, scope proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError)
	// Attach opens a terminal stream. interactive is true only when the
	// attach_open frame carried Mode="interactive"; observe attaches
	// (including the default empty Mode) must stay read-only.
	Attach(ctx context.Context, local string, scope proto.BridgeScope, interactive bool, cols, rows uint16, emit func(wireType byte, payload []byte) bool) (BridgeAttachStream, bool, *proto.BridgeRpcError)
}

type BridgeConfig struct {
	Gateway         *transport.Gateway
	Signer          Signer
	Primary         ed25519.PublicKey
	Backend         BridgeBackend
	PollInterval    time.Duration
	RefreshInterval time.Duration
	Backoff         transport.BackoffPolicy
	OnBeatFirst     func()
	Logf            func(format string, a ...any)
}

type TerminalBridge struct {
	active    atomic.Pointer[bridgeSession]
	sessions  sync.Map // session id -> *TurnSession
	cfg       BridgeConfig
	wakeCh    chan struct{}
	invWakeCh chan struct{}
}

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
	return &TerminalBridge{cfg: cfg, wakeCh: make(chan struct{}, 1), invWakeCh: make(chan struct{}, 1)}, nil
}

// RefreshInventory wakes the active bridge session to push fresh inventory immediately.
func (b *TerminalBridge) RefreshInventory() {
	if b == nil || b.invWakeCh == nil {
		return
	}
	select {
	case b.invWakeCh <- struct{}{}:
	default:
	}
}

// Notify breaks an active reconnect backoff immediately (for example after a
// signed heartbeat ack refreshes the gateway's KeyCache following a 409
// beat_first refusal). Safe to call on a nil receiver.
func (b *TerminalBridge) Notify() {
	if b == nil || b.wakeCh == nil {
		return
	}
	select {
	case b.wakeCh <- struct{}{}:
	default:
	}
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
		if errors.Is(err, errBridgeBeatFirst) {
			if b.cfg.OnBeatFirst != nil {
				b.cfg.OnBeatFirst()
			}
			// Back off across consecutive 409 beat_first refusals to prevent
			// a 1s reconnect storm while Loop.OnAck -> Notify() still wakes immediately.
			if failures < 5 {
				failures++
			}
		} else {
			failures++
		}
		wait := b.cfg.Backoff.Delay(failures-1, nil)
		b.cfg.Logf("terminal-bridge disconnected (%v); reconnecting in %s", err, wait.Round(time.Millisecond))
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-b.wakeCh:
			t.Stop()
			failures = 0
		case <-t.C:
		}
	}
}

func (b *TerminalBridge) runOnce(ctx context.Context) error {
	ws, err := dialBridgeWS(ctx, b.cfg.Gateway, b.cfg.Signer, b.cfg.Primary)
	if err != nil {
		return err
	}
	s := &bridgeSession{b: b, ws: ws, streams: map[string]*bridgeStreamEntry{}}
	defer s.closeAllStreams()
	sCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(sCtx, ws.Close)
	s.ctx = sCtx
	b.active.Store(s)
	defer b.active.Store(nil)
	initCtx, initCancel := context.WithTimeout(sCtx, defaultBridgeInitInvTimeout)
	err = s.refreshInventory(initCtx, true, true)
	initCancel()
	if err != nil {
		return err
	}
	go s.inventoryAndPingLoop(sCtx)
	for {
		op, pl, err := ws.ReadMessage(proto.MaxBridgeWSPayload)
		if err != nil {
			return err
		}
		switch op {
		case wsOpText:
			if s.receive(pl) {
				continue
			}
			var frame proto.BridgeFrame
			if err := json.Unmarshal(pl, &frame); err != nil {
				return err
			}
			s.handleFrame(sCtx, frame)
		case wsOpBinary:
			// Gateway→node binary frames carry browser input/resize for
			// interactive streams (same EncodeBridgeBinaryFrame codec).
			s.handleBinaryFrame(pl)
		}
	}
}

// bridgeStreamEntry pairs an attached stream with its negotiated mode. The
// interactive flag is the fail-closed gate for every inbound binary frame:
// observe streams are never written or resized, even if a peer sends bytes.
type bridgeStreamEntry struct {
	st          BridgeAttachStream
	interactive bool
	gen         uint64
}

type pendingAttach struct {
	cancel   context.CancelFunc
	canceled bool
	gen      uint64
}

type bridgeSession struct {
	ctx       context.Context
	calls     sync.Map // (session, call) -> chan mcpResponse
	b         *TerminalBridge
	ws        *wsConn
	streamMu  sync.Mutex
	streams   map[string]*bridgeStreamEntry
	pending   map[string]*pendingAttach
	genSeq    uint64
	closed    bool
	invMu     sync.Mutex
	invSeq    uint64
	lastTerms []byte
	lastPush  time.Time
}

func (s *bridgeSession) closeAllStreams() {
	s.streamMu.Lock()
	if s.closed {
		s.streamMu.Unlock()
		return
	}
	s.closed = true
	var streams []BridgeAttachStream
	for id, e := range s.streams {
		streams = append(streams, e.st)
		delete(s.streams, id)
	}
	var pending []*pendingAttach
	for _, pa := range s.pending {
		pa.canceled = true
		pending = append(pending, pa)
	}
	s.streamMu.Unlock()
	for _, pa := range pending {
		pa.cancel()
	}
	for _, st := range streams {
		st.Close()
	}
}

func (s *bridgeSession) removeStream(id string) {
	s.streamMu.Lock()
	pa := s.pending[id]
	if pa != nil {
		pa.canceled = true
	}
	e, ok := s.streams[id]
	delete(s.streams, id)
	s.streamMu.Unlock()
	if pa != nil {
		pa.cancel()
	}
	if ok {
		e.st.Close()
	}
}

func (s *bridgeSession) activeGenLocked(id string, gen uint64) bool {
	if s.closed {
		return false
	}
	if pa := s.pending[id]; pa != nil && pa.gen == gen && !pa.canceled {
		return true
	}
	if e := s.streams[id]; e != nil && e.gen == gen {
		return true
	}
	return false
}

func (s *bridgeSession) removeStreamGen(id string, gen uint64) {
	s.streamMu.Lock()
	pa := s.pending[id]
	if pa != nil && pa.gen != gen {
		pa = nil
	}
	if pa != nil {
		pa.canceled = true
	}
	e := s.streams[id]
	if e != nil && e.gen == gen {
		delete(s.streams, id)
	} else {
		e = nil
	}
	if pa == nil && e == nil {
		s.streamMu.Unlock()
		return
	}
	s.streamMu.Unlock()
	if pa != nil {
		pa.cancel()
	}
	if e != nil {
		e.st.Close()
	}
}

func (s *bridgeSession) inventoryAndPingLoop(ctx context.Context) {
	pollT, pingT := time.NewTicker(s.b.cfg.PollInterval), time.NewTicker(defaultBridgePingInterval)
	defer pollT.Stop()
	defer pingT.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-pollT.C:
			if s.refreshInventory(ctx, false, false) != nil {
				return
			}
		case <-s.b.invWakeCh:
			if s.refreshInventory(ctx, true, false) != nil {
				return
			}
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

func (s *bridgeSession) refreshInventory(ctx context.Context, force, init bool) error {
	list, err := s.b.cfg.Backend.List(ctx)
	if err != nil {
		if !init {
			return nil
		}
		list = []proto.NodeTerminalSummary{}
	}
	s.invMu.Lock()
	defer s.invMu.Unlock()
	var ready []*TurnSession
	matched := map[*TurnSession]bool{}
	for i, t := range list {
		if v, ok := s.b.sessions.Load(t.Labels["spawn_owner"]); ok && t.State.State == "live" {
			job := v.(*TurnSession)
			if job.launch == t.Labels["spawn_launch"] {
				sum := job.SummarySnapshot()
				list[i].StructuredDriver, list[i].DriverKind = true, job.driver
				if sum.AgentPhase != "" {
					list[i].AgentPhase = sum.AgentPhase
					list[i].AgentStatus = sum.AgentStatus
				}
				if sum.CurrentActivity != nil {
					list[i].CurrentActivity = sum.CurrentActivity
				}
				ready = append(ready, job)
				matched[job] = true
			}
		}
	}
	// Direct structured sessions own their terminal inventory: append every
	// active session the backend did not already list (empty Backend.List is
	// the normal direct-pipe case). Their summary is wire-compatible with
	// spawn-node-gateway runtime.rs binding(t).
	s.b.sessions.Range(func(_, v any) bool {
		job := v.(*TurnSession)
		sum := job.SummarySnapshot()
		if matched[job] || sum.Local == "" {
			return true
		}
		sum.StructuredDriver = true
		sum.DriverKind = job.driver
		sum.State = proto.TerminalLiveState{State: "live", PID: sum.State.PID}
		if sum.Argv == nil {
			sum.Argv = []string{}
		}
		if sum.Labels == nil {
			sum.Labels = map[string]string{}
		}
		if sum.AgentStatus == "" {
			sum.AgentStatus = "working"
		}
		list = append(list, sum)
		ready = append(ready, job)
		return true
	})
	nextSeq := s.invSeq + 1
	next, err := proto.EncodeInventoryFrame(nextSeq, list)
	if err != nil {
		if init {
			return err
		}
		return nil
	}
	nextTerms := termsBody(next)
	if !force && time.Since(s.lastPush) < s.b.cfg.RefreshInterval && bytes.Equal(s.lastTerms, nextTerms) {
		return nil
	}
	if err := s.ws.WriteText(next); err != nil {
		return err
	}
	for _, session := range ready {
		session.once.Do(func() { close(session.ready) })
	}
	s.invSeq, s.lastTerms, s.lastPush = nextSeq, nextTerms, time.Now()
	return nil
}

func (s *bridgeSession) sendJSON(frame any) error {
	if s == nil {
		return net.ErrClosed
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	return s.ws.WriteText(raw)
}

func (s *bridgeSession) sendSnapshotResp(id string, snap *proto.RemoteRawSnapshot, rpcErr *proto.BridgeRpcError) {
	err := s.sendJSON(proto.BridgeFrame{Kind: "snapshot_resp", ID: id, Snapshot: snap, Error: rpcErr})
	if err == nil {
		return
	}
	s.b.cfg.Logf("terminal-bridge: snapshot_resp %s send failed: %v", id, err)
	fallbackErr := &proto.BridgeRpcError{
		Status:  502,
		Kind:    "snapshot_send_failed",
		Message: TruncateUTF8(RedactString(err.Error()), 240),
	}
	if err2 := s.sendJSON(proto.BridgeFrame{Kind: "snapshot_resp", ID: id, Error: fallbackErr}); err2 != nil {
		s.b.cfg.Logf("terminal-bridge: snapshot_resp %s fallback error send failed: %v", id, err2)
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
			// Direct structured sessions are spawn_managed: their ring
			// snapshot is served locally under both scopes, never a
			// ObserveBackend 404.
			if sess := s.b.sessionByLocal(f.Local); sess != nil {
				s.sendSnapshotResp(f.ID, sess.Snapshot(), nil)
				return
			}
			snap, rpcErr := s.b.cfg.Backend.Snapshot(ctx, f.Local, f.Scope)
			s.sendSnapshotResp(f.ID, snap, rpcErr)
		}()
	case "rpc_req":
		go func() {
			isEnsure := f.Command != nil && f.Command.Method == "guardian.ensure"
			localOK := proto.IsSafeLocalTerminal(f.Local) || (isEnsure && (f.Local == "" || f.Local == proto.GuardianRPCLocal))
			if !proto.IsSafeStreamID(f.ID) || !localOK || f.Command == nil {
				s.sendJSON(proto.BridgeFrame{Kind: "rpc_resp", ID: f.ID, Error: &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid rpc request"}})
				return
			}
			var (
				res    *proto.BridgeRpcResult
				rpcErr *proto.BridgeRpcError
			)
			if !isEnsure {
				if sess := s.b.sessionByLocal(f.Local); sess != nil {
					res, rpcErr = sess.DispatchRPC(ctx, *f.Command)
					s.sendJSON(proto.BridgeFrame{Kind: "rpc_resp", ID: f.ID, Result: res, Error: rpcErr})
					return
				}
			}
			res, rpcErr = s.b.cfg.Backend.Rpc(ctx, f.Local, f.Scope, *f.Command)
			if isEnsure && rpcErr == nil {
				invCtx, cancel := context.WithTimeout(ctx, defaultBridgeInitInvTimeout)
				_ = s.refreshInventory(invCtx, true, false)
				cancel()
			}
			s.sendJSON(proto.BridgeFrame{Kind: "rpc_resp", ID: f.ID, Result: res, Error: rpcErr})
		}()
	case "attach_open":
		go s.handleAttachOpen(ctx, f)
	case "attach_credit":
		if f.Bytes != nil && *f.Bytes > 0 {
			s.streamMu.Lock()
			e := s.streams[f.StreamID]
			s.streamMu.Unlock()
			if e != nil {
				_ = e.st.Credit(*f.Bytes)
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
	mode, err := proto.NormalizeBridgeAttachMode(f.Mode)
	if err != nil {
		s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: f.StreamID, Error: &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: err.Error()}})
		return
	}
	interactive := proto.IsInteractiveAttachMode(mode)
	sid := f.StreamID
	actx, acancel := context.WithCancel(ctx)
	s.streamMu.Lock()
	switch {
	case s.closed:
		s.streamMu.Unlock()
		acancel()
		return
	case s.streams[sid] != nil || s.pending[sid] != nil:
		s.streamMu.Unlock()
		acancel()
		s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: sid, Error: &proto.BridgeRpcError{Status: 409, Kind: "conflict", Message: "duplicate stream_id"}})
		return
	case len(s.streams)+len(s.pending) >= maxBridgeStreams:
		s.streamMu.Unlock()
		acancel()
		s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: sid, Error: &proto.BridgeRpcError{Status: 429, Kind: "too_many_streams", Message: "node stream limit reached"}})
		return
	}
	if s.pending == nil {
		s.pending = map[string]*pendingAttach{}
	}
	s.genSeq++
	gen := s.genSeq
	pa := &pendingAttach{cancel: acancel, gen: gen}
	s.pending[sid] = pa
	s.streamMu.Unlock()
	handedOff := false
	defer func() {
		s.streamMu.Lock()
		if s.pending[sid] == pa {
			delete(s.pending, sid)
		}
		s.streamMu.Unlock()
		if !handedOff {
			acancel()
		}
	}()
	emit := func(wt byte, payload []byte) bool {
		writeFrame := func(wt byte, pl []byte) bool {
			raw, err := proto.EncodeBridgeBinaryFrame(sid, wt, pl)
			if err != nil {
				return false
			}
			s.streamMu.Lock()
			defer s.streamMu.Unlock()
			if !s.activeGenLocked(sid, gen) {
				return false
			}
			return s.ws.WriteBinary(raw) == nil
		}
		if wt == proto.WireData && len(payload) > maxBinaryChunkBytes {
			for len(payload) > 0 {
				n := min(len(payload), maxBinaryChunkBytes)
				if !writeFrame(wt, payload[:n]) {
					return false
				}
				payload = payload[n:]
			}
		} else if !writeFrame(wt, payload) {
			return false
		}
		if wt == proto.WireClose {
			go s.removeStreamGen(sid, gen)
		}
		return true
	}
	st, rn, rpcErr := s.b.cfg.Backend.Attach(actx, f.Local, f.Scope, interactive, *f.Cols, *f.Rows, emit)
	if rpcErr != nil {
		s.streamMu.Lock()
		closed := s.closed || pa.canceled
		s.streamMu.Unlock()
		if !closed {
			s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: sid, Error: rpcErr})
		}
		return
	}
	s.streamMu.Lock()
	if s.closed || pa.canceled {
		s.streamMu.Unlock()
		st.Close()
		return
	}
	if _, dup := s.streams[sid]; dup {
		s.streamMu.Unlock()
		st.Close()
		s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: sid, Error: &proto.BridgeRpcError{Status: 409, Kind: "conflict", Message: "duplicate stream_id"}})
		return
	}
	delete(s.pending, sid)
	s.streams[sid] = &bridgeStreamEntry{st: st, interactive: interactive, gen: gen}
	handedOff = true
	s.streamMu.Unlock()
	s.sendJSON(proto.BridgeFrame{Kind: "attach_ready", StreamID: sid, ResizeNotifications: &rn})
}

// handleBinaryFrame dispatches a gateway→node binary bridge frame to the
// stream it names. The gate is deliberately fail-closed: a frame for an
// unknown stream, a malformed frame, or any frame targeting an
// observe-mode stream is ignored without touching the terminal. Only
// validated WireData (non-empty, <= 64 KiB) and WireResize (exactly
// 4 bytes, geometry within the contract bounds) reach the stream.
func (s *bridgeSession) handleBinaryFrame(pl []byte) {
	sid, wt, payload, err := proto.DecodeBridgeBinaryFrame(pl)
	if err != nil {
		s.b.cfg.Logf("terminal-bridge: ignoring malformed inbound binary frame: %v", err)
		return
	}
	s.streamMu.Lock()
	entry := s.streams[sid]
	s.streamMu.Unlock()
	if entry == nil || !entry.interactive {
		return
	}
	switch wt {
	case proto.WireData:
		if len(payload) == 0 || len(payload) > proto.MaxBridgeInteractiveDataPayload {
			return
		}
		// Stream implementations bound their own write deadline so a
		// stalled terminal cannot wedge this read loop.
		if err := entry.st.Write(payload); err != nil {
			s.b.cfg.Logf("terminal-bridge: stream %s write failed: %v", sid, err)
		}
	case proto.WireResize:
		cols, rows, ok := proto.DecodeBridgeResizePayload(payload)
		if !ok || !proto.ValidBridgeResizeSize(cols, rows) {
			return
		}
		if err := entry.st.Resize(cols, rows); err != nil {
			s.b.cfg.Logf("terminal-bridge: stream %s resize failed: %v", sid, err)
		}
	default:
		// WireCredit/WireClose ingress control is carried as JSON text
		// (attach_credit/attach_close); other wire types are not input.
	}
}
