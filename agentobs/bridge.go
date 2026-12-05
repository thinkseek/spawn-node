package agentobs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	wsOpcodeContinuation = 0x0
	wsOpcodeText         = 0x1
	wsOpcodeBinary       = 0x2
	wsOpcodeClose        = 0x8
	wsOpcodePing         = 0x9
	wsOpcodePong         = 0xA

	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	defaultInventoryInterval    = 8 * time.Second
	defaultInventoryListTimeout = 8 * time.Second
	defaultInterruptWait        = 10 * time.Second
	defaultPingInterval         = 25 * time.Second
	defaultStaleTimeout         = 65 * time.Second
	defaultHandshakeTimeout     = 10 * time.Second
	defaultWriteTimeout         = 10 * time.Second
	maxConcurrentBridgeRPCs     = 16
	maxConcurrentStreams        = 32
)

// ObserveFrame is one channel-1 wire packet from herdr-core (WIRE_DATA, WIRE_RESIZE, or WIRE_CLOSE).
type ObserveFrame struct {
	WireType byte
	Payload  []byte
}

// ObserveStream reads non-mutating terminal output/resize/close packets from herdr-core
// and returns byte credits without altering PTY size (observe: true).
type ObserveStream interface {
	NextFrame(ctx context.Context) (ObserveFrame, error)
	SendCredit(bytes uint32) error
	Close() error
}

// InteractiveStream extends ObserveStream for explicit ephemeral interactive ttyd sessions.
type InteractiveStream interface {
	ObserveStream
	WriteInput(data []byte) error
	Resize(cols, rows uint16) error
}

// TerminalBridgeBackend provides local herdr-core discovery, snapshots, guarded RPCs, and observe streams.
type TerminalBridgeBackend interface {
	ListTerminals(ctx context.Context) ([]proto.NodeTerminalSummary, error)
	Snapshot(ctx context.Context, local string, scope proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError)
	ExecuteRPC(ctx context.Context, local string, scope proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError)
	OpenObserveAttach(ctx context.Context, local string, scope proto.BridgeScope, cols, rows uint16) (ObserveStream, bool, *proto.BridgeRpcError)
}

// InteractiveAttachBackend is optionally implemented by backends supporting ephemeral interactive ttyd streams.
type InteractiveAttachBackend interface {
	OpenInteractiveAttach(ctx context.Context, local string, scope proto.BridgeScope, cols, rows uint16) (InteractiveStream, bool, *proto.BridgeRpcError)
}

// BridgeConfig configures the node's outbound persistent WebSocket terminal bridge.
type BridgeConfig struct {
	Gateway           *transport.Gateway
	Signer            Signer
	Primary           ed25519.PublicKey
	Backend           TerminalBridgeBackend
	InventoryInterval time.Duration
	PingInterval      time.Duration
	StaleTimeout      time.Duration
	HandshakeTimeout  time.Duration
	BackoffMin        time.Duration
	BackoffMax        time.Duration
	Logf              func(format string, a ...any)
}

// Bridge maintains a persistent signed RFC 6455 WebSocket session to GET /node/v1/terminal-bridge
// and serves remote terminal discovery, snapshots, allowlisted RPCs, and passive observe streams.
type Bridge struct {
	cfg BridgeConfig
}

// NewBridge validates cfg and constructs a persistent outbound terminal bridge client.
func NewBridge(cfg BridgeConfig) (*Bridge, error) {
	if cfg.Gateway == nil {
		return nil, errors.New("terminal bridge: missing gateway")
	}
	if cfg.Signer == nil {
		return nil, errors.New("terminal bridge: missing signer")
	}
	if len(cfg.Primary) != ed25519.PublicKeySize {
		return nil, errors.New("terminal bridge: invalid primary public key")
	}
	if cfg.Backend == nil {
		return nil, errors.New("terminal bridge: missing backend")
	}
	if cfg.InventoryInterval <= 0 {
		cfg.InventoryInterval = defaultInventoryInterval
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = defaultPingInterval
	}
	if cfg.StaleTimeout <= 0 {
		cfg.StaleTimeout = defaultStaleTimeout
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = time.Second
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = 30 * time.Second
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Bridge{cfg: cfg}, nil
}

// Run keeps the outbound WebSocket terminal bridge connected until ctx is canceled.
func (b *Bridge) Run(ctx context.Context) {
	backoff := b.cfg.BackoffMin
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		err := b.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			b.cfg.Logf("terminal bridge session ended: %v", err)
		}
		if time.Since(started) >= 10*time.Second {
			backoff = b.cfg.BackoffMin
		} else {
			backoff *= 2
			if backoff > b.cfg.BackoffMax {
				backoff = b.cfg.BackoffMax
			}
		}
		// Small deterministic-free jitter in [0.75, 1.0) of backoff.
		var jb [1]byte
		_, _ = rand.Read(jb[:])
		wait := backoff*3/4 + (backoff/4)*time.Duration(jb[0])/256
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

type bridgeConn struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
	fragOp  byte
	fragBuf []byte
	inFrag  bool
}

func (c *bridgeConn) writeFrame(opcode byte, payload []byte) error {
	if len(payload) > proto.MaxBridgeWSPayload {
		return errors.New("ws outbound frame exceeds 256 KiB cap")
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	hdrLen := 2 + 4
	if len(payload) > 125 && len(payload) <= 65535 {
		hdrLen += 2
	} else if len(payload) > 65535 {
		hdrLen += 8
	}
	frame := make([]byte, hdrLen+len(payload))
	frame[0] = 0x80 | (opcode & 0x0F)
	off := 2
	switch {
	case len(payload) <= 125:
		frame[1] = 0x80 | byte(len(payload))
	case len(payload) <= 65535:
		frame[1] = 0x80 | 126
		binary.BigEndian.PutUint16(frame[2:4], uint16(len(payload)))
		off = 4
	default:
		frame[1] = 0x80 | 127
		binary.BigEndian.PutUint64(frame[2:10], uint64(len(payload)))
		off = 10
	}
	copy(frame[off:off+4], mask[:])
	off += 4
	for i, b := range payload {
		frame[off+i] = b ^ mask[i%4]
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(defaultWriteTimeout))
	defer c.conn.SetWriteDeadline(time.Time{})
	for len(frame) > 0 {
		n, err := c.conn.Write(frame)
		if err != nil {
			return err
		}
		frame = frame[n:]
	}
	return nil
}

func (c *bridgeConn) writeBridgeJSON(f *proto.BridgeFrame) error {
	raw, err := f.Encode()
	if err != nil {
		return err
	}
	return c.writeFrame(wsOpcodeText, raw)
}

func (c *bridgeConn) readMessage(staleTimeout time.Duration) (byte, []byte, error) {
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(staleTimeout))
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}
		if (hdr[0] & 0x70) != 0 {
			return 0, nil, errors.New("unsupported websocket RSV bits")
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		if masked {
			return 0, nil, errors.New("server ws frame must be unmasked")
		}
		switch opcode {
		case wsOpcodeContinuation, wsOpcodeText, wsOpcodeBinary, wsOpcodeClose, wsOpcodePing, wsOpcodePong:
		default:
			return 0, nil, fmt.Errorf("unsupported ws opcode 0x%x", opcode)
		}
		if opcode >= 0x8 && (!fin || (hdr[1]&0x7F) > 125) {
			return 0, nil, errors.New("invalid fragmented or oversized ws control frame")
		}
		var length uint64
		switch n := uint64(hdr[1] & 0x7F); n {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = binary.BigEndian.Uint64(ext[:])
			if length&(1<<63) != 0 {
				return 0, nil, errors.New("invalid websocket 64-bit payload length")
			}
		default:
			length = n
		}
		if opcode >= 0x8 {
			chunk := make([]byte, int(length))
			if _, err := io.ReadFull(c.br, chunk); err != nil {
				return 0, nil, err
			}
			return opcode, chunk, nil
		}
		if opcode == wsOpcodeContinuation {
			if !c.inFrag {
				return 0, nil, errors.New("unexpected orphan ws continuation frame")
			}
		} else if c.inFrag {
			return 0, nil, errors.New("unexpected non-continuation ws frame")
		}
		if length > proto.MaxBridgeWSPayload || length > uint64(proto.MaxBridgeWSPayload-len(c.fragBuf)) {
			return 0, nil, errors.New("ws inbound payload exceeds 256 KiB cap")
		}
		chunk := make([]byte, int(length))
		if _, err := io.ReadFull(c.br, chunk); err != nil {
			return 0, nil, err
		}
		if !fin {
			if !c.inFrag {
				c.fragOp = opcode
				c.inFrag = true
			}
			c.fragBuf = append(c.fragBuf, chunk...)
			continue
		}
		if c.inFrag {
			c.fragBuf = append(c.fragBuf, chunk...)
			op := c.fragOp
			msg := c.fragBuf
			c.inFrag = false
			c.fragOp = 0
			c.fragBuf = nil
			return op, msg, nil
		}
		return opcode, chunk, nil
	}
}

func (b *Bridge) dialAndUpgrade(ctx context.Context) (*bridgeConn, error) {
	fullURL, err := b.cfg.Gateway.URL(proto.TerminalBridgePath)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(fullURL)
	if err != nil {
		return nil, err
	}
	req, err := b.cfg.Signer.NewRequest(http.MethodGet, proto.TerminalBridgePath, nil)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(host, port)

	dialCtx, cancel := context.WithTimeout(ctx, b.cfg.HandshakeTimeout)
	defer cancel()
	var dialer net.Dialer
	rawConn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := rawConn
	if u.Scheme == "https" {
		var tlsCfg *tls.Config
		if b.cfg.Gateway.Client != nil {
			if tr, ok := b.cfg.Gateway.Client.Transport.(*http.Transport); ok && tr != nil && tr.TLSClientConfig != nil {
				tlsCfg = tr.TLSClientConfig.Clone()
			}
		}
		if tlsCfg == nil {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = host
		}
		tlsCfg.MinVersion = tls.VersionTLS12
		// Force HTTP/1.1 ALPN so proxies (e.g. Caddy) keep RFC 6455 HTTP/1.1 Upgrade eligible.
		tlsCfg.NextProtos = []string{"http/1.1"}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	cleanupOnErr := func(e error) (*bridgeConn, error) {
		_ = conn.Close()
		return nil, e
	}

	var keyRaw [16]byte
	if _, err := rand.Read(keyRaw[:]); err != nil {
		return cleanupOnErr(err)
	}
	wsKey := base64.StdEncoding.EncodeToString(keyRaw[:])
	sum := sha1.Sum([]byte(wsKey + wsGUID))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", u.RequestURI())
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Protocol: %s\r\n", proto.BridgeWSSubprotocol)
	for k, vals := range req.Headers() {
		for _, v := range vals {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")

	_ = conn.SetDeadline(time.Now().Add(b.cfg.HandshakeTimeout))
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		return cleanupOnErr(err)
	}
	br := bufio.NewReaderSize(conn, 16*1024)
	tp := textproto.NewReader(br)
	statusLine, err := tp.ReadLine()
	if err != nil {
		return cleanupOnErr(fmt.Errorf("ws handshake read status: %w", err))
	}
	if !strings.HasPrefix(statusLine, "HTTP/1.1 101 ") {
		return cleanupOnErr(fmt.Errorf("ws upgrade refused: %s", statusLine))
	}
	mimeHdr, err := tp.ReadMIMEHeader()
	if err != nil {
		return cleanupOnErr(fmt.Errorf("ws handshake headers: %w", err))
	}
	respHdr := http.Header(mimeHdr)
	if !headerHasToken(respHdr, "Connection", "upgrade") ||
		!headerHasToken(respHdr, "Upgrade", "websocket") ||
		respHdr.Get("Sec-WebSocket-Accept") != wantAccept ||
		!headerHasToken(respHdr, "Sec-WebSocket-Protocol", proto.BridgeWSSubprotocol) {
		return cleanupOnErr(errors.New("ws upgrade response missing required RFC 6455 headers"))
	}
	if _, err := proto.VerifyUpgradeResponse(b.cfg.Primary, req.Envelope, 101, respHdr); err != nil {
		return cleanupOnErr(fmt.Errorf("ws upgrade gateway signature rejected: %w", err))
	}
	_ = conn.SetDeadline(time.Time{})
	return &bridgeConn{conn: conn, br: br}, nil
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

type activeBridgeStream struct {
	stream      ObserveStream
	interactive bool
	iStream     InteractiveStream
	cancel      context.CancelFunc
	closeOnce   sync.Once
}

func (s *activeBridgeStream) sendClose(bc *bridgeConn, streamID, reason string) {
	s.closeOnce.Do(func() {
		if len(reason) > 200 {
			reason = reason[:200]
		}
		_ = bc.writeBridgeJSON(&proto.BridgeFrame{
			Kind: "attach_close",
			AttachClose: &proto.BridgeAttachClose{
				StreamID: streamID,
				Reason:   reason,
			},
		})
	})
}

func (b *Bridge) runOnce(ctx context.Context) error {
	bc, err := b.dialAndUpgrade(ctx)
	if err != nil {
		return err
	}
	sessCtx, cancelSess := context.WithCancel(ctx)
	defer cancelSess()
	go func() {
		<-sessCtx.Done()
		_ = bc.conn.Close()
	}()

	var (
		streamsMu sync.Mutex
		streams   = map[string]*activeBridgeStream{}
		wg        sync.WaitGroup
		rpcSem    = make(chan struct{}, maxConcurrentBridgeRPCs)
		invSeq    atomic.Uint64
	)

	defer func() {
		cancelSess()
		streamsMu.Lock()
		snapshot := make([]*activeBridgeStream, 0, len(streams))
		for _, s := range streams {
			snapshot = append(snapshot, s)
		}
		streams = map[string]*activeBridgeStream{}
		streamsMu.Unlock()
		for _, s := range snapshot {
			if s.cancel != nil {
				s.cancel()
			}
			if s.stream != nil {
				_ = s.stream.Close()
			}
		}
		wg.Wait()
	}()

	var invTruncWarned atomic.Bool
	sendInventory := func() error {
		lCtx, cancel := context.WithTimeout(sessCtx, defaultInventoryListTimeout)
		items, err := b.cfg.Backend.ListTerminals(lCtx)
		cancel()
		if err != nil {
			return err
		}
		raw, kept, err := fitInventoryFrame(invSeq.Add(1), items)
		if err != nil {
			return err
		}
		if kept < len(items) && !invTruncWarned.Swap(true) {
			b.cfg.Logf("terminal bridge inventory truncated to %d/%d items to fit 256 KiB wire budget", kept, len(items))
		}
		return bc.writeFrame(wsOpcodeText, raw)
	}

	if err := sendInventory(); err != nil {
		return fmt.Errorf("initial inventory push: %w", err)
	}

	// Background inventory keepalive & WS Ping loop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		invTicker := time.NewTicker(b.cfg.InventoryInterval)
		pingTicker := time.NewTicker(b.cfg.PingInterval)
		defer invTicker.Stop()
		defer pingTicker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-invTicker.C:
				if err := sendInventory(); err != nil && sessCtx.Err() == nil {
					b.cfg.Logf("terminal bridge inventory refresh error: %v", err)
				}
			case <-pingTicker.C:
				if err := bc.writeFrame(wsOpcodePing, []byte("hb")); err != nil {
					cancelSess()
					return
				}
			}
		}
	}()

	handleInboundText := func(payload []byte) error {
		frame, err := proto.ParseBridgeFrame(payload)
		if err != nil {
			return fmt.Errorf("invalid gateway frame: %w", err)
		}
		switch frame.Kind {
		case "ping":
			return bc.writeBridgeJSON(&proto.BridgeFrame{Kind: "pong", TsMs: frame.TsMs})
		case "pong":
			return nil
		case "snapshot_req":
			req := frame.SnapshotReq
			select {
			case rpcSem <- struct{}{}:
			case <-sessCtx.Done():
				return nil
			default:
				return bc.writeBridgeJSON(&proto.BridgeFrame{
					Kind: "snapshot_resp",
					SnapshotResp: &proto.BridgeSnapshotResponse{
						ID:    req.ID,
						Error: &proto.BridgeRpcError{Status: 503, Kind: "busy", Message: "node snapshot worker capacity exceeded"},
					},
				})
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-rpcSem }()
				rCtx, cancel := context.WithTimeout(sessCtx, 10*time.Second)
				defer cancel()
				snap, rpcErr := b.cfg.Backend.Snapshot(rCtx, req.Local, req.Scope)
				raw, encErr := encodeSnapshotResponse(req.ID, snap, rpcErr)
				if encErr != nil {
					b.cfg.Logf("terminal bridge encode snapshot_resp error: %v", encErr)
					return
				}
				if err := bc.writeFrame(wsOpcodeText, raw); err != nil {
					cancelSess()
				}
			}()
		case "rpc_req":
			req := frame.RpcReq
			select {
			case rpcSem <- struct{}{}:
			case <-sessCtx.Done():
				return nil
			default:
				return bc.writeBridgeJSON(&proto.BridgeFrame{
					Kind: "rpc_resp",
					RpcResp: &proto.BridgeRpcResponse{
						ID:    req.ID,
						Error: &proto.BridgeRpcError{Status: 503, Kind: "busy", Message: "node rpc worker capacity exceeded"},
					},
				})
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-rpcSem }()
				limit := rpcWaitBudget(req.Command)
				rCtx, cancel := context.WithTimeout(sessCtx, limit)
				defer cancel()
				res, rpcErr := b.cfg.Backend.ExecuteRPC(rCtx, req.Local, req.Scope, req.Command)
				raw, encErr := (&proto.BridgeFrame{
					Kind: "rpc_resp",
					RpcResp: &proto.BridgeRpcResponse{
						ID:     req.ID,
						Result: res,
						Error:  rpcErr,
					},
				}).Encode()
				if encErr != nil {
					raw, encErr = (&proto.BridgeFrame{
						Kind: "rpc_resp",
						RpcResp: &proto.BridgeRpcResponse{
							ID:    req.ID,
							Error: &proto.BridgeRpcError{Status: 502, Kind: "response_too_large", Message: "encoded rpc response exceeds 256 KiB bridge limit"},
						},
					}).Encode()
					if encErr != nil {
						b.cfg.Logf("terminal bridge encode rpc_resp fallback error: %v", encErr)
						return
					}
				}
				if err := bc.writeFrame(wsOpcodeText, raw); err != nil {
					cancelSess()
				}
			}()
		case "attach_open":
			open := frame.AttachOpen
			aCtx, aCancel := context.WithCancel(sessCtx)
			var slot *activeBridgeStream
			streamsMu.Lock()
			_, dup := streams[open.StreamID]
			atCap := len(streams) >= maxConcurrentStreams
			if !dup && !atCap {
				// Reserve slot synchronously before launching worker or processing subsequent attach_close.
				slot = &activeBridgeStream{interactive: open.Interactive, cancel: aCancel}
				streams[open.StreamID] = slot
			}
			streamsMu.Unlock()
			if dup || atCap {
				aCancel()
				if err := bc.writeBridgeJSON(&proto.BridgeFrame{
					Kind: "attach_ready",
					AttachReady: &proto.BridgeAttachReady{
						StreamID: open.StreamID,
						Error:    &proto.BridgeRpcError{Status: 503, Kind: "busy", Message: "node concurrent attach limit exceeded"},
					},
				}); err != nil {
					cancelSess()
					return err
				}
				return nil
			}
			wg.Add(1)
			go func(open *proto.BridgeAttachOpen, aCtx context.Context, aCancel context.CancelFunc, slot *activeBridgeStream) {
				defer wg.Done()
				releaseReservation := func() {
					streamsMu.Lock()
					if streams[open.StreamID] == slot {
						delete(streams, open.StreamID)
					}
					streamsMu.Unlock()
					aCancel()
				}
				if aCtx.Err() != nil {
					releaseReservation()
					return
				}

				oCtx, oCancel := context.WithTimeout(aCtx, 8*time.Second)
				var (
					obs          ObserveStream
					iStream      InteractiveStream
					resizeNotify bool
					rpcErr       *proto.BridgeRpcError
				)
				if open.Interactive {
					if open.Scope != proto.BridgeScopeAll {
						rpcErr = &proto.BridgeRpcError{Status: 403, Kind: "forbidden_external", Message: "interactive ttyd requires full owner access"}
					} else if ib, ok := b.cfg.Backend.(InteractiveAttachBackend); ok {
						iStream, resizeNotify, rpcErr = ib.OpenInteractiveAttach(oCtx, open.Local, open.Scope, open.Cols, open.Rows)
						if rpcErr == nil {
							if iStream == nil {
								rpcErr = &proto.BridgeRpcError{Status: 500, Kind: "internal", Message: "interactive backend returned nil stream"}
							} else {
								obs = iStream
							}
						}
					} else {
						rpcErr = &proto.BridgeRpcError{Status: 409, Kind: "unsupported_interactive", Message: "node backend does not support interactive attach"}
					}
				} else {
					obs, resizeNotify, rpcErr = b.cfg.Backend.OpenObserveAttach(oCtx, open.Local, open.Scope, open.Cols, open.Rows)
				}
				oCancel()
				if rpcErr != nil {
					shouldReply := aCtx.Err() == nil && sessCtx.Err() == nil
					releaseReservation()
					if shouldReply {
						if err := bc.writeBridgeJSON(&proto.BridgeFrame{
							Kind: "attach_ready",
							AttachReady: &proto.BridgeAttachReady{
								StreamID: open.StreamID,
								Error:    rpcErr,
							},
						}); err != nil {
							cancelSess()
						}
					}
					return
				}

				streamsMu.Lock()
				if streams[open.StreamID] != slot || aCtx.Err() != nil {
					if streams[open.StreamID] == slot {
						delete(streams, open.StreamID)
					}
					streamsMu.Unlock()
					aCancel()
					_ = obs.Close()
					return
				}
				slot.stream = obs
				slot.iStream = iStream
				streamsMu.Unlock()

				if err := bc.writeBridgeJSON(&proto.BridgeFrame{
					Kind: "attach_ready",
					AttachReady: &proto.BridgeAttachReady{
						StreamID:            open.StreamID,
						ResizeNotifications: resizeNotify,
					},
				}); err != nil {
					releaseReservation()
					_ = obs.Close()
					cancelSess()
					return
				}

				defer func() {
					releaseReservation()
					_ = obs.Close()
				}()

				for {
					pkt, err := obs.NextFrame(aCtx)
					if err != nil {
						reason := "herdr stream closed"
						if err != io.EOF && aCtx.Err() == nil {
							reason = err.Error()
						}
						if sessCtx.Err() == nil {
							slot.sendClose(bc, open.StreamID, reason)
						}
						return
					}
					if pkt.WireType == proto.WireClose {
						reason := strings.TrimSpace(string(pkt.Payload))
						slot.sendClose(bc, open.StreamID, reason)
						return
					}
					bin, err := proto.EncodeBridgeBinaryFrame(open.StreamID, pkt.WireType, pkt.Payload)
					if err != nil {
						return
					}
					if err := bc.writeFrame(wsOpcodeBinary, bin); err != nil {
						cancelSess()
						return
					}
				}
			}(open, aCtx, aCancel, slot)
		case "attach_credit":
			cr := frame.AttachCredit
			streamsMu.Lock()
			st := streams[cr.StreamID]
			var (
				obs       ObserveStream
				cancelObs context.CancelFunc
			)
			if st != nil {
				obs = st.stream
				cancelObs = st.cancel
			}
			streamsMu.Unlock()
			if obs != nil {
				if err := obs.SendCredit(cr.Bytes); err != nil {
					if cancelObs != nil {
						cancelObs()
					}
					_ = obs.Close()
				}
			}
		case "attach_close":
			cl := frame.AttachClose
			streamsMu.Lock()
			st := streams[cl.StreamID]
			delete(streams, cl.StreamID)
			var (
				obs       ObserveStream
				cancelObs context.CancelFunc
			)
			if st != nil {
				obs = st.stream
				cancelObs = st.cancel
			}
			streamsMu.Unlock()
			if cancelObs != nil {
				cancelObs()
			}
			if obs != nil {
				_ = obs.Close()
			}
		}
		return nil
	}

	abortStream := func(streamID string, st *activeBridgeStream, reason string) {
		streamsMu.Lock()
		if streams[streamID] == st {
			delete(streams, streamID)
		}
		streamsMu.Unlock()
		if reason != "" && sessCtx.Err() == nil {
			st.sendClose(bc, streamID, reason)
		} else {
			st.closeOnce.Do(func() {})
		}
		if st.cancel != nil {
			st.cancel()
		}
		if st.stream != nil {
			_ = st.stream.Close()
		}
	}

	handleInboundBinary := func(payload []byte) error {
		streamID, wireType, pl, err := proto.DecodeBridgeBinaryFrame(payload)
		if err != nil {
			return fmt.Errorf("invalid gateway binary frame: %w", err)
		}
		streamsMu.Lock()
		st := streams[streamID]
		var (
			obs     ObserveStream
			iStream InteractiveStream
			inter   bool
		)
		if st != nil {
			obs = st.stream
			iStream = st.iStream
			inter = st.interactive
		}
		streamsMu.Unlock()
		if st == nil || obs == nil {
			return nil
		}
		if !inter || iStream == nil {
			abortStream(streamID, st, "protocol_error: inbound binary forbidden on observe stream")
			return nil
		}
		switch wireType {
		case proto.WireInput:
			if err := iStream.WriteInput(pl); err != nil {
				abortStream(streamID, st, "interactive input failed")
			}
		case proto.WireResize:
			cols := binary.LittleEndian.Uint16(pl[0:2])
			rows := binary.LittleEndian.Uint16(pl[2:4])
			if cols < 1 {
				cols = 1
			} else if cols > 500 {
				cols = 500
			}
			if rows < 1 {
				rows = 1
			} else if rows > 500 {
				rows = 500
			}
			if err := iStream.Resize(cols, rows); err != nil {
				abortStream(streamID, st, "interactive resize failed")
			}
		case proto.WireCredit:
			if err := iStream.SendCredit(binary.LittleEndian.Uint32(pl[0:4])); err != nil {
				abortStream(streamID, st, "credit failed")
			}
		case proto.WireClose:
			abortStream(streamID, st, "")
		default:
			abortStream(streamID, st, "protocol_error: unsupported binary wire_type")
		}
		return nil
	}

	for {
		op, payload, err := bc.readMessage(b.cfg.StaleTimeout)
		if err != nil {
			return err
		}
		switch op {
		case wsOpcodePing:
			_ = bc.writeFrame(wsOpcodePong, payload)
		case wsOpcodePong:
		case wsOpcodeClose:
			_ = bc.writeFrame(wsOpcodeClose, nil)
			return io.EOF
		case wsOpcodeText:
			if err := handleInboundText(payload); err != nil {
				return err
			}
		case wsOpcodeBinary:
			if err := handleInboundBinary(payload); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported ws opcode 0x%x", op)
		}
	}
}

func rpcWaitBudget(cmd proto.BridgeRpcCommand) time.Duration {
	const base = 10 * time.Second
	switch cmd.Method {
	case "terminal.send":
		if cmd.WaitTimeoutMs != nil {
			ms := *cmd.WaitTimeoutMs
			if ms > 120_000 {
				ms = 120_000
			}
			return time.Duration(ms)*time.Millisecond + base
		}
	case "terminal.interrupt":
		ms := uint64(defaultInterruptWait / time.Millisecond)
		if cmd.InterruptTimeoutMs != nil {
			ms = *cmd.InterruptTimeoutMs
		}
		if ms > 120_000 {
			ms = 120_000
		}
		return time.Duration(ms)*time.Millisecond + base
	case "terminal.wait":
		ms := cmd.WaitMs
		if ms > 120_000 {
			ms = 120_000
		}
		return time.Duration(ms)*time.Millisecond + base
	}
	return base
}

func fitInventoryFrame(seq uint64, items []proto.NodeTerminalSummary) ([]byte, int, error) {
	work := make([]proto.NodeTerminalSummary, len(items))
	copy(work, items)
	for i := range work {
		work[i].Normalize()
	}
	if len(work) > proto.MaxTerminalsPerPush {
		work = work[:proto.MaxTerminalsPerPush]
	}
	encodeSlice := func(slice []proto.NodeTerminalSummary) ([]byte, error) {
		return (&proto.BridgeFrame{
			Kind: "inventory",
			Inventory: &proto.TerminalInventoryPush{
				Seq:       seq,
				Terminals: slice,
			},
		}).Encode()
	}
	if raw, err := encodeSlice(work); err == nil {
		return raw, len(work), nil
	}
	candidates := make([]proto.NodeTerminalSummary, 0, len(work))
	candSizes := make([]int, 0, len(work))
	for i := range work {
		b, err := json.Marshal(&work[i])
		if err != nil || len(b) >= proto.MaxBridgeWSPayload {
			continue
		}
		candidates = append(candidates, work[i])
		candSizes = append(candSizes, len(b))
	}
	if len(candidates) == 0 {
		raw, err := encodeSlice([]proto.NodeTerminalSummary{})
		return raw, 0, err
	}
	if len(candidates) < len(work) {
		if raw, err := encodeSlice(candidates); err == nil {
			return raw, len(candidates), nil
		}
	}
	lo, hi := 0, len(candidates)
	var bestRaw []byte
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if raw, err := encodeSlice(candidates[:mid]); err == nil {
			lo = mid
			bestRaw = raw
		} else {
			hi = mid - 1
		}
	}
	kept := make([]proto.NodeTerminalSummary, 0, len(candidates))
	kept = append(kept, candidates[:lo]...)
	for i := lo; i < len(candidates); i++ {
		if bestRaw != nil && len(bestRaw)+candSizes[i] > proto.MaxBridgeWSPayload {
			continue
		}
		kept = append(kept, candidates[i])
		if raw, err := encodeSlice(kept); err == nil {
			bestRaw = raw
		} else {
			kept = kept[:len(kept)-1]
		}
	}
	if bestRaw != nil {
		return bestRaw, len(kept), nil
	}
	raw, err := encodeSlice([]proto.NodeTerminalSummary{})
	return raw, 0, err
}

func encodeSnapshotResponse(
	reqID string,
	snap *proto.RemoteRawSnapshot,
	rpcErr *proto.BridgeRpcError,
) ([]byte, error) {
	encodeResp := func(s *proto.RemoteRawSnapshot, errVal *proto.BridgeRpcError) ([]byte, error) {
		return (&proto.BridgeFrame{
			Kind: "snapshot_resp",
			SnapshotResp: &proto.BridgeSnapshotResponse{
				ID:       reqID,
				Snapshot: s,
				Error:    errVal,
			},
		}).Encode()
	}
	if raw, err := encodeResp(snap, rpcErr); err == nil {
		return raw, nil
	}
	if snap != nil && snap.RawText != nil {
		if raw, ok := truncateSnapshotTextToBudget(*snap, func(cand *proto.RemoteRawSnapshot) ([]byte, error) {
			return encodeResp(cand, nil)
		}); ok {
			return raw, nil
		}
	}
	return encodeResp(nil, &proto.BridgeRpcError{
		Status:  502,
		Kind:    "snapshot_too_large",
		Message: "encoded terminal snapshot exceeds 256 KiB bridge limit",
	})
}

func truncateSnapshotTextToBudget(
	base proto.RemoteRawSnapshot,
	encode func(*proto.RemoteRawSnapshot) ([]byte, error),
) ([]byte, bool) {
	if base.RawText == nil {
		return nil, false
	}
	full := strings.ToValidUTF8(*base.RawText, "")
	why := "snapshot truncated to fit 256 KiB wire budget"
	cand := base
	cand.RawVT = nil
	cand.Complete = false
	cand.Why = &why

	ends := utf8PrefixEnds(full)
	lo, hi := 0, len(ends)-1
	var best []byte
	for lo <= hi {
		mid := lo + (hi-lo)/2
		txt := full[:ends[mid]]
		cand.RawText = &txt
		if raw, err := encode(&cand); err == nil {
			best = raw
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best, best != nil
}

func utf8PrefixEnds(s string) []int {
	ends := make([]int, 0, len(s)+1)
	ends = append(ends, 0)
	for i := range s {
		if i > 0 {
			ends = append(ends, i)
		}
	}
	ends = append(ends, len(s))
	return ends
}
