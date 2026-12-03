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

	defaultInventoryInterval = 8 * time.Second
	defaultPingInterval      = 25 * time.Second
	defaultStaleTimeout      = 65 * time.Second
	defaultHandshakeTimeout  = 10 * time.Second
	defaultWriteTimeout      = 10 * time.Second
	maxConcurrentBridgeRPCs  = 16
	maxConcurrentStreams     = 32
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

// TerminalBridgeBackend provides local herdr-core discovery, snapshots, guarded RPCs, and observe streams.
type TerminalBridgeBackend interface {
	ListTerminals(ctx context.Context) ([]proto.NodeTerminalSummary, error)
	Snapshot(ctx context.Context, local string, scope proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError)
	ExecuteRPC(ctx context.Context, local string, scope proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError)
	OpenObserveAttach(ctx context.Context, local string, scope proto.BridgeScope, cols, rows uint16) (ObserveStream, bool, *proto.BridgeRpcError)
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
	var msgOp byte
	var assembled []byte
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(staleTimeout))
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		if masked {
			return 0, nil, errors.New("server ws frame must be unmasked")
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
		default:
			length = n
		}
		if uint64(len(assembled))+length > proto.MaxBridgeWSPayload {
			return 0, nil, errors.New("ws inbound payload exceeds 256 KiB cap")
		}
		chunk := make([]byte, int(length))
		if _, err := io.ReadFull(c.br, chunk); err != nil {
			return 0, nil, err
		}
		if opcode >= 0x8 {
			return opcode, chunk, nil
		}
		if opcode != wsOpcodeContinuation {
			if len(assembled) > 0 {
				return 0, nil, errors.New("unexpected non-continuation ws frame")
			}
			msgOp = opcode
		} else if len(assembled) == 0 && msgOp == 0 {
			return 0, nil, errors.New("unexpected orphan ws continuation frame")
		}
		assembled = append(assembled, chunk...)
		if fin {
			return msgOp, assembled, nil
		}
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
	stream ObserveStream
	cancel context.CancelFunc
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
		for _, s := range streams {
			s.cancel()
			_ = s.stream.Close()
		}
		streams = map[string]*activeBridgeStream{}
		streamsMu.Unlock()
		wg.Wait()
	}()

	sendInventory := func() error {
		lCtx, cancel := context.WithTimeout(sessCtx, 4*time.Second)
		items, err := b.cfg.Backend.ListTerminals(lCtx)
		cancel()
		if err != nil {
			return err
		}
		if items == nil {
			items = []proto.NodeTerminalSummary{}
		}
		for i := range items {
			items[i].Normalize()
		}
		if len(items) > proto.MaxTerminalsPerPush {
			items = items[:proto.MaxTerminalsPerPush]
		}
		return bc.writeBridgeJSON(&proto.BridgeFrame{
			Kind: "inventory",
			Inventory: &proto.TerminalInventoryPush{
				Seq:       invSeq.Add(1),
				Terminals: items,
			},
		})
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
				if err := bc.writeBridgeJSON(&proto.BridgeFrame{
					Kind: "snapshot_resp",
					SnapshotResp: &proto.BridgeSnapshotResponse{
						ID:       req.ID,
						Snapshot: snap,
						Error:    rpcErr,
					},
				}); err != nil {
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
				if err := bc.writeBridgeJSON(&proto.BridgeFrame{
					Kind: "rpc_resp",
					RpcResp: &proto.BridgeRpcResponse{
						ID:     req.ID,
						Result: res,
						Error:  rpcErr,
					},
				}); err != nil {
					cancelSess()
				}
			}()
		case "attach_open":
			open := frame.AttachOpen
			wg.Add(1)
			go func() {
				defer wg.Done()
				aCtx, aCancel := context.WithCancel(sessCtx)
				streamsMu.Lock()
				_, dup := streams[open.StreamID]
				atCap := len(streams) >= maxConcurrentStreams
				if !dup && !atCap {
					// Reserve slot without holding mutex during UDS handshake.
					streams[open.StreamID] = &activeBridgeStream{cancel: aCancel}
				}
				streamsMu.Unlock()
				if dup || atCap {
					aCancel()
					_ = bc.writeBridgeJSON(&proto.BridgeFrame{
						Kind: "attach_ready",
						AttachReady: &proto.BridgeAttachReady{
							StreamID: open.StreamID,
							Error:    &proto.BridgeRpcError{Status: 503, Kind: "busy", Message: "node concurrent attach limit exceeded"},
						},
					})
					return
				}
				releaseReservation := func() {
					streamsMu.Lock()
					delete(streams, open.StreamID)
					streamsMu.Unlock()
					aCancel()
				}

				oCtx, oCancel := context.WithTimeout(aCtx, 8*time.Second)
				obs, resizeNotify, rpcErr := b.cfg.Backend.OpenObserveAttach(oCtx, open.Local, open.Scope, open.Cols, open.Rows)
				oCancel()
				if rpcErr != nil {
					releaseReservation()
					if err := bc.writeBridgeJSON(&proto.BridgeFrame{
						Kind: "attach_ready",
						AttachReady: &proto.BridgeAttachReady{
							StreamID: open.StreamID,
							Error:    rpcErr,
						},
					}); err != nil {
						cancelSess()
					}
					return
				}

				streamsMu.Lock()
				cur := streams[open.StreamID]
				if cur == nil || aCtx.Err() != nil {
					delete(streams, open.StreamID)
					streamsMu.Unlock()
					aCancel()
					_ = obs.Close()
					return
				}
				cur.stream = obs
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
						if len(reason) > 200 {
							reason = reason[:200]
						}
						if sessCtx.Err() == nil {
							_ = bc.writeBridgeJSON(&proto.BridgeFrame{
								Kind: "attach_close",
								AttachClose: &proto.BridgeAttachClose{
									StreamID: open.StreamID,
									Reason:   reason,
								},
							})
						}
						return
					}
					if pkt.WireType == proto.WireClose {
						reason := strings.TrimSpace(string(pkt.Payload))
						if len(reason) > 200 {
							reason = reason[:200]
						}
						_ = bc.writeBridgeJSON(&proto.BridgeFrame{
							Kind: "attach_close",
							AttachClose: &proto.BridgeAttachClose{
								StreamID: open.StreamID,
								Reason:   reason,
							},
						})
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
			}()
		case "attach_credit":
			cr := frame.AttachCredit
			streamsMu.Lock()
			st := streams[cr.StreamID]
			streamsMu.Unlock()
			if st != nil && st.stream != nil {
				if err := st.stream.SendCredit(cr.Bytes); err != nil {
					st.cancel()
					_ = st.stream.Close()
				}
			}
		case "attach_close":
			cl := frame.AttachClose
			streamsMu.Lock()
			st := streams[cl.StreamID]
			delete(streams, cl.StreamID)
			streamsMu.Unlock()
			if st != nil {
				st.cancel()
				if st.stream != nil {
					_ = st.stream.Close()
				}
			}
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
			// Current control-plane does not push inbound binary frames to the node.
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
		if cmd.InterruptTimeoutMs != nil {
			ms := *cmd.InterruptTimeoutMs
			if ms > 120_000 {
				ms = 120_000
			}
			return time.Duration(ms)*time.Millisecond + base
		}
	case "terminal.wait":
		ms := cmd.WaitMs
		if ms > 120_000 {
			ms = 120_000
		}
		return time.Duration(ms)*time.Millisecond + base
	}
	return base
}
