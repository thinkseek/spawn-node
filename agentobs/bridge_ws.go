package agentobs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	wsOpCont   byte = 0x0
	wsOpText   byte = 0x1
	wsOpBinary byte = 0x2
	wsOpClose  byte = 0x8
	wsOpPing   byte = 0x9
	wsOpPong   byte = 0xA
)

var errBridgeBeatFirst = errors.New("bridge upgrade: beat_first")

type wsConn struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
	closed  bool
}

func dialBridgeWS(ctx context.Context, gw *transport.Gateway, signer Signer, primary ed25519.PublicKey) (*wsConn, error) {
	if gw == nil || signer == nil || len(primary) == 0 {
		return nil, errors.New("bridge dial: missing gateway, signer, or primary key")
	}
	rawURL, err := gw.URL(proto.TerminalBridgePath)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Route the raw WebSocket dial through the same proxy resolver as the
	// signed HTTP client: the tuned default transport uses
	// http.ProxyFromEnvironment (HTTP_PROXY/HTTPS_PROXY/NO_PROXY), and a
	// caller-supplied transport may carry its own Proxy func. The previous
	// net.Dialer("tcp", host) bypassed proxies entirely.
	proxyFor := http.ProxyFromEnvironment
	if tr, ok := gw.Client.Transport.(*http.Transport); ok && tr.Proxy != nil {
		proxyFor = tr.Proxy
	}
	tunnel, err := transport.DialTunnel(dialCtx, u, proxyFor)
	if err != nil {
		return nil, err
	}
	conn := tunnel.Conn
	if u.Scheme == "https" {
		tlsCfg := gw.TLSConfig()
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = u.Hostname()
		}
		tlsCfg.NextProtos = []string{"http/1.1"}
		tc := tls.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(dialCtx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tc
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(nonce[:])
	signTarget := u.RequestURI()
	if signTarget == "" {
		signTarget = proto.TerminalBridgePath
	}
	signedReq, err := signer.NewRequest(http.MethodGet, signTarget, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Through a plain-HTTP proxy the request target must be absolute-form;
	// after a CONNECT tunnel (https) or on a direct dial it stays origin-form.
	requestTarget := signTarget
	if tunnel.Proxy != nil && u.Scheme == "http" {
		requestTarget = u.String()
	}
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: %s\r\n",
		requestTarget, u.Host, secKey, proto.BridgeWSSubprotocol)
	_ = signedReq.Headers().Write(&reqBuf)
	reqBuf.WriteString("\r\n")
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := proto.VerifyBridgeUpgrade(primary, signedReq.Envelope, resp.StatusCode, resp.Header, secKey); err != nil {
		var body []byte
		if resp.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
		_ = conn.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			var refusal struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(body, &refusal)
			if resp.StatusCode == http.StatusConflict && refusal.Error == "beat_first" {
				return nil, fmt.Errorf("%w (status %d)", errBridgeBeatFirst, resp.StatusCode)
			}
			if refusal.Error != "" {
				return nil, fmt.Errorf("bridge upgrade failed (status %d %s)", resp.StatusCode, refusal.Error)
			}
		}
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &wsConn{conn: conn, br: br}, nil
}

func (c *wsConn) Close() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	_ = c.writeFrameLocked(wsOpClose, []byte{0x03, 0xe8})
	_ = c.conn.Close()
}

func (c *wsConn) WriteText(p []byte) error   { return c.WriteFrame(wsOpText, p) }
func (c *wsConn) WriteBinary(p []byte) error { return c.WriteFrame(wsOpBinary, p) }

func (c *wsConn) WriteFrame(op byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.writeFrameLocked(op, payload)
}

func (c *wsConn) writeFrameLocked(op byte, payload []byte) error {
	if len(payload) > proto.MaxBridgeWSPayload {
		return errors.New("ws write exceeds cap")
	}
	var hdr [14]byte
	hdr[0] = 0x80 | (op & 0x0f)
	idx := 2
	switch n := len(payload); {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n <= 0xffff:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	copy(hdr[idx:idx+4], mask[:])
	idx += 4
	frame := make([]byte, idx+len(payload))
	copy(frame[:idx], hdr[:idx])
	for i, b := range payload {
		frame[idx+i] = b ^ mask[i%4]
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(frame)
	return err
}

func (c *wsConn) ReadMessage(maxPayload int) (byte, []byte, error) {
	var msgOp byte
	var msgBuf []byte
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		fin, op, pl, err := c.readFrame(maxPayload)
		if err != nil {
			return 0, nil, err
		}
		switch op {
		case wsOpClose:
			return 0, nil, io.EOF
		case wsOpPing:
			_ = c.WriteFrame(wsOpPong, pl)
		case wsOpPong:
		case wsOpText, wsOpBinary:
			if msgOp != 0 {
				return 0, nil, errors.New("ws: interleaved frame")
			}
			if fin {
				return op, pl, nil
			}
			msgOp, msgBuf = op, append(msgBuf, pl...)
		case wsOpCont:
			if msgOp == 0 || len(msgBuf)+len(pl) > maxPayload {
				return 0, nil, errors.New("ws: invalid continuation")
			}
			msgBuf = append(msgBuf, pl...)
			if fin {
				return msgOp, msgBuf, nil
			}
		default:
			return 0, nil, fmt.Errorf("ws: bad opcode %d", op)
		}
	}
}

func (c *wsConn) readFrame(maxPayload int) (bool, byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(c.br, h[:]); err != nil {
		return false, 0, nil, err
	}
	if h[0]&0x70 != 0 || h[1]&0x80 != 0 {
		return false, 0, nil, errors.New("ws: invalid flags or masked server frame")
	}
	fin, op, length := h[0]&0x80 != 0, h[0]&0x0f, int(h[1]&0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = int(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		if u := binary.BigEndian.Uint64(ext[:]); u > uint64(maxPayload) {
			return false, 0, nil, errors.New("ws: frame exceeds max")
		} else {
			length = int(u)
		}
	}
	if (op >= 0x8 && (!fin || length > 125)) || length > maxPayload {
		return false, 0, nil, errors.New("ws: frame cap violation")
	}
	pl := make([]byte, length)
	_, err := io.ReadFull(c.br, pl)
	return fin, op, pl, err
}
