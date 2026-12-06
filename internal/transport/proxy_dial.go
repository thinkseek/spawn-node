package transport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DialTimeout bounds the TCP (and proxy CONNECT) establishment phase of a
// raw bridge dial. The WebSocket upgrade itself has its own deadline.
const DialTimeout = 10 * time.Second

// Tunnel is a dialed TCP connection toward a gateway URL. When Proxy is
// non-nil the connection is to the proxy: for an https target the CONNECT
// tunnel has already been established and Conn is the raw end-to-end
// tunnel (the caller layers TLS); for an http target the caller must send
// an absolute-form request target. When Proxy is nil Conn is a direct
// connection to u.Host.
type Tunnel struct {
	Conn  net.Conn
	Proxy *url.URL
}

// DialTunnel dials the TCP endpoint named by u, routing through the proxy
// returned by proxyFor (pass nil to use http.ProxyFromEnvironment). The
// resolver has the same signature as http.Transport.Proxy, so the raw
// terminal-bridge WebSocket dialer uses exactly the proxy configuration of
// the signed HTTP client and cannot bypass HTTP(S)_PROXY settings.
//
// For https URLs through a proxy it performs the RFC 9110 CONNECT handshake
// (including Proxy-Authorization when the proxy URL carries userinfo) and
// returns the tunnel; any bytes the CONNECT response reader buffered are
// replayed through the returned connection so the subsequent TLS handshake
// cannot lose them.
func DialTunnel(ctx context.Context, u *url.URL, proxyFor func(*http.Request) (*url.URL, error)) (*Tunnel, error) {
	if u == nil || u.Host == "" {
		return nil, fmt.Errorf("dial tunnel: missing target host")
	}
	if proxyFor == nil {
		proxyFor = http.ProxyFromEnvironment
	}
	proxyURL, err := proxyFor(&http.Request{URL: u})
	if err != nil {
		return nil, fmt.Errorf("dial tunnel: proxy resolution: %w", err)
	}
	dialer := &net.Dialer{Timeout: DialTimeout, KeepAlive: 30 * time.Second}
	// URLs without an explicit port imply the scheme default; the raw
	// dialer (unlike http.Transport) does not add it for us.
	targetHost := canonicalAuthority(u)
	if proxyURL == nil {
		conn, err := dialer.DialContext(ctx, "tcp", targetHost)
		if err != nil {
			return nil, err
		}
		return &Tunnel{Conn: conn}, nil
	}
	proxyHost := canonicalAuthority(proxyURL)
	conn, err := dialer.DialContext(ctx, "tcp", proxyHost)
	if err != nil {
		return nil, fmt.Errorf("dial tunnel: connect to proxy %s: %w", proxyHost, err)
	}
	if u.Scheme != "https" {
		// Plain HTTP through a proxy: the handshake request is sent in
		// absolute form on this connection; no CONNECT.
		return &Tunnel{Conn: conn, Proxy: proxyURL}, nil
	}
	tunneled, err := connectProxy(ctx, conn, targetHost, proxyURL)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &Tunnel{Conn: tunneled, Proxy: proxyURL}, nil
}

// canonicalAuthority returns host:port with the scheme's default port
// appended when the URL authority omits a port. IPv6 hosts are bracketed
// correctly by net.JoinHostPort.
func canonicalAuthority(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	port := "80"
	if strings.EqualFold(u.Scheme, "https") {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// bufferedConn replays bytes already consumed from the underlying conn by a
// bufio.Reader before delegating to it.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// connectProxy sends CONNECT host to the proxy and waits for a 2xx reply.
func connectProxy(ctx context.Context, conn net.Conn, targetHost string, proxyURL *url.URL) (net.Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		defer conn.SetDeadline(time.Time{})
	} else {
		_ = conn.SetDeadline(time.Now().Add(DialTimeout))
		defer conn.SetDeadline(time.Time{})
	}
	var req bytes.Buffer
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetHost, targetHost)
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + password))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	req.WriteString("Proxy-Connection: keep-alive\r\n\r\n")
	if _, err := conn.Write(req.Bytes()); err != nil {
		return nil, fmt.Errorf("proxy CONNECT %s: write: %w", targetHost, err)
	}
	br := bufio.NewReaderSize(conn, 4096)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("proxy CONNECT %s: read reply: %w", targetHost, err)
	}
	// A successful CONNECT reply has no framed body: the connection itself
	// becomes the tunnel. Do NOT drain resp.Body — reading it would block
	// until the tunnel closes. Closing the lazy body reader is enough.
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("proxy CONNECT %s: unexpected status %d", targetHost, resp.StatusCode)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}
