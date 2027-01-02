// Package transport sends signed requests to the gateway over outbound
// HTTPS. It never listens.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// Gateway is the gateway's base URL: scheme, host and an optional public
// prefix that the gateway strips before checking the signed target.
type Gateway struct {
	base   url.URL
	Client *http.Client
}

// TLSConfig returns a shallow clone of the gateway client's TLSConfig when configured.
func (g *Gateway) TLSConfig() *tls.Config {
	if g == nil || g.Client == nil || g.Client.Transport == nil {
		return nil
	}
	if tr, ok := g.Client.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
		return tr.TLSClientConfig.Clone()
	}
	return nil
}

// CloneTransport returns a Gateway for the same base URL with its own
// *http.Client and cloned *http.Transport so bulk artifact downloads do not
// contend with control-plane heartbeats on a shared connection pool.
func (g *Gateway) CloneTransport() *Gateway {
	if g == nil {
		return nil
	}
	var c http.Client
	if g.Client != nil {
		c = *g.Client
	}
	switch tr := c.Transport.(type) {
	case *http.Transport:
		if tr != nil {
			c.Transport = tr.Clone()
		} else {
			c.Transport = DefaultTransport()
		}
	case nil:
		c.Transport = DefaultTransport()
	default:
		// Preserve non-*http.Transport custom RoundTrippers as-is.
	}
	return &Gateway{base: g.base, Client: &c}
}

// ParseGateway accepts https://host[:port][/prefix]. Plain http is
// accepted only for a loopback host (tests and a local gateway).
func ParseGateway(raw string, client *http.Client) (*Gateway, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("gateway URL: %w", err)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return nil, errors.New("gateway URL: want scheme://host[:port][/prefix], no credentials, query or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("gateway URL: plain http only to a loopback host")
		}
	default:
		return nil, fmt.Errorf("gateway URL: scheme %q", u.Scheme)
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = ""
	if strings.ContainsAny(u.Path, "%?#") {
		return nil, errors.New("gateway URL: prefix must be plain")
	}
	if client == nil {
		client = &http.Client{Transport: DefaultTransport()}
	}
	return &Gateway{base: *u, Client: client}, nil
}

// DefaultTransport builds the node's tuned outbound HTTP transport for the
// 100x-network track: large connection pools so parallel CAS batch and
// segmented artifact requests do not queue on a few idle conns, HTTP/2
// forced even when a custom TLS config is present, enlarged socket buffers
// for high-BDP links, and the environment proxy resolver
// (HTTP_PROXY/HTTPS_PROXY/NO_PROXY via http.ProxyFromEnvironment).
// DisableCompression stays on: CAS and artifact payloads are already
// compressed/encoded content and the wire contract pins Accept-Encoding:
// identity.
func DefaultTransport() *http.Transport {
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		// Clone preserves the stdlib dialer (happy-eyeballs, keep-alives)
		// and the default HTTP/2 configuration.
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = http.ProxyFromEnvironment
	tr.MaxIdleConns = 64
	tr.MaxIdleConnsPerHost = 32
	tr.MaxConnsPerHost = 32
	tr.ForceAttemptHTTP2 = true
	tr.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: 15 * time.Second,
		PingTimeout:     5 * time.Second,
	}
	tr.ReadBufferSize = 256 << 10
	tr.WriteBufferSize = 256 << 10
	tr.IdleConnTimeout = 180 * time.Second
	tr.DisableCompression = true
	return tr
}

// Result is one answer as received: status, headers and at most
// limit bytes of body (Truncated set when there was more).
type Result struct {
	Status    int
	Header    http.Header
	Body      []byte
	Truncated bool
}

// ResetIdleConnections drops pooled idle connections (including stalled
// HTTP/2 sessions) so the next request dials a fresh TCP/TLS connection.
func (g *Gateway) ResetIdleConnections() {
	if g == nil || g.Client == nil {
		return
	}
	g.Client.CloseIdleConnections()
}

// URL is the absolute URL a signed target is sent to.
func (g *Gateway) URL(target string) (string, error) {
	u := g.base
	path, query, _ := strings.Cut(target, "?")
	u.Path = g.base.Path + path
	u.RawQuery = query
	if got := u.RequestURI(); got != g.base.Path+target {
		return "", fmt.Errorf("target %q would be sent as %q", target, got)
	}
	return u.String(), nil
}

// Do sends a signed request with a whole-request timeout and reads at most
// limit bytes of the answer.
func (g *Gateway) Do(ctx context.Context, r *proto.SignedRequest, timeout time.Duration, limit int64) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if len(r.Body) > 0 {
		body = bytes.NewReader(r.Body)
	}
	resp, err := g.send(ctx, r, body, int64(len(r.Body)), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return readLimited(resp, limit)
}

func readLimited(resp *http.Response, limit int64) (*Result, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	res := &Result{Status: resp.StatusCode, Header: resp.Header, Body: b}
	if int64(len(b)) > limit {
		res.Body, res.Truncated = b[:limit], true
	}
	return res, nil
}

func (g *Gateway) send(ctx context.Context, r *proto.SignedRequest, body io.Reader, length int64, extra http.Header) (*http.Response, error) {
	u, err := g.URL(r.Path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = length
	}
	for k, v := range extra {
		req.Header[k] = v
	}
	for k, v := range r.Headers() {
		req.Header[k] = v
	}
	req.Header.Set("Accept-Encoding", "identity")
	switch r.Method {
	case http.MethodPost:
		req.Header.Set("Content-Type", "application/json")
	case http.MethodPut:
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	return g.Client.Do(req)
}

// Open sends a signed GET and returns the streaming answer (the caller
// closes its body). extra headers (Range) are added; the envelope's five
// headers cannot be overridden by them. ctx bounds the whole exchange,
// including reading the body.
func (g *Gateway) Open(ctx context.Context, r *proto.SignedRequest, extra http.Header) (*http.Response, error) {
	if r.Method != "GET" {
		return nil, errors.New("Open: GET only")
	}
	return g.send(ctx, r, nil, 0, extra)
}

// PostStream sends a signed POST whose body is streamed from body
// (length bytes, Content-Length set). The request is abandoned when no
// byte has moved for noProgress, in either direction. At most limit bytes
// of the answer are read.
func (g *Gateway) PostStream(ctx context.Context, r *proto.SignedRequest, body io.Reader, length int64, noProgress time.Duration, limit int64) (*Result, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := NewProgress(cancel, noProgress)
	defer p.Stop()
	resp, err := g.send(ctx, r, p.Reader(body), length, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	resp.Body = io.NopCloser(p.Reader(resp.Body))
	return readLimited(resp, limit)
}

// Progress cancels an exchange when no byte has moved for a while (the
// "30 s without progress" timeouts of section 3.2).
type Progress struct {
	t *time.Timer
	d time.Duration
}

// NewProgress arms a timer that calls cancel after d without progress.
func NewProgress(cancel context.CancelFunc, d time.Duration) *Progress {
	if d <= 0 {
		d = 30 * time.Second
	}
	return &Progress{t: time.AfterFunc(d, cancel), d: d}
}

// Stop disarms the timer.
func (p *Progress) Stop() { p.t.Stop() }

// Reader wraps r so that every byte read re-arms the timer.
func (p *Progress) Reader(r io.Reader) io.Reader { return &progressReader{r, p} }

type progressReader struct {
	r io.Reader
	p *Progress
}

func (pr *progressReader) Read(b []byte) (int, error) {
	n, err := pr.r.Read(b)
	if n > 0 {
		pr.p.t.Reset(pr.p.d)
	}
	return n, err
}
