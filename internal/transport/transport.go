// Package transport sends signed requests to the gateway over outbound
// HTTPS. It never listens.
package transport

import (
	"bytes"
	"context"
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
		client = &http.Client{}
	}
	return &Gateway{base: *u, Client: client}, nil
}

// Result is one answer as received: status, headers and at most
// limit bytes of body (Truncated set when there was more).
type Result struct {
	Status    int
	Header    http.Header
	Body      []byte
	Truncated bool
}

// Do sends a signed request with a whole-request timeout and reads at most
// limit bytes of the answer.
func (g *Gateway) Do(ctx context.Context, r *proto.SignedRequest, timeout time.Duration, limit int64) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	u := g.base
	path, query, _ := strings.Cut(r.Path, "?")
	u.Path = g.base.Path + path
	u.RawQuery = query
	if got := u.RequestURI(); got != g.base.Path+r.Path {
		return nil, fmt.Errorf("target %q would be sent as %q", r.Path, got)
	}
	var body io.Reader
	if len(r.Body) > 0 {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), body)
	if err != nil {
		return nil, err
	}
	for k, v := range r.Headers() {
		req.Header[k] = v
	}
	if r.Method == "POST" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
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
