package agentobs

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// TestDialBridgeWSThroughHTTPProxy proves the raw terminal-bridge WebSocket
// dialer honors the HTTP client's proxy configuration (the tuned default
// transport sets http.ProxyFromEnvironment): the handshake must traverse the
// proxy using an absolute-form request target and complete the signed 101.
// Before the proxy-aware DialTunnel fix the dialer opened a direct TCP
// connection to the gateway and the proxy saw nothing.
func TestDialBridgeWSThroughHTTPProxy(t *testing.T) {
	nodePub, nodePriv, _ := ed25519.GenerateKey(nil)
	gwPub, gwPriv, _ := ed25519.GenerateKey(nil)
	signer := &stubSigner{priv: nodePriv, nodeID: proto.SHA256Hex(nodePub), boot: strings.Repeat("b", 32)}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A real proxy forwards origin-form; normalize anyway so the test
		// also tolerates an absolute target arriving verbatim.
		target := r.RequestURI
		if u, err := url.ParseRequestURI(target); err == nil && u.IsAbs() {
			target = u.RequestURI()
		}
		rawReq := &proto.RawRequest{Method: r.Method, Target: target, Header: r.Header}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			t.Errorf("backend CheckRequest: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		st := uint64(1795600000123)
		sig, _ := (proto.RespInput{Status: 101, NodeID: env.NodeID, BootID: env.BootID, Seq: env.Seq,
			ServerTimeMs: st, BodySHA256Hex: proto.EmptySHA256Hex}).Sign(gwPriv)
		h := w.Header()
		h.Set("Upgrade", "websocket")
		h.Set("Connection", "Upgrade")
		h.Set("Sec-WebSocket-Accept", proto.WSAcceptKey(r.Header.Get("Sec-WebSocket-Key")))
		h.Set("Sec-WebSocket-Protocol", proto.BridgeWSSubprotocol)
		h.Set(proto.HeaderPrimaryKey, proto.KeyID(gwPub))
		h.Set(proto.HeaderPrimarySig, sig)
		h.Set(proto.HeaderServerTimeMs, "1795600000123")
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
		_ = h.Write(rw)
		_, _ = rw.WriteString("\r\n")
		_ = rw.Flush()
		// The dialer does not send a WS frame during dial; give the client
		// time to close, then exit.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		_, _ = conn.Read(buf)
	}))
	defer backend.Close()

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	rp := httputil.NewSingleHostReverseProxy(backendURL)
	var proxyHits atomic.Int32
	var sawAbsolute atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if strings.HasPrefix(r.RequestURI, "http://") || strings.HasPrefix(r.RequestURI, "https://") {
			sawAbsolute.Store(true)
		}
		rp.ServeHTTP(w, r)
	}))
	defer proxy.Close()

	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	// The Gateway's client transport carries the proxy resolver exactly like
	// transport.DefaultTransport (whose Proxy is http.ProxyFromEnvironment).
	gw, err := transport.ParseGateway(backend.URL, &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
	}})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, err := dialBridgeWS(ctx, gw, signer, gwPub)
	if err != nil {
		t.Fatalf("dialBridgeWS through proxy: %v", err)
	}
	ws.Close()

	if proxyHits.Load() != 1 {
		t.Fatalf("proxy handled %d requests, want exactly 1 (dial bypassed it?)", proxyHits.Load())
	}
	if !sawAbsolute.Load() {
		t.Fatal("proxy did not receive an absolute-form request target")
	}
}

// TestDialBridgeWSDirectStillWorks guards the no-proxy path after the dial
// refactor: a plain HTTP loopback gateway with a transport that has no Proxy
// must dial directly and complete the upgrade.
func TestDialBridgeWSDirectPlainHTTP(t *testing.T) {
	nodePub, nodePriv, _ := ed25519.GenerateKey(nil)
	gwPub, gwPriv, _ := ed25519.GenerateKey(nil)
	signer := &stubSigner{priv: nodePriv, nodeID: proto.SHA256Hex(nodePub), boot: strings.Repeat("b", 32)}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq := &proto.RawRequest{Method: r.Method, Target: r.RequestURI, Header: r.Header}
		env, err := proto.CheckRequest(rawReq, nodePub)
		if err != nil {
			t.Errorf("CheckRequest: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		st := uint64(1795600000123)
		sig, _ := (proto.RespInput{Status: 101, NodeID: env.NodeID, BootID: env.BootID, Seq: env.Seq,
			ServerTimeMs: st, BodySHA256Hex: proto.EmptySHA256Hex}).Sign(gwPriv)
		h := w.Header()
		h.Set("Upgrade", "websocket")
		h.Set("Connection", "Upgrade")
		h.Set("Sec-WebSocket-Accept", proto.WSAcceptKey(r.Header.Get("Sec-WebSocket-Key")))
		h.Set("Sec-WebSocket-Protocol", proto.BridgeWSSubprotocol)
		h.Set(proto.HeaderPrimaryKey, proto.KeyID(gwPub))
		h.Set(proto.HeaderPrimarySig, sig)
		h.Set(proto.HeaderServerTimeMs, "1795600000123")
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
		_ = h.Write(rw)
		_, _ = rw.WriteString("\r\n")
		_ = rw.Flush()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(make([]byte, 64))
	}))
	defer srv.Close()

	gw, err := transport.ParseGateway(srv.URL, &http.Client{Transport: &http.Transport{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, err := dialBridgeWS(ctx, gw, signer, gwPub)
	if err != nil {
		t.Fatalf("direct dialBridgeWS: %v", err)
	}
	ws.Close()
}
