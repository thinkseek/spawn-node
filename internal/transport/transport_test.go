package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func testSigner(t *testing.T) (ed25519.PrivateKey, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv, proto.KeyID(pub), "00000000000000018796a5b4c3d2e1f0"
}

func TestParseGatewayDefaultTransport(t *testing.T) {
	g, err := ParseGateway("https://spawn-gw.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	if g.Client == nil {
		t.Fatal("default Client is nil")
	}
	tr, ok := g.Client.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("default Transport = %T, want *http.Transport", g.Client.Transport)
	}
	if !tr.DisableCompression {
		t.Error("default Transport.DisableCompression = false, want true")
	}
	if tr.IdleConnTimeout != 180*time.Second {
		t.Errorf("default Transport.IdleConnTimeout = %v, want 180s", tr.IdleConnTimeout)
	}
	if tr.MaxIdleConns != 64 {
		t.Errorf("MaxIdleConns = %d, want 64", tr.MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != 32 {
		t.Errorf("MaxIdleConnsPerHost = %d, want 32", tr.MaxIdleConnsPerHost)
	}
	if tr.MaxConnsPerHost != 32 {
		t.Errorf("MaxConnsPerHost = %d, want 32", tr.MaxConnsPerHost)
	}
	if !tr.ForceAttemptHTTP2 {
		t.Error("ForceAttemptHTTP2 = false, want true")
	}
	if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout != 15*time.Second || tr.HTTP2.PingTimeout != 5*time.Second {
		t.Errorf("default Transport.HTTP2 = %+v, want SendPingTimeout=15s PingTimeout=5s", tr.HTTP2)
	}
	g.ResetIdleConnections()
	if tr.ReadBufferSize != 256<<10 {
		t.Errorf("ReadBufferSize = %d, want %d", tr.ReadBufferSize, 256<<10)
	}
	if tr.WriteBufferSize != 256<<10 {
		t.Errorf("WriteBufferSize = %d, want %d", tr.WriteBufferSize, 256<<10)
	}
	if tr.Proxy == nil {
		t.Error("default Transport.Proxy is nil, want http.ProxyFromEnvironment")
	}
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && tr == dt {
		t.Error("default Transport aliased http.DefaultTransport instead of cloning it")
	}
}

func TestDefaultTransportIsIndependentAndTuned(t *testing.T) {
	a := DefaultTransport()
	b := DefaultTransport()
	if a == b {
		t.Fatal("DefaultTransport returned a shared singleton")
	}
	if a.MaxConnsPerHost != 32 || b.MaxConnsPerHost != 32 {
		t.Fatal("tuning not applied")
	}
	// The proxy resolver must honor the environment for a non-loopback URL.
	// The inherited test environment may point at a local relay; either way
	// the resolver is the stdlib one and returns a URL or nil without error.
	u, _ := url.Parse("https://gateway.example/node/v1/terminal-bridge")
	if _, err := a.Proxy(&http.Request{URL: u}); err != nil {
		t.Fatalf("ProxyFromEnvironment: %v", err)
	}
}

func TestAcceptEncodingIdentityAcrossMethods(t *testing.T) {
	var (
		mu   sync.Mutex
		seen []struct {
			method string
			path   string
			ae     string
			rg     string
		}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		seen = append(seen, struct {
			method string
			path   string
			ae     string
			rg     string
		}{r.Method, r.RequestURI, r.Header.Get("Accept-Encoding"), r.Header.Get("Range")})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"v":1,"server_time_ms":1}`))
	}))
	defer srv.Close()

	priv, nodeID, bootID := testSigner(t)
	nowMs := uint64(time.Now().UnixMilli())

	for _, tc := range []struct {
		name   string
		client *http.Client
	}{
		{"default-client", nil},
		{"custom-client", &http.Client{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			seen = nil
			mu.Unlock()

			g, err := ParseGateway(srv.URL, tc.client)
			if err != nil {
				t.Fatal(err)
			}

			// 1. Do (POST /node/v1/heartbeat)
			reqDo, err := proto.NewSignedRequest(priv, "POST", "/node/v1/heartbeat", nodeID, bootID, 1, nowMs, []byte(`{"v":1}`))
			if err != nil {
				t.Fatal(err)
			}
			res, err := g.Do(context.Background(), reqDo, 5*time.Second, 1024)
			if err != nil || res.Status != 200 {
				t.Fatalf("Do: status=%v err=%v", res, err)
			}

			// 2. Open (GET /node/v1/artifacts/sha256:...) even if extra tries to set gzip.
			artPath := "/node/v1/artifacts/sha256:" + strings.Repeat("a", 64)
			reqOpen, err := proto.NewSignedRequest(priv, "GET", artPath, nodeID, bootID, 2, nowMs, nil)
			if err != nil {
				t.Fatal(err)
			}
			extra := http.Header{
				"Range":           []string{"bytes=0-3"},
				"Accept-Encoding": []string{"gzip"},
			}
			resp, err := g.Open(context.Background(), reqOpen, extra)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()

			// 3. PostStream (POST /node/v1/jobs/<id>/result)
			meta := []byte(`{"v":1,"job_id":"p3-test-0001","log_bytes":3}`)
			reqStream, err := proto.NewSignedRequest(priv, "POST", "/node/v1/jobs/p3-test-0001/result", nodeID, bootID, 3, nowMs, append(append([]byte(nil), meta...), '\n'))
			if err != nil {
				t.Fatal(err)
			}
			fullBody := append(append(append([]byte(nil), meta...), '\n'), []byte("abc")...)
			res, err = g.PostStream(context.Background(), reqStream, bytes.NewReader(fullBody), int64(len(fullBody)), 5*time.Second, 1024)
			if err != nil || res.Status != 200 {
				t.Fatalf("PostStream: status=%v err=%v", res, err)
			}

			mu.Lock()
			defer mu.Unlock()
			if len(seen) != 3 {
				t.Fatalf("got %d requests, want 3", len(seen))
			}
			for i, s := range seen {
				if s.ae != "identity" {
					t.Errorf("req[%d] (%s %s): Accept-Encoding=%q, want %q", i, s.method, s.path, s.ae, "identity")
				}
			}
			if seen[1].rg != "bytes=0-3" {
				t.Errorf("Open Range=%q, want %q", seen[1].rg, "bytes=0-3")
			}
		})
	}
}

func TestContentEncodingGzipNotMutated(t *testing.T) {
	plain := []byte(`{"v":1,"server_time_ms":1234567890}`)
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	gzipped := gzBuf.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Encoding"); got != "identity" {
			t.Errorf("wire Accept-Encoding = %q, want identity", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzipped)
	}))
	defer srv.Close()

	priv, nodeID, bootID := testSigner(t)
	nowMs := uint64(time.Now().UnixMilli())

	for _, tc := range []struct {
		name   string
		client *http.Client
	}{
		{"default-client", nil},
		{"custom-client", &http.Client{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := ParseGateway(srv.URL, tc.client)
			if err != nil {
				t.Fatal(err)
			}
			req, err := proto.NewSignedRequest(priv, "POST", "/node/v1/heartbeat", nodeID, bootID, 1, nowMs, []byte(`{"v":1}`))
			if err != nil {
				t.Fatal(err)
			}
			res, err := g.Do(context.Background(), req, 5*time.Second, 4096)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			if got := res.Header.Get("Content-Encoding"); got != "gzip" {
				t.Fatalf("Content-Encoding = %q, want %q (must not be silently stripped)", got, "gzip")
			}
			if !bytes.Equal(res.Body, gzipped) {
				t.Fatalf("body was mutated/gunzipped: got %d bytes, want %d raw gzip bytes", len(res.Body), len(gzipped))
			}
		})
	}
}

func TestCloneTransportIsolatesPoolAndPreservesConfig(t *testing.T) {
	if (*Gateway)(nil).CloneTransport() != nil {
		t.Fatal("nil Gateway.CloneTransport should return nil")
	}

	gDefault, err := ParseGateway("https://spawn-gw.example/pfx", nil)
	if err != nil {
		t.Fatal(err)
	}
	cDefault := gDefault.CloneTransport()
	if cDefault == gDefault || cDefault.Client == gDefault.Client || cDefault.Client.Transport == gDefault.Client.Transport {
		t.Fatal("CloneTransport did not create isolated Gateway, Client, and Transport")
	}
	uOrig, _ := gDefault.URL("/node/v1/heartbeat")
	uClone, _ := cDefault.URL("/node/v1/heartbeat")
	if uOrig != uClone {
		t.Fatalf("URL mismatch: %q vs %q", uOrig, uClone)
	}
	if tr, ok := cDefault.Client.Transport.(*http.Transport); !ok || !tr.DisableCompression || tr.IdleConnTimeout != 180*time.Second {
		t.Fatalf("unexpected cloned transport config: %+v", cDefault.Client.Transport)
	}

	gNilTr, err := ParseGateway("https://spawn-gw.example", &http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	cNilTr := gNilTr.CloneTransport()
	if tr, ok := cNilTr.Client.Transport.(*http.Transport); !ok || tr == nil || !tr.DisableCompression || tr.IdleConnTimeout != 180*time.Second {
		t.Fatalf("expected DefaultTransport fallback on nil Transport, got %+v", cNilTr.Client.Transport)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	baseClient := srv.Client()
	baseClient.Timeout = 7 * time.Second
	baseClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	gTLS, err := ParseGateway(srv.URL, baseClient)
	if err != nil {
		t.Fatal(err)
	}
	cTLS := gTLS.CloneTransport()
	if cTLS.Client.Timeout != 7*time.Second || cTLS.Client.CheckRedirect == nil {
		t.Fatalf("expected Timeout and CheckRedirect preserved on cloned Client: %+v", cTLS.Client)
	}
	origTr := gTLS.Client.Transport.(*http.Transport)
	cloneTr := cTLS.Client.Transport.(*http.Transport)
	if cloneTr == origTr || cloneTr.TLSClientConfig == origTr.TLSClientConfig {
		t.Fatal("expected distinct Transport and cloned TLSClientConfig")
	}
	priv, nodeID, bootID := testSigner(t)
	req, err := proto.NewSignedRequest(priv, "POST", "/node/v1/heartbeat", nodeID, bootID, 1, uint64(time.Now().UnixMilli()), []byte(`{"v":1}`))
	if err != nil {
		t.Fatal(err)
	}
	res, err := cTLS.Do(context.Background(), req, 5*time.Second, 1024)
	if err != nil || res.Status != http.StatusOK {
		t.Fatalf("cloned TLS Gateway.Do failed: res=%v err=%v", res, err)
	}
}
