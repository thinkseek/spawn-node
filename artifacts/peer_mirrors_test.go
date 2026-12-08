package artifacts_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/transport"
)

func peerArtifactPath(t *testing.T, digest string) string {
	t.Helper()
	d, err := cas.ParseDigest(digest)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("/artifacts/%s/%s/%s", d.Algo, d.Hex[:2], d.Hex)
}

func TestPeerMirrorHitVerifiedWithoutPrimary(t *testing.T) {
	t.Run("200 OK small blob and subsequent CAS hit", func(t *testing.T) {
		e := setup(t)
		data := blob(64 * 1024)
		a := art(data)
		e.gw.PutArtifact(a.Digest, data)
		wantPath := peerArtifactPath(t, a.Digest)

		var mirrorHits atomic.Int64
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wantPath {
				http.NotFound(w, r)
				return
			}
			mirrorHits.Add(1)
			_, _ = w.Write(data)
		}))
		defer mirror.Close()

		e.fetcher.SetPeerMirrors([]string{mirror.URL + "/"})
		st, err := e.fetcher.FetchWithStats(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		if st.CacheHit || st.Bytes != int64(len(data)) {
			t.Fatalf("FetchWithStats = %+v, want CacheHit=false Bytes=%d", st, len(data))
		}
		got, err := os.ReadFile(st.Path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("stored bytes differ from mirror payload")
		}
		if mirrorHits.Load() != 1 {
			t.Fatalf("mirror hits = %d, want 1", mirrorHits.Load())
		}
		if e.gw.ArtifactGets(a.Digest) != 0 {
			t.Fatalf("primary gateway hits = %d, want 0", e.gw.ArtifactGets(a.Digest))
		}

		// Second fetch hits local CAS without calling mirror or gateway.
		st2, err := e.fetcher.FetchWithStats(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		if !st2.CacheHit || mirrorHits.Load() != 1 || e.gw.ArtifactGets(a.Digest) != 0 {
			t.Fatalf("second fetch = %+v, mirrorHits=%d gwGets=%d", st2, mirrorHits.Load(), e.gw.ArtifactGets(a.Digest))
		}
	})

	t.Run("206 Partial Content single-stream", func(t *testing.T) {
		e := setup(t)
		data := blob(8192)
		a := art(data)
		e.gw.PutArtifact(a.Digest, data)
		wantPath := peerArtifactPath(t, a.Digest)

		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wantPath {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(data)-1, len(data)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(data)
		}))
		defer mirror.Close()

		e.fetcher.SetPeerMirrors([]string{mirror.URL})
		p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("stored bytes differ for 206 single-stream mirror")
		}
		if e.gw.ArtifactGets(a.Digest) != 0 {
			t.Fatalf("primary gateway hits = %d, want 0", e.gw.ArtifactGets(a.Digest))
		}
	})

	t.Run("large artifact segmented 206 parallel mirror", func(t *testing.T) {
		e := setup(t)
		data := chaChaData(t, 9*1024*1024+17, 77)
		a := art(data)
		e.gw.PutArtifact(a.Digest, data)
		wantPath := peerArtifactPath(t, a.Digest)

		srv := &segmentedServer{data: data, delay: 20 * time.Millisecond}
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wantPath {
				http.NotFound(w, r)
				return
			}
			srv.handle(w, r, a.Digest)
		}))
		defer mirror.Close()

		e.fetcher.SetPeerMirrors([]string{mirror.URL})
		p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("stored bytes differ for segmented peer mirror")
		}
		if srv.maxInFlight.Load() < 2 {
			t.Fatalf("segmented peer mirror peak in-flight = %d, want >= 2", srv.maxInFlight.Load())
		}
		if e.gw.ArtifactGets(a.Digest) != 0 {
			t.Fatalf("primary gateway hits = %d, want 0", e.gw.ArtifactGets(a.Digest))
		}
	})

	t.Run("large artifact non-Range 200 mirror fallback", func(t *testing.T) {
		e := setup(t)
		data := chaChaData(t, 8*1024*1024+33, 88)
		a := art(data)
		e.gw.PutArtifact(a.Digest, data)
		wantPath := peerArtifactPath(t, a.Digest)

		srv := &segmentedServer{data: data, force200: true}
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wantPath {
				http.NotFound(w, r)
				return
			}
			srv.handle(w, r, a.Digest)
		}))
		defer mirror.Close()

		e.fetcher.SetPeerMirrors([]string{mirror.URL})
		p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("stored bytes differ for 200 large mirror")
		}
		if gotReqs := len(srv.rangeHeaders()); gotReqs != 1 {
			t.Fatalf("expected 1 probe request for 200 fallback, got %d", gotReqs)
		}
		if e.gw.ArtifactGets(a.Digest) != 0 {
			t.Fatalf("primary gateway hits = %d, want 0", e.gw.ArtifactGets(a.Digest))
		}
	})

	t.Run("https peer mirror", func(t *testing.T) {
		e := setup(t)
		data := blob(4096)
		a := art(data)
		e.gw.PutArtifact(a.Digest, data)
		wantPath := peerArtifactPath(t, a.Digest)

		mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wantPath {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		}))
		defer mirror.Close()

		pool := x509.NewCertPool()
		pool.AddCert(mirror.Certificate())
		tr := transport.DefaultTransport()
		tr.TLSClientConfig = mirror.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		tr.TLSClientConfig.RootCAs = pool
		e.fetcher.PeerHTTP = artifacts.NewDefaultPeerClientForTest(tr)
		e.fetcher.SetPeerMirrors([]string{mirror.URL})

		p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("stored bytes differ for HTTPS peer mirror")
		}
		if e.gw.ArtifactGets(a.Digest) != 0 {
			t.Fatalf("primary gateway hits = %d, want 0", e.gw.ArtifactGets(a.Digest))
		}
	})
}

func TestPeerMirrorCorruptBytesDeletePartialAndFallbackToPrimary(t *testing.T) {
	t.Run("corrupt same-size bytes delete partial and succeed from primary", func(t *testing.T) {
		e := setup(t)
		data := blob(32 * 1024)
		a := art(data)
		d := cas.MustDigest(a.Digest)
		e.gw.PutArtifact(a.Digest, data)

		tampered := append([]byte(nil), data...)
		tampered[0] ^= 0xff
		var mirrorHits atomic.Int64
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mirrorHits.Add(1)
			_, _ = w.Write(tampered)
		}))
		defer mirror.Close()

		e.fetcher.SetPeerMirrors([]string{mirror.URL})
		st, err := e.fetcher.FetchWithStats(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(st.Path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("stored bytes differ after primary fallback")
		}
		if mirrorHits.Load() != 1 || e.gw.ArtifactGets(a.Digest) != 1 {
			t.Fatalf("mirrorHits=%d gwGets=%d, want 1 and 1", mirrorHits.Load(), e.gw.ArtifactGets(a.Digest))
		}
		if st.TransientRefusals != 0 || st.Gateway502 != 0 || st.Gateway503 != 0 {
			t.Fatalf("mirror failure leaked into gateway stats: %+v", st)
		}
		if _, statErr := os.Stat(e.store.PartialPath(d)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("corrupt partial still exists: %v", statErr)
		}
	})

	t.Run("truncated oversized and 404/500/503 mirror fall back cleanly", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			fn   func(w http.ResponseWriter, data []byte)
		}{
			{"truncated", func(w http.ResponseWriter, data []byte) { _, _ = w.Write(data[:len(data)/2]) }},
			{"oversized", func(w http.ResponseWriter, data []byte) {
				_, _ = w.Write(data)
				_, _ = w.Write([]byte("extra"))
			}},
			{"http 404", func(w http.ResponseWriter, _ []byte) { w.WriteHeader(http.StatusNotFound) }},
			{"http 500", func(w http.ResponseWriter, _ []byte) { w.WriteHeader(http.StatusInternalServerError) }},
			{"http 503", func(w http.ResponseWriter, _ []byte) { w.WriteHeader(http.StatusServiceUnavailable) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := setup(t)
				data := blob(4096)
				a := art(data)
				d := cas.MustDigest(a.Digest)
				e.gw.PutArtifact(a.Digest, data)

				m1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					tc.fn(w, data)
				}))
				defer m1.Close()

				e.fetcher.SetPeerMirrors([]string{m1.URL})
				st, err := e.fetcher.FetchWithStats(context.Background(), cas.NSArtifacts, a)
				if err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(st.Path)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, data) {
					t.Fatal("primary fallback bytes differ")
				}
				if st.TransientRefusals != 0 || st.Gateway503 != 0 {
					t.Fatalf("mirror error mutated gateway refusal stats: %+v", st)
				}
				if _, statErr := os.Stat(e.store.PartialPath(d)); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("partial file left behind: %v", statErr)
				}
			})
		}
	})

	t.Run("segmented corrupt mirror cleans staging and falls back to primary", func(t *testing.T) {
		e := setup(t)
		data := chaChaData(t, 9*1024*1024+13, 55)
		a := art(data)
		d := cas.MustDigest(a.Digest)
		e.gw.PutArtifact(a.Digest, data)

		tampered := append([]byte(nil), data...)
		tampered[5*1024*1024] ^= 0xff
		srv := &segmentedServer{data: tampered}
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			srv.handle(w, r, a.Digest)
		}))
		defer mirror.Close()

		e.fetcher.SetPeerMirrors([]string{mirror.URL})
		p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("primary fallback bytes differ after corrupt segmented mirror")
		}
		if e.gw.ArtifactGets(a.Digest) != 3 {
			t.Fatalf("gwGets = %d, want 3 (one 3-segment primary fetch)", e.gw.ArtifactGets(a.Digest))
		}
		part := e.store.PartialPath(d)
		for _, pth := range []string{part, part + ".seg"} {
			if _, statErr := os.Stat(pth); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("leftover temp file %s: %v", pth, statErr)
			}
		}
	})
}

func TestPeerMirrorUnreachableAndTimeoutFastFallback(t *testing.T) {
	t.Run("default peer client timeouts and proxy disabled", func(t *testing.T) {
		c := artifacts.PeerClientForTest(&artifacts.Fetcher{})
		tr, ok := c.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("peer client transport is %T, want *http.Transport", c.Transport)
		}
		if tr.Proxy != nil {
			t.Fatal("peer client Proxy must be nil")
		}
		if tr.TLSHandshakeTimeout != 2*time.Second {
			t.Fatalf("TLSHandshakeTimeout = %v, want 2s", tr.TLSHandshakeTimeout)
		}
		if tr.ResponseHeaderTimeout != 5*time.Second {
			t.Fatalf("ResponseHeaderTimeout = %v, want 5s", tr.ResponseHeaderTimeout)
		}
		if !tr.DisableCompression {
			t.Fatal("DisableCompression must be true")
		}
		if tr.DialContext == nil {
			t.Fatal("DialContext must be non-nil")
		}
	})

	t.Run("refused port falls back immediately to second mirror", func(t *testing.T) {
		e := setup(t)
		data := blob(4096)
		a := art(data)
		e.gw.PutArtifact(a.Digest, data)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddr := ln.Addr().String()
		_ = ln.Close()

		mirror2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(data)
		}))
		defer mirror2.Close()

		e.fetcher.SetPeerMirrors([]string{"http://" + deadAddr, mirror2.URL})
		start := time.Now()
		p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("dead port fallback took %v, want <= 2s", elapsed)
		}
		got, _ := os.ReadFile(p)
		if !bytes.Equal(got, data) {
			t.Fatal("stored bytes differ")
		}
		if e.gw.ArtifactGets(a.Digest) != 0 {
			t.Fatalf("primary gateway hits = %d, want 0", e.gw.ArtifactGets(a.Digest))
		}
	})

	t.Run("blackhole header timeout falls back fast to second mirror", func(t *testing.T) {
		e := setup(t)
		data := blob(4096)
		a := art(data)
		e.gw.PutArtifact(a.Digest, data)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var conns []net.Conn
		var mu sync.Mutex
		done := make(chan struct{})
		defer func() {
			close(done)
			mu.Lock()
			for _, c := range conns {
				_ = c.Close()
			}
			mu.Unlock()
		}()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				conns = append(conns, c)
				mu.Unlock()
				go func(c net.Conn) {
					_, _ = io.Copy(io.Discard, c)
					<-done
				}(c)
			}
		}()

		mirror2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(data)
		}))
		defer mirror2.Close()

		tr := transport.DefaultTransport()
		tr.Proxy = nil
		tr.DialContext = (&net.Dialer{Timeout: 150 * time.Millisecond}).DialContext
		tr.ResponseHeaderTimeout = 150 * time.Millisecond
		e.fetcher.PeerHTTP = artifacts.NewDefaultPeerClientForTest(tr)
		e.fetcher.SetPeerMirrors([]string{"http://" + ln.Addr().String(), mirror2.URL})

		start := time.Now()
		p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("blackhole timeout fallback took %v, want <= 2s", elapsed)
		}
		got, _ := os.ReadFile(p)
		if !bytes.Equal(got, data) {
			t.Fatal("stored bytes differ")
		}
		if e.gw.ArtifactGets(a.Digest) != 0 {
			t.Fatalf("primary gateway hits = %d, want 0", e.gw.ArtifactGets(a.Digest))
		}
	})
}

func TestPeerMirrorZeroSensitiveHeadersAndRedirects(t *testing.T) {
	assertNoSensitiveHeaders := func(t *testing.T, label string, h http.Header) {
		t.Helper()
		for k := range h {
			lk := strings.ToLower(k)
			if lk == "authorization" || lk == "proxy-authorization" ||
				lk == "cookie" || lk == "cookie2" ||
				strings.HasPrefix(lk, "x-spawn-") || strings.HasPrefix(lk, "spawn-") {
				t.Errorf("%s leaked sensitive header %q: %v", label, k, h[k])
			}
		}
	}

	t.Run("Fetch never sends auth cookies or spawn headers to mirror", func(t *testing.T) {
		e := setup(t)
		data := blob(2048)
		a := art(data)

		var seen http.Header
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.Header.Clone()
			_, _ = w.Write(data)
		}))
		defer mirror.Close()

		e.fetcher.SetPeerMirrors([]string{mirror.URL})
		if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a); err != nil {
			t.Fatal(err)
		}
		assertNoSensitiveHeaders(t, "fetch-peer", seen)
	})

	t.Run("OpenPeer strips sensitive headers across redirects and rejects downgrades/loops", func(t *testing.T) {
		e := setup(t)
		payload := []byte("peer-redirect-payload")

		var srv2Headers []http.Header
		var srv1Headers []http.Header
		var mu sync.Mutex

		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			srv2Headers = append(srv2Headers, r.Header.Clone())
			mu.Unlock()
			_, _ = w.Write(payload)
		}))
		defer srv2.Close()

		var srv1 *httptest.Server
		srv1 = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			srv1Headers = append(srv1Headers, r.Header.Clone())
			mu.Unlock()
			switch r.URL.Path {
			case "/direct":
				_, _ = w.Write(payload)
			case "/same-host-redir":
				http.Redirect(w, r, srv1.URL+"/direct", http.StatusFound)
			case "/cross-host-redir":
				http.Redirect(w, r, srv2.URL+"/final", http.StatusFound)
			case "/bad-scheme":
				http.Redirect(w, r, "ftp://127.0.0.1/bad", http.StatusFound)
			case "/bad-userinfo":
				http.Redirect(w, r, "http://user:secret@127.0.0.1/bad", http.StatusFound)
			case "/loop":
				http.Redirect(w, r, srv1.URL+"/loop", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv1.Close()

		extra := http.Header{
			"Range":               {"bytes=0-10"},
			"Authorization":       {"Bearer secret-token"},
			"Proxy-Authorization": {"Basic c2VjcmV0"},
			"Cookie":              {"session=secret"},
			"Cookie2":             {"session2=secret"},
			"X-Spawn-Sig":         {"sig"},
			"Spawn-Node-Id":       {"node-1"},
		}
		for _, path := range []string{"/direct", "/same-host-redir", "/cross-host-redir"} {
			resp, err := artifacts.OpenPeerForTest(e.fetcher, context.Background(), srv1.URL+path, extra)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
		}

		mu.Lock()
		for i, h := range srv1Headers {
			assertNoSensitiveHeaders(t, fmt.Sprintf("srv1[%d]", i), h)
			if h.Get("Range") != "bytes=0-10" {
				t.Errorf("srv1[%d] lost Range header: %v", i, h)
			}
		}
		for i, h := range srv2Headers {
			assertNoSensitiveHeaders(t, fmt.Sprintf("srv2[%d]", i), h)
			if h.Get("Range") != "bytes=0-10" {
				t.Errorf("srv2[%d] lost Range header: %v", i, h)
			}
		}
		mu.Unlock()

		for _, badPath := range []string{"/bad-scheme", "/bad-userinfo"} {
			if resp, err := artifacts.OpenPeerForTest(e.fetcher, context.Background(), srv1.URL+badPath, nil); err == nil {
				resp.Body.Close()
				t.Fatalf("%s redirect unexpectedly accepted", badPath)
			}
		}
		if resp, err := artifacts.OpenPeerForTest(e.fetcher, context.Background(), srv1.URL+"/loop", nil); err == nil {
			resp.Body.Close()
			t.Fatal("redirect loop accepted")
		} else if !strings.Contains(err.Error(), "stopped after 10 redirects") {
			t.Fatalf("redirect loop err = %v, want stopped after 10 redirects", err)
		}

		// https:// mirror redirecting to http:// is rejected.
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, srv1.URL+"/direct", http.StatusFound)
		}))
		defer tlsSrv.Close()
		pool := x509.NewCertPool()
		pool.AddCert(tlsSrv.Certificate())
		tr := transport.DefaultTransport()
		tr.TLSClientConfig = tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		tr.TLSClientConfig.RootCAs = pool
		e.fetcher.PeerHTTP = artifacts.NewDefaultPeerClientForTest(tr)

		if resp, err := artifacts.OpenPeerForTest(e.fetcher, context.Background(), tlsSrv.URL+"/start", nil); err == nil {
			resp.Body.Close()
			t.Fatal("https->http redirect unexpectedly accepted")
		}
	})
}

func TestPeerMirrorConcurrentSetAndFetch(t *testing.T) {
	e := setup(t)

	const numBlobs = 12
	blobs := make(map[string][]byte, numBlobs)
	var items []struct {
		data []byte
		url  string
		dig  string
	}
	for i := range numBlobs {
		d := chaChaData(t, 4096+i*37, byte(i+1))
		dig := cas.SHA256Of(d).String()
		blobs[peerArtifactPath(t, dig)] = d
		e.gw.PutArtifact(dig, d)
		items = append(items, struct {
			data []byte
			url  string
			dig  string
		}{data: d, url: "/node/v1/artifacts/" + dig, dig: dig})
	}

	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := blobs[r.URL.Path]; ok {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	defer mirror.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 30 {
			if i%2 == 0 {
				e.fetcher.SetPeerMirrors([]string{mirror.URL + "/"})
			} else {
				e.fetcher.SetPeerMirrors(nil)
			}
			_ = e.fetcher.GetPeerMirrors()
		}
	}()

	for _, it := range items {
		wg.Add(1)
		go func(data []byte, dig, rawURL string) {
			defer wg.Done()
			a := art(data)
			p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
			if err != nil {
				t.Errorf("Fetch(%s): %v", dig, err)
				return
			}
			got, err := os.ReadFile(p)
			if err != nil {
				t.Errorf("ReadFile(%s): %v", dig, err)
				return
			}
			if !bytes.Equal(got, data) {
				t.Errorf("bytes differ for %s", dig)
			}
		}(it.data, it.dig, it.url)
	}
	wg.Wait()
}
