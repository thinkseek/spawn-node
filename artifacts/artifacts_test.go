package artifacts_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

type env struct {
	gw      *fakegw.Gateway
	fetcher *artifacts.Fetcher
	store   *cas.Store
}

func setup(t *testing.T) *env {
	t.Helper()
	_, primary, _ := ed25519.GenerateKey(nil)
	_, node, _ := ed25519.GenerateKey(nil)
	gw := fakegw.New(primary)
	gw.AddNode(node.Public().(ed25519.PublicKey))
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	store, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &artifacts.Fetcher{Store: store, Gateway: g, Signer: &fakegw.Signer{Key: node},
		Primary: primary.Public().(ed25519.PublicKey), Logf: t.Logf,
		Sleep: func(ctx context.Context, d time.Duration) bool { return ctx.Err() == nil }}
	t.Cleanup(func() {
		if v := gw.Violations(); len(v) != 0 {
			t.Errorf("the node sent requests the gateway refuses: %v", v)
		}
	})
	return &env{gw, f, store}
}

func blob(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func art(data []byte) proto.ArtifactURL {
	d := cas.SHA256Of(data).String()
	return proto.ArtifactURL{Role: "delta_bundle", Digest: d, Size: int64(len(data)), URL: "/node/v1/artifacts/" + d}
}

func TestFetchVerifiesAndStores(t *testing.T) {
	e := setup(t)
	data := blob(200_000)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)
	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, data) {
		t.Fatal("stored bytes differ")
	}
	// A second fetch is served from the store (re-verified), not the network.
	if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a); err != nil || e.gw.ArtifactGets(a.Digest) != 1 {
		t.Fatalf("refetched: %d gets, %v", e.gw.ArtifactGets(a.Digest), err)
	}
}

// A corrupted download is refused (never committed) and fetched again
// from zero; the store ends with the right bytes.
func TestCorruptDownloadRefusedAndRefetched(t *testing.T) {
	e := setup(t)
	data := blob(100_000)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)
	e.gw.OnArtifact = func(_ string, n int, d []byte) []byte {
		if n == 1 {
			bad := append([]byte(nil), d...)
			bad[5000] ^= 0xff
			return bad
		}
		return d
	}
	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, data) || e.gw.ArtifactGets(a.Digest) != 2 {
		t.Fatalf("gets %d", e.gw.ArtifactGets(a.Digest))
	}
	for _, r := range e.gw.Ranges() {
		t.Errorf("the refetch after a mismatch resumed (%s) instead of starting from zero", r)
	}
	// Corrupt every time: digest_mismatch, nothing stored.
	data2 := blob(5000)
	a2 := art(data2)
	e.gw.PutArtifact(a2.Digest, data2)
	e.gw.OnArtifact = func(_ string, _ int, d []byte) []byte { return append([]byte("X"), d[1:]...) }
	_, err = e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a2)
	var ae *artifacts.Error
	if !errors.As(err, &ae) || ae.Code != artifacts.CodeDigestMismatch || e.store.Has(cas.MustDigest(a2.Digest)) {
		t.Fatalf("persistent corruption: %v", err)
	}
}

// A transfer cut short resumes with Range from the partial file.
func TestPartialRangeResume(t *testing.T) {
	e := setup(t)
	data := blob(300_000)
	a := art(data)
	e.gw.PutArtifact(a.Digest, data)
	e.gw.OnArtifact = func(_ string, n int, d []byte) []byte {
		if n == 1 {
			return d[:123_456] // the connection dropped
		}
		return d
	}
	p, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, data) {
		t.Fatal("resumed bytes differ")
	}
	if r := e.gw.Ranges(); len(r) != 1 || r[0] != "bytes=123456-" {
		t.Fatalf("ranges %v", r)
	}
	// A partial file left by a crash is resumed by the next process.
	data2 := blob(50_000)
	a2 := art(data2)
	e.gw.PutArtifact(a2.Digest, data2)
	e.gw.OnArtifact = nil
	os.WriteFile(e.store.PartialPath(cas.MustDigest(a2.Digest)), data2[:10_000], 0o600)
	if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a2); err != nil {
		t.Fatal(err)
	}
	if r := e.gw.Ranges(); len(r) != 2 || r[1] != "bytes=10000-" {
		t.Fatalf("ranges %v", r)
	}
}

// An absolute https:// URL (a presigned object-store URL) is fetched with
// no envelope header at all, and still only believed by its digest.
func TestAbsoluteURLWithoutEnvelope(t *testing.T) {
	e := setup(t)
	data := blob(70_000)
	d := cas.SHA256Of(data).String()
	var mu sync.Mutex
	var headers []http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		headers = append(headers, r.Header.Clone())
		n := len(headers)
		mu.Unlock()
		if strings.HasPrefix(r.Header.Get("Range"), "bytes=") {
			var start int
			if _, err := fmtSscan(r.Header.Get("Range"), &start); err == nil {
				w.Header().Set("Content-Range", "bytes "+itoa(start)+"-"+itoa(len(data)-1)+"/"+itoa(len(data)))
				w.WriteHeader(206)
				w.Write(data[start:])
				return
			}
		}
		if n == 1 {
			w.Write(data[:1000])
			return
		}
		w.Write(data)
	}))
	defer srv.Close()
	e.fetcher.HTTPS = srv.Client()
	if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, proto.ArtifactURL{Role: "x", Digest: d, Size: int64(len(data)), URL: srv.URL + "/bucket/obj?sig=abc"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(headers) != 2 || headers[1].Get("Range") != "bytes=1000-" {
		t.Fatalf("requests %d", len(headers))
	}
	for _, h := range headers {
		for k := range h {
			if strings.HasPrefix(strings.ToLower(k), "spawn-") {
				t.Errorf("envelope header %s sent to an absolute URL", k)
			}
		}
	}
	// Plain http absolute URLs are refused.
	if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, proto.ArtifactURL{Digest: cas.SHA256Of([]byte("q")).String(), URL: "http://example.invalid/x"}); err == nil {
		t.Fatal("http:// accepted")
	}
}

func TestRegistryManifestSignedOnly(t *testing.T) {
	e := setup(t)
	r := strings.Repeat("ab", 32)
	e.gw.Manifest = map[string]any{"registry": r, "pack": map[string]any{"digest": "sha256:" + strings.Repeat("cd", 32), "size": 10}}
	m, err := e.fetcher.RegistryManifest(context.Background())
	if err != nil || m.Registry != r || m.Pack.Size != 10 {
		t.Fatalf("%+v %v", m, err)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	e.fetcher.Primary = other.Public().(ed25519.PublicKey)
	if _, err := e.fetcher.RegistryManifest(context.Background()); err == nil {
		t.Fatal("a manifest signed by another key was believed")
	}
}
