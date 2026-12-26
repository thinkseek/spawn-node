package nodesync

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

func setup(t *testing.T) (*Syncer, *fakegw.Gateway, string) {
	_, primary, _ := ed25519.GenerateKey(nil)
	_, node, _ := ed25519.GenerateKey(nil)
	gw := fakegw.New(primary)
	gw.AddNode(node.Public().(ed25519.PublicKey))
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	g, _ := transport.ParseGateway(srv.URL, srv.Client())
	root := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(root) })
	store, _ := cas.Open(filepath.Join(root, "cas"))
	f := &artifacts.Fetcher{Store: store, Gateway: g, Signer: &fakegw.Signer{Key: node}, Primary: primary.Public().(ed25519.PublicKey),
		Sleep: func(ctx context.Context, _ time.Duration) bool { return true }}
	s, err := New(Config{Root: root, Store: store, Fetcher: f, Static: map[string]string{"pg": "16"}})
	if err != nil {
		t.Fatal(err)
	}
	return s, gw, root
}

func TestGCWithKeepLocksAndProtectsActiveStaging(t *testing.T) {
	s, _, root := setup(t)
	dir := filepath.Join(root, "cargo-homes")
	staging, err := os.MkdirTemp(dir, ".staging-")
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(staging)
	release := s.trackStaging("cargo-homes", staging)
	s.trackStaging("cargo-homes", staging)() // one reference remains
	if err := os.Mkdir(filepath.Join(root, "web-deps", name), 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	now := time.Now().Add(2 * time.Hour)
	s.cfg.Store.Now = func() time.Time {
		close(started)
		return now
	}
	// Simulate a slow Sync: GC must wait for the file lock only.
	s.mu.Lock()
	defer s.mu.Unlock()
	held := InUse{Registry: map[string]bool{}}
	done := make(chan []string, 1)
	go func() { done <- s.GCWithKeep(held, 1) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("GC did not start during Sync")
	}
	select {
	case got := <-done:
		t.Fatalf("GC bypassed .lock: removed %v", got)
	case <-time.After(50 * time.Millisecond):
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if len(got) != 1 || got[0] != name || !isDir(staging) || len(held.Registry) != 0 {
			t.Fatalf("expected only the untracked web staging removed, got %v, holds %v", got, held)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GC blocked after .lock was released")
	}
	release()
	s.cfg.Store.Now = func() time.Time { return now }
	if got := s.GCWithKeep(held, 1); len(got) != 1 || got[0] != name || isDir(staging) {
		t.Fatalf("released staging not reclaimed: %v", got)
	}
}

// A pack whose tree does not hash to R is refused, and nothing is
// installed or made current; pg cannot be synced; unknown keys are errors.
func TestRegistryTreeMismatchRefused(t *testing.T) {
	s, gw, root := setup(t)
	r := strings.Repeat("1", 64)
	pack := testrepo.Pack(map[string]testrepo.File{"registry/x": {Body: "x"}})
	d := cas.SHA256Of(pack).String()
	gw.PutArtifact(d, pack)
	gw.Manifest = map[string]any{"registry": r, "pack": map[string]any{"digest": d, "size": len(pack)}}
	changed, err := s.Sync(context.Background(), map[string]string{"registry": r})
	if changed || err == nil || !strings.Contains(err.Error(), "tree_sha256_v1") {
		t.Fatalf("changed %v err %v", changed, err)
	}
	if s.Holds()["registry"] != "" {
		t.Fatal("registry held after a refused pack")
	}
	ents, _ := os.ReadDir(filepath.Join(root, "cargo-homes"))
	for _, e := range ents {
		if e.IsDir() {
			t.Errorf("left behind: %s", e.Name())
		}
	}
	// The primary moved: the manifest names another R.
	if _, err := s.Sync(context.Background(), map[string]string{"registry": strings.Repeat("2", 64)}); err == nil {
		t.Fatal("synced an R the gateway does not serve")
	}
	if _, err := s.Sync(context.Background(), map[string]string{"pg": "17", "gpu": "x"}); err == nil {
		t.Fatal("pg 17 or an unknown key accepted")
	}
	if !s.Has("pg", "16") {
		t.Fatal("static pg lost")
	}
}

func TestPackageJSONFromLock(t *testing.T) {
	b, err := PackageJSONFromLock([]byte(`{"name":"w","lockfileVersion":3,"packages":{"":{"name":"w","version":"1.0.0","dependencies":{"a":"1"},"devDependencies":{"b":"2"}}}}`))
	if err != nil || !strings.Contains(string(b), `"devDependencies"`) || !strings.Contains(string(b), `"a": "1"`) {
		t.Fatalf("%s %v", b, err)
	}
}

func gzipPackBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestSyncRegistryPresignedGzipPack(t *testing.T) {
	s, gw, _ := setup(t)

	src := t.TempDir()
	files := map[string]testrepo.File{
		"registry/cache/idx/serde-1.0.0.crate": {Body: strings.Repeat("c", 4096)},
		"git/db/repo/HEAD":                     {Body: "ref: refs/heads/main\n"},
		"bin/helper":                           {Body: "#!/bin/sh\necho ok\n", Exec: true},
	}
	for p, f := range files {
		full := filepath.Join(src, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(f.Body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := proto.TreeSHA256V1(src, true)
	if err != nil {
		t.Fatal(err)
	}
	gzPack := gzipPackBytes(t, testrepo.Pack(files))
	d := cas.SHA256Of(gzPack).String()

	var mu sync.Mutex
	var gotHeaders []http.Header
	packSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		gotHeaders = append(gotHeaders, req.Header.Clone())
		mu.Unlock()
		if req.URL.Path != "/presigned/registry.tar.gz" || req.URL.Query().Get("sig") != "abc" {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(gzPack)
	}))
	defer packSrv.Close()
	s.cfg.Fetcher.HTTPS = packSrv.Client()

	gw.Manifest = map[string]any{
		"registry": r,
		"pack": map[string]any{
			"digest": d,
			"size":   len(gzPack),
			"url":    packSrv.URL + "/presigned/registry.tar.gz?sig=abc",
		},
	}

	changed, err := s.Sync(context.Background(), map[string]string{"registry": r})
	if err != nil || !changed {
		t.Fatalf("Sync(registry) changed=%v err=%v", changed, err)
	}
	if !s.Has("registry", r) || s.Holds()["registry"] != r {
		t.Fatalf("registry hold not active: Has=%v Holds=%v", s.Has("registry", r), s.Holds())
	}
	if gw.ArtifactGets(d) != 0 {
		t.Fatalf("gateway artifact endpoint hit %d times, want 0 when pack.url is set", gw.ArtifactGets(d))
	}
	if v := gw.Violations(); len(v) != 0 {
		t.Fatalf("gateway violations: %v", v)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotHeaders) != 1 {
		t.Fatalf("packSrv received %d requests, want 1", len(gotHeaders))
	}
	for k := range gotHeaders[0] {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-spawn-") || strings.HasPrefix(lk, "spawn-") || lk == "authorization" {
			t.Errorf("pack.url server received forbidden header %q: %v", k, gotHeaders[0][k])
		}
	}

	gotTree, err := proto.TreeSHA256V1(s.RegistryDir(r), true)
	if err != nil {
		t.Fatal(err)
	}
	if gotTree != r {
		t.Fatalf("installed TreeSHA256V1 = %s, want %s", gotTree, r)
	}

	// Fallback when pack.url is omitted: still fetches via gateway and unpacks gzip.
	s2, gw2, _ := setup(t)
	gw2.PutArtifact(d, gzPack)
	gw2.Manifest = map[string]any{
		"registry": r,
		"pack": map[string]any{
			"digest": d,
			"size":   len(gzPack),
		},
	}
	changed2, err := s2.Sync(context.Background(), map[string]string{"registry": r})
	if err != nil || !changed2 {
		t.Fatalf("fallback Sync(registry) changed=%v err=%v", changed2, err)
	}
	if gw2.ArtifactGets(d) != 1 {
		t.Fatalf("fallback gateway ArtifactGets = %d, want 1", gw2.ArtifactGets(d))
	}
	gotTree2, err := proto.TreeSHA256V1(s2.RegistryDir(r), true)
	if err != nil || gotTree2 != r {
		t.Fatalf("fallback TreeSHA256V1 = %s (err=%v), want %s", gotTree2, err, r)
	}
}
