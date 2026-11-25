package nodesync

import (
	"context"
	"crypto/ed25519"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/internal/transport"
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
