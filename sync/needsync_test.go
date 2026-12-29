package nodesync_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/spec"
	nodesync "github.com/thinkseek/spawn-node/sync"
)

// PR N3's gate: a node with an empty disk reaches holds = requires from
// need_sync alone. The fake ledger answers every beat with what the
// current spec lacks; the node fetches (Range-resumable, verified), unpacks,
// checks tree_sha256_v1, installs, re-registers its spec before a `sync`
// beat, and need_sync goes quiet.
func TestEmptyDiskHoldsRequires(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(nil)
	_, node, _ := ed25519.GenerateKey(nil)
	gw := fakegw.New(primary)
	gw.AddNode(node.Public().(ed25519.PublicKey))
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	g, _ := transport.ParseGateway(srv.URL, srv.Client())
	root := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(root) })

	// The primary's registry pack and the web lockfile.
	src := t.TempDir()
	files := map[string]testrepo.File{
		"registry/cache/idx/serde-1.0.0.crate": {Body: strings.Repeat("c", 5000)},
		"git/db/x/HEAD":                        {Body: "ref\n"},
	}
	for p, f := range files {
		os.MkdirAll(filepath.Join(src, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(src, p), []byte(f.Body), 0o644)
	}
	r, _ := proto.TreeSHA256V1(src, true)
	pack := testrepo.Pack(files)
	pd := cas.SHA256Of(pack).String()
	gw.PutArtifact(pd, pack)
	gw.Manifest = map[string]any{"registry": r, "pack": map[string]any{"digest": pd, "size": len(pack)}}
	// The first transfer of the pack is cut short: the sync resumes it.
	gw.OnArtifact = func(d string, n int, b []byte) []byte {
		if d == pd && n == 1 {
			return b[:len(b)/2]
		}
		return b
	}
	lock := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"w","dependencies":{"a":"1"}}}}`)
	w := cas.SHA256Of(lock).Hex
	gw.PutArtifact("sha256:"+w, lock)
	requires := map[string]string{"registry": r, "web_lock": w, "pg": "16"}

	var mu sync.Mutex
	var specs [][]byte
	var beats []proto.Heartbeat
	holdsOf := func() map[string]string {
		mu.Lock()
		defer mu.Unlock()
		if len(specs) == 0 {
			return map[string]string{"pg": "16"}
		}
		s, _ := spec.Parse(specs[len(specs)-1])
		return s.HoldsMap()
	}
	need := func() map[string]string {
		h := holdsOf()
		out := map[string]string{}
		for k, v := range requires {
			if h[k] != v {
				out[k] = v
			}
		}
		return out
	}
	gw.OnSpec = func(_ proto.Envelope, body []byte) fakegw.Reply {
		mu.Lock()
		specs = append(specs, append([]byte(nil), body...))
		mu.Unlock()
		return gw.Ack(proto.Ack{})
	}
	gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, _ []byte) fakegw.Reply {
		mu.Lock()
		beats = append(beats, hb)
		mu.Unlock()
		return gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90, NeedSync: need()})
	}

	base := &spec.Spec{Name: "n", CellID: "c0", Labels: []string{"linux"}, TmpfsBudgetMB: 65536}
	enrolled, _ := base.WithHolds(map[string]string{"pg": "16"}).Marshal()
	os.MkdirAll(filepath.Join(root, "state"), 0o700)
	mgr, err := leases.Open(filepath.Join(root, "state"), filepath.Join(root, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	store, _ := cas.Open(filepath.Join(root, "cas"))
	fetcher := &artifacts.Fetcher{Store: store, Gateway: g, Primary: primary.Public().(ed25519.PublicKey),
		Sleep: func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil }}
	sy, err := nodesync.New(nodesync.Config{Root: root, Store: store, Fetcher: fetcher, Static: map[string]string{"pg": "16"},
		WebInstall: []string{"sh", "-c", "mkdir -p node_modules/a"}})
	if err != nil {
		t.Fatal(err)
	}
	var loop *heartbeat.Loop
	var syncMu sync.Mutex
	loop, err = heartbeat.New(heartbeat.Config{
		Gateway: g, Key: node, BootID: "0000000000000001" + "8796a5b4c3d2e1f0", Primary: primary.Public().(ed25519.PublicKey),
		CellID: "c0", Spec: enrolled, TmpfsTotalMB: 65536, Leases: mgr,
		MinNextBeat: 10 * time.Millisecond, EdgeSpacing: 10 * time.Millisecond, Logf: t.Logf,
		OnNeedSync: func(n map[string]string) {
			go func() {
				if !syncMu.TryLock() {
					return
				}
				defer syncMu.Unlock()
				changed, err := sy.Sync(context.Background(), n)
				if err != nil {
					t.Logf("sync: %v", err)
				}
				if changed {
					b, _ := base.WithHolds(sy.Holds()).Marshal()
					loop.SetSpecPools(b, nil)
				}
			}()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fetcher.Signer = loop
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { loop.Run(ctx); close(done) }()
	defer func() { cancel(); <-done; syncMu.Lock(); syncMu.Unlock() }()

	deadline := time.Now().Add(20 * time.Second)
	for len(need()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("still needs %v", need())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The beat after the new spec names it, with edge sync, and gets no
	// need_sync any more.
	last := func() string { mu.Lock(); defer mu.Unlock(); return proto.SHA256Hex(specs[len(specs)-1]) }()
	for ok := false; !ok; {
		if time.Now().After(deadline) {
			t.Fatal("no sync beat naming the new spec")
		}
		mu.Lock()
		for _, b := range beats {
			ok = ok || b.Edge == proto.EdgeSync && b.SpecSHA256 == last
		}
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	if rg := gw.Ranges(); len(rg) == 0 || !strings.HasPrefix(rg[0], "bytes=") {
		t.Fatalf("the cut transfer was not resumed with Range: %v", rg)
	}
	var s struct {
		Holds json.RawMessage `json:"holds"`
	}
	mu.Lock()
	json.Unmarshal(specs[len(specs)-1], &s)
	mu.Unlock()
	if want := `{"registry":"` + r + `","web_lock":"` + w + `","pg":"16"}`; string(s.Holds) != want {
		t.Fatalf("holds %s", s.Holds)
	}
}
