package daemon

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/readiness"
)

func seedVersionedDir(t *testing.T, dir string, versions ...string) {
	t.Helper()
	for _, v := range versions {
		sub := filepath.Join(dir, v)
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "stamp"), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := cas.PushVersion(dir, v); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNonGateSkipsNeedSyncAndReclaimsDisk(t *testing.T) {
	n := newNode(t)
	path := filepath.Join(t.TempDir(), "node.json")
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"capacities_total":{"gate_sandbox":0}}`)
	n.cfg, _ = LoadConfig(path)
	d := n.startWith(func(o *Options) { o.ConfigPath = path })

	// (a) needSync is a no-op when gate_sandbox == 0.
	rHex := strings.Repeat("a", 64)
	if err := os.MkdirAll(filepath.Join(n.root, "cargo-homes", rHex), 0o755); err != nil {
		t.Fatal(err)
	}
	d.needSync(context.Background(), map[string]string{"registry": rHex}, t.Logf)
	if got := d.Syncer.Holds()["registry"]; got != "" {
		t.Fatalf("non-gate node synced registry=%q, want empty", got)
	}

	// (b) Defaults to NonGateDefaultQuotas.
	q := d.gcPolicy().quotas
	if q[cas.NSArtifacts] != cas.NonGateDefaultQuotas[cas.NSArtifacts] || q[cas.NSBaseCache] != 0 {
		t.Fatalf("non-gate quotas = %v, want %v", q, cas.NonGateDefaultQuotas)
	}

	// (c) GCOnce purges all unheld cargo-homes/web-deps/toolchains and base-cache CAS objects,
	// and clears stale holds from the node's advertised spec.
	wHex := strings.Repeat("b", 64)
	seedVersionedDir(t, filepath.Join(n.root, "cargo-homes"), rHex)
	seedVersionedDir(t, filepath.Join(n.root, "web-deps"), wHex)
	tcDir := filepath.Join(n.root, "toolchains", "stable")
	if err := os.MkdirAll(tcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = cas.PushVersion(filepath.Join(n.root, "toolchains"), "stable")

	bcDigest, err := d.Store.PutBytes(cas.NSBaseCache, bytes.Repeat([]byte{0x42}, 4096))
	if err != nil {
		t.Fatal(err)
	}
	artDigest, err := d.Store.PutBytes(cas.NSArtifacts, bytes.Repeat([]byte{0x43}, 4096))
	if err != nil {
		t.Fatal(err)
	}

	d.GCOnce(readiness.Pressure{}, t.Logf)

	if d.Store.Has(bcDigest) {
		t.Fatal("base-cache object survived non-gate GC with quota=0")
	}
	if !d.Store.Has(artDigest) {
		t.Fatal("small artifacts object should remain under 256 MiB quota")
	}
	for _, gone := range []string{
		filepath.Join(n.root, "cargo-homes", rHex),
		filepath.Join(n.root, "web-deps", wHex),
		tcDir,
	} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after non-gate GC", gone)
		}
	}
	holds := d.Syncer.Holds()
	if holds["registry"] != "" || holds["web_lock"] != "" || holds["toolchain"] != "" {
		t.Fatalf("stale holds remained after non-gate GC: %v", holds)
	}

	// (d) Reload toggling gate_sandbox 0 -> 1 switches quotas back to DefaultQuotas (while respecting gc_quotas).
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"capacities_total":{"gate_sandbox":2}}`)
	res := d.Reload(context.Background(), path)
	if res.Event != EventReloaded {
		t.Fatalf("reload to gate failed: %+v", res)
	}
	gq := d.gcPolicy().quotas
	if gq[cas.NSArtifacts] != cas.DefaultQuotas[cas.NSArtifacts] || gq[cas.NSBaseCache] != cas.DefaultQuotas[cas.NSBaseCache] {
		t.Fatalf("gate quotas = %v, want %v", gq, cas.DefaultQuotas)
	}
	// Reload with explicit gc_quotas overrides non-gate default too.
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"capacities_total":{"gate_sandbox":0},"gc_quotas":{"artifacts":1048576}}`)
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload back to non-gate failed: %+v", res)
	}
	ovq := d.gcPolicy().quotas
	if ovq[cas.NSArtifacts] != 1048576 || ovq[cas.NSBaseCache] != 0 {
		t.Fatalf("overridden non-gate quotas = %v", ovq)
	}

	// (e) Gate-offered node retains keep=1 + inUse only (prunes older previous unheld versions).
	gn := newNode(t)
	gpath := filepath.Join(t.TempDir(), "gate.json")
	writeConfig(t, gpath, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"capacities_total":{"gate_sandbox":2}}`)
	gn.cfg, _ = LoadConfig(gpath)
	gd := gn.startWith(func(o *Options) { o.ConfigPath = gpath })
	regDir := filepath.Join(gn.root, "cargo-homes")
	seedVersionedDir(t, regDir, "r1", "r2", "r3")
	gd.GCOnce(readiness.Pressure{}, t.Logf)
	eventually(t, 2*time.Second, "gate keeps newest version only", func() bool {
		_, err3 := os.Stat(filepath.Join(regDir, "r3"))
		_, err2 := os.Stat(filepath.Join(regDir, "r2"))
		_, err1 := os.Stat(filepath.Join(regDir, "r1"))
		return err3 == nil && os.IsNotExist(err2) && os.IsNotExist(err1)
	})
}
