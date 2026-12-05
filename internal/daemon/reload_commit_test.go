package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/proto"
)

// gateNode is a running node whose gateway can hold the next spec POST or
// the next beat, and which records every beat naming a spec hash it had
// not been sent by then.
type gateNode struct {
	*node
	d                  *Node
	path               string
	holdSpec, holdBeat atomic.Bool
	held, release      chan struct{}
	posted             map[string]bool
	unposted           []string
	postMu             sync.Mutex
	releaseOnce        sync.Once
}

func startGateNode(t *testing.T) *gateNode {
	t.Helper()
	g := &gateNode{node: newNode(t), held: make(chan struct{}, 1), release: make(chan struct{}), posted: map[string]bool{}}
	t.Cleanup(g.unhold) // before the node stops
	g.path = filepath.Join(t.TempDir(), "node.json")
	writeConfig(t, g.path, baseConfig)
	g.cfg, _ = LoadConfig(g.path)
	g.gw.OnSpec = func(env proto.Envelope, body []byte) fakegw.Reply {
		sum := sha256.Sum256(body)
		g.postMu.Lock()
		g.posted[hex.EncodeToString(sum[:])] = true
		g.postMu.Unlock()
		g.mu.Lock()
		g.specs = append(g.specs, append([]byte(nil), body...))
		g.mu.Unlock()
		if g.holdSpec.CompareAndSwap(true, false) {
			g.held <- struct{}{}
			<-g.release
		}
		return g.gw.Ack(proto.Ack{})
	}
	var first string
	g.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		g.mu.Lock()
		g.beats = append(g.beats, hb)
		g.mu.Unlock()
		g.postMu.Lock()
		if first == "" {
			first = hb.SpecSHA256 // the enrolled spec
		}
		if hb.SpecSHA256 != first && !g.posted[hb.SpecSHA256] {
			g.unposted = append(g.unposted, hb.SpecSHA256)
		}
		g.postMu.Unlock()
		if g.holdBeat.CompareAndSwap(true, false) {
			g.held <- struct{}{}
			<-g.release
		}
		return g.gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90})
	}
	g.d = g.startWith(func(o *Options) { o.ConfigPath = g.path })
	g.beatsSince(0, 1)
	return g
}

// cachedRegistry makes registry r present on disk (a cached sync: no
// fetch) and runs the sync, returning once the node holds it.
func (g *gateNode) cachedRegistry(t *testing.T, r string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(g.root, "cargo-homes", r), 0o755); err != nil {
		t.Fatal(err)
	}
	g.d.needSync(context.Background(), map[string]string{"registry": r}, t.Logf)
	eventually(t, 5*time.Second, "registry synced", func() bool { return g.d.Syncer.Holds()["registry"] == r })
}

// unhold lets every held and future request through.
func (g *gateNode) unhold() { g.releaseOnce.Do(func() { close(g.release) }) }

func (g *gateNode) checkAllPosted(t *testing.T) {
	t.Helper()
	g.postMu.Lock()
	defer g.postMu.Unlock()
	if len(g.unposted) > 0 {
		t.Fatalf("beats named spec hashes the gateway had not been sent: %v", g.unposted)
	}
}

// A sync finishing while a cycle's spec POST is in flight publishes its
// spec only between cycles: that cycle's beat names the spec it posted,
// and the sync's spec is posted before any beat names it.
func TestSyncSpecWaitsForCycle(t *testing.T) {
	g := startGateNode(t)
	g.holdSpec.Store(true)
	writeConfig(t, g.path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"labels":["linux","tier:tmpfs-bwrap","gen1"]}`)
	if res := g.d.Reload(context.Background(), g.path); res.Event != EventReloaded {
		t.Fatalf("reload = %+v", res)
	}
	<-g.held // the cycle posting gen1's spec is in flight
	r := strings.Repeat("ab", 32)
	g.cachedRegistry(t, r)
	time.Sleep(100 * time.Millisecond) // room for a publication racing the cycle
	g.unhold()
	eventually(t, 10*time.Second, "a beat naming the synced spec", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		if len(g.specs) == 0 {
			return false
		}
		last := g.specs[len(g.specs)-1]
		if !bytes.Contains(last, []byte(r)) {
			return false
		}
		sum := sha256.Sum256(last)
		return g.beats[len(g.beats)-1].SpecSHA256 == hex.EncodeToString(sum[:])
	})
	g.beatsSince(g.beatCount(), 3)
	g.checkAllPosted(t)
}

// A reload whose spec fits the holds it validated against, but not those
// a sync added while it waited to commit, fails at commit having changed
// nothing, and logs no value.
func TestReloadCommitRechecksHolds(t *testing.T) {
	g := startGateNode(t)
	const sentinel = "SENTINEL-c0de"
	r := strings.Repeat("cd", 32)
	labelsFor := func(k int) string {
		return `["linux","tier:tmpfs-bwrap","` + sentinel + strings.Repeat("a", k) + `"]`
	}
	size := func(k int, holds map[string]string) int {
		p := filepath.Join(t.TempDir(), "probe.json")
		writeConfig(t, p, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"labels":`+labelsFor(k)+`}`)
		c, err := LoadConfig(p)
		if err != nil {
			t.Fatal(err)
		}
		base, err := BaseSpec(g.d.enrolled, c)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := base.WithHolds(holds).Marshal() // nil over 64 KiB
		if b == nil {
			return proto.MaxSpecBody + 1
		}
		return len(b)
	}
	now := g.d.Syncer.Holds()
	withR := maps.Clone(now)
	withR["registry"] = r
	k := 1000 + (proto.MaxSpecBody - 16 - size(1000, now)) // 16 bytes under the cap
	if size(k, now) > proto.MaxSpecBody || size(k, withR) <= proto.MaxSpecBody {
		t.Fatalf("sizing: %d / %d bytes against %d", size(k, now), size(k, withR), proto.MaxSpecBody)
	}
	before, limits, floors := g.d.Config(), [2]int64{}, g.d.Readiness.Floors()
	limits[0], limits[1] = g.d.Executor.Limits()
	quotas := g.d.gcPolicy().quotas
	writeConfig(t, g.path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"labels":`+labelsFor(k)+`,
		"gate_cap_mb":20480,"work_min_free_gb":20,"gc_quotas":{"artifacts":1048576}}`)
	g.holdBeat.Store(true)
	<-g.held // a beat in flight: the reload validates now, commits after it
	done := make(chan ReloadResult, 1)
	go func() { done <- g.d.Reload(context.Background(), g.path) }()
	time.Sleep(300 * time.Millisecond)
	select {
	case res := <-done:
		t.Fatalf("reload finished mid-beat: %+v", res)
	default:
	}
	g.cachedRegistry(t, r) // the holds grow while the reload waits to commit
	g.unhold()
	var res ReloadResult
	select {
	case res = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("reload never returned")
	}
	if res.Event != EventReloadFailed || res.Reason != "new spec does not encode with the holds now in force; nothing applied" {
		t.Fatalf("reload = %+v", res)
	}
	capMB, floor := g.d.Executor.Limits()
	if g.d.Config() != before || [2]int64{capMB, floor} != limits || g.d.Readiness.Floors() != floors ||
		!maps.Equal(g.d.gcPolicy().quotas, quotas) || g.d.ReloadStats() != (ReloadStats{Failed: 1}) {
		t.Fatalf("live state changed by a failed commit: cap %d floor %d floors %+v stats %+v", capMB, floor, g.d.Readiness.Floors(), g.d.ReloadStats())
	}
	eventually(t, 10*time.Second, "the sync's spec posted", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return len(g.specs) > 0 && bytes.Contains(g.specs[len(g.specs)-1], []byte(r))
	})
	g.mu.Lock()
	for _, b := range g.specs {
		if bytes.Contains(b, []byte(sentinel)) {
			g.mu.Unlock()
			t.Fatal("the failed generation's spec was posted")
		}
	}
	g.mu.Unlock()
	g.checkAllPosted(t)
	g.logsMu.Lock()
	defer g.logsMu.Unlock()
	if strings.Contains(g.logs.String(), sentinel) {
		t.Fatal("daemon log carries a config value")
	}
}

// A GC pass measures against the node data directories it started with:
// an agent work volume joining mid-pass (a reload enabling agents) counts
// from the next pass on.
func TestGCPassKeepsItsWorkDirs(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	n := newNode(t)
	agentDir := filepath.Join(t.TempDir(), "agent")
	n.host = fakehost.New(fmt.Sprintf("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n2 1 8:16 / %s rw - xfs /dev/sdb rw\n3 1 8:32 / %s rw - xfs /dev/sdc rw\n", n.root, agentDir)).
		Size("/", 100*gib, 50*gib, 50*gib).
		Size(n.root, 1<<40, 500*gib, 500*gib).
		Size(agentDir, 100*gib, 20*gib, 20*gib). // under twice the 16 GiB work floor
		SetMemory(hostmem.Sample{TotalBytes: 64 * gib, AvailBytes: 48 * gib}, nil)
	path := filepath.Join(t.TempDir(), "node.json")
	boot := `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_work_root":"` + agentDir + `"}`
	writeConfig(t, path, boot)
	n.cfg, _ = LoadConfig(path)
	const object, quota = 1 << 10, 16 << 10
	d := n.startWith(func(o *Options) {
		o.ConfigPath = path
		o.Quotas = map[string]int64{cas.NSArtifacts: quota}
		o.ProbeHerdr = func(context.Context, string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Generation: 1, Version: "herdr-0.9.0"}
		}
		o.ProbeEngine = func(_ context.Context, engine, b string) agentexec.EngineProbeResult {
			return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: b, Version: engine + " 1.0"}
		}
	})
	if wd := d.gcPolicy().workDirs; len(wd) == 0 || strings.Contains(strings.Join(wd, ","), agentDir) {
		t.Fatalf("boot work dirs %v: want node data without the (unrouted) agent volume", wd)
	}
	var ds []cas.Digest
	for i := range quota / object {
		dg, err := d.Store.PutBytes(cas.NSArtifacts, bytes.Repeat([]byte{byte(i + 1)}, object))
		if err != nil {
			t.Fatal(err)
		}
		ds = append(ds, dg)
	}
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_work_root":"`+agentDir+`","agent_engines":{"claude":"/bin/sh"}}`)
	var reloaded ReloadResult
	hook := func() { reloaded = d.Reload(context.Background(), path) }
	d.afterGCPolicy.Store(&hook)
	var pass strings.Builder
	d.GCOnce(readiness.Pressure{Disk: true}, func(f string, a ...any) { fmt.Fprintf(&pass, f+"\n", a...) })
	d.afterGCPolicy.Store(nil)
	if reloaded.Event != EventReloaded || !strings.Contains(strings.Join(d.Readiness.WorkDirs(), ","), agentDir) {
		t.Fatalf("mid-pass reload = %+v, readiness dirs %v", reloaded, d.Readiness.WorkDirs())
	}
	if strings.Contains(pass.String(), "gc: evicted") {
		t.Fatalf("the pass the volume joined in measured it (quarter quotas):\n%s", pass.String())
	}
	d.GCOnce(readiness.Pressure{Disk: true}, t.Logf)
	eventually(t, 5*time.Second, "the next pass measuring the agent volume", func() bool {
		k := 0
		for _, dg := range ds {
			if d.Store.Has(dg) {
				k++
			}
		}
		return k == quota/object/4
	})
}

// TestReloadUpdatesDerivedPlatformHolds covers review R1 P1 #1/#3 at the
// daemon boundary: a node booted with labels that carry no arch token does
// not hold arch=x86_64, and a config reload that adds the amd64 alias
// commits a new spec whose DerivedPlatformHolds are pushed into the live
// Syncer via SetDerived, so gate admission flips to arch=x86_64 without a
// restart. The tier label is held constant so the reload is not refused on
// a tier change.
func TestReloadUpdatesDerivedPlatformHolds(t *testing.T) {
	n := newNode(t)
	path := filepath.Join(t.TempDir(), "node.json")
	boot := `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"labels":["linux","tier:tmpfs-bwrap"]}`
	writeConfig(t, path, boot)
	n.cfg, _ = LoadConfig(path)
	d := n.startWith(func(o *Options) { o.ConfigPath = path })

	if d.Syncer.Has("arch", "x86_64") {
		t.Fatal("boot node with no arch label already holds arch=x86_64")
	}
	if !d.Syncer.Has("os", "linux") {
		t.Fatal("boot node should derive os=linux from its labels")
	}

	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"labels":["linux","tier:tmpfs-bwrap","amd64"]}`)
	res := d.Reload(context.Background(), path)
	if res.Event != EventReloaded {
		t.Fatalf("labels reload = %+v", res)
	}
	if !d.Syncer.Has("arch", "x86_64") {
		t.Error("after adding amd64 to labels, the Syncer does not derive arch=x86_64")
	}
	if d.Syncer.Has("arch", "aarch64") {
		t.Error("the amd64 label must derive arch=x86_64, not aarch64")
	}
	if !d.Syncer.Has("os", "linux") {
		t.Error("the os=linux derived hold was lost across the reload")
	}
}
