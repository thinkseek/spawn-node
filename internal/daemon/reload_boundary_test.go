package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/proto"
)

// A reload landing while a beat is in flight waits for that beat (and its
// answer and grants) to finish, then applies whole before the next one:
// every beat names a spec the gateway already holds, with the pools of
// that same generation, and grant policy never changes under a beat.
func TestReloadWaitsForInFlightBeat(t *testing.T) {
	var (
		pause          atomic.Bool
		paused, resume = make(chan struct{}), make(chan struct{})
		n              *node
		mu             sync.Mutex
		first          string
		unregistered   []string
	)
	registered := func(sha string) bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, b := range n.specs {
			if s := sha256.Sum256(b); hex.EncodeToString(s[:]) == sha {
				return true
			}
		}
		return false
	}
	n, d, path := reloadNodeWith(t, baseConfig, func(hb proto.Heartbeat) {
		mu.Lock()
		if first == "" {
			first = hb.SpecSHA256
		}
		if hb.SpecSHA256 != first && !registered(hb.SpecSHA256) {
			unregistered = append(unregistered, hb.SpecSHA256)
		}
		mu.Unlock()
		if pause.CompareAndSwap(true, false) {
			paused <- struct{}{}
			<-resume
		}
	})
	var once sync.Once
	release := func() { once.Do(func() { close(resume) }) }
	t.Cleanup(release) // runs before the node stops, even on a failure here
	pause.Store(true)
	<-paused // a beat is in flight, its answer held
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"labels":["linux","tier:tmpfs-bwrap","gen1"],
		"capacities_total":{"gate_sandbox":3},"gate_cap_mb":20480,"work_min_free_gb":20}`)
	done := make(chan ReloadResult, 1)
	go func() { done <- d.Reload(context.Background(), path) }()
	time.Sleep(200 * time.Millisecond)
	select {
	case res := <-done:
		t.Fatalf("reload applied mid-beat: %+v", res)
	default:
	}
	if capMB, _ := d.Executor.Limits(); capMB != executor.AutoGateCapMB(enrolledTmpfsMB) || d.ReloadStats().Reloaded != 0 ||
		d.Readiness.Floors().Work != readiness.DefaultWorkFloor {
		t.Fatalf("grant policy or floors changed under an in-flight beat: cap %d, stats %+v", capMB, d.ReloadStats())
	}
	release()
	select {
	case res := <-done:
		if res.Event != EventReloaded {
			t.Fatalf("reload = %+v", res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("reload never applied")
	}
	n.waitBeat("gate_sandbox 3", func(hb proto.Heartbeat) bool { v, _ := capOf(hb, "gate_sandbox"); return v == 3 })
	n.beatsSince(n.beatCount(), 3)
	n.mu.Lock()
	all := append([]proto.Heartbeat(nil), n.beats...)
	n.mu.Unlock()
	pair := map[string]int64{}
	for i, hb := range all {
		v, _ := capOf(hb, "gate_sandbox")
		if w, seen := pair[hb.SpecSHA256]; seen && w != v {
			t.Fatalf("beat %d: spec %s with gate_sandbox %d, earlier with %d: a mixed-generation beat", i, hb.SpecSHA256[:12], v, w)
		}
		pair[hb.SpecSHA256] = v
	}
	if len(pair) != 2 {
		t.Fatalf("%d (spec, pools) generations seen, want 2: %v", len(pair), pair)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(unregistered) > 0 {
		t.Fatalf("beats named specs the gateway had not been sent: %v", unregistered)
	}
}

// min_free_gb (the gates' default floor) over gate_cap_mb, defaults
// included, fails the reload before anything is applied.
func TestReloadGateFloorOverCapFails(t *testing.T) {
	_, d, path := reloadNode(t, baseConfig)
	wantAuto := executor.AutoGateCapMB(enrolledTmpfsMB)
	for _, body := range []string{
		`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"gate_cap_mb":4096,"work_min_free_gb":20}`, // default 8 GiB floor
		`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"min_free_gb":61}`,                         // over auto 60 GiB cap
		`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"tmpfs_budget_mb":0,"min_free_gb":17}`,     // over 16 GiB fallback cap
		`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"gate_cap_mb":20480,"min_free_gb":21}`,
	} {
		writeConfig(t, path, body)
		if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != "invalid min_free_gb" {
			t.Fatalf("%s: %+v", body, res)
		}
		if capMB, floor := d.Executor.Limits(); capMB != wantAuto || floor != 8 || d.Readiness.Floors().Work != readiness.DefaultWorkFloor {
			t.Fatalf("%s: applied %d / %d", body, capMB, floor)
		}
	}
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"gate_cap_mb":20480,"min_free_gb":20}`)
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("a fitting pair: %+v", res)
	}
}

// No reload, applied, refused or failed, puts a value from the file in
// the daemon's log, including the agent re-probe's paths and output.
func TestReloadLogsNoConfigValues(t *testing.T) {
	const sentinel = "SENTINEL-7f3a"
	bin := makePortableEngineScript(t, "claude")
	enrolled := []byte(`{"v":1,"name":"mac24","cell_id":"c0","labels":["darwin"],"resources_total":{"cores":12,"mem_mb":65536,"disk_mb":500000},"capacities_total":{"gate_sandbox":1},"tmpfs_budget_mb":4096}`)
	path := filepath.Join(t.TempDir(), "node.json")
	hs := `"herdr_socket":"` + noHerdr(t.TempDir()) + `",` // a restart-only key: the same in every body
	writeConfig(t, path, `{`+hs+`"sandbox":"direct-unsafe","agent_engines":{"claude":"`+bin+`"}}`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	n := newCustomAgentNode(t, enrolled, cfg)
	d := startAgentNode(n, func(o *Options) {
		o.ConfigPath = path
		o.ProbeHerdr = func(context.Context, string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Generation: 1, Version: "herdr-0.9.0"}
		}
		o.ProbeEngine = func(_ context.Context, engine, b string) agentexec.EngineProbeResult {
			if strings.Contains(b, sentinel) {
				return agentexec.EngineProbeResult{Engine: engine, Error: "stat " + b + ": no such file; output: " + sentinel}
			}
			return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: b, Version: engine + " 1.0"}
		}
	})
	gone := "/nonexistent/" + sentinel + "/codex"
	huge := strings.Repeat(sentinel, 70<<10/len(sentinel))
	for _, tc := range []struct{ body, event string }{
		{`{` + hs + `"sandbox":"direct-unsafe","agent_engines":{"claude":"` + bin + `","codex":"` + gone + `"}}`, EventReloaded},
		{`{` + hs + `"sandbox":"direct-unsafe","agent_engines":{"codex":"` + gone + `"},"labels":["` + huge + `"]}`, EventReloadFailed},
		{`{` + hs + `"sandbox":"direct-unsafe","drain_timeout":"` + sentinel + `"}`, EventReloadFailed},
		{`{` + hs + `"sandbox":"direct-unsafe","gate_cap_mb":"` + sentinel + `"}`, EventReloadFailed},
		{`{` + hs + `"sandbox":"direct-unsafe","pg_dsn":"postgres://u:` + sentinel + `@db/x","work_root":"/` + sentinel + `"}`, EventReloadRefused},
		{`{` + hs + `"sandbox":"direct-unsafe"} {"x":"` + sentinel + `"}`, EventReloadFailed},
	} {
		writeConfig(t, path, tc.body)
		if res := d.Reload(context.Background(), path); res.Event != tc.event {
			t.Fatalf("%.80s: %+v, want %s", tc.body, res, tc.event)
		}
	}
	if !n.logged("config reload: agent probe: engine codex unavailable; zeroing agent_codex") {
		t.Fatal("the re-probe's key-only diagnostic is missing")
	}
	n.logsMu.Lock()
	defer n.logsMu.Unlock()
	if log := n.logs.String(); strings.Contains(log, sentinel) {
		i := strings.Index(log, sentinel)
		t.Fatalf("daemon log carries a config value: …%s…", log[max(0, i-120):min(len(log), i+40)])
	}
}

// A GC pass measures against the policy (quotas and floors) it started
// with: a reload landing mid-pass applies from the next pass on.
func TestGCPassKeepsItsPolicyAcrossReload(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	n := newNode(t)
	n.host = splitHost(n.root) // node data on its own roomy disk: no pressure
	path := filepath.Join(t.TempDir(), "node.json")
	writeConfig(t, path, baseConfig)
	n.cfg, _ = LoadConfig(path)
	const object, quota = 1 << 10, 16 << 10
	d := n.startWith(func(o *Options) {
		o.ConfigPath = path
		o.Quotas = map[string]int64{cas.NSArtifacts: quota}
	})
	var ds []cas.Digest
	for i := range quota / object {
		dg, err := d.Store.PutBytes(cas.NSArtifacts, bytes.Repeat([]byte{byte(i + 1)}, object))
		if err != nil {
			t.Fatal(err)
		}
		ds = append(ds, dg)
	}
	kept := func() int {
		k := 0
		for _, dg := range ds {
			if d.Store.Has(dg) {
				k++
			}
		}
		return k
	}
	// New policy: a 1 GiB work floor (20 GiB is no pressure under it) and
	// a 2-object artifacts quota. The old one: the 16 GiB default floor
	// (20 GiB is pressure, unrelieved: a quarter of 16 objects).
	writeConfig(t, path, fmt.Sprintf(`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"work_min_free_gb":1,"gc_quotas":{"artifacts":%d}}`, 2*object))
	var reloaded ReloadResult
	hook := func() {
		reloaded = d.Reload(context.Background(), path)
		n.host.SetAvail(n.root, 20*gib) // after the swap: never pressure under the new floor
	}
	d.afterGCPolicy.Store(&hook)
	d.GCOnce(readiness.Pressure{Disk: true}, t.Logf)
	d.afterGCPolicy.Store(nil)
	if reloaded.Event != EventReloaded {
		t.Fatalf("mid-pass reload = %+v", reloaded)
	}
	if k := kept(); k != quota/object/4 {
		t.Fatalf("%d objects kept by the pass the reload landed in, want %d (its own policy: a quarter of the old quota)", k, quota/object/4)
	}
	d.GCOnce(readiness.Pressure{Disk: true}, t.Logf)
	if k := kept(); k != 2 {
		t.Fatalf("%d objects kept by the next pass, want 2 (the new policy)", k)
	}
}
