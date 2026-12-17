package daemon

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/spec"
)

// reloadNode starts a node whose configuration is the file it returns
// (written from base), beating every 30 ms and recording beats and specs.
func reloadNode(t *testing.T, base string) (*node, *Node, string) {
	t.Helper()
	return reloadNodeWith(t, base, nil)
}

// reloadNodeWith is reloadNode with onBeat called on each beat, after it
// is recorded and before it is answered.
func reloadNodeWith(t *testing.T, base string, onBeat func(proto.Heartbeat)) (*node, *Node, string) {
	t.Helper()
	n := newNode(t)
	path := filepath.Join(t.TempDir(), "node.json")
	writeConfig(t, path, base)
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	n.cfg = c
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		if onBeat != nil {
			onBeat(hb)
		}
		return n.gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90})
	}
	d := n.startWith(func(o *Options) { o.ConfigPath = path })
	n.beatsSince(0, 1)
	return n, d, path
}

func writeConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// configLines are the daemon's config.* event lines.
func (n *node) configLines() []string {
	n.logsMu.Lock()
	defer n.logsMu.Unlock()
	var out []string
	for _, l := range strings.Split(n.logs.String(), "\n") {
		if strings.HasPrefix(l, "config.") {
			out = append(out, l)
		}
	}
	return out
}

func (n *node) lastSpec() map[string]json.RawMessage {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.specs) == 0 {
		return nil
	}
	var m map[string]json.RawMessage
	json.Unmarshal(n.specs[len(n.specs)-1], &m)
	return m
}

func capOf(hb proto.Heartbeat, k string) (int64, bool) {
	for _, p := range hb.Capacities {
		if p.Name == k {
			return p.Total, true
		}
	}
	return 0, false
}

const baseConfig = `{"sandbox":"direct-unsafe","holds":{"pg":"16"}}`

// A valid reload applies every reloadable key to the running daemon: the
// spec and pools go out before the next beat, new grants get the new gate
// limits, readiness the new floors, the GC the new quotas; the event names
// keys only.
func TestReloadAppliesReloadableKeys(t *testing.T) {
	n, d, path := reloadNode(t, baseConfig)
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},
		"labels":["linux","tier:tmpfs-bwrap","zone-secretish-7"],
		"capacities_total":{"gate_sandbox":3},
		"resources_total":{"cores":16,"mem_mb":32000,"disk_mb":200000},
		"gate_cap_mb":20480,"min_free_gb":4,
		"root_min_free_gb":6,"work_min_free_gb":20,"mem_min_free_gb":3,
		"gc_quotas":{"artifacts":1073741824}}`)
	res := d.Reload(context.Background(), path)
	want := []string{"capacities_total", "gate_cap_mb", "gc_quotas", "labels", "mem_min_free_gb",
		"min_free_gb", "resources_total", "root_min_free_gb", "work_min_free_gb"}
	if res.Event != EventReloaded || res.Generation != 1 || !slices.Equal(res.Keys, want) {
		t.Fatalf("reload = %+v, want %s gen 1 keys %v", res, EventReloaded, want)
	}
	if capMB, minFree := d.Executor.Limits(); capMB != 20480 || minFree != 4 {
		t.Fatalf("gate limits = %d MiB / %d GiB, want 20480 / 4", capMB, minFree)
	}
	if f := d.Readiness.Floors(); f != (readiness.Floors{Root: 6 * gib, Work: 20 * gib, Mem: 3 * gib}) {
		t.Fatalf("floors = %+v", f)
	}
	q := d.gcPolicy().quotas
	if q[cas.NSArtifacts] != 1<<30 || q[cas.NSBaseCache] != cas.DefaultQuotas[cas.NSBaseCache] {
		t.Fatalf("quotas = %v", q)
	}
	n.waitBeat("pools with gate_sandbox 3", func(hb proto.Heartbeat) bool {
		v, _ := capOf(hb, "gate_sandbox")
		return v == 3
	})
	eventually(t, 5*time.Second, "spec with the new labels", func() bool {
		return strings.Contains(string(n.lastSpec()["labels"]), "zone-secretish-7")
	})
	if d.Config().GateCapMB != 20480 || d.ReloadStats() != (ReloadStats{Generation: 1, Reloaded: 1}) {
		t.Fatalf("config/stats not swapped: %+v %+v", d.Config(), d.ReloadStats())
	}
	lines := n.configLines()
	if len(lines) != 1 || lines[0] != "config.reloaded generation=1 keys="+strings.Join(want, ",") {
		t.Fatalf("config events = %q", lines)
	}
	for _, v := range []string{"zone-secretish-7", "20480", "1073741824"} {
		if strings.Contains(lines[0], v) {
			t.Fatalf("event leaks value %q: %s", v, lines[0])
		}
	}
	// The same file again changes nothing but is still a clean reload.
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded || len(res.Keys) != 0 || res.Generation != 2 {
		t.Fatalf("no-op reload = %+v", res)
	}
}

// Any immutable key refuses the whole reload, even with reloadable keys
// changed in the same file: the configuration in force stays as it was.
func TestReloadRefusesImmutableAtomically(t *testing.T) {
	n, d, path := reloadNode(t, baseConfig)
	before := d.Config()
	specs := func() int { n.mu.Lock(); defer n.mu.Unlock(); return len(n.specs) }
	specsBefore := specs()
	for _, tc := range []struct {
		name, body string
		keys       []string
	}{
		{"identity and paths", `{"sandbox":"namespace","holds":{"pg":"17"},"name":"other-node","cell_id":"c9",
			"work_root":"/srv/secret-root","agent_work_root":"/srv/agent","herdr_socket":"/run/hc-secret.sock",
			"forbid_readable_paths":["/data00/pg"],"drain_timeout":"9m",
			"gate_cap_mb":20480,"labels":["linux","tier:tmpfs-bwrap","x"],"capacities_total":{"gate_sandbox":9}}`,
			[]string{"agent_work_root", "cell_id", "drain_timeout", "forbid_readable_paths", "herdr_socket", "holds", "name", "sandbox", "work_root"}},
		{"unknown key", `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"pg_dsn":"postgres://spawn:hunter2-secret@db/spawn","gate_cap_mb":20480}`,
			[]string{"pg_dsn"}},
		{"unknown and immutable", `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"name":"other-node","pg_dsn":"postgres://secret","gate_cap_mb":20480}`,
			[]string{"name", "pg_dsn"}},
		{"tier label", `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"labels":["linux","tier:other"],"gate_cap_mb":20480}`,
			[]string{"tier"}},
		{"keep route skip prefixes", `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"keep_route_skip_model_prefixes":{"claude":["model_api/"]}}`,
			[]string{"keep_route_skip_model_prefixes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeConfig(t, path, tc.body)
			res := d.Reload(context.Background(), path)
			if res.Event != EventReloadRefused || res.Generation != 0 || !slices.Equal(res.Keys, tc.keys) {
				t.Fatalf("reload = %+v, want refused keys %v", res, tc.keys)
			}
			if d.Config() != before {
				t.Fatal("configuration swapped despite refusal")
			}
			if capMB, minFree := d.Executor.Limits(); capMB != executor.AutoGateCapMB(enrolledTmpfsMB) || minFree != 8 {
				t.Fatalf("gate limits changed to %d / %d", capMB, minFree)
			}
			lines := n.configLines()
			last := lines[len(lines)-1]
			if !strings.HasPrefix(last, "config.reload_refused generation=0 keys="+strings.Join(tc.keys, ",")+":") {
				t.Fatalf("event = %q", last)
			}
			for _, v := range []string{"secret", "other-node", "/srv", "20480", "9m"} {
				if strings.Contains(last, v) {
					t.Fatalf("event leaks value %q: %s", v, last)
				}
			}
		})
	}
	n.beatsSince(n.beatCount(), 3)
	if specs() != specsBefore {
		t.Fatal("a refused reload posted a spec")
	}
	if v, _ := capOf(n.beatsSince(n.beatCount(), 1)[0], "gate_sandbox"); v != 2 {
		t.Fatalf("pools changed by a refused reload: gate_sandbox %d", v)
	}
	if s := d.ReloadStats(); s != (ReloadStats{Refused: 5}) {
		t.Fatalf("stats = %+v", s)
	}
}

// A file that cannot be read, parsed or validated fails the reload with a
// value-free reason; the daemon keeps beating on its configuration.
func TestReloadFailedKeepsRunningConfig(t *testing.T) {
	n, d, path := reloadNode(t, baseConfig)
	before := d.Config()
	for _, tc := range []struct{ body, reason string }{
		{`{"labels": ["linux", `, "truncated JSON"},
		{`{"labels": [linux]}`, "malformed JSON at offset"},
		{`{"gate_cap_mb": "hunter2-secret"}`, "wrong type for gate_cap_mb (want int64)"},
		{`{"labels": ["a"]}{"gate_cap_mb": "hunter2-secret"}`, "not exactly one JSON object"},
		{`{"labels": ["a"]} {"pg_dsn": "hunter2-secret"}`, "not exactly one JSON object"},
		{`{} hunter2-secret`, "not exactly one JSON object"},
		{`null`, "not exactly one JSON object"},
		{`["hunter2-secret"]`, "not exactly one JSON object"},
		{`{"resources_total": {"cores": 4, "threads": 1}}`, "unknown key threads"},
		{`{"drain_timeout": "hunter2-secret"}`, "invalid drain_timeout"},
		{`{"gc_quotas": {"hunter2-secret": 5}}`, "invalid gc_quotas"},
		{`{"min_free_gb": -1}`, "invalid min_free_gb"},
		{`{"root_min_free_gb": 99999999}`, "invalid root_min_free_gb"},
		{"", "truncated JSON"},
	} {
		writeConfig(t, path, tc.body)
		res := d.Reload(context.Background(), path)
		if res.Event != EventReloadFailed || !strings.HasPrefix(res.Reason, tc.reason) {
			t.Fatalf("%s: reload = %+v, want failed %q", tc.body, res, tc.reason)
		}
	}
	missing := filepath.Join(t.TempDir(), "gone.json")
	if res := d.Reload(context.Background(), missing); res.Event != EventReloadFailed ||
		res.Reason != "cannot read the config file: no such file or directory" {
		t.Fatalf("missing file: %+v", res)
	}
	if d.Config() != before || d.ReloadStats() != (ReloadStats{Failed: 15}) {
		t.Fatalf("config %p (was %p), stats %+v", d.Config(), before, d.ReloadStats())
	}
	for _, l := range n.configLines() {
		if !strings.HasPrefix(l, "config.reload_failed generation=0 reason=") || strings.Contains(l, "hunter2") || strings.Contains(l, missing) {
			t.Fatalf("bad event %q", l)
		}
	}
	n.beatsSince(n.beatCount(), 2) // still beating
}

// Reload channel (SIGHUP) deliveries run reloads one at a time, beside
// the beat loop, with no race.
func TestReloadChannelRepeated(t *testing.T) {
	n := newNode(t)
	path := filepath.Join(t.TempDir(), "node.json")
	writeConfig(t, path, baseConfig)
	n.cfg, _ = LoadConfig(path)
	ch := make(chan struct{})
	d := n.startWith(func(o *Options) { o.ConfigPath, o.Reload = path, ch })
	for i := 1; i <= 5; i++ {
		writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"labels":["linux","tier:tmpfs-bwrap","l`+string(rune('0'+i))+`"]}`)
		ch <- struct{}{}
		eventually(t, 5*time.Second, "reload applied", func() bool { return d.ReloadStats().Reloaded == uint64(i) })
	}
	if got := d.Config().Labels; !reflect.DeepEqual(got, []string{"linux", "tier:tmpfs-bwrap", "l5"}) {
		t.Fatalf("labels = %v", got)
	}
}

// agent_engines reload probes the new engine and advertises its pool.
func TestReloadAgentEngines(t *testing.T) {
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
			return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: b, Version: engine + " 1.0"}
		}
	})
	writeConfig(t, path, `{`+hs+`"sandbox":"direct-unsafe","agent_engines":{"claude":"`+bin+`","codex":"`+bin+`"},"capacities_total":{"gate_sandbox":1,"agent_claude":2}}`)
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded || !slices.Equal(res.Keys, []string{"agent_engines", "capacities_total"}) {
		t.Fatalf("reload = %+v", res)
	}
	eventually(t, 5*time.Second, "spec with agent_codex", func() bool {
		var sp struct {
			Caps map[string]int64 `json:"capacities_total"`
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		return len(n.specs) > 0 && json.Unmarshal(n.specs[len(n.specs)-1], &sp) == nil &&
			sp.Caps["agent_codex"] == 1 && sp.Caps["agent_claude"] == 2
	})
	for _, l := range n.configLines() {
		if strings.Contains(l, bin) {
			t.Fatalf("event leaks engine path: %s", l)
		}
	}
}

// Every exported Config field has a JSON key, and every reloadable key is
// one of them (a renamed field cannot silently become immutable-unchecked).
func TestReloadKeysCoverConfig(t *testing.T) {
	all := map[string]bool{}
	for _, k := range changedKeys(&Config{}, &Config{}) {
		t.Fatalf("empty configs differ at %s", k)
	}
	typ := reflect.TypeOf(Config{})
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			t.Fatalf("Config.%s has no JSON key", f.Name)
		}
		all[name] = true
	}
	for k := range reloadableKeys {
		if !all[k] {
			t.Fatalf("reloadable key %q is not a Config key", k)
		}
	}
	for k := range specKeys {
		if !reloadableKeys[k] {
			t.Fatalf("spec key %q is not reloadable", k)
		}
	}
}

// H3: new agent_engine_homes are validated before anything is applied: a
// jail that no longer probes, or homes on the root device of a node with
// unattended capacity, fail the reload with the previous homes and jail
// kept; a jail that probes is swapped in with the homes, together.
func TestReloadEngineHomesReprobesJail(t *testing.T) {
	h1, h2 := t.TempDir(), t.TempDir()
	cfg := func(h string) string {
		return `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":"` + h + `"}}`
	}
	_, d, path := reloadNode(t, cfg(h1))
	d.reloadMu.Lock()
	wired := d.buildJail != nil && d.unattended != nil && d.rootPaths != nil && slices.Contains(d.rootPaths(d.cfg), h1) &&
		d.homeConflict != nil && d.homeConflict(withHomes(d.cfg, d.canonHomes)) == nil
	d.reloadMu.Unlock()
	if !wired {
		t.Fatal("Run left a reload hook unset (jail build, unattended check or root paths)")
	}
	old := &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}
	d.AgentExecutor.UpdateRuntime(map[string]string{"claude": h1}, nil, old)
	d.reloadMu.Lock()
	var next *agentexec.Jail
	built := 0
	d.buildJail = func(context.Context, *Config) (*agentexec.Jail, string) { built++; return next, "bwrap 0.11.0" }
	offered, onRoot := false, false
	d.unattended = func(*spec.Spec, *Config) bool { return offered }
	d.rootPaths = func(c *Config) []string {
		if onRoot {
			return []string{"/"}
		}
		return nil
	}
	d.reloadMu.Unlock()
	kept := func(what string) {
		t.Helper()
		if d.AgentExecutor.Jail() != old || d.Config().AgentEngineHomes["claude"] != h1 {
			t.Fatalf("%s: the previous homes and jail were not kept", what)
		}
	}

	writeConfig(t, path, cfg(h2))
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonJailProbe {
		t.Fatalf("a jail that does not probe: %+v", res)
	}
	kept("probe failed")

	offered, onRoot = true, true
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonDataOnRoot {
		t.Fatalf("homes on the root device: %+v", res)
	}
	kept("on the root device")
	if built != 1 {
		t.Fatalf("the jail was built %d times; a refused root check builds none", built)
	}

	onRoot = false
	next = &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("a jail that probes: %+v", res)
	}
	if d.AgentExecutor.Jail() != next || d.Config().AgentEngineHomes["claude"] != h2 {
		t.Fatal("the new homes and jail were not swapped in together")
	}
	d.reloadMu.Lock()
	v := d.jailVersion
	d.reloadMu.Unlock()
	if v != "bwrap 0.11.0" {
		t.Fatalf("jail version %q", v)
	}
}

// H4 (round 3): a reload that turns unattended capacity on (here gates,
// through capacities_total alone) runs the root-device check as boot does;
// the configuration in force is kept.
func TestReloadCapacityChecksRootDevice(t *testing.T) {
	_, d, path := reloadNode(t, baseConfig)
	d.reloadMu.Lock()
	d.unattended = func(b *spec.Spec, _ *Config) bool {
		g, _ := b.CapacitiesTotal.Get("gate_sandbox")
		return g > 0
	}
	d.rootPaths = func(*Config) []string { return []string{"/"} }
	d.reloadMu.Unlock()
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"capacities_total":{"gate_sandbox":0}}`)
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("no unattended capacity: %+v", res)
	}
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"capacities_total":{"gate_sandbox":3}}`)
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonDataOnRoot {
		t.Fatalf("gates on over node data on /: %+v", res)
	}
	if n, _ := d.Config().Capacities.Get("gate_sandbox"); n != 0 {
		t.Fatalf("the refused generation was applied: gate_sandbox %d", n)
	}
}

// H2/H3 (round 3): an engine home overlapping a protected path or another
// home is refused on reload, the homes in force kept.
func TestReloadRefusesOverlappingEngineHomes(t *testing.T) {
	h1 := t.TempDir()
	forbid := t.TempDir() // P1-5: a forbid_readable_paths entry no home may overlap
	cfg := func(homes string) string {
		return `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"forbid_readable_paths":["` + forbid + `"],"agent_engine_homes":{` + homes + `}}`
	}
	n, d, path := reloadNode(t, cfg(`"claude":"`+h1+`"`))
	for name, homes := range map[string]string{
		"below a forbidden path": `"claude":"` + filepath.Join(forbid, "relay-claude") + `"`,
		"a forbidden path":       `"claude":"` + forbid + `"`,
		"the state dir":          `"claude":"` + filepath.Join(n.root, "state") + `"`,
		"below the state dir":    `"claude":"` + filepath.Join(n.root, "state", "x") + `"`,
		"an ancestor of cas":     `"claude":"` + n.root + `"`,
		"each other":             `"claude":"` + h1 + `","codex":"` + filepath.Join(h1, "codex") + `"`,
	} {
		writeConfig(t, path, cfg(homes))
		if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonHomesOverlap {
			t.Fatalf("%s: %+v", name, res)
		}
		if d.Config().AgentEngineHomes["claude"] != h1 {
			t.Fatalf("%s: the homes in force changed", name)
		}
	}
}

// Round 11 (P1-2): a reload that moves agent_engine_homes["claude"] to
// another parent keeps the retired home hidden in the rebuilt jail (its
// parent is no longer masked: its logins and transcripts would be
// readable), and in every jail after it; a home back in force is bound
// back as usual, not forbidden.
func TestReloadKeepsRetiredEngineHomeMasked(t *testing.T) {
	parentA, parentB := t.TempDir(), t.TempDir()
	h1, h2 := filepath.Join(parentA, "claude"), filepath.Join(parentB, "claude")
	for _, h := range []string{h1, h2} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := func(h string) string {
		return `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":"` + h + `"}}`
	}
	_, d, path := reloadNode(t, cfg(h1))
	var masks []string
	var forbid []string
	d.reloadMu.Lock()
	if d.jailMasks == nil {
		d.reloadMu.Unlock()
		t.Fatal("Run left jailMasks unset")
	}
	d.buildJail = func(_ context.Context, c *Config) (*agentexec.Jail, string) {
		m := masksOf(d, c)
		masks, forbid = m.Masks(), m.ForbidReadable
		return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
	}
	d.unattended = func(*spec.Spec, *Config) bool { return false }
	d.rootPaths = func(*Config) []string { return nil }
	d.reloadMu.Unlock()

	writeConfig(t, path, cfg(h2))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload to %s: %+v", h2, res)
	}
	// The homes in force are canonical (round 13, P1-4): their parents are
	// masked as they resolve.
	rA, _ := filepath.EvalSymlinks(parentA)
	rB, _ := filepath.EvalSymlinks(parentB)
	if !slices.Contains(masks, h1) || !slices.Contains(forbid, h1) || !slices.Contains(masks, rB) || slices.Contains(masks, rA) {
		t.Fatalf("masks after moving the home: %v (forbid %v)", masks, forbid)
	}
	// Back to h1: h1 is in force again (its parent masked, the home bound
	// back), h2 is now the retired one.
	writeConfig(t, path, cfg(h1))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload back to %s: %+v", h1, res)
	}
	if slices.Contains(forbid, h1) || !slices.Contains(forbid, h2) || !slices.Contains(masks, rA) {
		t.Fatalf("masks after moving it back: %v (forbid %v)", masks, forbid)
	}
}

// Round 11 (edge case C): an engine home configured through a symlink is
// the directory it names: retired, both its alias and its real path stay
// forbidden; configured again through its real path, neither is.
func TestReloadKeepsRetiredSymlinkedEngineHomeMasked(t *testing.T) {
	parentA, parentB, links := t.TempDir(), t.TempDir(), t.TempDir()
	real, h2 := filepath.Join(parentA, "claude"), filepath.Join(parentB, "claude")
	for _, h := range []string{real, h2} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(links, "claude-home")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	realResolved, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(h string) string {
		return `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":"` + h + `"}}`
	}
	_, d, path := reloadNode(t, cfg(alias))
	var forbid []string
	d.reloadMu.Lock()
	d.buildJail = func(_ context.Context, c *Config) (*agentexec.Jail, string) {
		forbid = masksOf(d, c).ForbidReadable
		return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
	}
	d.unattended = func(*spec.Spec, *Config) bool { return false }
	d.rootPaths = func(*Config) []string { return nil }
	d.reloadMu.Unlock()

	writeConfig(t, path, cfg(h2))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload to %s: %+v", h2, res)
	}
	if !slices.Contains(forbid, alias) || !slices.Contains(forbid, realResolved) {
		t.Fatalf("retired alias %s / real %s not forbidden: %v", alias, realResolved, forbid)
	}
	writeConfig(t, path, cfg(real))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload to %s: %+v", real, res)
	}
	if slices.Contains(forbid, alias) || slices.Contains(forbid, realResolved) || slices.Contains(forbid, real) || !slices.Contains(forbid, h2) {
		t.Fatalf("home back in force through its real path: forbid %v", forbid)
	}
}

// Review round 11 (P1-4): a reload whose engine home is an ancestor or a
// descendant of a home retired since boot is refused (its writable bind
// would expose the retired home); the retired home itself may come back.
func TestReloadRefusesHomeOverlappingRetiredHome(t *testing.T) {
	parentA, parentB := t.TempDir(), t.TempDir()
	h1, h2 := filepath.Join(parentA, "claude"), filepath.Join(parentB, "claude")
	for _, h := range []string{h1, h2} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := func(h string) string {
		return `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":"` + h + `"}}`
	}
	_, d, path := reloadNode(t, cfg(h1))
	d.reloadMu.Lock()
	d.buildJail = func(context.Context, *Config) (*agentexec.Jail, string) {
		return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
	}
	d.unattended = func(*spec.Spec, *Config) bool { return false }
	d.rootPaths = func(*Config) []string { return nil }
	d.reloadMu.Unlock()

	writeConfig(t, path, cfg(h2))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload to %s: %+v", h2, res)
	}
	for name, h := range map[string]string{
		"ancestor":   parentA,
		"descendant": filepath.Join(h1, "sub"),
	} {
		writeConfig(t, path, cfg(h))
		if res := d.Reload(context.Background(), path); res.Event == EventReloaded || res.Reason != reasonHomesOverlap {
			t.Fatalf("%s %s of the retired home: %+v", name, h, res)
		}
	}
	writeConfig(t, path, cfg(h1))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("the retired home back: %+v", res)
	}
}

// Review rounds 11 (P1-4) and 14 (P1-4): an engine home named through a
// symlink (its last component) is in force as its target: the jail masks
// the target's parent, from the canonical homes (never resolved again).
func TestJailMasksSymlinkedHomeTargetParent(t *testing.T) {
	parentA, links := t.TempDir(), t.TempDir()
	real := filepath.Join(parentA, "claude")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(links, "claude-home")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	realResolved, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	cfg := `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":"` + alias + `"}}`
	_, d, _ := reloadNode(t, cfg)
	d.reloadMu.Lock()
	homes := d.AgentExecutor.EngineHomes()
	roots := masksOf(d, withHomes(d.cfg, homes)).EngineHomeRoots
	d.reloadMu.Unlock()
	if homes["claude"] != realResolved || !slices.Contains(roots, filepath.Dir(realResolved)) {
		t.Fatalf("home %q, engine home roots %v lack %s", homes["claude"], roots, filepath.Dir(realResolved))
	}
}

// homesReloadNode boots a reload node on cfg with a jail builder that
// records what each build masks.
func homesReloadNode(t *testing.T, cfg string) (*Node, string, func() (roots, forbid []string, builds int)) {
	t.Helper()
	_, d, path := reloadNode(t, cfg)
	var (
		mu            sync.Mutex
		roots, forbid []string
		builds        int
	)
	d.reloadMu.Lock()
	d.buildJail = func(_ context.Context, c *Config) (*agentexec.Jail, string) {
		m := masksOf(d, c)
		mu.Lock()
		roots, forbid, builds = m.EngineHomeRoots, m.ForbidReadable, builds+1
		mu.Unlock()
		return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
	}
	d.unattended = func(*spec.Spec, *Config) bool { return false }
	d.rootPaths = func(*Config) []string { return nil }
	d.reloadMu.Unlock()
	return d, path, func() ([]string, []string, int) {
		mu.Lock()
		defer mu.Unlock()
		return roots, forbid, builds
	}
}

func homesCfg(h string) string {
	return `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":"` + h + `"}}`
}

// Review round 12 (P1-4): while an agent lease runs, a reload that moves
// an engine home is refused (the running job keeps the jail it started
// with); one that keeps the homes applies; once no agent runs, the move
// applies.
func TestReloadRefusesEngineHomeChangeWhileAgentRunning(t *testing.T) {
	h1, h2 := filepath.Join(t.TempDir(), "claude"), filepath.Join(t.TempDir(), "claude")
	for _, h := range []string{h1, h2} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	d, path, _ := homesReloadNode(t, homesCfg(h1))
	je := proto.JobEpoch{JobID: "agent-0123456789", LeaseEpoch: 1}
	if err := d.Leases.Add(&proto.Grant{JobID: je.JobID, LeaseEpoch: 1, Kind: proto.JobKindAgent}, proto.SignedGrant{}, "test", nil, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, path, homesCfg(h2))
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonHomesInUse {
		t.Fatalf("home moved under a running agent: %+v", res)
	}
	if got := d.Config().AgentEngineHomes["claude"]; got != h1 {
		t.Fatalf("home in force %s", got)
	}
	writeConfig(t, path, homesCfg(h1))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("same homes under a running agent: %+v", res)
	}
	d.Leases.MarkFinished(je, 0)
	writeConfig(t, path, homesCfg(h2))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("home moved with no agent running: %+v", res)
	}
	// The moved home is now the one in force: under a new running agent
	// the same homes apply again.
	if err := d.Leases.Add(&proto.Grant{JobID: "agent-0123456790", LeaseEpoch: 1, Kind: proto.JobKindAgent}, proto.SignedGrant{}, "test", nil, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("the homes in force under a running agent: %+v", res)
	}
}

// Review round 12 (P1-4): a symlinked engine home retargeted on disk (the
// configuration unchanged) rebuilds the jail on reload: the new target's
// parent is masked, the old target is retired (forbidden, and masked in
// gates); under a running agent the retarget is refused.
func TestReloadRebuildsJailWhenEngineHomeSymlinkTargetChanges(t *testing.T) {
	ta, tb := filepath.Join(t.TempDir(), "claude-a"), filepath.Join(t.TempDir(), "claude-b")
	for _, h := range []string{ta, tb} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ra, _ := filepath.EvalSymlinks(ta)
	rb, _ := filepath.EvalSymlinks(tb)
	alias := filepath.Join(t.TempDir(), "claude-home")
	if err := os.Symlink(ta, alias); err != nil {
		t.Fatal(err)
	}
	d, path, built := homesReloadNode(t, homesCfg(alias))
	retarget := func(to string) {
		_ = os.Remove(alias)
		if err := os.Symlink(to, alias); err != nil {
			t.Fatal(err)
		}
	}
	je := proto.JobEpoch{JobID: "agent-0123456789", LeaseEpoch: 1}
	if err := d.Leases.Add(&proto.Grant{JobID: je.JobID, LeaseEpoch: 1, Kind: proto.JobKindAgent}, proto.SignedGrant{}, "test", nil, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	retarget(tb)
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonHomesInUse {
		t.Fatalf("retarget under a running agent: %+v", res)
	}
	d.Leases.MarkFinished(je, 0)
	_, _, before := built()
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("retarget: %+v", res)
	}
	roots, forbid, after := built()
	if after == before {
		t.Fatal("the jail was not rebuilt for an unchanged map")
	}
	if !slices.Contains(roots, filepath.Dir(rb)) || !slices.Contains(forbid, ra) || slices.Contains(forbid, rb) {
		t.Fatalf("roots %v forbid %v (new %s, old %s)", roots, forbid, rb, ra)
	}
	if seen := d.engineHomesSeen(); !slices.Contains(seen, ra) || !slices.Contains(seen, rb) || !slices.Contains(seen, alias) {
		t.Fatalf("homes masked in gates %v", seen)
	}
}

// Review round 13 (P2-4): a reload with the configuration unchanged whose
// staged jail has another version (bwrap repaired) builds and publishes
// the spec again with it; one with the same version does not.
func TestReloadRepublishesSpecWhenJailVersionChanges(t *testing.T) {
	h := filepath.Join(t.TempDir(), "claude")
	if err := os.MkdirAll(h, 0o700); err != nil {
		t.Fatal(err)
	}
	d, path, _ := homesReloadNode(t, homesCfg(h))
	var versions []string
	d.reloadMu.Lock()
	before := d.jailVersion
	reprobe := d.reprobe
	d.reprobe = func(ctx context.Context, base *spec.Spec, c *Config, v string) (*spec.Spec, map[string]string) {
		versions = append(versions, v)
		return reprobe(ctx, base, c, v)
	}
	d.reloadMu.Unlock()
	if before == "bwrap 0.11.0" {
		t.Fatalf("boot jail version %q", before)
	}
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload: %+v", res)
	}
	if !slices.Equal(versions, []string{"bwrap 0.11.0"}) {
		t.Fatalf("spec probed with %v", versions)
	}
	d.reloadMu.Lock()
	v := d.jailVersion
	d.reloadMu.Unlock()
	if v != "bwrap 0.11.0" {
		t.Fatalf("jail version in force %q", v)
	}
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded || len(versions) != 1 {
		t.Fatalf("same version: %+v, probed %v", res, versions)
	}
}

// Review round 13 (P1-5): a running lease of any kind (here a gate, whose
// plan masks the homes of its start) blocks moving an engine home.
func TestReloadRefusesEngineHomeChangeWhileGateRunning(t *testing.T) {
	h1, h2 := filepath.Join(t.TempDir(), "claude"), filepath.Join(t.TempDir(), "claude")
	for _, h := range []string{h1, h2} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	d, path, _ := homesReloadNode(t, homesCfg(h1))
	je := proto.JobEpoch{JobID: "gate-0123456789", LeaseEpoch: 1}
	if err := d.Leases.Add(&proto.Grant{JobID: je.JobID, LeaseEpoch: 1, Kind: "gate"}, proto.SignedGrant{}, "test", nil, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, path, homesCfg(h2))
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonHomesInUse {
		t.Fatalf("home moved under a running gate: %+v", res)
	}
	d.Leases.MarkFinished(je, 0)
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("home moved with nothing running: %+v", res)
	}
}

// Review round 13 (P1-4): engine homes are resolved once, at boot and when
// a reload is staged: what is checked and jailed is what is committed. An
// alias retargeted after staging (here while the jail is built) changes
// nothing of the reload; the next reload stages its new target.
func TestReloadCommitsHomesAsResolvedAtStaging(t *testing.T) {
	ta, tb := filepath.Join(t.TempDir(), "claude-a"), filepath.Join(t.TempDir(), "claude-b")
	for _, h := range []string{ta, tb} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ra, _ := filepath.EvalSymlinks(ta)
	rb, _ := filepath.EvalSymlinks(tb)
	alias := filepath.Join(t.TempDir(), "claude-home")
	if err := os.Symlink(ta, alias); err != nil {
		t.Fatal(err)
	}
	retarget := func(to string) {
		_ = os.Remove(alias)
		if err := os.Symlink(to, alias); err != nil {
			t.Fatal(err)
		}
	}
	_, d, path := reloadNode(t, homesCfg(alias))
	if got := d.AgentExecutor.EngineHomes()["claude"]; got != ra {
		t.Fatalf("home in force at boot %q, want %q", got, ra)
	}
	var jailed []string
	race := true
	d.reloadMu.Lock()
	d.buildJail = func(_ context.Context, c *Config) (*agentexec.Jail, string) {
		jailed = append(jailed, c.AgentEngineHomes["claude"])
		if race {
			race = false
			retarget(tb) // after the homes were resolved for this reload
		}
		return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
	}
	d.unattended = func(*spec.Spec, *Config) bool { return false }
	d.rootPaths = func(*Config) []string { return nil }
	d.reloadMu.Unlock()
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload: %+v", res)
	}
	if got := d.AgentExecutor.EngineHomes()["claude"]; got != ra || !slices.Equal(jailed, []string{ra}) {
		t.Fatalf("committed %q, jailed %v; want both %q", got, jailed, ra)
	}
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload after the retarget: %+v", res)
	}
	if got := d.AgentExecutor.EngineHomes()["claude"]; got != rb || jailed[len(jailed)-1] != rb {
		t.Fatalf("committed %q, jailed %v; want %q", got, jailed, rb)
	}
}

// Review round 14 (P1-4): a reload checks the engine homes as resolved
// when staged: an alias retargeted into a forbidden path is refused as an
// overlap, one retargeted onto the root device (of a node offering
// unattended capacity) as data on root; the homes in force are kept.
func TestReloadRefusesRetargetedAliasIntoForbiddenOrRoot(t *testing.T) {
	forbid, safe, onRootDir := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{filepath.Join(forbid, "claude"), filepath.Join(safe, "claude"), filepath.Join(onRootDir, "claude")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rSafe, _ := filepath.EvalSymlinks(filepath.Join(safe, "claude"))
	rRoot, _ := filepath.EvalSymlinks(onRootDir)
	alias := filepath.Join(t.TempDir(), "claude-home")
	retarget := func(to string) {
		_ = os.Remove(alias)
		if err := os.Symlink(to, alias); err != nil {
			t.Fatal(err)
		}
	}
	retarget(filepath.Join(safe, "claude"))
	cfg := `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"forbid_readable_paths":["` + forbid + `"],"agent_engine_homes":{"claude":"` + alias + `"}}`
	d, path, _ := homesReloadNode(t, cfg)
	d.reloadMu.Lock()
	d.unattended = func(*spec.Spec, *Config) bool { return true }
	d.rootPaths = func(c *Config) []string {
		var out []string
		for _, h := range c.AgentEngineHomes {
			if strings.HasPrefix(h, rRoot+"/") {
				out = append(out, "/") // a home on the root device
			}
		}
		return out
	}
	d.reloadMu.Unlock()
	writeConfig(t, path, cfg)
	retarget(filepath.Join(forbid, "claude"))
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonHomesOverlap {
		t.Fatalf("alias into a forbidden path: %+v", res)
	}
	retarget(filepath.Join(onRootDir, "claude"))
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonDataOnRoot {
		t.Fatalf("alias onto the root device: %+v", res)
	}
	if got := d.AgentExecutor.EngineHomes()["claude"]; got != rSafe {
		t.Fatalf("home in force %q, want %q", got, rSafe)
	}
}

// Review round 14 (P2-4): two engines, one whose home is missing (its pool
// zeroed), the jail version unchanged: once the home is there, a reload of
// the same configuration publishes the spec again with both pools.
func TestReloadRepublishesSpecWhenMissingHomeAppears(t *testing.T) {
	hc, hx := filepath.Join(t.TempDir(), "claude"), filepath.Join(t.TempDir(), "codex")
	if err := os.MkdirAll(hc, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":"` + hc + `","codex":"` + hx + `"}}`
	d, path, _ := homesReloadNode(t, cfg)
	var probed []map[string]string
	d.reloadMu.Lock()
	reprobe := d.reprobe
	d.reprobe = func(ctx context.Context, base *spec.Spec, c *Config, v string) (*spec.Spec, map[string]string) {
		probed = append(probed, maps.Clone(c.AgentEngineHomes))
		return reprobe(ctx, base, c, v)
	}
	d.reloadMu.Unlock()
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("first reload: %+v", res)
	}
	n0 := len(probed) // the jail version may differ from boot's once
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded || len(probed) != n0 {
		t.Fatalf("nothing changed: %+v, probed %d -> %d", res, n0, len(probed))
	}
	if err := os.MkdirAll(hx, 0o700); err != nil {
		t.Fatal(err)
	}
	rx, _ := filepath.EvalSymlinks(hx)
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded || len(probed) != n0+1 {
		t.Fatalf("home appeared: %+v, probed %d -> %d", res, n0, len(probed))
	}
	if got := probed[len(probed)-1]; got["codex"] != rx || got["claude"] == "" {
		t.Fatalf("spec probed with homes %v", got)
	}
	if got := d.AgentExecutor.EngineHomes(); got["codex"] != rx {
		t.Fatalf("homes in force %v", got)
	}
	// Committed: the same homes again publish nothing.
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded || len(probed) != n0+1 {
		t.Fatalf("after the home appeared: %+v, probed %d", res, len(probed))
	}
}

// Review rounds 13-14 (P1-5): with no lease running, a gate still holding
// its slot, or an agent still holding charges (settling after its lease,
// or tainted), blocks moving an engine home; once none does, it applies.
// The counts default to the executors' own.
func TestReloadRefusesEngineHomeChangeWhileJobsInFlight(t *testing.T) {
	for _, which := range []string{"gate", "agent"} {
		t.Run(which, func(t *testing.T) {
			h1, h2 := filepath.Join(t.TempDir(), "claude"), filepath.Join(t.TempDir(), "claude")
			for _, h := range []string{h1, h2} {
				if err := os.MkdirAll(h, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			d, path, _ := homesReloadNode(t, homesCfg(h1))
			if d.jobsActive() || d.Executor.InFlight() != 0 || d.AgentExecutor.InFlight() != 0 {
				t.Fatal("jobs in flight on an idle node")
			}
			var inFlight atomic.Int64
			inFlight.Store(1)
			count := func() int { return int(inFlight.Load()) }
			d.reloadMu.Lock()
			if which == "gate" {
				d.gatesInFlight = count
			} else {
				d.agentsInFlight = count
			}
			d.reloadMu.Unlock()
			if running, _ := d.Leases.Snapshot(); len(running) != 0 {
				t.Fatalf("leases running: %v", running)
			}
			writeConfig(t, path, homesCfg(h2))
			if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonHomesInUse {
				t.Fatalf("home moved under a %s in flight: %+v", which, res)
			}
			inFlight.Store(0)
			if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
				t.Fatalf("home moved with nothing in flight: %+v", res)
			}
		})
	}
}

// Review round 15 (P2-1): an alias retargeted to / after the reload staged
// its homes changes nothing committed: neither the active homes nor the
// homes seen (retired ones masked) record /, nothing re-resolves it, and
// later reloads still apply.
func TestReloadAliasRetargetedToRootAfterStagingRecordsNoRoot(t *testing.T) {
	ta := filepath.Join(t.TempDir(), "claude-a")
	if err := os.MkdirAll(ta, 0o700); err != nil {
		t.Fatal(err)
	}
	ra, _ := filepath.EvalSymlinks(ta)
	alias := filepath.Join(t.TempDir(), "claude-home")
	retarget := func(to string) {
		_ = os.Remove(alias)
		if err := os.Symlink(to, alias); err != nil {
			t.Fatal(err)
		}
	}
	retarget(ta)
	_, d, path := reloadNode(t, homesCfg(alias))
	var forbid [][]string
	race := true
	d.reloadMu.Lock()
	d.buildJail = func(_ context.Context, c *Config) (*agentexec.Jail, string) {
		forbid = append(forbid, masksOf(d, c).ForbidReadable)
		if race {
			race = false
			retarget("/")
		}
		return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
	}
	d.unattended = func(*spec.Spec, *Config) bool { return false }
	d.rootPaths = func(*Config) []string { return nil }
	d.reloadMu.Unlock()
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload: %+v", res)
	}
	check := func(when string) {
		t.Helper()
		d.reloadMu.Lock()
		active := slices.Clone(d.activeHomes)
		d.reloadMu.Unlock()
		retired := d.retiredEngineHomes(withHomes(&Config{AgentEngineHomes: map[string]string{"claude": alias}}, map[string]string{"claude": ra}))
		for _, set := range [][]string{active, d.engineHomesSeen(), retired} {
			if slices.ContainsFunc(set, func(s string) bool { return s == "/" || strings.HasSuffix(s, "=/") }) {
				t.Fatalf("%s: / recorded: active %v seen %v retired %v", when, active, d.engineHomesSeen(), retired)
			}
		}
		for _, f := range forbid {
			if slices.Contains(f, "/") {
				t.Fatalf("%s: / masked in a jail: %v", when, f)
			}
		}
		if got := d.AgentExecutor.EngineHomes()["claude"]; got != ra {
			t.Fatalf("%s: home in force %q, want %q", when, got, ra)
		}
		if !slices.Equal(active, []string{"claude=" + ra}) {
			t.Fatalf("%s: active homes %v", when, active)
		}
	}
	check("committed")
	retarget(ta)
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("later reload: %+v", res)
	}
	check("later reload")
}

// Review round 16 (P2-1): a retired alias since repointed onto the home
// in force (configured by its real path) does not block a reload: the
// retired home is compared as recorded, never resolved again.
func TestReloadRetiredAliasRepointedOntoActiveHomeDoesNotBlock(t *testing.T) {
	dirA, dirB := filepath.Join(t.TempDir(), "claude-a"), filepath.Join(t.TempDir(), "claude-b")
	for _, h := range []string{dirA, dirB} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rb, _ := filepath.EvalSymlinks(dirB)
	alias := filepath.Join(t.TempDir(), "claude-home")
	retarget := func(to string) {
		_ = os.Remove(alias)
		if err := os.Symlink(to, alias); err != nil {
			t.Fatal(err)
		}
	}
	retarget(dirA)
	d, path, _ := homesReloadNode(t, homesCfg(alias))
	writeConfig(t, path, homesCfg(rb))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("move to %s: %+v", rb, res)
	}
	if seen := d.engineHomesSeen(); !slices.Contains(seen, alias) {
		t.Fatalf("the alias was not recorded: %v", seen)
	}
	retarget(dirB) // the retired alias now names the home in force
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload with the retired alias repointed: %+v", res)
	}
	if got := d.AgentExecutor.EngineHomes()["claude"]; got != rb {
		t.Fatalf("home in force %q, want %q", got, rb)
	}
}

// Review round 17 (P1-4): engine homes are pinned at boot and when a
// reload is staged (their inode, held for the generation); a home whose
// path holds a symlink when pinned is left out (its engine has no home).
func TestReloadPinsEngineHomes(t *testing.T) {
	dirA, dirB := filepath.Join(t.TempDir(), "claude-a"), filepath.Join(t.TempDir(), "claude-b")
	for _, h := range []string{dirA, dirB} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ra, _ := filepath.EvalSymlinks(dirA)
	rb, _ := filepath.EvalSymlinks(dirB)
	ino := func(p string) uint64 {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return uint64(fi.Sys().(*syscall.Stat_t).Ino)
	}
	d, path, _ := homesReloadNode(t, homesCfg(ra))
	d.homesMu.Lock()
	pin := d.homePins["claude"]
	d.homesMu.Unlock()
	if !pin.Pinned() || pin.Ino != ino(ra) {
		t.Fatalf("boot pin %+v", pin)
	}
	writeConfig(t, path, homesCfg(rb))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload: %+v", res)
	}
	d.homesMu.Lock()
	pin = d.homePins["claude"]
	d.homesMu.Unlock()
	if !pin.Pinned() || pin.Ino != ino(rb) || pin.Check(rb) != nil {
		t.Fatalf("reload pin %+v", pin)
	}
	link := filepath.Join(t.TempDir(), "via-link")
	if err := os.Symlink(filepath.Dir(rb), link); err != nil {
		t.Fatal(err)
	}
	homes, pins := pinHomes(map[string]string{"claude": filepath.Join(link, "claude-b"), "codex": ra})
	defer closePins(pins)
	if _, ok := homes["claude"]; ok || homes["codex"] != ra || !pins["codex"].Pinned() {
		t.Fatalf("pinHomes %v %v", homes, pins)
	}
}

// masksOf is d.jailMasks(c), which must not fail here.
func masksOf(d *Node, c *Config) agentexec.MaskSet {
	m, err := d.jailMasks(c)
	if err != nil {
		panic(err)
	}
	return m
}

// Review round 27 (P2-2): a relative agent_work_root is made absolute once
// at startup: the jail masks it (and every job directory goes under it)
// by an absolute path.
func TestRelativeAgentWorkRootMaskedAbsolute(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	want, err := filepath.Abs("rel-agent-work")
	if err != nil {
		t.Fatal(err)
	}
	_, d, _ := reloadNode(t, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_work_root":"rel-agent-work"}`)
	d.reloadMu.Lock()
	m := masksOf(d, d.cfg)
	work := d.agentWork
	d.reloadMu.Unlock()
	if m.AgentRoot != want || work != want {
		t.Fatalf("agent root %q, agent work %q, want %q", m.AgentRoot, work, want)
	}
}

// Review round 29 (P2-1), (b): a reload moving an engine home inside a
// retained former L1 root's job directories is refused.
func TestReloadRefusesEngineHomeInRetainedRoot(t *testing.T) {
	outside, former := t.TempDir(), t.TempDir()
	h1, h2 := filepath.Join(outside, "claude"), filepath.Join(former, "spawn-node", "homes", "claude")
	for _, h := range []string{h1, h2} {
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := func(h string) string {
		return `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":"` + h + `"}}`
	}
	_, d, path := reloadNode(t, cfg(h1))
	d.Tiers.RetainRoot(former)
	writeConfig(t, path, cfg(h2))
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonHomesOverlap {
		t.Fatalf("reload into a retained root: %+v", res)
	}
	d.Tiers.ReleaseRetainedRoot(former)
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload once released: %+v", res)
	}
}
