package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/spec"
	"github.com/thinkseek/spawn-node/tiers"
)

// Exit 78 (§1.5): node data on the root device is listed, data mounts and
// a path not made yet on one are not.
func TestRootWrites(t *testing.T) {
	h := fakehost.New("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n2 1 8:16 / /data01 rw - xfs /dev/sdb rw\n")
	got, err := RootWrites(h, []string{"/data01/spawn-node", "/home/n/.spawn-node/state", "/data01/not-yet/made", "/var/lib/x", "/data01/spawn-node"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/home/n/.spawn-node/state", "/var/lib/x"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("RootWrites = %v, want %v", got, want)
	}
}

// Startup removes the job directories no lease holds, and only those.
func TestSweepJobDirs(t *testing.T) {
	root := t.TempDir()
	mk := func(rel string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	held := mk("spawn-node/agent/agent-0123456789.2")
	stale := mk("spawn-node/agent/agent-0123456789.1")
	staleGate := mk("spawn-node/gate/gate-0123456789ab.7")
	other := mk("spawn-node/agent/not-a-job")
	rm := SweepJobDirs([]string{root, filepath.Join(root, "missing")}, map[string]bool{"agent-0123456789.2": true})
	slices.Sort(rm)
	if want := []string{stale, staleGate}; !reflect.DeepEqual(rm, want) {
		t.Fatalf("removed %v, want %v", rm, want)
	}
	for _, p := range []string{held, other} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed", p)
		}
	}
}

// The spec advertises agent-runtime "2" with agents, and agent-jail only
// when the probe passed (never off Linux): a configured agent-jail is
// dropped.
func TestEffectiveSpecAgentRuntime(t *testing.T) {
	base := &spec.Spec{V: 1, Name: "n", CellID: "c0",
		CapacitiesTotal: spec.Ordered[int64]{{K: "gate_sandbox", V: 0}, {K: "agent_claude", V: 2}},
		Versions:        spec.Ordered[string]{{K: "agent-jail", V: "bwrap forged"}}}
	herdr := func(context.Context, string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Version: "herdr-0.9.5"}
	}
	engine := func(_ context.Context, e, _ string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: e, OK: true, Version: "2.1.330"}
	}
	home := t.TempDir()
	homed := &Config{AgentEngineHomes: map[string]string{"claude": home}}
	eff := func(c *Config, jail string) (map[string]string, int64) {
		s := prepareEffectiveSpec(context.Background(), base, c, true, true, jail, herdr, engine, func(string, string) {})
		m := map[string]string{}
		for _, kv := range s.Versions {
			m[kv.K] = kv.V
		}
		n, _ := s.CapacitiesTotal.Get("agent_claude")
		return m, n
	}
	m, n := eff(homed, "")
	if m["agent-runtime"] != "2" || m["agent-jail"] != "" || n != 2 {
		t.Fatalf("no jail: %v %d", m, n)
	}
	if m, _ = eff(homed, "bwrap built-for-codex"); m["agent-jail"] != "bwrap built-for-codex" || m["agent-runtime"] != "2" {
		t.Fatalf("jail: %v", m)
	}
	// M4: no engine homes is runtime 1 only (its pools stay); with homes,
	// an engine whose home is missing, relative or not a directory is no
	// pool, and without one homed engine no runtime 2 is advertised.
	if m, n = eff(&Config{}, "bwrap 0.11.0"); m["agent-runtime"] != "" || m["agent-jail"] != "" || n != 2 {
		t.Fatalf("no homes: %v %d", m, n)
	}
	file := filepath.Join(home, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{filepath.Join(home, "missing"), "relative/home", file} {
		c := &Config{AgentEngineHomes: map[string]string{"claude": h, "codex": home}}
		if m, n = eff(c, "bwrap 0.11.0"); m["agent-runtime"] != "" || m["agent-jail"] != "" || n != 0 {
			t.Fatalf("home %q: %v agent_claude=%d", h, m, n)
		}
	}
}

// Off Linux (Mac24) no jail is set up, whatever the configuration.
func TestJailSetupNeedsLinuxAndHomes(t *testing.T) {
	probe := func(context.Context, agentexec.JailProbe) (string, error) { return "bwrap 0.9.0", nil }
	j, v := jailSetup(context.Background(), &Config{}, true, true, t.TempDir(), t.TempDir(), agentexec.MaskSet{}, probe, func(string, ...any) {})
	if j != nil || v != "" {
		t.Fatalf("no agent_engine_homes, yet a jail: %v %q", j, v)
	}
	c := &Config{AgentEngineHomes: map[string]string{"claude": "/data01/homes/claude"}}
	j, v = jailSetup(context.Background(), c, false, true, t.TempDir(), t.TempDir(), agentexec.MaskSet{}, probe, func(string, ...any) {})
	if j != nil || v != "" {
		t.Fatalf("no namespaces, yet a jail: %v %q", j, v)
	}
}

func TestTierConfigValidation(t *testing.T) {
	ok := `{"l1_cap_mb":4194304,"l1_roots":["/data01","/data00"],"agent_engine_homes":{"ccr":"/home/tiger/.t3/ccr-claude"}}`
	c, _, err := decodeConfig([]byte(ok))
	if err == nil {
		err = c.validate()
	}
	if err != nil || c.L1CapMB != 4194304 || len(c.L1Roots) != 2 || c.AgentEngineHomes["ccr"] == "" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{
		`{"l1_cap_mb":-1}`,
		`{"l1_roots":["data01"]}`,
		`{"l1_roots":["/"]}`,
		`{"l1_roots":["/data01/../x"]}`,
		`{"agent_engine_homes":{"Bad Engine":"/h"}}`,
		`{"agent_engine_homes":{"claude":"relative"}}`,
	} {
		c, _, err := decodeConfig([]byte(bad))
		if err == nil {
			err = c.validate()
		}
		if err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// The crash window (H5): a finished job whose result is not yet
// acknowledged keeps its job directory (its out/ is the only copy until
// the publish), as does a job starting (tier-reserved, not yet leased);
// the GC pass removes the rest.
func TestGCKeepsUnacknowledgedJobDirs(t *testing.T) {
	root := t.TempDir()
	state := t.TempDir()
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
	}
	n := &Node{Tiers: tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: []string{root}, Statfs: statfs,
		FloorL1: func() uint64 { return 0 }})}
	var err error
	if n.Leases, err = leases.Open(state, filepath.Join(state, "results"), leases.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Leases.Close() })
	mk := func(id string) string {
		p := filepath.Join(root, "spawn-node", "agent", id)
		if err := os.MkdirAll(filepath.Join(p, "out"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	done := mk("agent-0123456789.1")     // finished, result not acknowledged
	starting := mk("agent-abcdef0123.1") // tier-reserved, not yet leased
	orphan := mk("agent-fedcba9876.3")   // a crashed boot's leftover
	g := &proto.Grant{JobID: "agent-0123456789", LeaseEpoch: 1, Kind: "agent"}
	if err := n.Leases.Add(g, proto.SignedGrant{}, "boot", nil, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	n.Leases.MarkFinished(proto.JobEpoch{JobID: g.JobID, LeaseEpoch: 1}, 0)
	if _, err := n.Tiers.Reserve("agent-abcdef0123.1", tiers.Ask{Tier: tiers.L1, MB: 1}); err != nil {
		t.Fatal(err)
	}
	if rm := n.sweepJobDirs(); !reflect.DeepEqual(rm, []string{orphan}) {
		t.Fatalf("removed %v, want only %s", rm, orphan)
	}
	for _, p := range []string{done, starting} {
		if _, err := os.Stat(filepath.Join(p, "out")); err != nil {
			t.Fatalf("%s removed before its result was acknowledged", p)
		}
	}
}

// H4: a node that would offer unattended gates refuses node data on the
// root device with exit 78 whether or not l1_roots is set, before a boot
// is spent or the store is made; the helpers decide the same off Linux.
func TestRootWriteCheckBeforeBoot(t *testing.T) {
	base := &spec.Spec{V: 1, CapacitiesTotal: spec.Ordered[int64]{{K: "gate_sandbox", V: 2}}}
	none := &spec.Spec{V: 1}
	c := &Config{}
	if got := unattendedOffered(base, c, true, true); got != (runtime.GOOS == "linux") {
		t.Fatalf("gates in the namespace sandbox: offered = %v", got)
	}
	for _, tc := range []struct {
		s       *spec.Spec
		c       *Config
		ns, def bool
	}{
		{none, c, true, true},
		{base, &Config{Sandbox: "direct-unsafe"}, true, true},
		{base, c, false, true},
		{base, c, true, false},
	} {
		if unattendedOffered(tc.s, tc.c, tc.ns, tc.def) {
			t.Fatalf("%+v offered", tc)
		}
	}
	if got := unattendedOffered(none, &Config{AgentEngineHomes: map[string]string{"claude": "/data01/h"}}, true, true); got != (runtime.GOOS == "linux") {
		t.Fatalf("the agent jail: offered = %v", got)
	}
	onRoot := fakehost.New("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n")
	err := checkRootWrites(onRoot, rootWritePaths("/home/n/.spawn-node/state", "/var/lib/spawn-node", c))
	var ee *heartbeat.ExitError
	if !errors.As(err, &ee) || ee.Code != ExitRootWrite {
		t.Fatalf("node data on /: %v", err)
	}
	data := fakehost.New("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n2 1 8:16 / /data01 rw - xfs /dev/sdb rw\n")
	if err := checkRootWrites(data, rootWritePaths("/data01/state", "/data01/spawn-node", &Config{L1Roots: []string{"/data01"}})); err != nil {
		t.Fatalf("node data on a data mount: %v", err)
	}

	if runtime.GOOS != "linux" {
		return
	}
	n := newNode(t)
	n.cfg.Sandbox = "" // the namespace sandbox, no l1_roots
	st, err := identity.Open(filepath.Join(n.root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	counter := func() string {
		b, _ := os.ReadFile(filepath.Join(st.Dir, identity.BootCounterFile))
		return string(b)
	}
	boot := counter()
	err = Run(context.Background(), Options{Gateway: n.g, Root: n.root, State: st, Config: n.cfg,
		SandboxSupported: func() bool { return true }, Disks: onRoot})
	if !errors.As(err, &ee) || ee.Code != ExitRootWrite {
		t.Fatalf("Run = %v, want exit %d", err, ExitRootWrite)
	}
	if counter() != boot {
		t.Fatal("a boot was spent")
	}
	if _, err := os.Stat(filepath.Join(n.root, "cas")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the store was made: %v", err)
	}
}
