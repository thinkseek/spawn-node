package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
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

// The spec advertises agent-runtime "2" with agents and context-pack "1"
// (the r2 context-pack path), both only once an engine home exists;
// agent-jail is advertised only when the probe passed (never off Linux):
// a configured agent-jail is dropped. Without a valid home the
// context-pack key is absent, so the gate's context-pack equals '1'
// predicate (a missing key coalesces to the empty string) fails closed.
func TestEffectiveSpecAgentRuntime(t *testing.T) {
	base := &spec.Spec{V: 1, Name: "n", CellID: "c0",
		CapacitiesTotal: spec.Ordered[int64]{{K: "gate_sandbox", V: 0}, {K: "agent_claude", V: 2}},
		Versions:        spec.Ordered[string]{{K: "agent-jail", V: "bwrap forged"}, {K: "structured-driver", V: "1"}}}
	herdr := func(context.Context, string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Version: "herdr-0.9.5"}
	}
	engine := func(_ context.Context, e, _ string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: e, OK: true, Version: "2.1.330"}
	}
	home := t.TempDir()
	homed := &Config{AgentEngineHomes: map[string]string{"claude": home}}
	eff := func(c *Config, jail string) (map[string]string, int64) {
		s, _ := prepareEffectiveSpec(context.Background(), base, c, true, true, jail, herdr, engine, func(string, string) {})
		m := map[string]string{}
		for _, kv := range s.Versions {
			m[kv.K] = kv.V
		}
		n, _ := s.CapacitiesTotal.Get("agent_claude")
		return m, n
	}
	m, n := eff(homed, "")
	if m["agent-runtime"] != "2" || m["context-pack"] != agentexec.ContextPackVersion || m["agent-jail"] != "" || m["structured-driver"] != "" || n != 2 {
		t.Fatalf("no jail: %v %d", m, n)
	}
	if m["usage-report"] != proto.UsageReportVersion {
		t.Fatalf("no usage-report version with a homed agent: %v", m)
	}
	if m, _ = eff(homed, "bwrap built-for-codex"); m["structured-driver"] != "1" || m["agent-jail"] != "bwrap built-for-codex" || m["agent-runtime"] != "2" || m["context-pack"] != "1" {
		t.Fatalf("jail: %v", m)
	}
	// M4: no engine homes is runtime 1 only (its pools stay); with homes,
	// an engine whose home is missing, relative or not a directory is no
	// pool, and without one homed engine no runtime 2 (nor context-pack)
	// is advertised.
	if m, n = eff(&Config{}, "bwrap 0.11.0"); m["agent-runtime"] != "" || m["context-pack"] != "" || m["agent-jail"] != "" || m["usage-report"] != "" || n != 2 {
		t.Fatalf("no homes: %v %d", m, n)
	}
	file := filepath.Join(home, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{filepath.Join(home, "missing"), "relative/home", file} {
		c := &Config{AgentEngineHomes: map[string]string{"claude": h, "codex": home}}
		if m, n = eff(c, "bwrap 0.11.0"); m["agent-runtime"] != "" || m["context-pack"] != "" || m["agent-jail"] != "" || n != 0 {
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
	ok := `{"l1_cap_mb":4194304,"l1_roots":["/data01","/data00"],"agent_engine_homes":{"claude":"/home/tiger/.t3/relay-claude"}}`
	c, _, err := decodeConfig([]byte(ok))
	if err == nil {
		err = c.validate()
	}
	if err != nil || c.L1CapMB != 4194304 || len(c.L1Roots) != 2 || c.AgentEngineHomes["claude"] == "" {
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

// H2/H3 (round 3): engine homes are checked resolved against the node's
// paths both ways, against each other, and may sit below a credential mask
// (bound back) but never contain one.
func TestEngineHomeConflict(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	state := filepath.Join(root, "state")
	creds := filepath.Join(root, "user", ".t3")
	forbid := filepath.Join(root, "secret", "vault")
	for _, d := range []string{state, creds, forbid} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(state, link); err != nil {
		t.Fatal(err)
	}
	node, cred, forbidden := []string{state}, []string{creds}, []string{forbid}
	for name, c := range map[string]struct {
		homes map[string]string
		ok    bool
	}{
		"separate homes":         {map[string]string{"claude": root + "/homes/claude", "codex": root + "/homes/codex"}, true},
		"below a credential":     {map[string]string{"claude": creds + "/relay-claude"}, true},
		"the state dir":          {map[string]string{"claude": state}, false},
		"below the state dir":    {map[string]string{"claude": state + "/h"}, false},
		"above the state dir":    {map[string]string{"claude": root}, false},
		"a symlink to state":     {canonicalHomes(map[string]string{"claude": link}), false}, // as the caller resolves it once
		"containing credentials": {map[string]string{"claude": root + "/user"}, false},
		"nested homes":           {map[string]string{"claude": root + "/h", "codex": root + "/h/codex"}, false},
		"/":                      {map[string]string{"claude": "/"}, false},
		// P1-5: forbid_readable_paths are refused both ways, unlike the
		// default credential masks a home may sit below.
		"a forbidden path":           {map[string]string{"claude": forbid}, false},
		"below a forbidden path":     {map[string]string{"claude": forbid + "/relay-claude"}, false},
		"containing a forbidden one": {map[string]string{"claude": root + "/secret"}, false},
		"beside a forbidden path":    {map[string]string{"claude": root + "/secret/other"}, true},
	} {
		if err := engineHomeConflict(c.homes, node, forbidden, cred); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// M4 (round 3): the engine binary is resolved once in the workers' PATH
// (gate_path), and that very path is what the probe ran and what the
// executor launches.
func TestEffectiveSpecResolvesEnginesInGatePath(t *testing.T) {
	bin := t.TempDir()
	claude := filepath.Join(bin, "claude")
	if err := os.WriteFile(claude, []byte("#!/bin/sh\necho 'claude 9.9.9'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &Config{GatePath: bin + ":/usr/bin:/bin", AgentEngines: map[string]string{"claude": ""}}
	probe := func(ctx context.Context, e, b string) agentexec.EngineProbeResult {
		return agentexec.ProbeEngineIn(ctx, e, b, agentexec.WorkerPath(c.GatePath))
	}
	herdr := func(context.Context, string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Version: "h"}
	}
	base := &spec.Spec{V: 1, Name: "n", CellID: "c0"}
	s, engines := prepareEffectiveSpec(context.Background(), base, c, true, true, "", herdr, probe, func(string, string) {})
	want, _ := filepath.EvalSymlinks(claude)
	if engines["claude"] != want {
		t.Fatalf("resolved %q, want %q", engines["claude"], want)
	}
	if n, _ := s.CapacitiesTotal.Get("agent_claude"); n != 1 {
		t.Fatalf("agent_claude %d", n)
	}
	// Not on the gate path: no pool, whatever the daemon's own PATH holds.
	c.GatePath = "/nonexistent"
	s, engines = prepareEffectiveSpec(context.Background(), base, c, true, true, "", herdr, probe, func(string, string) {})
	if n, _ := s.CapacitiesTotal.Get("agent_claude"); n != 0 || engines["claude"] != "" {
		t.Fatalf("an engine off the gate path: agent_claude %d, %q", n, engines["claude"])
	}
}

// H5 (round 3): admission and the sweep are one critical section. A job
// admitted while a sweep runs (here, between its lease snapshot and its
// claim) waits for the claim to end, then makes its directory, and that
// directory survives this sweep and the next (it is admitted); an
// unadmitted leftover is claimed and removed.
func TestSweepExcludesAdmission(t *testing.T) {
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
	agentDir := filepath.Join(root, "spawn-node", "agent")
	orphan := filepath.Join(agentDir, "agent-fedcba9876.3")
	if err := os.MkdirAll(orphan, 0o700); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(agentDir, "agent-abcdef0123.1")
	made := make(chan error, 1)
	n.beforeClaim = func() {
		n.beforeClaim = nil
		go func() { // an admission racing the sweep: register, then make the directory
			lease, err := n.Tiers.Admit("agent-abcdef0123.1")
			if err == nil && lease.Root != root {
				err = errors.New("admitted on another root")
			}
			if err == nil {
				err = os.MkdirAll(fresh, 0o700)
			}
			made <- err
		}()
		time.Sleep(100 * time.Millisecond) // the admission is blocked meanwhile
		if _, err := os.Stat(fresh); err == nil {
			t.Error("an admission interleaved with the sweep's claim")
		}
	}
	if rm := n.sweepJobDirs(); !reflect.DeepEqual(rm, []string{orphan}) {
		t.Fatalf("claimed %v, want only %s", rm, orphan)
	}
	if err := <-made; err != nil {
		t.Fatal(err)
	}
	if rm := n.sweepJobDirs(); len(rm) != 0 {
		t.Fatalf("an admitted job's directory was claimed: %v", rm)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("the admitted directory is gone: %v", err)
	}
	if ents, _ := os.ReadDir(agentDir); len(ents) != 1 {
		t.Fatalf("leftovers: %v", ents)
	}
	n.Tiers.Release("agent-abcdef0123.1")
	if rm := n.sweepJobDirs(); !reflect.DeepEqual(rm, []string{fresh}) {
		t.Fatalf("after release: %v", rm)
	}
}

// H5 (round 3): an agent lease left running is recovered from the first
// candidate job directory holding a complete hand-back, its grant
// re-verified with the primary's key (expired or not); a grant another key
// signed, or another kind, is not recovered.
func TestRecoverAgentResult(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	base := strings.Repeat("a", 40)
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
	raw, _ := json.Marshal(proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, NodeID: "node-1", Kind: proto.JobKindAgent,
		ExpiresMs: 1, Cost: map[string]int64{"agent_claude": 1}, Inputs: inputs})
	sign := func(k ed25519.PrivateKey) leases.Entry {
		return leases.Entry{JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent,
			Grant: proto.B64U(raw), GrantSig: proto.B64U(ed25519.Sign(k, proto.GrantSigningInput(raw)))}
	}
	root := t.TempDir()
	missing := filepath.Join(root, "l1a", "spawn-node", "agent", "agent-0123456789.2")
	jobDir := filepath.Join(root, "l1b", "spawn-node", "agent", "agent-0123456789.2")
	out := filepath.Join(jobDir, "out")
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	exit := 0
	h, _ := json.Marshal(agentexec.Handoff{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: &exit})
	if err := os.WriteFile(filepath.Join(out, agentexec.HandoffFile), h, 0o600); err != nil {
		t.Fatal(err)
	}
	pub := primary.Public().(ed25519.PublicKey)
	logf := func(string, ...any) {}
	res := filepath.Join(root, "results", "agent-0123456789.2")
	if _, ok := recoverAgentResult(sign(primary), res, pub, "node-1", []string{missing, jobDir}, result.Env{}, logf); ok {
		t.Fatal("recovered a hand-back whose usage was never acknowledged")
	}
	if err := os.WriteFile(filepath.Join(jobDir, agentexec.UsageAckedFile), []byte("acked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, ok := recoverAgentResult(sign(primary), res, pub, "node-1", []string{missing, jobDir}, result.Env{}, logf); !ok || code != 0 {
		t.Fatalf("recover: %d %v", code, ok)
	}
	if _, err := os.Stat(filepath.Join(res, result.MetaFile)); err != nil {
		t.Fatal("no result rebuilt")
	}
	if _, ok := recoverAgentResult(sign(other), res, pub, "node-1", []string{jobDir}, result.Env{}, logf); ok {
		t.Fatal("a grant another key signed was recovered")
	}
	e := sign(primary)
	e.Kind = "gate"
	if _, ok := recoverAgentResult(e, res, pub, "node-1", []string{jobDir}, result.Env{}, logf); ok {
		t.Fatal("a gate lease was recovered as an agent")
	}
}

// P1-5: an engine home nested in forbid_readable_paths stops the boot
// before a boot is spent or anything is made.
func TestBootRefusesEngineHomeInForbiddenPath(t *testing.T) {
	n := newNode(t)
	forbid := t.TempDir()
	n.cfg.ForbidReadablePaths = []string{forbid}
	n.cfg.AgentEngineHomes = map[string]string{"claude": filepath.Join(forbid, "relay-claude")}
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
		SandboxSupported: func() bool { return true }})
	if err == nil || !strings.Contains(err.Error(), "forbid_readable_paths") {
		t.Fatalf("Run = %v, want a forbid_readable_paths overlap", err)
	}
	if counter() != boot {
		t.Fatal("a boot was spent")
	}
}

// P2-5: a result the node persisted before it stopped (here sandbox_failed,
// written when the hand-back was refused, no handoff.json anywhere)
// survives the restart's leases.Open verbatim; a running entry without one
// is dropped.
func TestPersistedResultSurvivesLeasesOpen(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(nil)
	pub := primary.Public().(ed25519.PublicKey)
	state := t.TempDir()
	results := filepath.Join(state, "results")
	m, err := leases.Open(state, results, leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	grant := func(job string) (*proto.Grant, proto.SignedGrant) {
		inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)}})
		g := proto.Grant{V: 1, JobID: job, LeaseEpoch: 1, NodeID: "node-1", Kind: proto.JobKindAgent, ExpiresMs: 1,
			Cost: map[string]int64{"agent_claude": 1}, Inputs: inputs}
		raw, _ := json.Marshal(g)
		return &g, proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(ed25519.Sign(primary, proto.GrantSigningInput(raw)))}
	}
	for _, job := range []string{"agent-0000000001", "agent-0000000002"} {
		g, sg := grant(job)
		if err := m.Add(g, sg, "b1", nil, time.Now(), time.Hour); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(m.ResultDir(job, 1), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dir := m.ResultDir("agent-0000000001", 1)
	logText := []byte("usage not delivered\n")
	if err := os.WriteFile(filepath.Join(dir, "log"), logText, 0o600); err != nil {
		t.Fatal(err)
	}
	line, err := result.Meta{V: 1, JobID: "agent-0000000001", LeaseEpoch: 1, WrapperError: result.WrapSandboxFailed,
		LogBytes: int64(len(logText)), StdoutBytes: int64(len(logText)), LogSHA256: proto.SHA256Hex(logText)}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := result.WriteMeta(dir, line); err != nil {
		t.Fatal(err)
	}
	m.Close()
	m, err = leases.Open(state, results, leases.Options{Recover: func(e leases.Entry, resultDir string) (int, bool) {
		return recoverAgentResult(e, resultDir, pub, "node-1", nil, result.Env{}, t.Logf)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	running, pending := m.Snapshot()
	if len(running) != 0 || len(pending) != 1 || pending[0].JobID != "agent-0000000001" {
		t.Fatalf("running %v pending %v", running, pending)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, result.MetaFile)); string(got) != string(line) {
		t.Fatalf("the persisted meta changed: %s", got)
	}
	if _, err := os.Stat(m.ResultDir("agent-0000000002", 1)); !os.IsNotExist(err) {
		t.Fatal("an entry with no result kept its directory")
	}
}

// Round 8 (P1-2): a persisted result returning the agent's work
// (agent_return) stands across a restart only when a candidate job
// directory holds its usage acknowledgement; without one it is refused
// (the lease is then dropped, never published). A persisted result
// without agent_return (sandbox_failed) still stands as is.
func TestRecoverRefusesUnackedPersistedAgentReturn(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(nil)
	pub := primary.Public().(ed25519.PublicKey)
	base := strings.Repeat("a", 40)
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
	raw, _ := json.Marshal(proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, NodeID: "node-1", Kind: proto.JobKindAgent,
		ExpiresMs: 1, Cost: map[string]int64{"agent_claude": 1}, Inputs: inputs})
	e := leases.Entry{JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent,
		Grant: proto.B64U(raw), GrantSig: proto.B64U(ed25519.Sign(primary, proto.GrantSigningInput(raw)))}
	root := t.TempDir()
	jobDir := filepath.Join(root, "l1", "spawn-node", "agent", "agent-0123456789.2")
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	persist := func(t *testing.T, ret *result.AgentReturn, wrap string) string {
		res := filepath.Join(t.TempDir(), "agent-0123456789.2")
		_ = os.MkdirAll(res, 0o700)
		logText := []byte("done\n")
		bundle := []byte("bundle-bytes")
		_ = os.WriteFile(filepath.Join(res, "log"), logText, 0o600)
		_ = os.WriteFile(filepath.Join(res, result.BundleFile), bundle, 0o600)
		exit := 0
		if ret != nil {
			ret.BundleBytes, ret.BundleSHA256 = int64(len(bundle)), proto.SHA256Hex(bundle)
		}
		line, err := result.Meta{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, ExitCode: &exit, WrapperError: wrap,
			LogBytes: int64(len(logText)), StdoutBytes: int64(len(logText)), LogSHA256: proto.SHA256Hex(logText), AgentReturn: ret}.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := result.WriteMeta(res, line); err != nil {
			t.Fatal(err)
		}
		return res
	}
	ret := func() *result.AgentReturn { return &result.AgentReturn{Base: base, Head: strings.Repeat("b", 40)} }
	recoverRes := func(res string) (int, bool) {
		return recoverAgentResult(e, res, pub, "node-1", []string{jobDir, filepath.Join(root, "none")}, result.Env{}, t.Logf)
	}
	if _, ok := recoverRes(persist(t, ret(), "")); ok {
		t.Fatal("an agent_return persisted without usage.acked was recovered")
	}
	if code, ok := recoverRes(persist(t, nil, result.WrapSandboxFailed)); !ok || code != 0 {
		t.Fatalf("a persisted sandbox_failed: %d %v", code, ok)
	}
	if err := os.WriteFile(filepath.Join(jobDir, agentexec.UsageAckedFile), []byte("acked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, ok := recoverRes(persist(t, ret(), "")); !ok || code != 0 {
		t.Fatalf("an acknowledged agent_return: %d %v", code, ok)
	}
}

// Round 10 (P2-4): a lease whose job directory is on an L1 root since
// removed from l1_roots: startup recovery finds its usage acknowledgement
// through the directory the lease recorded, or the one its launch
// recorded, and keeps its completed (agent_return) result. Neither
// recorded, the result is refused and the lease dropped.
func TestRecoverFindsJobDirOnRemovedRoot(t *testing.T) {
	for _, via := range []string{"lease", "launch", "neither"} {
		t.Run(via, func(t *testing.T) {
			_, primary, _ := ed25519.GenerateKey(nil)
			pub := primary.Public().(ed25519.PublicKey)
			root := t.TempDir()
			state, results := filepath.Join(root, "state"), filepath.Join(root, "state", "results")
			_ = os.MkdirAll(state, 0o700)
			m, err := leases.Open(state, results, leases.Options{})
			if err != nil {
				t.Fatal(err)
			}
			base := strings.Repeat("a", 40)
			inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
			g := proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, NodeID: "node-1", Kind: proto.JobKindAgent, ExpiresMs: 1,
				Cost: map[string]int64{"agent_claude": 1}, Inputs: inputs}
			raw, _ := json.Marshal(g)
			if err := m.Add(&g, proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(ed25519.Sign(primary, proto.GrantSigningInput(raw)))},
				"b1", nil, time.Now(), time.Hour); err != nil {
				t.Fatal(err)
			}
			jobDir := filepath.Join(root, "removed-ssd", "spawn-node", "agent", "agent-0123456789.2")
			_ = os.MkdirAll(jobDir, 0o700)
			if err := os.WriteFile(filepath.Join(jobDir, agentexec.UsageAckedFile), []byte("acked\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			switch via {
			case "lease":
				m.SetJobDir(g.JobID, g.LeaseEpoch, jobDir)
			case "launch":
				recs, _ := json.Marshal([]map[string]any{{"job_id": g.JobID, "lease_epoch": 2, "launch": "n", "job_dir": jobDir}})
				_ = os.WriteFile(filepath.Join(state, agentexec.LaunchesFile), recs, 0o600)
			}
			res := m.ResultDir(g.JobID, g.LeaseEpoch)
			_ = os.MkdirAll(res, 0o700)
			logText, bundle := []byte("done\n"), []byte("bundle-bytes")
			_ = os.WriteFile(filepath.Join(res, "log"), logText, 0o600)
			_ = os.WriteFile(filepath.Join(res, result.BundleFile), bundle, 0o600)
			exit := 0
			line, err := result.Meta{V: 1, JobID: g.JobID, LeaseEpoch: 2, ExitCode: &exit,
				LogBytes: int64(len(logText)), StdoutBytes: int64(len(logText)), LogSHA256: proto.SHA256Hex(logText),
				AgentReturn: &result.AgentReturn{Base: base, Head: strings.Repeat("b", 40), BundleBytes: int64(len(bundle)), BundleSHA256: proto.SHA256Hex(bundle)},
			}.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if err := result.WriteMeta(res, line); err != nil {
				t.Fatal(err)
			}
			m.Close()

			cfg := &Config{L1Roots: []string{filepath.Join(root, "l1-now")}} // the removed root is not configured
			launchDirs, err := agentexec.LaunchJobDirs(filepath.Join(state, agentexec.LaunchesFile))
			if err != nil {
				t.Fatal(err)
			}
			m, err = leases.Open(state, results, leases.Options{Recover: func(e leases.Entry, resultDir string) (int, bool) {
				je := proto.JobEpoch{JobID: e.JobID, LeaseEpoch: e.LeaseEpoch}
				return recoverAgentResult(e, resultDir, pub, "node-1", jobDirCandidates(cfg, filepath.Join(root, "work"), e, launchDirs[je]), result.Env{}, t.Logf)
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			_, pending := m.Snapshot()
			kept := len(pending) == 1 && pending[0].JobID == g.JobID
			if kept != (via != "neither") {
				t.Fatalf("kept %v (pending %v)", kept, pending)
			}
			if got, _ := os.ReadFile(filepath.Join(res, result.MetaFile)); kept && string(got) != string(line) {
				t.Fatalf("the persisted meta changed: %s", got)
			}
		})
	}
}

// Round 10 (P2-4): the recorded directories come first, deduplicated.
func TestJobDirCandidatesRecordedFirst(t *testing.T) {
	cfg := &Config{L1Roots: []string{"/l1a"}}
	e := leases.Entry{JobID: "agent-0123456789", LeaseEpoch: 3, JobDir: "/gone/spawn-node/agent/agent-0123456789.3"}
	got := jobDirCandidates(cfg, "/work", e, "/gone/spawn-node/agent/agent-0123456789.3")
	want := []string{"/gone/spawn-node/agent/agent-0123456789.3", "/l1a/spawn-node/agent/agent-0123456789.3", "/work/agent-0123456789.3"}
	if !slices.Equal(got, want) {
		t.Fatalf("candidates %v, want %v", got, want)
	}
	if got := jobDirCandidates(cfg, "/work", leases.Entry{JobID: "agent-0123456789", LeaseEpoch: 3}, ""); !slices.Equal(got, want[1:]) {
		t.Fatalf("nothing recorded: %v", got)
	}
}

// Round 11 (P2-7): a recorded job directory counts only as this lease's
// own (absolute, clean, named <job>.<epoch>): a state file never sends
// recovery to another directory.
func TestJobDirCandidatesRejectsMismatchedRecordedPath(t *testing.T) {
	cfg := &Config{L1Roots: []string{"/l1a"}}
	want := []string{"/l1a/spawn-node/agent/agent-0123456789.3", "/work/agent-0123456789.3"}
	for _, bad := range []string{
		"/gone/spawn-node/agent/agent-other0001.3",  // another lease's
		"/gone/spawn-node/agent/agent-0123456789.4", // another epoch's
		"gone/spawn-node/agent/agent-0123456789.3",  // relative
		"/gone/x/../spawn-node/agent/agent-0123456789.3",
		"/etc",
	} {
		e := leases.Entry{JobID: "agent-0123456789", LeaseEpoch: 3, JobDir: bad}
		if got := jobDirCandidates(cfg, "/work", e, bad); !slices.Equal(got, want) {
			t.Errorf("recorded %q: candidates %v", bad, got)
		}
	}
	ok := "/gone/spawn-node/agent/agent-0123456789.3"
	e := leases.Entry{JobID: "agent-0123456789", LeaseEpoch: 3, JobDir: ok}
	if got := jobDirCandidates(cfg, "/work", e, ""); len(got) != 3 || got[0] != ok {
		t.Fatalf("a valid recorded directory: %v", got)
	}
}

// Round 11 (P2-7): a candidate whose hand-back cannot be recovered (here
// stale: never acknowledged) does not end recovery: a later candidate
// holding a complete, acknowledged hand-back is recovered.
func TestRecoverSkipsStaleCandidateAndRecoversLaterValid(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(nil)
	base := strings.Repeat("a", 40)
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
	raw, _ := json.Marshal(proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, NodeID: "node-1", Kind: proto.JobKindAgent,
		ExpiresMs: 1, Cost: map[string]int64{"agent_claude": 1}, Inputs: inputs})
	e := leases.Entry{JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent,
		Grant: proto.B64U(raw), GrantSig: proto.B64U(ed25519.Sign(primary, proto.GrantSigningInput(raw)))}
	root := t.TempDir()
	stale := filepath.Join(root, "old", "spawn-node", "agent", "agent-0123456789.2")
	valid := filepath.Join(root, "l1", "spawn-node", "agent", "agent-0123456789.2")
	exit := 4
	for _, d := range []string{stale, valid} {
		if err := os.MkdirAll(filepath.Join(d, "out"), 0o700); err != nil {
			t.Fatal(err)
		}
		h, _ := json.Marshal(agentexec.Handoff{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: &exit})
		if err := os.WriteFile(filepath.Join(d, "out", agentexec.HandoffFile), h, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(valid, agentexec.UsageAckedFile), []byte("acked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := filepath.Join(root, "results", "agent-0123456789.2")
	code, ok := recoverAgentResult(e, res, primary.Public().(ed25519.PublicKey), "node-1", []string{stale, valid}, result.Env{}, t.Logf)
	if !ok || code != 4 {
		t.Fatalf("recover: %d %v", code, ok)
	}
	if m, err := result.ReadMeta(res); err != nil || m.AgentReturn == nil || m.ExitCode == nil || *m.ExitCode != 4 {
		t.Fatalf("recovered meta %+v %v", m, err)
	}
}

// Review round 14 (P1-4): an engine home configured as an alias whose
// target lies in a forbidden path stops the boot (checked as it resolves).
func TestBootRefusesAliasedEngineHomeInForbiddenPath(t *testing.T) {
	n := newNode(t)
	forbid := t.TempDir()
	if err := os.MkdirAll(filepath.Join(forbid, "relay-claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "claude-home")
	if err := os.Symlink(filepath.Join(forbid, "relay-claude"), alias); err != nil {
		t.Fatal(err)
	}
	n.cfg.ForbidReadablePaths = []string{forbid}
	n.cfg.AgentEngineHomes = map[string]string{"claude": alias}
	st, err := identity.Open(filepath.Join(n.root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	err = Run(context.Background(), Options{Gateway: n.g, Root: n.root, State: st, Config: n.cfg,
		SandboxSupported: func() bool { return true }})
	if err == nil || !strings.Contains(err.Error(), "forbid_readable_paths") {
		t.Fatalf("Run = %v, want a forbid_readable_paths overlap", err)
	}
}
