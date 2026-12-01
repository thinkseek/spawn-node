package daemon

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/spec"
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
	vers := func(jail string) map[string]string {
		s := prepareEffectiveSpec(context.Background(), base, &Config{}, true, true, jail, herdr, engine, func(string, string) {})
		m := map[string]string{}
		for _, kv := range s.Versions {
			m[kv.K] = kv.V
		}
		return m
	}
	m := vers("")
	if m["agent-runtime"] != "2" || m["agent-jail"] != "" {
		t.Fatalf("no jail: %v", m)
	}
	if m = vers("bwrap built-for-codex"); m["agent-jail"] != "bwrap built-for-codex" || m["agent-runtime"] != "2" {
		t.Fatalf("jail: %v", m)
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
