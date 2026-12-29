package daemon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/spec"
	"github.com/thinkseek/spawn-node/tiers"
)

// Audit 119 P2-7: rejailAfterRelease syncs the gate executor's former-root
// masks even on gate-only nodes (no engine homes/Keep routes, or no agent
// executor).
func TestRejailAfterReleaseSyncsFormerRootsUnconditionallyAudit119(t *testing.T) {
	former := filepath.Join(t.TempDir(), "former-l1")
	cases := []struct {
		name      string
		agentExec *agentexec.Executor
		buildJail bool
	}{
		{"gate-only without agent executor", nil, false},
		{"gate-only with empty engine homes", &agentexec.Executor{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := &Node{logf: t.Logf, Executor: &executor.Executor{}, Tiers: tiers.New(tiers.Config{})}
			n.cfg = &Config{}
			n.AgentExecutor = tc.agentExec
			if tc.buildJail {
				n.buildJail = func(context.Context, *Config) (*agentexec.Jail, string) { return nil, "" }
				n.reprobe = func(context.Context, *spec.Spec, *Config, string) (*spec.Spec, map[string]string) {
					return &spec.Spec{}, nil
				}
			}
			n.Tiers.RetainRoot(former)
			n.rejailAfterRelease(context.Background())
			if got := n.Executor.FormerRoots(); !slices.Contains(got, filepath.Clean(former)) {
				t.Fatalf("Executor.FormerRoots() = %v, want retained %s", got, former)
			}
		})
	}
}

// Audit 119 P2-8: a non-agy protected path that equals <root>/agy-homes
// (guardian workdir, socket directory, work root or resolved alias) never
// relaxes the agy-homes check; the designated SSOT entry still permits a
// strict descendant profile home.
func TestEngineHomeConflictNonAgyPathEqualToAgyHomesAudit119(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	cfgPath := filepath.Join(t.TempDir(), "node.json")
	work := filepath.Join(t.TempDir(), "work")
	agy := filepath.Join(root, "agy-homes")
	if err := os.MkdirAll(agy, 0o700); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(agy, "profile-a")
	node := nodeProtectedPaths(root, state, cfgPath, "", &Config{}, work, work, nil, nil)
	if err := engineHomeConflict(map[string]string{"agy": profile}, node, nil, nil, root); err != nil {
		t.Fatalf("designated agy-homes strict descendant rejected: %v", err)
	}
	for name, node := range map[string][]string{
		"guardian workdir equals agy-homes": nodeProtectedPaths(root, state, cfgPath, "",
			&Config{Guardian: &agentexec.GuardianConfig{Workdir: agy}}, work, work, nil, nil),
		"herdr socket dir equals agy-homes": nodeProtectedPaths(root, state, cfgPath, "",
			&Config{HerdrSocket: filepath.Join(agy, "hc.sock")}, work, work, nil, nil),
		"keep socket dir equals agy-homes": nodeProtectedPaths(root, state, cfgPath,
			filepath.Join(agy, "ka.sock"), &Config{}, work, work, nil, nil),
		"work root equals agy-homes": nodeProtectedPaths(root, state, cfgPath, "",
			&Config{}, agy, work, nil, nil),
	} {
		if err := engineHomeConflict(map[string]string{"agy": profile}, node, nil, nil, root); err == nil {
			t.Errorf("%s: non-agy protected path equal to agy-homes skipped", name)
		}
	}
	alias := filepath.Join(t.TempDir(), "alias-agy")
	if err := os.Symlink(agy, alias); err != nil {
		t.Fatal(err)
	}
	node = nodeProtectedPaths(root, state, cfgPath, "", &Config{Guardian: &agentexec.GuardianConfig{Workdir: alias}}, work, work, nil, nil)
	if err := engineHomeConflict(map[string]string{"agy": profile}, node, nil, nil, root); err == nil {
		t.Error("guardian workdir alias of agy-homes skipped")
	}
}
