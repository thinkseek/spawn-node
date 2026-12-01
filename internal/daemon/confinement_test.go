package daemon

import (
	"slices"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/sandbox"
)

// Only a node with the namespace sandbox, the one the control plane may
// give unattended sessions, starts engines under bwrap; it hides the node's
// state, CAS, results, forbid_readable_paths and the spawn-hc socket dir.
func TestAgentConfinementFollowsTheNamespaceSandbox(t *testing.T) {
	logf := func(string, ...any) {}
	c := &Config{ForbidReadablePaths: []string{"/data00/spawn-postgres"}, HerdrSocket: "/run/user/1000/herdr-core/spawn.sock"}
	node := []string{"/home/n/.spawn-node/state", "/srv/spawn/cas", "/srv/spawn/results"}

	got := agentConfinement(sandbox.Namespace{}, true, c, node, logf)
	b, ok := got.(agentexec.Bwrap)
	if !ok {
		t.Fatalf("namespace node: %T, want agentexec.Bwrap", got)
	}
	for _, p := range append(slices.Clone(node), "/data00/spawn-postgres", "/run/user/1000/herdr-core") {
		if !slices.Contains(b.Hide, p) {
			t.Fatalf("Bwrap hides %q, not %q", b.Hide, p)
		}
	}
	for _, tc := range []struct {
		name string
		l    sandbox.Launcher
		ns   bool
	}{
		{"no Linux namespaces", sandbox.Namespace{}, false},
		{"direct-unsafe", sandbox.Direct{}, true},
	} {
		if got := agentConfinement(tc.l, tc.ns, c, node, logf); got != (agentexec.Unconfined{}) {
			t.Fatalf("%s: %T, want agentexec.Unconfined (attended sessions only)", tc.name, got)
		}
	}
}
