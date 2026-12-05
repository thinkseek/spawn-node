package agentexec

import (
	"path/filepath"
	"testing"
)

func TestParseCgroup2(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"0::/user.slice/user-1000.slice/user@1000.service/app.slice/spawn-node.service\n",
			"/user.slice/user-1000.slice/user@1000.service/app.slice/spawn-node.service", true},
		{"12:pids:/x\n1:name=systemd:/x\n0::/hybrid\n", "/hybrid", true},
		{"0::/\n", "/", true},
		{"12:pids:/x\n1:name=systemd:/x\n", "", false}, // cgroup v1 only
		{"0::\n", "", false},
		{"", "", false},
	} {
		got, ok := parseCgroup2([]byte(tc.in))
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseCgroup2(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestClassifyPlacement(t *testing.T) {
	const app = "/user.slice/user-1000.slice/user@1000.service/app.slice"
	const self = app + "/spawn-node.service"
	for _, tc := range []struct {
		peer string
		want Placement
	}{
		{app + "/hc-core-1.service", PlacementSeparate},
		{app + "/spawn-node.service.d", PlacementSeparate}, // a sibling sharing a prefix is not below
		{self, PlacementShared},
		{self + "/holder", PlacementShared},
	} {
		if got := classifyPlacement(self, tc.peer); got != tc.want {
			t.Errorf("classifyPlacement(%q) = %v, want %v", tc.peer, got, tc.want)
		}
	}
	if got := classifyPlacement("/", "/anything"); got != PlacementShared {
		t.Errorf("root self: %v, want shared", got)
	}
}

// Issue #39: under a private cgroup namespace cgroup paths are reported
// relative to the namespace root. An outside peer of a root self "/" shows up
// as "/.." or "/../..." and must be Separate; the ordinary root-self cases
// (self == "/" or a child path) stay Shared. The same "/.." spelling can
// also be the real shared cgroup of self itself (self == "/../worker") or a
// subtree of it, so exact-self and subtree matches must win over the root
// dot-dot rule.
func TestClassifyPlacementPrivateCgroupNamespaceDotDot(t *testing.T) {
	for _, tc := range []struct {
		self, peer string
		want       Placement
	}{
		// Root self: the /.. spelling escapes the namespace root -> Separate.
		{"/", "/..", PlacementSeparate},
		{"/", "/../other.service", PlacementSeparate},
		{"/", "/../system.slice", PlacementSeparate},
		{"/", "/../user.slice/other.service", PlacementSeparate},
		// Root self ordinary cases stay Shared.
		{"/", "/", PlacementShared},
		{"/", "/child", PlacementShared},
		// "/..child" is not the namespace-escape spelling (no "/../" boundary)
		// and keeps the root-shared rule.
		{"/", "/..child", PlacementShared},
		// Self and peer share the same /..-relative cgroup.
		{"/../worker", "/../worker", PlacementShared},
		{"/../worker", "/../worker/agent", PlacementShared},
		{"/..", "/../worker", PlacementShared},
		// A different /..-relative sibling is outside self's subtree.
		{"/../worker", "/../other", PlacementSeparate},
		// A normal non-root self still classifies unrelated /.. peers Separate.
		{"/user.slice/spawn-node.service", "/..", PlacementSeparate},
		{"/user.slice/spawn-node.service", "/../other.service", PlacementSeparate},
		// A sibling sharing a string prefix but not a cgroup boundary is not
		// below self.
		{"/user.slice/spawn-node.service", "/user.slice/spawn-node.service.d", PlacementSeparate},
	} {
		if got := classifyPlacement(tc.self, tc.peer); got != tc.want {
			t.Errorf("classifyPlacement(%q, %q) = %v, want %v", tc.self, tc.peer, got, tc.want)
		}
	}
}

func TestHerdrCgroupMissingSocketUnknown(t *testing.T) {
	r := HerdrCgroup(filepath.Join(t.TempDir(), "absent.sock"))
	if r.Placement != PlacementUnknown || r.Detail == "" {
		t.Fatalf("missing socket: %+v, want unknown with a reason", r)
	}
}

func TestCgroupReportString(t *testing.T) {
	for _, tc := range []struct {
		r    CgroupReport
		want string
	}{
		{CgroupReport{PlacementSeparate, "/a/hc-core.service"}, "herdr-core runs in /a/hc-core.service, outside spawn-node's cgroup: stopping spawn-node spares its agents"},
		{CgroupReport{PlacementShared, "/a/spawn-node.service"}, "herdr-core runs in /a/spawn-node.service, inside spawn-node's cgroup: stopping or upgrading spawn-node kills its agents (run spawn-hc as transient hc-* user units with KillMode=process)"},
		{CgroupReport{Detail: "no herdr-core socket found"}, "herdr-core placement unknown: no herdr-core socket found"},
	} {
		if got := tc.r.String(); got != tc.want {
			t.Errorf("%+v.String() = %q, want %q", tc.r, got, tc.want)
		}
	}
}
