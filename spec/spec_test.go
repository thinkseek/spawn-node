package spec_test

import (
	"maps"
	"os"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/spec"
)

// The builder reproduces the golden spec.json byte for byte (key order,
// capacities in the spec's order, versions omitted when empty), and its
// SHA-256 is the fixture's spec_sha256.
func TestReproducesFixture(t *testing.T) {
	want, err := os.ReadFile("../testdata/node-protocol-v1/spec.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := spec.Parse(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Marshal()
	if err != nil || string(got) != string(want) {
		t.Fatalf("marshal:\n%s\nwant\n%s (%v)", got, want, err)
	}
	if sum := proto.SHA256Hex(got); sum != "9d45101b5c0e737a0f54529ff68d874651d84e9255f90ce2f9935f15e8458960" {
		t.Fatalf("spec_sha256 %s", sum)
	}
	built := &spec.Spec{
		Name: "n252", CellID: "c0", Labels: []string{"linux", "x86_64", "tier:tmpfs-bwrap"},
		ResourcesTotal:  spec.Resources{Cores: 192, MemMB: 2063000, DiskMB: 3460000},
		CapacitiesTotal: spec.Ordered[int64]{{K: "gate_sandbox", V: 4}, {K: "batch_cpu", V: 160}},
		TmpfsBudgetMB:   262144,
	}
	b, _ := built.WithHolds(map[string]string{"pg": "16"}).Marshal()
	if string(b) != string(want) {
		t.Fatalf("built:\n%s", b)
	}
	if p := built.Pools(); len(p) != 2 || p[0].Name != "gate_sandbox" || p[1].Total != 160 {
		t.Fatalf("pools %+v", p)
	}
}

// Holds are canonical whatever order they arrive in, so the same holds
// always give the same spec_sha256; a change of holds changes it.
func TestHoldsCanonical(t *testing.T) {
	base := &spec.Spec{Name: "n", CellID: "c0"}
	h := map[string]string{"zz": "1", "pg": "16", "registry": "r", "web_lock": "w", "toolchain": "1.95"}
	a, _ := base.WithHolds(h).Marshal()
	want := `{"v":1,"name":"n","cell_id":"c0","labels":[],"resources_total":{"cores":0,"mem_mb":0,"disk_mb":0},"capacities_total":{},"tmpfs_budget_mb":0,"holds":{"registry":"r","web_lock":"w","toolchain":"1.95","pg":"16","zz":"1"}}`
	if string(a) != want {
		t.Fatalf("got %s", a)
	}
	b1, _ := base.WithHolds(map[string]string{"pg": "16"}).Marshal()
	b2, _ := base.WithHolds(map[string]string{"pg": "16", "registry": "r"}).Marshal()
	if proto.SHA256Hex(b1) == proto.SHA256Hex(b2) {
		t.Fatal("holds change did not change spec_sha256")
	}
}

// TestDerivedPlatformHolds pins the label-derived platform holds to the
// gateway's spawn_node_effective_holds semantics: alias spellings normalize to
// the canonical hold values and contradictory or absent families omit the key.
func TestDerivedPlatformHolds(t *testing.T) {
	cases := []struct {
		name    string
		labels  []string
		wantDer map[string]string
	}{
		{
			name:    "linux label",
			labels:  []string{"linux"},
			wantDer: map[string]string{"os": "linux"},
		},
		{
			name:    "darwin label normalizes to macos",
			labels:  []string{"darwin"},
			wantDer: map[string]string{"os": "macos"},
		},
		{
			name:    "macos label",
			labels:  []string{"macos"},
			wantDer: map[string]string{"os": "macos"},
		},
		{
			name:    "x86_64 label",
			labels:  []string{"x86_64"},
			wantDer: map[string]string{"arch": "x86_64"},
		},
		{
			name:    "amd64 alias normalizes to x86_64",
			labels:  []string{"amd64"},
			wantDer: map[string]string{"arch": "x86_64"},
		},
		{
			name:    "aarch64 label",
			labels:  []string{"aarch64"},
			wantDer: map[string]string{"arch": "aarch64"},
		},
		{
			name:    "arm64 alias normalizes to aarch64",
			labels:  []string{"arm64"},
			wantDer: map[string]string{"arch": "aarch64"},
		},
		{
			name:    "canonical linux x86_64 with extra labels",
			labels:  []string{"linux", "x86_64", "tier:tmpfs-bwrap"},
			wantDer: map[string]string{"os": "linux", "arch": "x86_64"},
		},
		{
			name:    "darwin arm64 aliases",
			labels:  []string{"darwin", "arm64"},
			wantDer: map[string]string{"os": "macos", "arch": "aarch64"},
		},
		{
			name:    "contradictory os linux and macos omits os",
			labels:  []string{"linux", "macos"},
			wantDer: map[string]string{},
		},
		{
			name:    "contradictory os linux and darwin omits os",
			labels:  []string{"linux", "darwin"},
			wantDer: map[string]string{},
		},
		{
			name:    "contradictory arch amd64 and arm64 omits arch",
			labels:  []string{"amd64", "arm64"},
			wantDer: map[string]string{},
		},
		{
			name:    "contradictory arch x86_64 and aarch64 omits arch",
			labels:  []string{"x86_64", "aarch64"},
			wantDer: map[string]string{},
		},
		{
			name:    "empty labels derive nothing",
			labels:  nil,
			wantDer: map[string]string{},
		},
		{
			name:    "unrelated labels derive nothing",
			labels:  []string{"tier:tmpfs-bwrap", "gpu", "cell:edge"},
			wantDer: map[string]string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &spec.Spec{Name: "n", CellID: "c0", Labels: tc.labels}
			gotDer := s.DerivedPlatformHolds()
			if !maps.Equal(gotDer, tc.wantDer) {
				t.Errorf("DerivedPlatformHolds() = %v, want %v", gotDer, tc.wantDer)
			}
			// Each call returns a fresh map: mutating one result must not
			// change what the next call derives.
			gotDer["os"] = "mutated"
			if again := s.DerivedPlatformHolds(); again["os"] == "mutated" {
				t.Error("DerivedPlatformHolds returned a map shared with a previous call")
			}
		})
	}
}

func TestKeepConfigValidation(t *testing.T) {
	// Valid socket + routes round-trip via Parse / Marshal / Clone.
	raw := []byte(`{"v":1,"name":"n1","cell_id":"c0","labels":[],"resources_total":{"cores":4,"mem_mb":8192,"disk_mb":10000},"capacities_total":{},"tmpfs_budget_mb":0,"holds":{},"keep_agent_socket":"/run/user/1000/keep-agent/keep-agent.sock","keep_routes":{"claude":"claude-main","codex":"codex_v2.1"}}`)
	s, err := spec.Parse(raw)
	if err != nil {
		t.Fatalf("Parse valid keep spec: %v", err)
	}
	if s.KeepAgentSocket != "/run/user/1000/keep-agent/keep-agent.sock" || s.KeepRoutes["claude"] != "claude-main" || s.KeepRoutes["codex"] != "codex_v2.1" {
		t.Fatalf("parsed keep fields = (%q, %v)", s.KeepAgentSocket, s.KeepRoutes)
	}
	cl := s.Clone()
	cl.KeepRoutes["claude"] = "mutated"
	if s.KeepRoutes["claude"] != "claude-main" {
		t.Fatal("Clone aliased KeepRoutes")
	}
	if _, err := s.Marshal(); err != nil {
		t.Fatalf("Marshal valid keep spec: %v", err)
	}

	// Empty keep config stays valid and omitted on wire.
	empty := &spec.Spec{Name: "n1", CellID: "c0"}
	b, err := empty.Marshal()
	if err != nil {
		t.Fatalf("Marshal empty keep spec: %v", err)
	}
	if string(b) != `{"v":1,"name":"n1","cell_id":"c0","labels":[],"resources_total":{"cores":0,"mem_mb":0,"disk_mb":0},"capacities_total":{},"tmpfs_budget_mb":0,"holds":{}}` {
		t.Fatalf("unexpected empty keep marshal: %s", b)
	}

	// Invalid cases must be rejected.
	bad := []struct {
		name   string
		socket string
		routes map[string]string
	}{
		{"routes_without_socket", "", map[string]string{"claude": "claude-main"}},
		{"relative_socket", "run/keep-agent.sock", map[string]string{"claude": "claude-main"}},
		{"unclean_socket", "/run/keep/../keep-agent.sock", map[string]string{"claude": "claude-main"}},
		{"root_socket", "/", nil},
		{"bad_route_uppercase", "/run/keep.sock", map[string]string{"claude": "ClaudeMain"}},
		{"bad_route_leading_dash", "/run/keep.sock", map[string]string{"claude": "-claude"}},
		{"bad_route_empty", "/run/keep.sock", map[string]string{"claude": ""}},
		{"bad_route_too_long", "/run/keep.sock", map[string]string{"claude": "a" + string(make([]byte, 64))}},
		{"bad_engine_name", "/run/keep.sock", map[string]string{"BAD ENGINE": "claude-main"}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if err := spec.ValidateKeepConfig(tc.socket, tc.routes); err == nil {
				t.Fatalf("ValidateKeepConfig(%q, %v) succeeded, want error", tc.socket, tc.routes)
			}
		})
	}
}

// EngineModels are cloned deeply (no spec shares another's models).
func TestEngineModels(t *testing.T) {
	s := &spec.Spec{Name: "n1", EngineModels: map[string][]string{"agy": {"gemini-3-pro"}}}
	cl := s.Clone()
	cl.EngineModels["agy"][0] = "mutated"
	if s.EngineModels["agy"][0] != "gemini-3-pro" {
		t.Fatal("Clone aliased EngineModels")
	}
	if (&spec.Spec{Name: "n1"}).Clone().EngineModels != nil {
		t.Fatal("Clone made a nil EngineModels")
	}
}
