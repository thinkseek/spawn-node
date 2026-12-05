package spec_test

import (
	"maps"
	"os"
	"testing"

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
	if sum, _ := s.SHA256(); sum != "9d45101b5c0e737a0f54529ff68d874651d84e9255f90ce2f9935f15e8458960" {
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
	s1, _ := base.WithHolds(map[string]string{"pg": "16"}).SHA256()
	s2, _ := base.WithHolds(map[string]string{"pg": "16", "registry": "r"}).SHA256()
	if s1 == s2 {
		t.Fatal("holds change did not change spec_sha256")
	}
}

// TestDerivedPlatformHoldsAndEffectiveHoldsMap pins the label-derived
// platform holds to the gateway's spawn_node_effective_holds semantics:
// alias spellings normalize to the canonical hold values, contradictory or
// absent families omit the key, and explicit holds.os/holds.arch win over
// label derivation in EffectiveHoldsMap.
func TestDerivedPlatformHoldsAndEffectiveHoldsMap(t *testing.T) {
	cases := []struct {
		name     string
		labels   []string
		holds    map[string]string
		rawHolds spec.Ordered[string] // when set, used verbatim instead of CanonicalHolds(holds)
		wantDer  map[string]string
		wantEff  map[string]string
	}{
		{
			name:    "linux label",
			labels:  []string{"linux"},
			wantDer: map[string]string{"os": "linux"},
			wantEff: map[string]string{"os": "linux"},
		},
		{
			name:    "darwin label normalizes to macos",
			labels:  []string{"darwin"},
			wantDer: map[string]string{"os": "macos"},
			wantEff: map[string]string{"os": "macos"},
		},
		{
			name:    "macos label",
			labels:  []string{"macos"},
			wantDer: map[string]string{"os": "macos"},
			wantEff: map[string]string{"os": "macos"},
		},
		{
			name:    "x86_64 label",
			labels:  []string{"x86_64"},
			wantDer: map[string]string{"arch": "x86_64"},
			wantEff: map[string]string{"arch": "x86_64"},
		},
		{
			name:    "amd64 alias normalizes to x86_64",
			labels:  []string{"amd64"},
			wantDer: map[string]string{"arch": "x86_64"},
			wantEff: map[string]string{"arch": "x86_64"},
		},
		{
			name:    "aarch64 label",
			labels:  []string{"aarch64"},
			wantDer: map[string]string{"arch": "aarch64"},
			wantEff: map[string]string{"arch": "aarch64"},
		},
		{
			name:    "arm64 alias normalizes to aarch64",
			labels:  []string{"arm64"},
			wantDer: map[string]string{"arch": "aarch64"},
			wantEff: map[string]string{"arch": "aarch64"},
		},
		{
			name:    "canonical linux x86_64 with extra labels",
			labels:  []string{"linux", "x86_64", "tier:tmpfs-bwrap"},
			wantDer: map[string]string{"os": "linux", "arch": "x86_64"},
			wantEff: map[string]string{"os": "linux", "arch": "x86_64"},
		},
		{
			name:    "darwin arm64 aliases",
			labels:  []string{"darwin", "arm64"},
			wantDer: map[string]string{"os": "macos", "arch": "aarch64"},
			wantEff: map[string]string{"os": "macos", "arch": "aarch64"},
		},
		{
			name:    "contradictory os linux and macos omits os",
			labels:  []string{"linux", "macos"},
			wantDer: map[string]string{},
			wantEff: map[string]string{},
		},
		{
			name:    "contradictory os linux and darwin omits os",
			labels:  []string{"linux", "darwin"},
			wantDer: map[string]string{},
			wantEff: map[string]string{},
		},
		{
			name:    "contradictory arch amd64 and arm64 omits arch",
			labels:  []string{"amd64", "arm64"},
			wantDer: map[string]string{},
			wantEff: map[string]string{},
		},
		{
			name:    "contradictory arch x86_64 and aarch64 omits arch",
			labels:  []string{"x86_64", "aarch64"},
			wantDer: map[string]string{},
			wantEff: map[string]string{},
		},
		{
			name:    "empty labels derive nothing",
			labels:  nil,
			wantDer: map[string]string{},
			wantEff: map[string]string{},
		},
		{
			name:    "unrelated labels derive nothing",
			labels:  []string{"tier:tmpfs-bwrap", "gpu", "cell:edge"},
			wantDer: map[string]string{},
			wantEff: map[string]string{},
		},
		{
			name:    "explicit holds os and arch take precedence",
			labels:  []string{"linux", "x86_64"},
			holds:   map[string]string{"os": "macos", "arch": "aarch64", "pg": "16"},
			wantDer: map[string]string{"os": "linux", "arch": "x86_64"},
			wantEff: map[string]string{"os": "macos", "arch": "aarch64", "pg": "16"},
		},
		{
			name:    "explicit os wins while derived arch fills",
			labels:  []string{"linux", "x86_64"},
			holds:   map[string]string{"os": "macos"},
			wantDer: map[string]string{"os": "linux", "arch": "x86_64"},
			wantEff: map[string]string{"os": "macos", "arch": "x86_64"},
		},
		{
			name:     "explicit empty os value is preserved, no derivation fallback",
			labels:   []string{"linux"},
			rawHolds: spec.Ordered[string]{{K: "os", V: ""}, {K: "pg", V: "16"}},
			wantDer:  map[string]string{"os": "linux"},
			wantEff:  map[string]string{"os": "", "pg": "16"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &spec.Spec{Name: "n", CellID: "c0", Labels: tc.labels}
			if tc.rawHolds != nil {
				s.Holds = tc.rawHolds
			} else {
				s.Holds = spec.CanonicalHolds(tc.holds)
			}

			gotDer := s.DerivedPlatformHolds()
			if !maps.Equal(gotDer, tc.wantDer) {
				t.Errorf("DerivedPlatformHolds() = %v, want %v", gotDer, tc.wantDer)
			}
			gotEff := s.EffectiveHoldsMap()
			if !maps.Equal(gotEff, tc.wantEff) {
				t.Errorf("EffectiveHoldsMap() = %v, want %v", gotEff, tc.wantEff)
			}

			// Each call returns a fresh map: mutating one result must not
			// change what the next call derives.
			gotDer["os"] = "mutated"
			if again := s.DerivedPlatformHolds(); again["os"] == "mutated" {
				t.Error("DerivedPlatformHolds returned a map shared with a previous call")
			}
			// EffectiveHoldsMap must not alias the spec's own HoldsMap.
			gotEff["os"] = "mutated"
			if s.HoldsMap()["os"] == "mutated" {
				t.Error("EffectiveHoldsMap aliases the spec's HoldsMap")
			}
		})
	}
}

// EffectiveHoldsMap leaves the registered wire holds (the ordered Holds and
// HoldsMap) untouched: label derivation is an effective-only view.
func TestEffectiveHoldsMapDoesNotChangeWireHolds(t *testing.T) {
	s := &spec.Spec{
		Name:   "n",
		CellID: "c0",
		Labels: []string{"linux", "x86_64"},
		Holds:  spec.CanonicalHolds(map[string]string{"pg": "16"}),
	}
	wire := s.HoldsMap()
	if _, ok := wire["os"]; ok {
		t.Fatalf("wire HoldsMap unexpectedly contains derived os: %v", wire)
	}
	if _, ok := wire["arch"]; ok {
		t.Fatalf("wire HoldsMap unexpectedly contains derived arch: %v", wire)
	}
	eff := s.EffectiveHoldsMap()
	if eff["os"] != "linux" || eff["arch"] != "x86_64" || eff["pg"] != "16" {
		t.Fatalf("EffectiveHoldsMap = %v", eff)
	}
	if got := s.HoldsMap(); !maps.Equal(got, map[string]string{"pg": "16"}) {
		t.Fatalf("wire HoldsMap changed after EffectiveHoldsMap: %v", got)
	}
}

// TestEffectiveHoldsMapPreservesExplicitEmptyPlatformHolds pins the
// key-presence precedence from review R1 P1 #2: an explicit holds.os or
// holds.arch present with an empty value must stay "" in EffectiveHoldsMap
// and must NOT be back-filled from the labels, matching the gateway's
// `not (spec.holds ? 'os')` and the Rust `holds.os.is_none()` semantics.
func TestEffectiveHoldsMapPreservesExplicitEmptyPlatformHolds(t *testing.T) {
	s := &spec.Spec{
		Name:   "n",
		CellID: "c0",
		Labels: []string{"linux", "x86_64"},
		Holds: spec.Ordered[string]{
			{K: "os", V: ""},
			{K: "arch", V: ""},
			{K: "pg", V: "16"},
		},
	}
	if der := s.DerivedPlatformHolds(); !maps.Equal(der, map[string]string{"os": "linux", "arch": "x86_64"}) {
		t.Fatalf("DerivedPlatformHolds = %v, want linux/x86_64 from labels", der)
	}
	eff := s.EffectiveHoldsMap()
	for _, key := range []string{"os", "arch"} {
		v, ok := eff[key]
		if !ok {
			t.Errorf("EffectiveHoldsMap dropped the explicit empty key %q: %v", key, eff)
			continue
		}
		if v != "" {
			t.Errorf("EffectiveHoldsMap[%q] = %q, want preserved empty; label derivation must not fill an explicit key (map=%v)", key, v, eff)
		}
	}
	if eff["pg"] != "16" {
		t.Errorf("EffectiveHoldsMap[pg] = %q, want 16; map=%v", eff["pg"], eff)
	}
	// The wire ordered holds are untouched by the effective view.
	if wire := s.HoldsMap(); wire["os"] != "" || wire["arch"] != "" || wire["pg"] != "16" {
		t.Fatalf("HoldsMap = %v", wire)
	}
}
