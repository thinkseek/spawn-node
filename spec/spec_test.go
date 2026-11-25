package spec_test

import (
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
