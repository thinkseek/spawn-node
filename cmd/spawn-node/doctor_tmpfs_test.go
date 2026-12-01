package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/spec"
)

// doctor reports the tmpfs budget the daemon would run with: an omitted
// tmpfs_budget_mb inherits the enrolled spec's, an explicit one (0
// included) replaces it. A zero budget while gate_sandbox is offered is
// an issue (no gate reservation fits), not skipped as "unset".
func TestDoctorResolvesTmpfsBudgetThroughEnrolledSpec(t *testing.T) {
	const zeroIssue = "tmpfs_budget_mb=0 disables tmpfs reservations"
	for _, tc := range []struct {
		name       string
		enrolled   string // tmpfs_budget_mb in spec.json; "" = no spec.json
		override   *int64
		wantMB     int64
		wantSource string
		zeroIssue  bool
	}{
		{"enrolled 65536, omitted", "65536", nil, 65536, "enrolled", false},
		{"enrolled 65536, explicit 0", "65536", new(int64(0)), 0, "config", true},
		{"enrolled 65536, explicit 32768", "65536", new(int64(32768)), 32768, "config", false},
		{"enrolled 0, omitted", "0", nil, 0, "enrolled", true},
		{"enrolled 0, explicit 0", "0", new(int64(0)), 0, "config", true},
		{"enrolled 0, explicit 65536", "0", new(int64(65536)), 65536, "config", false},
		{"no spec.json, omitted", "", nil, 0, "unset", false},
		{"no spec.json, explicit 0", "", new(int64(0)), 0, "config", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			if tc.enrolled != "" {
				body := `{"v":1,"name":"n","cell_id":"c0","labels":["linux"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":` + tc.enrolled + `}`
				if err := os.WriteFile(filepath.Join(stateDir, enroll.SpecFile), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &daemon.Config{TmpfsBudgetMB: tc.override, Capacities: spec.Ordered[int64]{{K: "gate_sandbox", V: 2}}}
			rep := evaluateGateReadiness("", cfg, t.TempDir(), stateDir, true, false, bwrapReport{})
			if rep.TmpfsBudgetMB != tc.wantMB || rep.TmpfsBudgetSource != tc.wantSource {
				t.Fatalf("tmpfs_budget_mb %d from %s, want %d from %s", rep.TmpfsBudgetMB, rep.TmpfsBudgetSource, tc.wantMB, tc.wantSource)
			}
			has := slices.ContainsFunc(rep.Issues, func(s string) bool { return strings.Contains(s, zeroIssue) })
			if has != tc.zeroIssue {
				t.Fatalf("zero-budget issue %v, want %v: %q", has, tc.zeroIssue, rep.Issues)
			}
			if tc.zeroIssue && rep.F4BudgetOK {
				t.Fatal("F4 budget ok with no tmpfs to reserve for a gate")
			}
		})
	}
	// Without gate_sandbox offered, a zero budget is no issue.
	rep := evaluateGateReadiness("", &daemon.Config{TmpfsBudgetMB: new(int64(0))}, t.TempDir(), t.TempDir(), true, false, bwrapReport{})
	if slices.ContainsFunc(rep.Issues, func(s string) bool { return strings.Contains(s, zeroIssue) }) {
		t.Fatalf("zero budget flagged without a gate: %q", rep.Issues)
	}
}
