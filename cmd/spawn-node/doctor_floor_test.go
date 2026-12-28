package main

import (
	"testing"

	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/internal/daemon"
)

// doctor's F4 budget agrees with the executor and a reload on every pair,
// including a floor whose GiB*1024 wraps int64 (2^54 GiB once read as 0).
func TestDoctorF4BudgetMatchesFloorOverCap(t *testing.T) {
	for _, tc := range []struct{ floorGB, capMB int64 }{
		{16, 16384}, {17, 16384}, {0, 0}, {1 << 54, 16384}, {1 << 54, 0},
		{1<<53 - 1, 1<<63 - 1}, {1 << 53, 1<<63 - 1}, {8, 4096},
	} {
		cfg := &daemon.Config{MinFreeGB: tc.floorGB, GateCapMB: tc.capMB}
		rep := evaluateGateReadiness("", cfg, t.TempDir(), t.TempDir(), false, false, bwrapReport{})
		floor, capMB := rep.MinFreeGB, rep.GateCapMB // defaults filled in
		over := executor.FloorOverCap(floor, capMB)
		if rep.F4BudgetOK == over {
			t.Errorf("floor %d GiB, cap %d MiB: doctor F4 ok=%v, executor over=%v", floor, capMB, rep.F4BudgetOK, over)
		}
		if reloadOK := cfg.CheckGateFloorFor(0) == nil; reloadOK != rep.F4BudgetOK {
			t.Errorf("floor %d GiB, cap %d MiB: doctor F4 ok=%v, reload ok=%v", floor, capMB, rep.F4BudgetOK, reloadOK)
		}
	}
	rep := evaluateGateReadiness("", &daemon.Config{MinFreeGB: 1 << 54}, t.TempDir(), t.TempDir(), false, false, bwrapReport{})
	if rep.F4BudgetOK {
		t.Fatal("a 2^54 GiB floor passed doctor's F4 budget")
	}
}
