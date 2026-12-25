package tiers

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"os"
	"testing"
)

// Pinned go_sha256 from thinkseek/spawn `spec/cairn/tier_watermarks.proof.json`.
const expectedTierWatermarksGoSHA256 = "9a16a7d0c22be5d460457148e7d6234b7343d56c7b86e44dd09079bf54887e0a"

func TestCairnTierWatermarksArtifactSHA256(t *testing.T) {
	data, err := os.ReadFile("tier_watermarks_verified.go")
	if err != nil {
		t.Fatalf("read tier_watermarks_verified.go: %v", err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != expectedTierWatermarksGoSHA256 {
		t.Fatalf("tier_watermarks_verified.go drifted: got %s, want %s (from spec/cairn/tier_watermarks.proof.json)", got, expectedTierWatermarksGoSHA256)
	}
}

func TestCairnTierWatermarksHysteresisClampAndBeatParity(t *testing.T) {
	// Hysteresis deadband [4 GiB, 8 GiB)
	floor, clear := uint64(4*gib), uint64(8*gib)
	if !NextHysteresisLow(false, floor-1, floor, clear) {
		t.Fatal("below floor must enter low")
	}
	if NextHysteresisLow(false, 6*gib, floor, clear) {
		t.Fatal("deadband from ready must stay ready")
	}
	if !NextHysteresisLow(true, 6*gib, floor, clear) {
		t.Fatal("deadband from low must stay low")
	}
	if NextHysteresisLow(true, clear, floor, clear) {
		t.Fatal("at clear must clear low")
	}

	// Saturation safety at MaxInt64
	if got := MemLowClear(math.MaxInt64); got != math.MaxInt64 {
		t.Fatalf("MemLowClear(MaxInt64) = %d, want MaxInt64", got)
	}
	if got := DiskRecovery(math.MaxInt64); got != math.MaxInt64 {
		t.Fatalf("DiskRecovery(MaxInt64) = %d, want MaxInt64", got)
	}

	// Tier free clamp
	if got := clampFree(32768, 8192, 20000); got != 11808 {
		t.Fatalf("clampFree = %d, want 11808", got)
	}
	if got := clampFree(32768, 40000, 40000); got != 0 {
		t.Fatalf("clampFree over-held = %d, want 0", got)
	}

	// Heartbeat §3.1 memory & scratch-budget parity with Spawn
	if !SpawnTierWatermarksValidateBeatMemory(SpawnTierWatermarksMemoryFieldsStateAllAbsent, 0, 0, 0) {
		t.Fatal("all-absent memory must validate")
	}
	if SpawnTierWatermarksValidateBeatMemory(SpawnTierWatermarksMemoryFieldsStatePartial, 64*gib, 32*gib, 0) {
		t.Fatal("partial memory must fail")
	}
	if !SpawnTierWatermarksValidateBeatMemory(SpawnTierWatermarksMemoryFieldsStateAllPresent, 64*gib, 40*gib, 8*gib) {
		t.Fatal("valid memory triplet must pass")
	}
	if !SpawnTierWatermarksValidateScratchBudget(0, (1<<43)-1) {
		t.Fatal("max scratch budget must pass")
	}
	if SpawnTierWatermarksValidateScratchBudget(0, 1<<43) {
		t.Fatal("over-cap scratch budget must fail")
	}
}
