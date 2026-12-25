package tiers

import (
	"math"

	"github.com/thinkseek/spawn-node/internal/hostmem"
)

// Watermarks (AR-5C §1.3): refuse (W1, in Reserve), then drain (W2, D1,
// D3: readiness's unready reasons), then spill back before OOM (W3, D2:
// the watchdog kills the newest job of the tier).
// All threshold, saturation, hysteresis, and tier-free calculations are
// evaluated by the Cairn-verified kernel shared with `thinkseek/spawn`
// (`spec/cairn/tier_watermarks.ca`).

// MinMemLow and MinPreOOM are the least memory floors.
const (
	MinMemLow uint64 = 4 << 30
	MinPreOOM uint64 = 2 << 30
)

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// MemLowFloor is W2's floor: max(4 GiB, T/16). Under it the node is
// unready (mem_low); it clears at twice it.
func MemLowFloor(total uint64) uint64 {
	return uint64(SpawnTierWatermarksMemLowFloorBytes(clampInt64(total)))
}

// MemLowClear is where W2 clears: twice its floor (saturating).
func MemLowClear(floor uint64) uint64 {
	return uint64(SpawnTierWatermarksDoubleFloorBytes(clampInt64(floor)))
}

// PressureLevel is under which a resource is under pressure: twice its floor.
func PressureLevel(floor uint64) uint64 {
	return uint64(SpawnTierWatermarksDoubleFloorBytes(clampInt64(floor)))
}

// DiskRecovery is where a low disk is ready again: 5/4 of its floor.
func DiskRecovery(floor uint64) uint64 {
	return uint64(SpawnTierWatermarksDiskRecoveryBytes(clampInt64(floor)))
}

// NextHysteresisLow updates a resource's low-water latch with deadband [floor, clear).
func NextHysteresisLow(wasLow bool, avail, floor, clear uint64) bool {
	return SpawnTierWatermarksNextHysteresisLow(wasLow, clampInt64(avail), clampInt64(floor), clampInt64(clear))
}

// PreOOMFloor is W3's floor: max(2 GiB, T/32).
func PreOOMFloor(total uint64) uint64 {
	return uint64(SpawnTierWatermarksPreOomFloorBytes(clampInt64(total)))
}

// PreOOM reports W3: available memory under PreOOMFloor.
func PreOOM(s hostmem.Sample) bool {
	return SpawnTierWatermarksIsPreOom(clampInt64(s.TotalBytes), clampInt64(s.AvailBytes))
}

// L1Kill reports D2: an L1 root with less than half its floor F_L1 left.
func L1Kill(avail, floorL1 uint64) bool {
	return SpawnTierWatermarksIsL1Kill(clampInt64(avail), clampInt64(floorL1))
}
