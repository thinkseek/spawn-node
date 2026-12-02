package tiers

import "github.com/thinkseek/spawn-node/internal/hostmem"

// Watermarks (AR-5C §1.3): refuse (W1, in Reserve), then drain (W2, D1,
// D3: readiness's unready reasons), then spill back before OOM (W3, D2:
// the watchdog kills the newest job of the tier).

// MinMemLow and MinPreOOM are the least memory floors.
const (
	MinMemLow uint64 = 4 << 30
	MinPreOOM uint64 = 2 << 30
)

// MemLowFloor is W2's floor: max(4 GiB, T/16). Under it the node is
// unready (mem_low); it clears at twice it.
func MemLowFloor(total uint64) uint64 { return max(MinMemLow, total/16) }

// MemLowClear is where W2 clears: twice its floor.
func MemLowClear(floor uint64) uint64 { return 2 * floor }

// PreOOMFloor is W3's floor: max(2 GiB, T/32).
func PreOOMFloor(total uint64) uint64 { return max(MinPreOOM, total/32) }

// PreOOM reports W3: available memory under PreOOMFloor.
func PreOOM(s hostmem.Sample) bool { return s.AvailBytes < PreOOMFloor(s.TotalBytes) }

// L1Kill reports D2: an L1 root with less than half its floor F_L1 left.
func L1Kill(avail, floorL1 uint64) bool { return avail < floorL1/2 }
