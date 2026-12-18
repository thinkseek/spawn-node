// Package hostmem measures the host's memory, the node's Tier-0 storage
// (L0): how much RAM tmpfs scratch may borrow (the ephemeral budget), and
// what readiness holds against its floor so the node stops taking work
// before the OOM killer picks a running job.
package hostmem

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strconv"

	"github.com/thinkseek/spawn-node/proto"
)

// ErrUnsupported is Read's error on a platform without a memory probe.
var ErrUnsupported = errors.New("hostmem: no memory probe on this platform")

// MinReserve is the least memory a >= 64 GiB host keeps out of Tier-0 storage.
// Hosts below SmallHostMinRAM also use MinReserve so they lend tmpfs nothing.
const (
	MinReserve      uint64 = 32 << 30
	SmallHostMinRAM uint64 = 28 << 30
)

// Sample is the host's memory in bytes: the total, and what new work may
// take without swapping (MemAvailable).
type Sample struct {
	TotalBytes uint64
	AvailBytes uint64
}

// Reserve is the memory Tier-0 storage leaves to jobs and the OS:
//   - total >= 64 GiB: max(32 GiB, total/4)
//   - 28 GiB <= total < 64 GiB: total/2 (continuous at 64 GiB = 32 GiB; unlocks
//     bare-metal 32 GiB hosts while reserving half of RAM for the OS/controller)
//   - total < 28 GiB: MinReserve (32 GiB), so tiny hosts lend tmpfs nothing.
func Reserve(total uint64) uint64 {
	if total >= SmallHostMinRAM && total < 2*MinReserve {
		return total / 2
	}
	return max(MinReserve, total/4)
}

// EphemeralBudget is how much RAM Tier-0 storage may hold now: what is
// available beyond the reserve, 0 below it (the subtraction saturates).
func (s Sample) EphemeralBudget() uint64 {
	if r := Reserve(s.TotalBytes); s.AvailBytes > r {
		return s.AvailBytes - r
	}
	return 0
}

// Telemetry is the sample as a beat carries it.
func (s Sample) Telemetry() *proto.Memory {
	s.AvailBytes = min(s.AvailBytes, s.TotalBytes)
	return &proto.Memory{
		MemTotalBytes:           proto.WireSize(s.TotalBytes),
		MemAvailBytes:           proto.WireSize(s.AvailBytes),
		EphemeralRAMBudgetBytes: proto.WireSize(s.EphemeralBudget()),
	}
}

// ParseMeminfo reads MemTotal and MemAvailable (kB) from a /proc/meminfo
// text. A kernel without MemAvailable (before 3.14) is an error, never a
// guess.
func ParseMeminfo(b []byte) (Sample, error) {
	var s Sample
	var total, avail bool
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := bytes.Fields(sc.Bytes())
		if len(f) != 3 || string(f[2]) != "kB" {
			continue
		}
		var dst *uint64
		switch string(f[0]) {
		case "MemTotal:":
			dst, total = &s.TotalBytes, true
		case "MemAvailable:":
			dst, avail = &s.AvailBytes, true
		default:
			continue
		}
		kb, err := strconv.ParseUint(string(f[1]), 10, 64)
		if err != nil || kb > 1<<53 {
			return Sample{}, fmt.Errorf("hostmem: meminfo %s %q", f[0], f[1])
		}
		*dst = kb << 10
	}
	if err := sc.Err(); err != nil {
		return Sample{}, err
	}
	if !total || !avail {
		return Sample{}, errors.New("hostmem: meminfo has no MemTotal or no MemAvailable")
	}
	return s, nil
}
