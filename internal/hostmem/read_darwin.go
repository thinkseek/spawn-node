//go:build darwin

package hostmem

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// Read samples hw.memsize, and as available the share of it the kernel's
// memory-pressure level leaves free (kern.memorystatus_level, the
// percentage behind Activity Monitor's memory pressure): darwin has no
// MemAvailable, and its free page count says little, since it keeps
// memory full of cache.
func Read() (Sample, error) {
	raw, err := syscall.Sysctl("hw.memsize")
	if err != nil {
		return Sample{}, err
	}
	// Sysctl drops one trailing NUL byte: the top byte of a little-endian
	// uint64 below 2^56. Pad it back.
	if len(raw) > 8 {
		return Sample{}, fmt.Errorf("hostmem: hw.memsize is %d bytes", len(raw))
	}
	var b [8]byte
	copy(b[:], raw)
	total := binary.LittleEndian.Uint64(b[:])
	level, err := syscall.SysctlUint32("kern.memorystatus_level")
	if err != nil {
		return Sample{}, err
	}
	if level > 100 {
		return Sample{}, fmt.Errorf("hostmem: kern.memorystatus_level %d", level)
	}
	return Sample{TotalBytes: total, AvailBytes: total / 100 * uint64(level)}, nil
}
