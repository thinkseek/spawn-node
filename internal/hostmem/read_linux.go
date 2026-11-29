//go:build linux

package hostmem

import "os"

// Read samples /proc/meminfo: the host's memory, not a cgroup's (a cgroup
// limit below the host's is not seen here).
func Read() (Sample, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return Sample{}, err
	}
	return ParseMeminfo(b)
}
