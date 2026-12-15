//go:build linux

package hostmem

import (
	"os"
	"path/filepath"
)

// CgroupRoot is where cgroup v2 is mounted.
const CgroupRoot = "/sys/fs/cgroup"

// Read samples /proc/meminfo bounded by the daemon's own cgroup v2 limit
// (memory.max, memory.current) and every ancestor's: the tightest limit
// on the path to the root wins. Without cgroup v2 the host's numbers
// stand.
func Read() (Sample, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return Sample{}, err
	}
	s, err := ParseMeminfo(b)
	if err != nil {
		return Sample{}, err
	}
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return s, nil
	}
	p, err := ParseCgroupPath(raw)
	if err != nil {
		return s, nil
	}
	for {
		dir := filepath.Join(CgroupRoot, p)
		if mx, err := os.ReadFile(filepath.Join(dir, "memory.max")); err == nil {
			cur, err := os.ReadFile(filepath.Join(dir, "memory.current"))
			if err != nil {
				cur = nil // absent: the limit still binds
			}
			if cg, err := ParseCgroupMax(mx, cur); err == nil {
				if stat, err := os.ReadFile(filepath.Join(dir, "memory.stat")); err == nil {
					cg.InactiveFile = ParseCgroupInactiveFile(stat)
				}
				s = s.Bound(cg)
			}
		}
		if p == "/" {
			return s, nil
		}
		p = filepath.Dir(p)
	}
}
