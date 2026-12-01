package hostmem

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// Cgroup is the memory a cgroup v2 limit leaves the daemon: memory.max
// (Unlimited for "max") and memory.current, in bytes; NoCurrent when
// memory.current is absent or unreadable (the limit still binds).
type Cgroup struct {
	Max       uint64
	Current   uint64
	Unlimited bool
	NoCurrent bool
}

// Bound is s as the daemon's cgroup sees it (§1.2):
//
//	T = min(MemTotal, memory.max)
//	A = min(MemAvailable, memory.max - memory.current)
//
// without memory.current, A = min(MemAvailable, memory.max). A node under
// a systemd MemoryMax= (or in a container) never lends Tier-0 storage the
// host has but its slice may not take.
func (s Sample) Bound(cg Cgroup) Sample {
	if cg.Unlimited {
		return s
	}
	left := cg.Max
	switch {
	case cg.NoCurrent:
	case cg.Max > cg.Current:
		left = cg.Max - cg.Current
	default:
		left = 0
	}
	return Sample{TotalBytes: min(s.TotalBytes, cg.Max), AvailBytes: min(s.AvailBytes, left)}
}

// ParseCgroupPath is the cgroup v2 path in a /proc/self/cgroup text (its
// "0::<path>" line), or an error on a v1-only host.
func ParseCgroupPath(b []byte) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if p, ok := strings.CutPrefix(sc.Text(), "0::"); ok {
			if !strings.HasPrefix(p, "/") {
				return "", fmt.Errorf("hostmem: cgroup path %q", p)
			}
			return path.Clean(p), nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", errors.New("hostmem: no cgroup v2 entry")
}

// ParseCgroupMax reads a memory.max ("max" or bytes) and a memory.current
// (bytes) text; currentText nil is an absent memory.current. Only a bad
// memory.max is an error: a finite limit binds even when memory.current
// is absent or malformed (NoCurrent).
func ParseCgroupMax(maxText, currentText []byte) (Cgroup, error) {
	var cg Cgroup
	m := string(bytes.TrimSpace(maxText))
	if m == "max" {
		cg.Unlimited = true
	} else {
		v, err := strconv.ParseUint(m, 10, 64)
		if err != nil {
			return Cgroup{}, fmt.Errorf("hostmem: memory.max %q", m)
		}
		cg.Max = v
	}
	cur, err := strconv.ParseUint(string(bytes.TrimSpace(currentText)), 10, 64)
	if currentText == nil || err != nil {
		cg.NoCurrent = true
	} else {
		cg.Current = cur
	}
	return cg, nil
}
