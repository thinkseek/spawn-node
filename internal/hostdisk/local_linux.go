//go:build linux

package hostdisk

import (
	"os"
	"syscall"
)

// Mounts reads /proc/self/mountinfo.
func (Local) Mounts() ([]Mount, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseMountinfo(f)
}

// Statfs is statfs(2) of path or its nearest existing ancestor; the block
// counts are in units of f_frsize.
func (Local) Statfs(path string) (Usage, error) {
	p, _, err := nearest(path)
	if err != nil {
		return Usage{}, err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		return Usage{}, err
	}
	bs := uint64(st.Frsize)
	if bs == 0 {
		bs = uint64(st.Bsize)
	}
	return Usage{TotalBytes: st.Blocks * bs, FreeBytes: st.Bfree * bs, AvailBytes: st.Bavail * bs}, nil
}

// Dev is st_dev of path's nearest existing ancestor.
func (Local) Dev(path string) (uint64, error) { return devOf(path) }
