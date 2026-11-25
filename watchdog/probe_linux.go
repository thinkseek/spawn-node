//go:build linux

package watchdog

import (
	"os"
	"strconv"
	"syscall"
)

// HostProbe reads /proc/meminfo and statfs through /proc/<pid>/root.
type HostProbe struct{}

// Shmem is /proc/meminfo's Shmem in bytes.
func (HostProbe) Shmem() (int64, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	return ParseShmem(b)
}

// Slot is statfs of the slot inside pid's mount namespace.
func (HostProbe) Slot(pid int, slot string) (int64, int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/proc/"+strconv.Itoa(pid)+"/root"+slot, &st); err != nil {
		return 0, 0, err
	}
	size := int64(st.Blocks) * int64(st.Bsize)
	used := int64(st.Blocks-st.Bfree) * int64(st.Bsize)
	return used, size, nil
}

// Supported reports whether the host probe works here.
func Supported() bool { return true }
