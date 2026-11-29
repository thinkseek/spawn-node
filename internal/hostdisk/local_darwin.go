//go:build darwin

package hostdisk

import "syscall"

// mntRdonly is MNT_RDONLY of <sys/mount.h>.
const mntRdonly = 0x1

// Mounts is "/" alone: darwin serves development, where the sealed system
// volumes of one APFS container would only repeat the root's numbers.
func (Local) Mounts() ([]Mount, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil {
		return nil, err
	}
	return []Mount{{Root: "/", MountPoint: "/", FSType: cString(st.Fstypename[:]), ReadOnly: st.Flags&mntRdonly != 0}}, nil
}

// Statfs is statfs(2) of path or its nearest existing ancestor.
func (Local) Statfs(path string) (Usage, error) {
	p, _, err := nearest(path)
	if err != nil {
		return Usage{}, err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		return Usage{}, err
	}
	bs := uint64(st.Bsize)
	return Usage{TotalBytes: st.Blocks * bs, FreeBytes: st.Bfree * bs, AvailBytes: st.Bavail * bs}, nil
}

// Dev is st_dev of path's nearest existing ancestor.
func (Local) Dev(path string) (uint64, error) { return devOf(path) }

func cString(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}
