package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// identify is what p is now (fileID): p resolved, then its last step
// opened without following (a symlink swapped in since is refused), read
// through the handle: its inode, its path as the kernel names it, and its
// place in its filesystem (its mount's mnt_id in ms). A p not there is an
// error wrapping os.ErrNotExist.
func identify(p string, ms []mountEntry) (fileID, error) {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return fileID{}, err
	}
	fd, err := syscall.Open(r, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fileID{}, &os.PathError{Op: "open", Path: r, Err: err}
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fileID{}, err
	}
	if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		return fileID{}, fmt.Errorf("%s: became a symlink while opened", r)
	}
	n := strconv.Itoa(fd)
	kpath, err := os.Readlink("/proc/self/fd/" + n)
	if err != nil {
		return fileID{}, err
	}
	id := fileID{Path: kpath, Dev: uint64(st.Dev), Ino: st.Ino}
	info, err := os.ReadFile("/proc/self/fdinfo/" + n)
	if err != nil {
		return fileID{}, err
	}
	mnt, err := fdinfoMntID(info)
	if err != nil {
		return fileID{}, err
	}
	for _, m := range ms {
		if m.ID == mnt {
			if sb, ok := superblockPath(m, kpath); ok {
				id.SBDev, id.SBPath = m.Dev, sb
			}
			break
		}
	}
	if id.SBDev == "" {
		return fileID{}, fmt.Errorf("%s: mount %s not in mountinfo", kpath, mnt)
	}
	return id, nil
}
