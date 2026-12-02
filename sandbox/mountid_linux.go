package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// openHeld resolves p and opens what it resolves to as an O_PATH handle,
// its last step not followed (a symlink swapped in since is refused); it
// returns the handle, whether it is a directory, and what it is read
// through that very handle (identifyFD). A p not there is an error
// wrapping os.ErrNotExist.
func openHeld(p string, ms []mountEntry) (int, bool, fileID, error) {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return -1, false, fileID{}, err
	}
	fd, err := syscall.Open(r, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, false, fileID{}, &os.PathError{Op: "open", Path: r, Err: err}
	}
	id, dir, err := identifyFD(fd, ms)
	if err != nil {
		syscall.Close(fd)
		return -1, false, fileID{}, fmt.Errorf("%s: %w", r, err)
	}
	return fd, dir, id, nil
}

// identify is what p is now (openHeld, the handle closed at once).
func identify(p string, ms []mountEntry) (fileID, error) {
	fd, _, id, err := openHeld(p, ms)
	if err != nil {
		return fileID{}, err
	}
	syscall.Close(fd)
	return id, nil
}

// identifyFD reads what the handle fd is: its inode, its path as the
// kernel names it, and its place in its filesystem (its mount's mnt_id in
// ms); and whether it is a directory. A symlink is refused.
func identifyFD(fd int, ms []mountEntry) (fileID, bool, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fileID{}, false, err
	}
	if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		return fileID{}, false, fmt.Errorf("became a symlink while opened")
	}
	n := strconv.Itoa(fd)
	kpath, err := os.Readlink("/proc/self/fd/" + n)
	if err != nil {
		return fileID{}, false, err
	}
	id := fileID{Path: kpath, Dev: uint64(st.Dev), Ino: st.Ino}
	info, err := os.ReadFile("/proc/self/fdinfo/" + n)
	if err != nil {
		return fileID{}, false, err
	}
	mnt, err := fdinfoMntID(info)
	if err != nil {
		return fileID{}, false, err
	}
	for _, m := range ms {
		if m.ID == mnt {
			if sb, ok := superblockPath(m, kpath); ok {
				id.SBDev, id.SBPath = m.Dev, sb
			} else if sb, ok := deletedBindPlace(m, kpath); ok && st.Nlink == 0 {
				id.SBDev, id.SBPath = m.Dev, sb
			}
			break
		}
	}
	if id.SBDev == "" {
		return fileID{}, false, fmt.Errorf("%s: mount %s not in mountinfo", kpath, mnt)
	}
	return id, st.Mode&syscall.S_IFMT == syscall.S_IFDIR, nil
}
