//go:build linux

package sandbox

import (
	"os"
	"syscall"
)

// openNoFollow opens name inside dir without following a symlink: a
// directory (dirOnly), or whatever regular file, fifo or device it is,
// without blocking on the latter.
func openNoFollow(dir *os.File, name string, dirOnly bool) (*os.File, error) {
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	if dirOnly {
		flags |= syscall.O_DIRECTORY
	} else {
		flags |= syscall.O_NONBLOCK
	}
	fd, err := syscall.Openat(int(dir.Fd()), name, flags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), dir.Name()+"/"+name), nil
}
