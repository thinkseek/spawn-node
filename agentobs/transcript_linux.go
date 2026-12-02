//go:build linux

package agentobs

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// openStep opens name in the directory parent with openat: never
// following a symlink (name's), never blocking, a directory when dir;
// then checks what it opened (checkStep).
func openStep(parent *os.File, name string, dir bool) (*os.File, error) {
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if dir {
		flags |= syscall.O_DIRECTORY
	}
	path := filepath.Join(parent.Name(), name)
	fd, err := syscall.Openat(int(parent.Fd()), name, flags, 0)
	runtime.KeepAlive(parent)
	if err != nil {
		return nil, stepErr(path, &os.PathError{Op: "openat", Path: path, Err: err})
	}
	return checkStep(os.NewFile(uintptr(fd), path), dir)
}
