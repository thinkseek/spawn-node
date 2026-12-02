//go:build !linux

package agentobs

import (
	"os"
	"path/filepath"
	"syscall"
)

// openStep opens name below parent's path: never following a symlink
// (name's), never blocking, a directory when dir; then checks what it
// opened (checkStep). Without openat, a directory above swapped between
// steps is not caught here (the node runs agents on Linux).
func openStep(parent *os.File, name string, dir bool) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if dir {
		flags |= syscall.O_DIRECTORY
	}
	path := filepath.Join(parent.Name(), name)
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, stepErr(path, err)
	}
	return checkStep(f, dir)
}
