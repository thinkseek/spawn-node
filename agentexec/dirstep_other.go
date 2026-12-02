//go:build !linux

package agentexec

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openAt opens name (one component) below parent with flags. Without
// openat it goes by parent's path, refused unless that path still names
// parent's very directory (no symlink or other directory there now); the
// step itself is never followed if a symlink, never blocks. A swap between
// that check and the open is not caught here (the node runs agents on
// Linux, where openat goes by the descriptor).
func openAt(parent *os.File, name string, flags int) (*os.File, error) {
	pfi, err := parent.Stat()
	if err != nil {
		return nil, err
	}
	if lfi, err := os.Lstat(parent.Name()); err != nil || !os.SameFile(pfi, lfi) {
		return nil, fmt.Errorf("%s: no longer the directory opened", parent.Name())
	}
	return os.OpenFile(filepath.Join(parent.Name(), name), flags|syscall.O_CLOEXEC, 0)
}
