//go:build !linux

package agentexec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// openAt opens name (one component) below parent with flags. Without
// openat it goes by parent's path where it is now (heldPath: a rename of
// parent followed), refused unless that path still names parent's very
// directory; the step itself is never followed if a symlink, never
// blocks. A swap between that check and the open is not caught here (the
// node runs agents on Linux, where openat goes by the descriptor).
func openAt(parent *os.File, name string, flags int) (*os.File, error) {
	dir, err := heldPath(parent)
	if err != nil {
		return nil, err
	}
	pfi, err := parent.Stat()
	if err != nil {
		return nil, err
	}
	if lfi, err := os.Lstat(dir); err != nil || !os.SameFile(pfi, lfi) {
		return nil, fmt.Errorf("%s: no longer the directory opened", dir)
	}
	return os.OpenFile(filepath.Join(dir, name), flags|syscall.O_CLOEXEC, 0)
}

// gitDirArg is the directory git is run in (-C) for the held directory
// ws: where ws is now (heldPath). A swap between the lookup and git's
// chdir is not caught here (on Linux git enters the descriptor itself).
func gitDirArg(_ *exec.Cmd, ws *os.File) (string, error) { return heldPath(ws) }
