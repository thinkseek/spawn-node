package agentexec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
)

// openAt opens name (one component) below parent with flags, relative to
// parent's descriptor (openat: no path above it walked again).
func openAt(parent *os.File, name string, flags int) (*os.File, error) {
	fd, err := syscall.Openat(int(parent.Fd()), name, flags|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: filepath.Join(parent.Name(), name), Err: err}
	}
	return os.NewFile(uintptr(fd), filepath.Join(parent.Name(), name)), nil
}

// gitDirArg is the directory git is run in (-C) for the held directory
// ws: ws's descriptor handed to git (cmd.ExtraFiles) and entered through
// /proc/self/fd, so git works in that very directory whatever has been
// renamed or put at its path since.
func gitDirArg(cmd *exec.Cmd, ws *os.File) (string, error) {
	cmd.ExtraFiles = append(cmd.ExtraFiles, ws)
	return "/proc/self/fd/" + strconv.Itoa(2+len(cmd.ExtraFiles)), nil
}
