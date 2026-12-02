package agentexec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

// workspace is the workspace as checked out, held (pinWorkspace): the
// hand-back reads its report and runs git through this descriptor, so a
// workspace the engine renamed, or replaced at its path, is still the one
// handed back.
type workspace struct{ dir *os.File }

// pinWorkspace holds dir/ws (pinLast).
func pinWorkspace(dir string) (*workspace, error) {
	d, err := pinLast(filepath.Join(dir, "ws"))
	if err != nil {
		return nil, err
	}
	return &workspace{dir: d}, nil
}

func (w *workspace) Close() error { return w.dir.Close() }

// report is readReport on the descriptor (openat).
func (w *workspace) report() ([]byte, error) { return readReport(w.dir) }

// gitDir is the directory git is run in (-C): the descriptor handed to
// git (cmd.ExtraFiles) and entered through /proc/self/fd, so git works in
// that very directory whatever has been renamed or put at its path.
func (w *workspace) gitDir(cmd *exec.Cmd) (string, error) {
	cmd.ExtraFiles = append(cmd.ExtraFiles, w.dir)
	return "/proc/self/fd/" + strconv.Itoa(2+len(cmd.ExtraFiles)), nil
}

// check has nothing to compare here: git ran in the descriptor itself.
func (w *workspace) check(func(...string) ([]byte, error), string) error { return nil }
