package agentexec

import (
	"fmt"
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

// start starts git (cmd) in the held directory: its descriptor and its
// .git directory's, opened from it (openDirAt: a directory, never a
// symlink nor a .git file redirecting elsewhere), handed to git
// (cmd.ExtraFiles) and entered through /proc/self/fd: -C the workspace,
// GIT_DIR its .git, GIT_WORK_TREE=. So git works in that very directory
// and repository, whatever has been renamed or put at their paths, and
// never searches upward for another. The .git handle is closed once git
// holds its own copy.
func (w *workspace) start(cmd *exec.Cmd) error {
	gitDir, err := openDirAt(w.dir, ".git")
	if err != nil {
		return fmt.Errorf("workspace .git: %w", err)
	}
	defer gitDir.Close()
	cmd.ExtraFiles = append(cmd.ExtraFiles, w.dir, gitDir)
	n := 2 + len(cmd.ExtraFiles) // gitDir's descriptor in git; w.dir's is n-1
	cmd.Env = append(cmd.Env, "GIT_DIR=/proc/self/fd/"+strconv.Itoa(n), "GIT_WORK_TREE=.")
	cmd.Args = append([]string{cmd.Args[0], "-C", "/proc/self/fd/" + strconv.Itoa(n-1)}, cmd.Args[1:]...)
	return cmd.Start()
}

// check has nothing to compare here: git ran in the descriptor itself.
func (w *workspace) check(func(...string) ([]byte, error), string) error { return nil }
