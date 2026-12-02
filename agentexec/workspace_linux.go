package agentexec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
)

// workspace is the workspace as checked out, held (pinWorkspace): the
// hand-back reads its report and runs git through this descriptor, so a
// workspace the engine renamed, or replaced at its path, is still the one
// handed back. gitID is its .git as pinned: a .git swapped since is
// refused.
type workspace struct {
	dir   *os.File
	gitID os.FileInfo
}

// pinWorkspace holds dir/ws (pinLast) and pins its .git (a directory,
// never a symlink nor a .git file: openDirAt; validateGitDir).
func pinWorkspace(dir string) (*workspace, error) {
	d, err := pinLast(filepath.Join(dir, "ws"))
	if err != nil {
		return nil, err
	}
	g, err := openDirAt(d, ".git")
	if err == nil {
		err = validateGitDir(g)
	}
	var fi os.FileInfo
	if err == nil {
		fi, err = g.Stat()
	}
	if g != nil {
		g.Close()
	}
	if err != nil {
		d.Close()
		return nil, fmt.Errorf("workspace .git: %w", err)
	}
	return &workspace{dir: d, gitID: fi}, nil
}

func (w *workspace) Close() error { return w.dir.Close() }

// report is readReport on the descriptor (openat).
func (w *workspace) report() ([]byte, error) { return readReport(w.dir) }

// openGit opens the held directory's .git (openDirAt), refused unless it
// is the .git pinned and valid (checkGitDir).
func (w *workspace) openGit() (*os.File, error) {
	g, err := openDirAt(w.dir, ".git")
	if err != nil {
		return nil, fmt.Errorf("workspace .git: %w", err)
	}
	if err := checkGitDir(g, w.gitID); err != nil {
		g.Close()
		return nil, fmt.Errorf("workspace .git: %w", err)
	}
	return g, nil
}

// start starts git (cmd) in the held directory: its descriptor and its
// .git's (openGit), handed to git (cmd.ExtraFiles) and entered through
// /proc/self/fd: -C the workspace, GIT_DIR and GIT_COMMON_DIR its .git,
// GIT_WORK_TREE=., with gitSafety. So git works in that very directory
// and repository, whatever has been renamed or put at their paths, and
// never searches upward for another. The .git handle is closed once git
// holds its own copy.
func (w *workspace) start(cmd *exec.Cmd) error {
	gitDir, err := w.openGit()
	if err != nil {
		return err
	}
	defer gitDir.Close()
	cmd.ExtraFiles = append(cmd.ExtraFiles, w.dir, gitDir)
	n := 2 + len(cmd.ExtraFiles) // gitDir's descriptor in git; w.dir's is n-1
	g := "/proc/self/fd/" + strconv.Itoa(n)
	cmd.Env = append(cmd.Env, "GIT_DIR="+g, "GIT_COMMON_DIR="+g, "GIT_WORK_TREE=.")
	args := append([]string{cmd.Args[0], "-C", "/proc/self/fd/" + strconv.Itoa(n-1)}, gitSafety...)
	cmd.Args = append(args, slices.Clone(cmd.Args[1:])...)
	return cmd.Start()
}

// check fails unless git worked in the held directory: its .git still the
// one pinned and valid (openGit); git's work tree, git directory and
// common directory (rev-parse, as git resolved them) that directory and
// that .git; and, given head, HEAD as read through the .git descriptor
// head.
func (w *workspace) check(git func(...string) ([]byte, error), head string) error {
	gitDir, err := w.openGit()
	if err != nil {
		return err
	}
	defer gitDir.Close()
	top, err := revPath(git, "--show-toplevel", "")
	if err != nil {
		return err
	}
	if err := sameAs(w.dir, top); err != nil {
		return fmt.Errorf("git's work tree: %w", err)
	}
	for _, flag := range []string{"--absolute-git-dir", "--git-common-dir"} {
		p, err := revPath(git, flag, top)
		if err != nil {
			return err
		}
		if err := sameAs(gitDir, p); err != nil {
			return fmt.Errorf("git's %s: %w", flag[2:], err)
		}
	}
	if head == "" {
		return nil
	}
	if h, err := readGitHeadFD(gitDir); err != nil || h != head {
		return fmt.Errorf("HEAD in the workspace held is %q (%v), not %s", h, err, head)
	}
	return nil
}
