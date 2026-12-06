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
// hand-back reads its report and runs git through these descriptors, so a
// workspace the engine renamed, or replaced at its path, is still the one
// handed back. gitDir is its .git, held open from the pin until Close (its
// inode never recycled for another, whatever the engine removes);
// cleanConfig is .git/config as checked out, put back before the
// hand-back's git (restoreGit).
type workspace struct {
	dir, gitDir *os.File
	cleanConfig []byte
	// fdPath is the GIT_DIR (and GIT_COMMON_DIR) start gave the last git
	// it started: /proc/self/fd/<n> in that git, the .git held. A git
	// older than 2.31 may print it back as is for its git directory.
	fdPath string
}

// pinDir holds an arbitrary workspace directory p without requiring a
// .git: the snapshot-resume Wrap path runs the engine in the
// cassync-materialized tree (CAS capture excludes .git) and only reads
// .spawn/report.md from the held descriptor.
func pinDir(p string) (*workspace, error) {
	d, err := pinLast(p)
	if err != nil {
		return nil, err
	}
	return &workspace{dir: d}, nil
}

// pinWorkspace holds dir/ws (pinLast) and its .git (a directory, never a
// symlink nor a .git file: openDirAt; validateGitDir), and reads its
// config as checked out.
func pinWorkspace(dir string) (*workspace, error) {
	d, err := pinLast(filepath.Join(dir, "ws"))
	if err != nil {
		return nil, err
	}
	w := &workspace{dir: d}
	w.gitDir, err = openDirAt(d, ".git")
	if err == nil {
		err = validateGitDir(w.gitDir)
	}
	if err == nil {
		w.cleanConfig, err = readAtPath(w.gitDir, "config")
	}
	if err != nil {
		w.Close()
		return nil, fmt.Errorf("workspace .git: %w", err)
	}
	return w, nil
}

func (w *workspace) Close() error {
	if w.gitDir != nil {
		w.gitDir.Close()
	}
	return w.dir.Close()
}

// report is readReport on the descriptor (openat).
func (w *workspace) report() ([]byte, error) { return readReport(w.dir) }

// spawnFile opens .spawn/<name> below the held directory (openat), neither
// step a symlink (openDirAt, openFileAt), never blocking.
func (w *workspace) spawnFile(name string) (*os.File, error) {
	spawn, err := openDirAt(w.dir, ".spawn")
	if err != nil {
		return nil, err
	}
	defer spawn.Close()
	return openFileAt(spawn, name)
}

// checkGit fails unless the held directory's .git, opened again below it
// (openDirAt: never followed), is still the .git held (checkGitDir:
// valid).
func (w *workspace) checkGit() error {
	g, err := openDirAt(w.dir, ".git")
	if err != nil {
		return fmt.Errorf("workspace .git: %w", err)
	}
	defer g.Close()
	if err := checkGitDir(g, w.gitDir); err != nil {
		return fmt.Errorf("workspace .git: %w", err)
	}
	return nil
}

// gitRoot is the held .git as an os.Root, opened through its descriptor
// (/proc/self/fd), refused unless it is that very directory.
func (w *workspace) gitRoot() (*os.Root, error) {
	r, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(w.gitDir.Fd())))
	if err != nil {
		return nil, err
	}
	if err := sameRoot(r, w.gitDir); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// start starts git (cmd) in the held directory: its descriptor and its
// .git's (checked: checkGit), handed to git (cmd.ExtraFiles) and entered
// through /proc/self/fd: -C the workspace, GIT_DIR and GIT_COMMON_DIR the
// .git, GIT_WORK_TREE=., with gitSafety. So git works in that very
// directory and repository, whatever has been renamed or put at their
// paths, and never searches upward for another.
func (w *workspace) start(cmd *exec.Cmd) error {
	if err := w.checkGit(); err != nil {
		return err
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, w.dir, w.gitDir)
	n := 2 + len(cmd.ExtraFiles) // gitDir's descriptor in git; w.dir's is n-1
	g := "/proc/self/fd/" + strconv.Itoa(n)
	w.fdPath = g
	cmd.Env = append(cmd.Env, "GIT_DIR="+g, "GIT_COMMON_DIR="+g, "GIT_WORK_TREE=.")
	args := append([]string{cmd.Args[0], "-C", "/proc/self/fd/" + strconv.Itoa(n-1)}, gitSafety...)
	cmd.Args = append(args, slices.Clone(cmd.Args[1:])...)
	return cmd.Start()
}

// check fails unless git worked in the held directory: its .git still the
// one held and valid (checkGit); git's work tree (rev-parse) that
// directory; its git directory and common directory that .git, as git
// resolved them or, from the git just started, exactly the descriptor
// path start gave it (fdPath: an older git prints GIT_DIR and
// GIT_COMMON_DIR back unresolved); and, given head, HEAD as read through
// the .git descriptor head.
func (w *workspace) check(git func(...string) ([]byte, error), head string) error {
	if err := w.checkGit(); err != nil {
		return err
	}
	top, err := revPath(git, "--show-toplevel", "")
	if err != nil {
		return err
	}
	if err := sameAs(w.dir, top); err != nil {
		return fmt.Errorf("git's work tree: %w", err)
	}
	for _, flag := range []string{"--absolute-git-dir", "--git-common-dir"} {
		w.fdPath = ""
		p, err := revPath(git, flag, top)
		if err != nil {
			return err
		}
		if w.fdPath != "" && p == w.fdPath {
			continue // the very .git held, as given to that git
		}
		if err := sameAs(w.gitDir, p); err != nil {
			return fmt.Errorf("git's %s: %w", flag[2:], err)
		}
	}
	if head == "" {
		return nil
	}
	if h, err := readGitHeadFD(w.gitDir); err != nil || h != head {
		return fmt.Errorf("HEAD in the workspace held is %q (%v), not %s", h, err, head)
	}
	return nil
}
