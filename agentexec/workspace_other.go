//go:build !linux

package agentexec

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/thinkseek/spawn-node/proto"
)

// workspace is the workspace as checked out, held (pinWorkspace): its
// descriptor, and the same directory as an os.Root, read below by openat
// (the standard library's), never by a path walked again. git is started
// in the held .git itself (start) and checked against it after (check).
// gitDir is its .git, held open from the pin until Close (its inode never
// recycled for another, whatever the engine removes); cleanConfig is
// .git/config as checked out, put back before the hand-back's git
// (restoreGit).
type workspace struct {
	dir, gitDir *os.File
	root        *os.Root
	cleanConfig []byte
}

// pinDir holds an arbitrary workspace directory p without requiring a
// .git (the snapshot-resume Wrap path), opening it as an os.Root so
// report() reads .spawn/report.md below the held directory.
func pinDir(p string) (*workspace, error) {
	d, err := pinLast(p)
	if err != nil {
		return nil, err
	}
	w := &workspace{dir: d}
	pp, err := w.path()
	if err == nil {
		w.root, err = os.OpenRoot(pp)
	}
	if err == nil {
		err = w.same(w.root.Stat("."))
	}
	if err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

// pinWorkspace holds dir/ws (pinLast), opens it as an os.Root where the
// held directory is, refused unless that is the same directory, holds its
// .git (a directory, never a symlink nor a .git file: openDirNoFollow;
// validateGitDir) and reads its config as checked out.
func pinWorkspace(dir string) (*workspace, error) {
	d, err := pinLast(filepath.Join(dir, "ws"))
	if err != nil {
		return nil, err
	}
	w := &workspace{dir: d}
	p, err := w.path()
	if err == nil {
		w.root, err = os.OpenRoot(p)
	}
	if err == nil {
		err = w.same(w.root.Stat("."))
	}
	if err == nil {
		w.gitDir, err = openDirNoFollow(w.root, ".git")
	}
	if err == nil {
		err = validateGitDir(w.gitDir)
	}
	if err == nil {
		w.cleanConfig, err = w.root.ReadFile(".git/config")
	}
	if err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

func (w *workspace) Close() error {
	if w.gitDir != nil {
		w.gitDir.Close()
	}
	if w.root != nil {
		w.root.Close()
	}
	return w.dir.Close()
}

// checkGit fails unless the held workspace's .git, opened again below the
// Root (openDirNoFollow: never followed), is still the .git held
// (checkGitDir: valid).
func (w *workspace) checkGit() error {
	g, err := openDirNoFollow(w.root, ".git")
	if err != nil {
		return fmt.Errorf("workspace .git: %w", err)
	}
	defer g.Close()
	if err := checkGitDir(g, w.gitDir); err != nil {
		return fmt.Errorf("workspace .git: %w", err)
	}
	return nil
}

// gitRoot is the held workspace's .git as an os.Root below the Root
// (openRootNoFollow), refused unless it is the .git held.
func (w *workspace) gitRoot() (*os.Root, error) {
	r, err := openRootNoFollow(w.root, ".git")
	if err != nil {
		return nil, err
	}
	if err := sameRoot(r, w.gitDir); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// same is nil when fi (and err) is the held directory.
func (w *workspace) same(fi os.FileInfo, err error) error {
	if err != nil {
		return err
	}
	dfi, err := w.dir.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(dfi, fi) {
		return fmt.Errorf("%s: no longer the workspace held", w.dir.Name())
	}
	return nil
}

// path is where the held directory is now (heldPath), refused unless that
// path names it.
func (w *workspace) path() (string, error) {
	p, err := heldPath(w.dir)
	if err != nil {
		return "", err
	}
	return p, w.same(os.Lstat(p))
}

// cwdMu serializes the working-directory switch of start: the process's
// one working directory is the held one only while a git starts.
var cwdMu sync.Mutex

// start starts git (cmd) in the held .git (checked: checkGit): this
// process enters that descriptor (fchdir), checks that its parent is the
// held workspace, forks git and goes back, so no path is walked to get
// there. GIT_DIR=. and GIT_WORK_TREE=.. (never GIT_COMMON_DIR: git takes
// a relative one against whichever directory it is in by then; without
// one it is the git directory, no commondir there: validateGitDir) keep
// git on that repository and that work tree (no search for another), with
// gitSafety; check reads them again after git ran.
func (w *workspace) start(cmd *exec.Cmd) error {
	if err := w.checkGit(); err != nil {
		return err
	}
	cmd.Dir = ""
	cmd.Env = append(slices.DeleteFunc(cmd.Env, func(kv string) bool { return strings.HasPrefix(kv, "GIT_COMMON_DIR=") }),
		"GIT_DIR=.", "GIT_WORK_TREE=..")
	cmd.Args = append(append([]string{cmd.Args[0]}, gitSafety...), slices.Clone(cmd.Args[1:])...)
	cwdMu.Lock()
	defer cwdMu.Unlock()
	back, err := os.Open(".")
	if err != nil {
		return err
	}
	defer back.Close()
	if err := syscall.Fchdir(int(w.gitDir.Fd())); err != nil {
		return err
	}
	defer func() {
		if err := syscall.Fchdir(int(back.Fd())); err != nil {
			panic(fmt.Sprintf("agent-wrap: working directory not restored: %v", err))
		}
	}()
	if err := w.same(os.Stat("..")); err != nil {
		return fmt.Errorf("workspace .git: %w", err)
	}
	return cmd.Start()
}

// openDirNoFollow opens name (one component) below r as a directory,
// read-only without blocking, refused unless name itself, not followed,
// is that very directory (sameEntry): never a symlink nor a file.
func openDirNoFollow(r *os.Root, name string) (*os.File, error) {
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.IsDir() {
		err = fmt.Errorf("%s: not a directory", name)
	}
	if err == nil {
		err = sameEntry(r, name, fi)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// openRootNoFollow opens name (one component) below r as an os.Root,
// refused unless name itself, not followed (Lstat after the open), is
// that very directory: never a symlink, whatever is swapped in between
// (os.Root follows a link that stays below r, O_NOFOLLOW or not).
func openRootNoFollow(r *os.Root, name string) (*os.Root, error) {
	sub, err := r.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	fi, err := sub.Stat(".")
	if err == nil {
		err = sameEntry(r, name, fi)
	}
	if err != nil {
		sub.Close()
		return nil, err
	}
	return sub, nil
}

// openFileNoFollow opens name (one component) below r read-only without
// blocking, refused as openRootNoFollow is.
func openFileNoFollow(r *os.Root, name string) (*os.File, error) {
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil {
		err = sameEntry(r, name, fi)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// sameEntry is nil when name below r, not followed, is fi's file.
func sameEntry(r *os.Root, name string, fi os.FileInfo) error {
	li, err := r.Lstat(name)
	if err != nil {
		return err
	}
	if li.Mode()&os.ModeSymlink != 0 || !os.SameFile(li, fi) {
		return fmt.Errorf("%s: a symlink, or swapped", name)
	}
	return nil
}

// spawnFile opens .spawn/<name> below the Root, neither step a symlink
// (openRootNoFollow, openFileNoFollow), never blocking.
func (w *workspace) spawnFile(name string) (*os.File, error) {
	spawn, err := openRootNoFollow(w.root, ".spawn")
	if err != nil {
		return nil, err
	}
	defer spawn.Close()
	return openFileNoFollow(spawn, name)
}

// report is the report's first MaxAgentReport bytes, read below the Root:
// .spawn a directory and report.md a regular file, neither a symlink
// (openRootNoFollow, openFileNoFollow), never blocking (nil when there is
// none).
func (w *workspace) report() ([]byte, error) {
	spawn, err := openRootNoFollow(w.root, ".spawn")
	if err != nil {
		return nil, nil
	}
	defer spawn.Close()
	f, err := openFileNoFollow(spawn, "report.md")
	if err != nil {
		return nil, nil
	}
	return readRegular(f)
}

// check fails unless git (started in the held .git) worked there: its
// .git still the one held and valid (checkGit); git's work tree the held
// directory, its git directory and common directory (the latter relative
// to the work tree when git prints it so) the .git held; and, given head,
// HEAD as read below the Root head.
func (w *workspace) check(git func(...string) ([]byte, error), head string) error {
	if err := w.checkGit(); err != nil {
		return err
	}
	top, err := revPath(git, "--show-toplevel", "")
	if err != nil {
		return err
	}
	if err := w.same(os.Lstat(top)); err != nil {
		return fmt.Errorf("git's work tree %s: %w", top, err)
	}
	for _, flag := range []string{"--absolute-git-dir", "--git-common-dir"} {
		p, err := revPath(git, flag, top)
		if err != nil {
			return err
		}
		if err := sameAs(w.gitDir, p); err != nil {
			return fmt.Errorf("git ran in %s, not the workspace held: %w", p, err)
		}
	}
	if head == "" {
		return nil
	}
	if h, err := rootHead(w.root); err != nil || h != head {
		return fmt.Errorf("HEAD in the workspace held is %q (%v), not %s", h, err, head)
	}
	return nil
}

// rootHead is the commit .git/HEAD names below root: a commit id, or a
// ref (loose, else packed), at most a few hops.
func rootHead(root *os.Root) (string, error) {
	b, err := root.ReadFile(".git/HEAD")
	for hop := 0; err == nil && hop < 5; hop++ {
		s := strings.TrimSpace(string(b))
		ref, ok := strings.CutPrefix(s, "ref: ")
		if !ok {
			if proto.IsLowerHex(s, 40) {
				return s, nil
			}
			return "", fmt.Errorf("HEAD %q", s)
		}
		if b, err = root.ReadFile(".git/" + ref); errors.Is(err, os.ErrNotExist) {
			b, err = packedRef(root, ref)
		}
	}
	if err == nil {
		err = errors.New("HEAD: too many refs")
	}
	return "", err
}

// packedRef is ref's line in .git/packed-refs, as a ref file would hold it.
func packedRef(root *os.Root, ref string) ([]byte, error) {
	b, err := root.ReadFile(".git/packed-refs")
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if id, name, ok := strings.Cut(l, " "); ok && name == ref {
			return []byte(id), nil
		}
	}
	return nil, fmt.Errorf("ref %s: %w", ref, os.ErrNotExist)
}
