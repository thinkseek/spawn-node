//go:build !linux

package agentexec

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/thinkseek/spawn-node/proto"
)

// workspace is the workspace as checked out, held (pinWorkspace): its
// descriptor, and the same directory as an os.Root, read below by openat
// (the standard library's), never by a path walked again. git is started
// in the descriptor itself (start) and checked against it after (check).
type workspace struct {
	dir  *os.File
	root *os.Root
}

// pinWorkspace holds dir/ws (pinLast) and opens it as an os.Root where
// the held directory is, refused unless that is the same directory.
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
	if err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

func (w *workspace) Close() error {
	if w.root != nil {
		w.root.Close()
	}
	return w.dir.Close()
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

// start starts git (cmd) in the held workspace's .git directory, opened
// below the Root as a directory, never through a symlink nor a .git file
// (openDirNoFollow): this process enters that descriptor (fchdir),
// checks that its parent is the held workspace, forks git and goes back,
// so no path is walked to get there. GIT_DIR=. and GIT_WORK_TREE=.. keep
// git on that repository and that work tree (no search for another);
// check reads both again after git ran.
func (w *workspace) start(cmd *exec.Cmd) error {
	gitDir, err := openDirNoFollow(w.root, ".git")
	if err != nil {
		return fmt.Errorf("workspace .git: %w", err)
	}
	defer gitDir.Close()
	cmd.Dir = ""
	cmd.Env = append(cmd.Env, "GIT_DIR=.", "GIT_WORK_TREE=..")
	cwdMu.Lock()
	defer cwdMu.Unlock()
	back, err := os.Open(".")
	if err != nil {
		return err
	}
	defer back.Close()
	if err := syscall.Fchdir(int(gitDir.Fd())); err != nil {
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

// check fails unless git (started in the held directory's .git) worked
// there: git's directory the held one's .git (a directory, not a symlink
// nor a .git file), its work tree the held directory and, given head,
// HEAD as read below the Root head.
func (w *workspace) check(git func(...string) ([]byte, error), head string) error {
	out, err := git("rev-parse", "--absolute-git-dir")
	if err != nil {
		return err
	}
	gfi, err := os.Lstat(strings.TrimSpace(string(out)))
	if err != nil {
		return err
	}
	if rfi, err := w.root.Lstat(".git"); err != nil || !rfi.IsDir() || !os.SameFile(gfi, rfi) {
		return fmt.Errorf("git ran in %s, not the workspace held", strings.TrimSpace(string(out)))
	}
	top, err := git("rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	if err := w.same(os.Lstat(strings.TrimSpace(string(top)))); err != nil {
		return fmt.Errorf("git's work tree %s: %w", strings.TrimSpace(string(top)), err)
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
