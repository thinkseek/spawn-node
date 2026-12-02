//go:build !linux

package agentexec

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/thinkseek/spawn-node/proto"
)

// workspace is the workspace as checked out, held (pinWorkspace): its
// descriptor, and the same directory as an os.Root, read below by openat
// (the standard library's), never by a path walked again. git, which can
// only be given a path here, is run where the descriptor is now
// (heldPath) and checked against the held directory before and after
// (check).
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

// gitDir is the directory git is run in (-C): where the held directory is
// now (path).
func (w *workspace) gitDir(*exec.Cmd) (string, error) { return w.path() }

// report is the report's first MaxAgentReport bytes, read below the Root:
// .spawn a directory (not a symlink), report.md a regular file opened
// without following a symlink or blocking (nil when there is none).
func (w *workspace) report() ([]byte, error) {
	if fi, err := w.root.Lstat(".spawn"); err != nil || !fi.IsDir() {
		return nil, nil
	}
	spawn, err := w.root.OpenRoot(".spawn")
	if err != nil {
		return nil, nil
	}
	defer spawn.Close()
	f, err := spawn.OpenFile("report.md", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil
	}
	return readRegular(f)
}

// check fails unless git (run in the workspace: gitDir, which refuses a
// path no longer naming the held directory) works in the held one: git's
// directory the held one's .git and, given head, HEAD as read below the
// Root head.
func (w *workspace) check(git func(...string) ([]byte, error), head string) error {
	out, err := git("rev-parse", "--absolute-git-dir")
	if err != nil {
		return err
	}
	gfi, err := os.Lstat(strings.TrimSpace(string(out)))
	if err != nil {
		return err
	}
	if rfi, err := w.root.Lstat(".git"); err != nil || !os.SameFile(gfi, rfi) {
		return fmt.Errorf("git ran in %s, not the workspace held", strings.TrimSpace(string(out)))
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
