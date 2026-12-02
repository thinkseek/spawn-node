package agentexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrHomeMoved is an engine home that is no longer the directory pinned
// for it: a component of its path became a symlink, or another directory
// took its place.
var ErrHomeMoved = errors.New("engine home moved")

// HomePin is an engine home's directory as staged (boot or reload): its
// inode, and a handle that keeps it from being recycled while the
// generation is in force (the daemon closes it). The zero HomePin pins
// nothing (no check).
type HomePin struct {
	Dev, Ino uint64
	f        *os.File
}

// PinHome walks path (absolute, clean) from / one component at a time,
// none a symlink, and pins the directory it ends at.
func PinHome(path string) (HomePin, error) {
	f, dev, ino, err := openNoFollowDir(path)
	if err != nil {
		return HomePin{}, err
	}
	return HomePin{Dev: dev, Ino: ino, f: f}, nil
}

// Pinned reports p pins a directory.
func (p HomePin) Pinned() bool { return p.Dev != 0 || p.Ino != 0 }

// Close lets go of the handle.
func (p HomePin) Close() {
	if p.f != nil {
		p.f.Close()
	}
}

// Check walks path again (as PinHome) and fails with ErrHomeMoved unless
// it ends at the pinned directory.
func (p HomePin) Check(path string) error { return CheckHome(path, p.Dev, p.Ino) }

// CheckHome walks path (as PinHome) and fails with ErrHomeMoved unless it
// ends at the directory (dev, ino).
func CheckHome(path string, dev, ino uint64) error {
	f, d, i, err := openNoFollowDir(path)
	if err != nil {
		return err
	}
	f.Close()
	if d != dev || i != ino {
		return fmt.Errorf("%w: %s is another directory", ErrHomeMoved, path)
	}
	return nil
}

// openNoFollowDir opens the directory path names, stepping from / one
// component at a time: each a directory, never a symlink (checked with
// Lstat, then the step opened and checked to be the very directory seen:
// a swap in between is refused). It returns the handle and its inode.
func openNoFollowDir(path string) (*os.File, uint64, uint64, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, 0, 0, fmt.Errorf("engine home %q: not absolute and clean", path)
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, 0, 0, err
	}
	for _, c := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if c == "" {
			continue
		}
		fi, err := root.Lstat(c)
		if err != nil {
			root.Close()
			return nil, 0, 0, fmt.Errorf("%w: %s: %v", ErrHomeMoved, path, err)
		}
		if !fi.IsDir() {
			root.Close()
			return nil, 0, 0, fmt.Errorf("%w: %s: %s is %v, not a directory", ErrHomeMoved, path, c, fi.Mode().Type())
		}
		next, err := root.OpenRoot(c)
		root.Close()
		if err != nil {
			return nil, 0, 0, fmt.Errorf("%w: %s: %v", ErrHomeMoved, path, err)
		}
		if nfi, err := next.Stat("."); err != nil || !os.SameFile(nfi, fi) {
			next.Close()
			return nil, 0, 0, fmt.Errorf("%w: %s: %s changed while opened", ErrHomeMoved, path, c)
		}
		root = next
	}
	f, err := root.Open(".")
	root.Close()
	if err != nil {
		return nil, 0, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		f.Close()
		return nil, 0, 0, fmt.Errorf("%w: %s: not a directory", ErrHomeMoved, path)
	}
	return f, uint64(st.Dev), uint64(st.Ino), nil
}
