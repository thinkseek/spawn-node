//go:build !linux

package cas

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// MakeReadOnly sets every directory under root to 0555 and every regular
// file to 0444 (0555 when it was executable). Symlinks are left alone.
// The root is opened with O_NOFOLLOW|O_DIRECTORY where available and its
// inode checked before and after the chmod pass: a root (or its path)
// swapped for a symlink or another directory is refused, never followed.
func MakeReadOnly(root string) error {
	root = filepath.Clean(root)
	if root == "/" {
		return errors.New("cas: refusing to make / read-only")
	}
	lfi, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return fmt.Errorf("cas: %s is not a plain directory", root)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	rfi, err := r.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(lfi, rfi) {
		return fmt.Errorf("cas: %s changed while opening", root)
	}
	var dirs []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		fi, ierr := r.Lstat(rel)
		if ierr != nil {
			return ierr
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			return nil
		case fi.IsDir():
			dirs = append(dirs, rel)
		case fi.Mode().IsRegular():
			mode := os.FileMode(0o444)
			if fi.Mode()&0o111 != 0 {
				mode = 0o555
			}
			return r.Chmod(rel, mode)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- { // children before parents
		if err := r.Chmod(dirs[i], 0o555); err != nil {
			return err
		}
	}
	aft, err := r.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(rfi, aft) {
		return fmt.Errorf("cas: %s changed during make-read-only", root)
	}
	lfi2, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if lfi2.Mode()&os.ModeSymlink != 0 || !lfi2.IsDir() || !os.SameFile(rfi, lfi2) {
		return fmt.Errorf("cas: %s changed during make-read-only", root)
	}
	return nil
}
