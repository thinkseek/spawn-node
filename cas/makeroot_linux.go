//go:build linux

package cas

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// MakeReadOnly sets every directory under root to 0555 and every regular
// file to 0444 (0555 when it was executable). Symlinks are left alone.
//
// The root is opened with O_NOFOLLOW|O_DIRECTORY and its inode checked
// before and after the chmod pass. Every child is opened relative to its
// parent directory descriptor with openat(O_NOFOLLOW), and every mode
// change uses fchmod on that descriptor: a subdirectory or file swapped
// for a symlink (or another entry) mid-walk can never chmod anything
// outside the pinned tree.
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
	rf, err := os.OpenFile(root, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer rf.Close()
	rfi, err := rf.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(lfi, rfi) {
		return fmt.Errorf("cas: %s changed while opening", root)
	}
	if err := makeReadOnlyDir(rf); err != nil {
		return err
	}
	aft, err := rf.Stat()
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

// makeReadOnlyDir freezes one directory's contents relative to dir, then
// sets dir itself to 0555 through its own descriptor.
func makeReadOnlyDir(dir *os.File) error {
	ents, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, ent := range ents {
		name, typ := ent.Name(), ent.Type()
		if typ == ^fs.FileMode(0) { // d_type unknown (not all bits set as a type)
			if err := freezeUnknownAt(dir, name); err != nil {
				return err
			}
			continue
		}
		switch {
		case typ&os.ModeSymlink != 0:
			continue // symlinks are left alone
		case typ.IsDir():
			if err := freezeDirAt(dir, name); err != nil {
				return err
			}
		case typ.IsRegular():
			if err := freezeFileAt(dir, name); err != nil {
				return err
			}
		}
	}
	return syscall.Fchmod(int(dir.Fd()), 0o555)
}

// freezeDirAt opens name (a directory entry) below parent without
// following a symlink, freezes its subtree, then sets it to 0555.
func freezeDirAt(parent *os.File, name string) error {
	fd, err := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ENOENT) {
		return nil // swapped for a symlink or gone: never follow it
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return nil
	}
	return makeReadOnlyDir(f)
}

// freezeFileAt opens name below parent without following a symlink and
// sets a regular file to 0444 (0555 if it was executable) through its fd.
func freezeFileAt(parent *os.File, name string) error {
	fd, err := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENOENT) {
		return nil // now a symlink/directory or gone: never follow it
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	mode := uint32(0o444)
	if fi.Mode()&0o111 != 0 {
		mode = 0o555
	}
	return syscall.Fchmod(fd, mode)
}

// freezeUnknownAt handles a filesystem entry whose d_type was unknown: try
// it as a directory first, then as a regular file, never following links.
func freezeUnknownAt(parent *os.File, name string) error {
	fd, err := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	switch {
	case err == nil:
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return nil
		}
		return makeReadOnlyDir(f)
	case errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOENT):
		return nil
	case errors.Is(err, syscall.ENOTDIR):
		return freezeFileAt(parent, name)
	default:
		return err
	}
}
