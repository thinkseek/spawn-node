package rawarchive

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

var errNotRegular = errors.New("rawarchive: not a regular file within bounds")

// openRegularInRoot opens name below root read-only: never following a
// symlink out of root or at the final component, never blocking on a FIFO,
// and only returning a regular file within (0, max] bytes checked on the
// open descriptor.
func openRegularInRoot(root *os.Root, name string, max int64) (*os.File, os.FileInfo, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || (max > 0 && fi.Size() > max) {
		f.Close()
		if err == nil {
			err = errNotRegular
		}
		return nil, nil, err
	}
	return f, fi, nil
}

// openRegularSameInRoot opens name below root as openRegularInRoot does and
// requires the opened descriptor to be the same file as want. On mismatch the
// opened descriptor is closed before returning errNotRegular.
func openRegularSameInRoot(root *os.Root, name string, max int64, want os.FileInfo) (*os.File, os.FileInfo, error) {
	f, ffi, err := openRegularInRoot(root, name, max)
	if err != nil {
		return nil, nil, err
	}
	if !os.SameFile(want, ffi) {
		f.Close()
		return nil, nil, errNotRegular
	}
	return f, ffi, nil
}

// openRegularAt opens path as openRegularInRoot does, pinning its parent
// directory and checking the opened descriptor is the same inode lstat saw.
func openRegularAt(path string, max int64) (*os.File, os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() <= 0 || (max > 0 && fi.Size() > max) {
		return nil, nil, errNotRegular
	}
	dir := filepath.Dir(path)
	dfi, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, err
	}
	if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
		return nil, nil, errNotRegular
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	rfi, err := root.Stat(".")
	if err != nil || !os.SameFile(dfi, rfi) {
		return nil, nil, errNotRegular
	}
	f, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() || ffi.Size() <= 0 || (max > 0 && ffi.Size() > max) || !os.SameFile(fi, ffi) {
		f.Close()
		return nil, nil, errNotRegular
	}
	return f, ffi, nil
}
