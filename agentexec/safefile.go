package agentexec

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

var errNotRegularFile = errors.New("agent: not a regular file")

// openRegularPinned opens path read-only without following a symlink at
// the file or its parent directory, never blocking on a FIFO, and verifies
// on the open descriptor that it is the same regular file lstat saw.
func openRegularPinned(path string) (*os.File, os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, nil, errNotRegularFile
	}
	dir := filepath.Dir(path)
	dfi, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, err
	}
	if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
		return nil, nil, errNotRegularFile
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	rfi, err := root.Stat(".")
	if err != nil || !os.SameFile(dfi, rfi) {
		return nil, nil, errNotRegularFile
	}
	f, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() || !os.SameFile(fi, ffi) {
		f.Close()
		return nil, nil, errNotRegularFile
	}
	return f, ffi, nil
}
