package agentexec

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// The job's out directory is writable from inside the jail: everything in
// it is agent-controlled. The daemon reads it only through openOut, which
// opens "out" relative to the daemon-owned job directory (one os.Root, no
// path walked twice: no symlink between the job directory and out, none
// in out, never a swap between a check and the open), then a plain name
// directly beneath it, never blocking on a FIFO, and accepts a regular
// file of at most max bytes, its size checked on the open descriptor
// before a byte is read.

// ErrOutFile is an out-directory entry the daemon refuses to read.
var ErrOutFile = errors.New("agent out: not a regular file within bounds")

// openOut opens <jobDir>/out/name (see above). The caller closes the file.
func openOut(jobDir, name string, max int64) (*os.File, int64, error) {
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
		return nil, 0, fmt.Errorf("%w: name %q", ErrOutFile, name)
	}
	parent, err := os.OpenRoot(jobDir)
	if err != nil {
		return nil, 0, err
	}
	defer parent.Close()
	ofi, err := parent.Lstat("out")
	if err != nil {
		return nil, 0, err
	}
	if !ofi.IsDir() {
		return nil, 0, fmt.Errorf("%w: out is %v, not a directory", ErrOutFile, ofi.Mode().Type())
	}
	root, err := parent.OpenRoot("out")
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()
	if rfi, err := root.Stat("."); err != nil || !os.SameFile(rfi, ofi) {
		return nil, 0, fmt.Errorf("%w: out changed while opened", ErrOutFile)
	}
	lfi, err := root.Lstat(name)
	if err != nil {
		return nil, 0, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%w: %s is %v", ErrOutFile, name, lfi.Mode().Type())
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(fi, lfi) {
		f.Close()
		return nil, 0, fmt.Errorf("%w: %s changed while opened", ErrOutFile, name)
	}
	if fi.Size() > max {
		f.Close()
		return nil, 0, fmt.Errorf("%w: %s is %d bytes, over %d", ErrOutFile, name, fi.Size(), max)
	}
	return f, fi.Size(), nil
}

// readOut reads <jobDir>/out/name whole (at most max bytes).
func readOut(jobDir, name string, max int64) ([]byte, error) {
	f, size, err := openOut(jobDir, name, max)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != size {
		return nil, fmt.Errorf("%w: %s changed size while read", ErrOutFile, name)
	}
	return b, nil
}
