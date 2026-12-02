package agentexec

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// The job's out directory is writable from inside the jail: everything in
// it is agent-controlled. The daemon reads it only through openOut, which
// opens "out" relative to the daemon-owned job directory, then a plain
// name directly beneath it (openDirAt, openFileAt: no symlink followed at
// either step, never blocking on a FIFO, nothing walked twice), and
// accepts a regular file of at most max bytes, its size checked on the
// open descriptor before a byte is read.

// ErrOutFile is an out-directory entry the daemon refuses to read.
var ErrOutFile = errors.New("agent out: not a regular file within bounds")

// openOut opens <jobDir>/out/name (see above). The caller closes the file.
func openOut(jobDir, name string, max int64) (*os.File, int64, error) {
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
		return nil, 0, fmt.Errorf("%w: name %q", ErrOutFile, name)
	}
	job, err := os.Open(jobDir)
	if err != nil {
		return nil, 0, err
	}
	defer job.Close()
	out, err := openDirAt(job, "out")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, err
		}
		return nil, 0, fmt.Errorf("%w: out: %v", ErrOutFile, err)
	}
	defer out.Close()
	f, err := openFileAt(out, name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, err
		}
		return nil, 0, fmt.Errorf("%w: %s: %v", ErrOutFile, name, err)
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, 0, fmt.Errorf("%w: %s is not a regular file", ErrOutFile, name)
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
