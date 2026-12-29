//go:build unix

package nodesync

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// readPlainRegularRoot is the zero-dependency stdlib *os.Root fallback used on
// non-Linux Unix targets (including Darwin, where Go's syscall package omits
// Openat). It confines every step to the open parent *os.Root, prevents FIFO
// hangs via part+"/." (O_DIRECTORY) and O_NONBLOCK, and rejects escaping or
// stable symlinks via pre/post Lstat and SameFile checks (note: Go 1.26
// *os.Root can still retry an in-root symlink during doInRoot).
func readPlainRegularRoot(rootDir string, parents []string, base, path string, maxBytes int64) ([]byte, error) {
	cur, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer func() { cur.Close() }()
	prefix := rootDir
	for _, part := range parents {
		prefix = filepath.Join(prefix, part)
		lfi, err := cur.Lstat(part)
		if err != nil {
			return nil, err
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("path %s has symlink ancestor %s", path, prefix)
		}
		if !lfi.IsDir() {
			return nil, fmt.Errorf("path %s has non-directory ancestor %s", path, prefix)
		}
		// Trailing "/." forces Go 1.26's rootOpenDir to open part with
		// O_NOFOLLOW|O_CLOEXEC|O_DIRECTORY, rejecting a FIFO swapped in after
		// Lstat immediately with ENOTDIR instead of blocking.
		next, err := cur.OpenRoot(part + "/.")
		if err != nil {
			if errors.Is(err, syscall.ENOTDIR) {
				return nil, fmt.Errorf("path %s has non-directory ancestor %s", path, prefix)
			}
			return nil, err
		}
		nfi, err := next.Stat(".")
		if err != nil || !nfi.IsDir() || !os.SameFile(lfi, nfi) {
			next.Close()
			return nil, fmt.Errorf("path %s has symlink ancestor %s", path, prefix)
		}
		lfi2, err := cur.Lstat(part)
		if err != nil || lfi2.Mode()&os.ModeSymlink != 0 || !lfi2.IsDir() || !os.SameFile(lfi, lfi2) {
			next.Close()
			return nil, fmt.Errorf("path %s has symlink ancestor %s", path, prefix)
		}
		cur.Close()
		cur = next
	}
	lfi, err := cur.Lstat(base)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, errors.New("not a plain regular file")
	}
	// O_NONBLOCK prevents blocking if base is swapped to a FIFO after Lstat.
	f, err := cur.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENOTDIR) {
			return nil, errors.New("not a plain regular file")
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return nil, errors.New("not a plain regular file")
	}
	lfi2, err := cur.Lstat(base)
	if err != nil || lfi2.Mode()&os.ModeSymlink != 0 || !lfi2.Mode().IsRegular() || !os.SameFile(lfi, lfi2) {
		return nil, errors.New("not a plain regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, errors.New("file too large")
	}
	return b, nil
}
