//go:build linux

package nodesync

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// readPlainRegularParts walks each parent directory relative to the previous
// descriptor with O_NOFOLLOW|O_DIRECTORY (openat), opens base with O_NOFOLLOW,
// and checks that the opened descriptor is a regular file.
func readPlainRegularParts(path string, parents []string, base string, maxBytes int64) ([]byte, error) {
	cur, err := os.OpenFile("/", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	prefix := "/"
	for _, part := range parents {
		nextFD, err := syscall.Openat(int(cur.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		cur.Close()
		prefix = filepath.Join(prefix, part)
		if err != nil {
			symlink := errors.Is(err, syscall.ELOOP)
			if !symlink {
				if fi, lerr := os.Lstat(prefix); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
					symlink = true
				}
			}
			switch {
			case symlink:
				return nil, fmt.Errorf("path %s has symlink ancestor %s", path, prefix)
			case errors.Is(err, syscall.ENOTDIR):
				return nil, fmt.Errorf("path %s has non-directory ancestor %s", path, prefix)
			}
			return nil, err
		}
		cur = os.NewFile(uintptr(nextFD), prefix)
	}
	fd, err := syscall.Openat(int(cur.Fd()), base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	cur.Close()
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENOTDIR) {
			return nil, errors.New("not a plain regular file")
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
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
