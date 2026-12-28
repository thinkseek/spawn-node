//go:build !unix

package cas

import (
	"fmt"
	"os"
)

func openRootRegularFile(dir *os.Root, name string) (*os.File, error) {
	return dir.OpenFile(name, os.O_RDONLY, 0)
}

func openRegularNoFollowReadOnly(path string) (*os.File, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotPlain, path)
	}
	return os.Open(path)
}

func createExclusiveNoFollow(path string, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
}

func openOrCreateLockNoFollow(path string) (*os.File, error) {
	lfi, err := os.Lstat(path)
	if err == nil && (lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular()) {
		return nil, fmt.Errorf("%w: %s", ErrNotPlain, path)
	}
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
}

func openTouchNoFollow(path string) (*os.File, error) {
	lfi, err := os.Lstat(path)
	if err == nil && (lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular()) {
		return nil, fmt.Errorf("%w: %s", ErrNotPlain, path)
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
}

func flockExclusive(_ *os.File) error { return nil }
func funlock(_ *os.File) error        { return nil }
