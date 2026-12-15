//go:build !unix

package targetcache

import (
	"errors"
	"os"
)

func openNoFollowRead(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("targetcache: not a regular file")
	}
	return f, nil
}
func openLockNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
}
func tryFlock(*os.File, bool) (bool, error) {
	return false, errors.New("targetcache: flock unsupported")
}
func devOf(os.FileInfo) (uint64, bool) { return 0, false }
