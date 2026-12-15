//go:build !unix

package targetcache

import (
	"errors"
	"os"
)

func openNoFollowRead(path string) (*os.File, error) { return os.Open(path) }
func openLockNoFollow(path string, exclusive bool) (*os.File, error) {
	if !exclusive {
		return os.Open(path)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	return f, f.Chmod(0o644)
}
func lockIgnored(error) bool { return true }
func tryFlock(*os.File, bool) (bool, error) {
	return false, errors.New("targetcache: flock unsupported")
}
func isCrossDevice(error) bool         { return false }
func devOf(os.FileInfo) (uint64, bool) { return 0, false }
