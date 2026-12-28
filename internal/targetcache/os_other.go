//go:build !unix

package targetcache

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func checkStageDir(stageDir string) error {
	if stageDir == "" || filepath.Clean(stageDir) != stageDir || stageDir == "/" || stageDir == "." {
		return fmt.Errorf("targetcache: invalid stage path %q", stageDir)
	}
	cur := ""
	for _, c := range strings.Split(strings.TrimPrefix(stageDir, "/"), "/") {
		if c == "" {
			continue
		}
		if c == "." || c == ".." {
			return fmt.Errorf("targetcache: unsafe stage path %q", stageDir)
		}
		if cur == "" {
			if filepath.IsAbs(stageDir) {
				cur = string(filepath.Separator) + c
			} else {
				cur = c
			}
		} else {
			cur = filepath.Join(cur, c)
		}
		fi, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("targetcache: unsafe stage path %q: %w", stageDir, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("targetcache: stage path %q is not a real directory", stageDir)
		}
	}
	return nil
}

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
