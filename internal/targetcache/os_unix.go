//go:build unix

package targetcache

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// checkStageDir verifies stageDir is a clean path to a real directory with
// no symlink in any component, so removing or renaming it cannot reach
// outside the directory the caller named.
func checkStageDir(stageDir string) error {
	if stageDir == "" || filepath.Clean(stageDir) != stageDir || stageDir == "/" || stageDir == "." {
		return fmt.Errorf("targetcache: invalid stage path %q", stageDir)
	}
	cur, err := os.OpenFile("/", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(stageDir) {
		cur.Close()
		cur, err = os.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
	}
	defer func() { cur.Close() }()
	for _, c := range strings.Split(strings.TrimPrefix(stageDir, "/"), "/") {
		if c == "" {
			continue
		}
		if c == "." || c == ".." || strings.ContainsRune(c, 0) {
			return fmt.Errorf("targetcache: unsafe stage path %q", stageDir)
		}
		fd, err := syscall.Openat(int(cur.Fd()), c, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("targetcache: unsafe stage path %q: %w", stageDir, err)
		}
		next := os.NewFile(uintptr(fd), filepath.Join(cur.Name(), c))
		fi, err := next.Stat()
		if err != nil || !fi.IsDir() {
			next.Close()
			return fmt.Errorf("targetcache: stage path %q is not a real directory", stageDir)
		}
		cur.Close()
		cur = next
	}
	if fi, err := cur.Stat(); err != nil || !fi.IsDir() {
		return fmt.Errorf("targetcache: stage path %q is not a real directory", stageDir)
	}
	return nil
}

func openNoFollowRead(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("targetcache: not a regular file")
	}
	return f, nil
}
func openLockNoFollow(path string, exclusive bool) (*os.File, error) {
	if !exclusive {
		return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o644)
	if err != nil {
		return nil, err
	}
	_ = f.Chmod(0o644)
	return f, nil
}
func lockIgnored(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EBADF)
}
func tryFlock(f *os.File, exclusive bool) (bool, error) {
	how := syscall.LOCK_SH | syscall.LOCK_NB
	if exclusive {
		how = syscall.LOCK_EX | syscall.LOCK_NB
	}
	err := syscall.Flock(int(f.Fd()), how)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return false, nil
	}
	return false, err
}
func isCrossDevice(err error) bool { return errors.Is(err, syscall.EXDEV) }
func devOf(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true
}
