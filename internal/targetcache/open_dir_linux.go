//go:build linux

package targetcache

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func walkStageDir(base string, comps []string, stageDir string) error {
	cur, err := os.OpenFile(base, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { cur.Close() }()
	for _, c := range comps {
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
