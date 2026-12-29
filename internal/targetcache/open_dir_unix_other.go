//go:build unix && !linux

package targetcache

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func openDirStep(parent *os.File, name string) (*os.File, error) {
	pfi, err := parent.Stat()
	if err != nil {
		return nil, err
	}
	dir := parent.Name()
	if lfi, err := os.Lstat(dir); err != nil || !os.SameFile(pfi, lfi) {
		return nil, fmt.Errorf("%s: no longer the directory opened", dir)
	}
	return os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}
