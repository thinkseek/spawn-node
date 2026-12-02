//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/thinkseek/spawn-node/enroll"
)

// readEnrolledSpec reads state/spec.json (nil, nil when there is none).
// It is opened without following a symlink and without blocking (a FIFO
// is opened, never read), then checked on the open file (readOpenedSpec):
// anything but a regular file is an error before any read.
func readEnrolledSpec(stateDir string) ([]byte, error) {
	p := filepath.Join(stateDir, enroll.SpecFile)
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENOENT) {
		return nil, nil
	}
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("state/%s is a symlink", enroll.SpecFile)
		}
		return nil, fmt.Errorf("state/%s: %w", enroll.SpecFile, err)
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	return readOpenedSpec(f)
}
