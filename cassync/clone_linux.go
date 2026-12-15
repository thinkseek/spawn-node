package cassync

import (
	"os"
	"syscall"
)

// CloneFile CoW-clones src to path when the filesystem supports it.
func CloneFile(src *os.File, path string) bool {
	dst, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	const ficlone = 0x40049409
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, dst.Fd(), ficlone, src.Fd())
	closeErr := dst.Close()
	if errno != 0 || closeErr != nil {
		_ = os.Remove(path)
		return false
	}
	return true
}
