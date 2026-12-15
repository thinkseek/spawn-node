package cassync

import (
	"os"
	"syscall"
	"unsafe"
)

// CloneFile CoW-clones src to path when the filesystem supports it.
func CloneFile(src *os.File, path string) bool {
	name, err := syscall.BytePtrFromString(path)
	if err != nil {
		return false
	}
	const (
		fclonefileat = 517
		atFDCWD      = ^uintptr(1) // -2
		noOwnerCopy  = 2
	)
	_, _, errno := syscall.Syscall6(fclonefileat, src.Fd(), atFDCWD, uintptr(unsafe.Pointer(name)), noOwnerCopy, 0, 0)
	return errno == 0
}
