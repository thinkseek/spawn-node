package cassync

import (
	"os"
	"syscall"
	"unsafe"
)

func cloneFile(src *os.File, path string) bool {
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
