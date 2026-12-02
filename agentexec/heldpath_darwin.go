package agentexec

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

// heldPath is where the held directory f is now, as the kernel names its
// descriptor (fcntl F_GETPATH): it follows a rename of f, never a new
// directory that took f's old name.
func heldPath(f *os.File) (string, error) {
	var buf [1024]byte // MAXPATHLEN
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETPATH, uintptr(unsafe.Pointer(&buf[0]))); e != 0 {
		return "", &os.PathError{Op: "fcntl F_GETPATH", Path: f.Name(), Err: e}
	}
	return string(buf[:bytes.IndexByte(buf[:], 0)]), nil
}
