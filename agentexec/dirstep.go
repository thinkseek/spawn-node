package agentexec

import (
	"fmt"
	"os"
	"syscall"
)

// openDirAt opens name (one component, never "." or "..") below parent as
// a directory: never following a symlink (ELOOP), never blocking on a
// FIFO or a device (O_NONBLOCK; O_DIRECTORY fails ENOTDIR at once), then
// checked on its descriptor to be a directory.
func openDirAt(parent *os.File, name string) (*os.File, error) {
	if err := oneComponent(name); err != nil {
		return nil, err
	}
	f, err := openAt(parent, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.IsDir() {
		f.Close()
		return nil, fmt.Errorf("%s: not a directory", f.Name())
	}
	return f, nil
}

// openFileAt opens name (one component) below parent read-only: never
// following a symlink, never blocking; the caller checks what it is.
func openFileAt(parent *os.File, name string) (*os.File, error) {
	if err := oneComponent(name); err != nil {
		return nil, err
	}
	return openAt(parent, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK)
}

func oneComponent(name string) error {
	for i := 0; i < len(name); i++ {
		if name[i] == '/' {
			return fmt.Errorf("%q: not one path component", name)
		}
	}
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("%q: not one path component", name)
	}
	return nil
}
