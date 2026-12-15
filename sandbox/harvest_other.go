//go:build !linux

package sandbox

import (
	"fmt"
	"os"
)

// openNoFollow opens name inside dir without following a symlink: a
// directory (dirOnly), or a regular file. Without openat, this is a look
// and then an open, both through an os.Root on dir that keeps to it.
func openNoFollow(dir *os.File, name string, dirOnly bool) (*os.File, error) {
	root, err := os.OpenRoot(dir.Name())
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() != dirOnly || (!dirOnly && !fi.Mode().IsRegular()) {
		kind := "file"
		if dirOnly {
			kind = "directory"
		}
		return nil, fmt.Errorf("sandbox: %s/%s is not a plain %s", dir.Name(), name, kind)
	}
	return root.Open(name)
}
