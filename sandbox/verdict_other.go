//go:build !unix

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
)

func openVerdictRegular(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("sandbox: verdict %s is not a plain regular file", path)
	}
	return os.Open(path)
}

func openNoFollow(dir *os.File, name string, dirOnly bool) (*os.File, error) {
	path := filepath.Join(dir.Name(), name)
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() != dirOnly {
		kind := "file"
		if dirOnly {
			kind = "directory"
		}
		return nil, fmt.Errorf("sandbox: %s is not a plain %s", path, kind)
	}
	return os.Open(path)
}
