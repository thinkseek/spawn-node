//go:build !unix

package sandbox

import (
	"fmt"
	"os"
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
