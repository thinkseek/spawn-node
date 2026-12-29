//go:build !unix

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// openVerdictRegular opens rel below root through an os.Root (never leaving
// the slot), rejecting a symlink or non-regular final file both before and on
// the opened fd; readVerdict bounds the read with io.LimitReader.
func openVerdictRegular(root, rel string) (*os.File, error) {
	for _, c := range strings.Split(filepath.ToSlash(rel), "/") {
		if c == "" || c == "." || c == ".." {
			return nil, fmt.Errorf("sandbox: verdict path %q leaves the slot", rel)
		}
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	name := filepath.FromSlash(rel)
	fi, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("sandbox: verdict %s is not a plain regular file", rel)
	}
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("sandbox: verdict %s is not a plain regular file", rel)
	}
	return f, nil
}
