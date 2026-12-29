//go:build unix

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// openVerdictRegular opens rel below root by walking each component from the
// slot directory without following a symlink: intermediate components as
// directories, the verdict itself as a non-blocking regular file. A gate that
// swaps slot/o for a symlink cannot redirect the verdict read.
func openVerdictRegular(root, rel string) (*os.File, error) {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, c := range parts {
		if c == "" || c == "." || c == ".." {
			return nil, fmt.Errorf("sandbox: verdict path %q leaves the slot", rel)
		}
	}
	dir, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	for _, c := range parts[:len(parts)-1] {
		next, err := openNoFollow(dir, c, true)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	f, err := openNoFollow(dir, parts[len(parts)-1], false)
	dir.Close()
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("sandbox: verdict %s is not a regular file", rel)
	}
	return f, nil
}
