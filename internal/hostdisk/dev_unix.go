//go:build linux || darwin

package hostdisk

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// nearest is path, or its nearest existing ancestor: a directory not made
// yet (agent_work_root before the first agent job) will be made on that
// filesystem.
func nearest(path string) (string, fs.FileInfo, error) {
	p := filepath.Clean(path)
	for {
		fi, err := os.Stat(p)
		if err == nil {
			return p, fi, nil
		}
		parent := filepath.Dir(p)
		if !errors.Is(err, fs.ErrNotExist) || parent == p {
			return "", nil, err
		}
		p = parent
	}
}

// devOf is st_dev of path, or of its nearest existing ancestor.
func devOf(path string) (uint64, error) {
	_, fi, err := nearest(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, ErrUnsupported
	}
	return uint64(st.Dev), nil
}
