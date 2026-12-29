package agentexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// checkNoSymlinkBelowKeepRoot rejects any symlink (or non-directory) at a
// component of rel below the KeepMaskDirs root q. Symlinks above q (a
// symlinked /var or XDG_RUNTIME_DIR) are allowed.
func checkNoSymlinkBelowKeepRoot(q, rel string) error {
	cur := q
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %s below keep mask root %s", cur, q)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s below keep mask root %s is not a directory", cur, q)
		}
	}
	return nil
}

func pathForms(p string) []string {
	clean := filepath.Clean(p)
	if real, err := filepath.EvalSymlinks(clean); err == nil && real != clean {
		return []string{clean, real}
	}
	return []string{clean}
}
