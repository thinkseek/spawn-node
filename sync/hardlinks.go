package nodesync

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"syscall"
)

// rejectHardlinks fails when root contains a regular file with more than one
// directory entry (st_nlink > 1). A customized pnpm argv that omits
// --config.package-import-method=copy can materialize node_modules as
// hardlinks into the global content store; the later cas.MakeReadOnly pass
// would then chmod the shared inodes in that store. The content-addressed
// web-deps tree must own every inode it freezes, so hardlinked files are
// rejected before the staging directory is renamed and made read-only.
// Symbolic links are not regular files and are skipped.
func rejectHardlinks(root string) error {
	var first string
	count := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			// The sync package already targets Unix (sync.go uses
			// syscall.Flock); without the Unix stat shape the link count
			// is unavailable, so there is nothing to enforce here.
			return nil
		}
		if stat.Nlink > 1 {
			count++
			if first == "" {
				if rel, relErr := filepath.Rel(root, path); relErr == nil {
					first = rel
				} else {
					first = path
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("pnpm web install left %d hardlinked file(s) under %s (the install argv must import packages by copy, not hardlink); first: %s", count, root, first)
	}
	return nil
}
