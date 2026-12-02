package cassync

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/thinkseek/spawn-node/internal/cas"
)

// Materialize reconstructs a writable D6 workspace from the local CAS.
// The destination must be absent or an empty directory reserved by the caller.
func (c *Client) Materialize(snapshot cas.Digest, destDir string) (cas.MaterializeReport, error) {
	snap, err := c.store.ReadSnapshot(snapshot)
	if err != nil {
		return cas.MaterializeReport{}, err
	}
	if strings.TrimSpace(destDir) == "" {
		return cas.MaterializeReport{}, fmt.Errorf("cassync: empty destination path")
	}
	dest, err := filepath.Abs(destDir)
	if err != nil {
		return cas.MaterializeReport{}, err
	}
	initial, err := os.Lstat(dest)
	switch {
	case err == nil:
		if !initial.IsDir() {
			return cas.MaterializeReport{}, fmt.Errorf("%w: %s", cas.ErrNotPlain, dest)
		}
		items, err := os.ReadDir(dest)
		if err != nil {
			return cas.MaterializeReport{}, err
		}
		if len(items) != 0 {
			return cas.MaterializeReport{}, fmt.Errorf("%w: %s", cas.ErrDestNotEmpty, dest)
		}
	case !os.IsNotExist(err):
		return cas.MaterializeReport{}, err
	}

	parent := filepath.Dir(dest)
	// Newly created state parents are private too; existing directories are
	// left untouched (MkdirAll never chmods them).
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return cas.MaterializeReport{}, err
	}
	stage, err := os.MkdirTemp(parent, ".cassync-*")
	if err != nil {
		return cas.MaterializeReport{}, err
	}
	defer os.RemoveAll(stage)

	workspace := filepath.Join(stage, "workspace")
	// Restore the whole tree with 0o700 directories (explicit Chmod, so the
	// process umask cannot make the workspace world-readable).
	report, err := c.store.MaterializeTreeWithFilesAndDirMode(snap.Tree, workspace, c.installFile, 0o700)
	if err != nil {
		return cas.MaterializeReport{}, err
	}
	if initial != nil {
		current, err := os.Lstat(dest)
		if err != nil {
			return cas.MaterializeReport{}, err
		}
		if !os.SameFile(initial, current) {
			return cas.MaterializeReport{}, fmt.Errorf("cassync: destination %q changed during materialization", dest)
		}
		if err := os.Remove(dest); err != nil {
			return cas.MaterializeReport{}, err
		}
	}
	if err := os.Rename(workspace, dest); err != nil {
		if initial != nil {
			_ = os.Mkdir(dest, initial.Mode().Perm())
		}
		return cas.MaterializeReport{}, err
	}
	report.Dest = dest
	return report, nil
}

func (c *Client) installFile(path string, id cas.Digest, size uint64, mode os.FileMode) error {
	if size <= cas.ChunkMax {
		src, err := c.store.OpenObject(id)
		if err != nil {
			return err
		}
		defer src.Close()
		if cloneFile(src, path) {
			return verifyClone(path, id, size, mode)
		}
	} else {
		idx, err := c.store.ReadChunkIndex(id)
		if err != nil {
			return err
		}
		if err := checkSize(id, size, idx.FileSize); err != nil {
			return err
		}
	}

	// Publish a hardlink to a private, verified copy when available. A link
	// to the CAS inode would let workspace writes or chmod mutate the store.
	f, err := os.CreateTemp(filepath.Dir(path), ".file-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := c.store.StreamBlob(id, f)
	if err != nil {
		return err
	}
	if err := checkSize(id, size, n); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err == nil || os.IsExist(err) {
		return err
	}
	return os.Rename(f.Name(), path)
}

func verifyClone(path string, id cas.Digest, size uint64, mode os.FileMode) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	got, n, err := cas.SHA256Reader(f)
	if err != nil {
		return err
	}
	if err := checkSize(id, size, uint64(n)); err != nil {
		return err
	}
	if id != got {
		return fmt.Errorf("%w: want %s, got %s", cas.ErrMismatch, id, got)
	}
	return f.Chmod(mode)
}
