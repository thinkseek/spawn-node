// Package safedir reads, opens and removes directories through held
// handles (os.Root) pinned to one filesystem and mount: a path is never
// resolved again once opened, and nothing on another filesystem or
// mount below (a separate disk, a bind mount of the same one) is ever
// descended into or emptied.
package safedir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// FSID is the filesystem a directory is on as mounted: its device and,
// where the system says (Linux: mnt_id), its mount. A bind mount shares
// its source's device: only the mount tells it apart.
type FSID struct{ Dev, Mnt uint64 }

// FSIDFunc is the FSID of the directory dir holds open, found at path
// (the hook tests replace: path names what it is).
type FSIDFunc func(path string, dir *os.Root) (FSID, error)

// OpenedFS reads the FSID of the directory dir holds open, through a
// descriptor opened from it (never a path resolved again): fstat's
// device, and its mount (MountID).
func OpenedFS(path string, dir *os.Root) (FSID, error) {
	f, err := dir.Open(".")
	if err != nil {
		return FSID{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return FSID{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return FSID{}, fmt.Errorf("%s: no device", path)
	}
	mnt, err := MountID(f)
	if err != nil {
		return FSID{}, fmt.Errorf("%s: %w", path, err)
	}
	return FSID{Dev: uint64(st.Dev), Mnt: mnt}, nil
}

// OpenSameFS opens parent's directory name, checked to be the directory
// Lstat saw (no symlink followed) and on want (its filesystem and
// mount). fsOf nil is OpenedFS.
func OpenSameFS(parent *os.Root, name, path string, want FSID, fsOf FSIDFunc) (*os.Root, error) {
	if fsOf == nil {
		fsOf = OpenedFS
	}
	fi, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s: not a directory", path)
	}
	r, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	held, err := r.Stat(".")
	if err == nil && !os.SameFile(fi, held) {
		err = fmt.Errorf("%s: replaced while opened", path)
	}
	if err == nil {
		var got FSID
		if got, err = fsOf(path, r); err == nil && got != want {
			err = fmt.Errorf("%s: on another filesystem or mount", path)
		}
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// Names lists the entries of the directory dir holds open.
func Names(dir *os.Root) ([]string, error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

// RemoveEntry removes parent's entry name and, when a directory, all of
// it, through handles only: a directory is opened (OpenSameFS: the one
// looked at, on want) before anything in it goes, and only then made
// writable when read-only (writable); one that is not (a mount below, a
// bind mount among them) is left whole, its mode too, and its error
// returned. Anything else is unlinked, never followed (a file
// bind-mounted there refuses: EBUSY). One not there is nothing to do.
func RemoveEntry(parent *os.Root, name, path string, want FSID, fsOf FSIDFunc) error {
	fi, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		sub, err := OpenSameFS(parent, name, path, want, fsOf)
		if err != nil {
			return err // never made writable, never descended into
		}
		if err := writable(sub, path); err != nil {
			sub.Close()
			return err
		}
		ns, err := Names(sub)
		var first error
		for _, n := range ns {
			if e := RemoveEntry(sub, n, filepath.Join(path, n), want, fsOf); e != nil && first == nil {
				first = e
			}
		}
		sub.Close()
		if err != nil {
			return err
		}
		if first != nil {
			return first
		}
	}
	if err := parent.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// writable makes the directory dir holds open (already checked on its
// filesystem and mount: OpenSameFS) 0o700 when it is not readable,
// writable and searchable by its owner (a read-only tree, cas.MakeReadOnly's
// 0o555), through a descriptor opened from it: never a path, never
// before the check.
func writable(dir *os.Root, path string) error {
	f, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o700 == 0o700 {
		return nil
	}
	if err := f.Chmod(0o700); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// RemovePath removes path (os.RemoveAll's job) through handles pinned to
// its parent directory's filesystem and mount (RemoveEntry): nothing
// mounted below it is descended into or emptied, the error says what was
// left. One not there (nor its parent) is nothing to do; "/" and "." are
// refused.
func RemovePath(path string, fsOf FSIDFunc) error {
	if fsOf == nil {
		fsOf = OpenedFS
	}
	clean := filepath.Clean(path)
	if clean == "/" || clean == "." || clean == "" {
		return fmt.Errorf("safedir: refusing to remove %q", path)
	}
	dir := filepath.Dir(clean)
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("safedir: %s: not a directory", dir)
	}
	pr, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer pr.Close()
	held, err := pr.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(fi, held) {
		return fmt.Errorf("safedir: %s: replaced while opened", dir)
	}
	want, err := fsOf(dir, pr)
	if err != nil {
		return err
	}
	return RemoveEntry(pr, filepath.Base(clean), clean, want, fsOf)
}

// SyncDir fsyncs dir so a just-renamed or created directory entry inside it is
// durable on disk.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
