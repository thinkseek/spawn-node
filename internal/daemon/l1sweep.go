package daemon

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// RootIDFile (in an L1 root's spawn-node directory) names the disk the
// root is: a random id made when the root is configured, kept on that
// disk across reboots (device numbers are not), absent from an empty
// mount point and different on any other disk.
const RootIDFile = ".l1-root-id"

// sweepPrefix names a job directory claimed by the sweep, awaiting removal
// (jobDirRE never matches it: no admission reuses it).
const sweepPrefix = ".swept-"

// jobKinds are the job directories of an L1 root's spawn-node directory.
var jobKinds = []string{"gate", "agent"}

// devFunc is the device of the file fi, found at path (the hook tests
// replace: path names what it is).
type devFunc func(path string, fi fs.FileInfo) (uint64, error)

// fileDev reads fi's device.
func fileDev(path string, fi fs.FileInfo) (uint64, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("%s: no device", path)
	}
	return uint64(st.Dev), nil
}

// l1Handle is an L1 root's spawn-node directory held open (os.Root), with
// its gate and agent directories (those there) held open too, each
// checked to be on the spawn-node directory's filesystem: everything the
// sweep reads, renames or removes goes through these handles, never a
// path resolved again (a disk unmounted or mounted meanwhile is never
// touched, nor a filesystem mounted below).
type l1Handle struct {
	path  string // <root>/spawn-node, as opened
	dev   uint64
	devOf devFunc
	spawn *os.Root
	kinds map[string]*os.Root
}

// openL1 opens root's spawn-node directory: a real directory (no
// symlink), held, and each of its gate and agent directories there on
// its filesystem (one on another, a separate mount, is an error: the
// root is not swept).
func openL1(root string, devOf devFunc) (*l1Handle, error) {
	if devOf == nil {
		devOf = fileDev
	}
	sn := filepath.Join(root, "spawn-node")
	fi, err := os.Lstat(sn)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s: not a directory", sn)
	}
	sr, err := os.OpenRoot(sn)
	if err != nil {
		return nil, err
	}
	h := &l1Handle{path: sn, devOf: devOf, spawn: sr, kinds: map[string]*os.Root{}}
	held, err := sr.Stat(".")
	if err == nil && !os.SameFile(fi, held) {
		err = fmt.Errorf("%s: replaced while opened", sn)
	}
	if err == nil {
		h.dev, err = devOf(sn, held)
	}
	for _, kind := range jobKinds {
		if err != nil {
			break
		}
		var kr *os.Root
		kr, err = h.openDir(sr, kind, filepath.Join(sn, kind))
		if errors.Is(err, fs.ErrNotExist) {
			err = nil
			continue
		}
		if err == nil {
			h.kinds[kind] = kr
		}
	}
	if err != nil {
		h.close()
		return nil, err
	}
	return h, nil
}

// openDir opens parent's directory name (no symlink), on h's filesystem.
func (h *l1Handle) openDir(parent *os.Root, name, path string) (*os.Root, error) {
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
		var d uint64
		if d, err = h.devOf(path, held); err == nil && d != h.dev {
			err = fmt.Errorf("%s: on another filesystem", path)
		}
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

func (h *l1Handle) close() {
	for _, k := range h.kinds {
		k.Close()
	}
	h.spawn.Close()
}

// names lists dir's entries.
func names(dir *os.Root) ([]string, error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

// readID reads the root's id ("" when there is none); one that is not a
// regular file holding an id is an error.
func (h *l1Handle) readID() (string, error) {
	fi, err := h.spawn.Lstat(RootIDFile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s: not a regular file", filepath.Join(h.path, RootIDFile))
	}
	f, err := h.spawn.Open(RootIDFile)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if held, err := f.Stat(); err != nil || !os.SameFile(fi, held) {
		return "", fmt.Errorf("%s: replaced while opened", filepath.Join(h.path, RootIDFile))
	}
	b, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return "", err
	}
	id := strings.TrimSuffix(string(b), "\n")
	if !validRootID(id) {
		return "", fmt.Errorf("%s: not an id", filepath.Join(h.path, RootIDFile))
	}
	return id, nil
}

// validRootID: 32 lowercase hex digits.
func validRootID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ensureID is the root's id, made when there is none: written to a
// synced temporary file, linked into place (never over one made
// meanwhile), the directory synced.
func (h *l1Handle) ensureID() (string, error) {
	if id, err := h.readID(); err != nil || id != "" {
		return id, err
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	part := RootIDFile + ".part"
	_ = h.spawn.Remove(part)
	f, err := h.spawn.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(id + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = h.spawn.Link(part, RootIDFile)
	}
	_ = h.spawn.Remove(part)
	if errors.Is(err, fs.ErrExist) {
		return h.readID() // made meanwhile: that one
	}
	if err != nil {
		return "", err
	}
	d, err := h.spawn.Open(".")
	if err != nil {
		return "", err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// occupied reports whether the gate or agent directory holds anything.
func (h *l1Handle) occupied() (bool, error) {
	for _, kind := range jobKinds {
		kr := h.kinds[kind]
		if kr == nil {
			continue
		}
		ns, err := names(kr)
		if err != nil {
			return false, err
		}
		if len(ns) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// claim renames, through the held directories, every job directory
// (<job>.<epoch>, a real directory on h's filesystem) whose job held does
// not report to .swept-<name>; it returns them (as paths).
func (h *l1Handle) claim(held func(name string) bool) []string {
	var claimed []string
	for _, kind := range jobKinds {
		kr := h.kinds[kind]
		if kr == nil {
			continue
		}
		ns, err := names(kr)
		if err != nil {
			continue
		}
		for _, name := range ns {
			if !jobDirRE.MatchString(name) || held(name) {
				continue
			}
			p := filepath.Join(h.path, kind, name)
			fi, err := kr.Lstat(name)
			if err != nil || !fi.IsDir() {
				continue
			}
			if d, err := h.devOf(p, fi); err != nil || d != h.dev {
				continue // a mount there: never ours to remove
			}
			if kr.Rename(name, sweepPrefix+name) == nil {
				claimed = append(claimed, p)
			}
		}
	}
	return claimed
}

// removeClaimed removes every claimed job directory (this pass's, or one
// a crash left mid-removal) through the held directories (removeOnDev).
func (h *l1Handle) removeClaimed() {
	for _, kind := range jobKinds {
		kr := h.kinds[kind]
		if kr == nil {
			continue
		}
		ns, _ := names(kr)
		for _, name := range ns {
			if strings.HasPrefix(name, sweepPrefix) {
				_ = removeOnDev(kr, name, filepath.Join(h.path, kind, name), h.dev, h.devOf)
			}
		}
	}
}

// removeOnDev removes parent's entry name and, when a directory, all of
// it, through handles only: each entry is looked at (Lstat) before it is
// removed or descended into, and nothing on another filesystem (a mount
// below) is either; a directory is opened (no symlink followed) and
// checked to be the one looked at before its entries go.
func removeOnDev(parent *os.Root, name, path string, dev uint64, devOf devFunc) error {
	fi, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if d, err := devOf(path, fi); err != nil || d != dev {
		return fmt.Errorf("%s: on another filesystem", path)
	}
	if fi.IsDir() {
		sub, err := parent.OpenRoot(name)
		if err != nil {
			return err
		}
		held, err := sub.Stat(".")
		if err == nil && !os.SameFile(fi, held) {
			err = fmt.Errorf("%s: replaced while opened", path)
		}
		var ns []string
		if err == nil {
			ns, err = names(sub)
		}
		var first error
		for _, n := range ns {
			if e := removeOnDev(sub, n, filepath.Join(path, n), dev, devOf); e != nil && first == nil {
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
	return parent.Remove(name)
}
