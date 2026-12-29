//go:build linux

package cas

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// oPath is Linux O_PATH (the same value on amd64, arm64 and 386): a handle
// that pins an entry without opening it for read or write.
const oPath = 0x200000

// MakeReadOnly sets every directory under root to 0555 and every regular
// file to 0444 (0555 when it was executable). Symlinks are left alone.
//
// The root is opened with O_NOFOLLOW|O_DIRECTORY and its inode checked
// before and after the chmod pass. Children are walked iteratively with a
// stack of relative paths: each entry is opened with O_PATH|O_NOFOLLOW and
// dispatched on fstat's mode (never on d_type), and each directory is
// reopened from the pinned root descriptor with openat(O_NOFOLLOW|
// O_DIRECTORY), closing intermediates, so only O(1) descriptors are live
// at once whatever the tree depth. A subdirectory or file swapped for a
// symlink (or another entry) mid-walk can never chmod anything outside the
// pinned tree.
func MakeReadOnly(root string) error {
	root = filepath.Clean(root)
	if root == "/" {
		return errors.New("cas: refusing to make / read-only")
	}
	lfi, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return fmt.Errorf("cas: %s is not a plain directory", root)
	}
	rf, err := os.OpenFile(root, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer rf.Close()
	rfi, err := rf.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(lfi, rfi) {
		return fmt.Errorf("cas: %s changed while opening", root)
	}
	if err := makeReadOnlyTree(int(rf.Fd())); err != nil {
		return err
	}
	aft, err := rf.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(rfi, aft) {
		return fmt.Errorf("cas: %s changed during make-read-only", root)
	}
	lfi2, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if lfi2.Mode()&os.ModeSymlink != 0 || !lfi2.IsDir() || !os.SameFile(rfi, lfi2) {
		return fmt.Errorf("cas: %s changed during make-read-only", root)
	}
	return nil
}

type readOnlyFrame struct {
	rel   string
	leave bool
}

// makeReadOnlyTree freezes every directory under the pinned rootFD,
// children before parents, with an explicit stack of relative paths.
func makeReadOnlyTree(rootFD int) error {
	stack := []readOnlyFrame{{rel: ""}}
	for len(stack) > 0 {
		fr := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if fr.leave {
			if err := chmodDirRel(rootFD, fr.rel, 0o555); err != nil {
				return err
			}
			continue
		}
		dfd, err := openDirRel(rootFD, fr.rel)
		if err != nil {
			if fr.rel != "" && skippedEntryErr(err) {
				continue // swapped for a symlink or gone: never follow it
			}
			return err
		}
		subdirs, needChmod, err := scanDir(dfd, fr.rel)
		if err != nil {
			return err
		}
		if needChmod {
			stack = append(stack, readOnlyFrame{rel: fr.rel, leave: true})
		}
		for i := len(subdirs) - 1; i >= 0; i-- {
			stack = append(stack, readOnlyFrame{rel: subdirs[i]})
		}
	}
	return nil
}

// scanDir lists the entries of the open directory dfd (closing it), chmods
// its regular files through their pinned O_PATH descriptors when their mode
// differs from the target, and returns the relative paths of its
// subdirectories plus whether dfd itself still needs a post-order 0555
// chmod. Leaf directories are fchmod'd directly before dfd closes, and
// directories already at 0555 (with no SUID/SGID/sticky bits) skip the
// post-order leave frame entirely.
func scanDir(dfd int, rel string) ([]string, bool, error) {
	f := os.NewFile(uintptr(dfd), rel)
	var dirSt syscall.Stat_t
	if err := syscall.Fstat(dfd, &dirSt); err != nil {
		f.Close()
		return nil, false, err
	}
	ents, err := f.ReadDir(-1)
	if err != nil {
		f.Close()
		return nil, false, err
	}
	var subdirs []string
	for _, ent := range ents {
		name := ent.Name()
		if name == "" || name == "." || name == ".." {
			continue
		}
		efd, err := syscall.Openat(dfd, name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOENT) {
			continue // swapped for a symlink or gone: never follow it
		}
		if err != nil {
			f.Close()
			return nil, false, err
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(efd, &st); err != nil {
			syscall.Close(efd)
			f.Close()
			return nil, false, err
		}
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			syscall.Close(efd)
			subdirs = append(subdirs, joinRel(rel, name))
		case syscall.S_IFREG:
			mode := uint32(0o444)
			if st.Mode&0o111 != 0 {
				mode = 0o555
			}
			var cerr error
			if st.Mode&0o7777 != mode {
				cerr = chmodRegularAt(dfd, name, efd, &st, mode)
			}
			syscall.Close(efd)
			if cerr != nil {
				f.Close()
				return nil, false, cerr
			}
		default:
			syscall.Close(efd) // symlink (O_PATH|O_NOFOLLOW) or other: left alone
		}
	}
	needChmod := dirSt.Mode&0o7777 != 0o555
	if len(subdirs) == 0 && needChmod {
		if err := syscall.Fchmod(dfd, 0o555); err != nil {
			f.Close()
			return nil, false, err
		}
		needChmod = false
	}
	if err := f.Close(); err != nil {
		return nil, false, err
	}
	return subdirs, needChmod, nil
}

// openDirRel opens rel ("" for the root itself) below the pinned rootFD,
// walking each component with openat(O_NOFOLLOW|O_DIRECTORY) and closing
// every intermediate descriptor, and returns a new descriptor the caller
// closes.
func openDirRel(rootFD int, rel string) (int, error) {
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if rel == "" {
		return syscall.Openat(rootFD, ".", flags, 0)
	}
	cur, owned := rootFD, false
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." {
			if owned {
				syscall.Close(cur)
			}
			return -1, syscall.EINVAL
		}
		fd, err := syscall.Openat(cur, part, flags, 0)
		if owned {
			syscall.Close(cur)
		}
		if err != nil {
			return -1, err
		}
		cur, owned = fd, true
	}
	return cur, nil
}

func chmodDirRel(rootFD int, rel string, mode uint32) error {
	if rel == "" {
		return syscall.Fchmod(rootFD, mode)
	}
	dfd, err := openDirRel(rootFD, rel)
	if err != nil {
		if skippedEntryErr(err) {
			return nil // swapped for a symlink or gone: never follow it
		}
		return err
	}
	return errors.Join(syscall.Fchmod(dfd, mode), syscall.Close(dfd))
}

// chmodRegularAt changes the mode of the regular file opened as the O_PATH
// descriptor efd, through its /proc/self/fd magic link: opening the link
// O_RDONLY plus fchmod is the direct path, and a file whose mode lacks the
// read bit (0200, 0000) is still chmod'ed through the same pinned link
// without needing read permission. When /proc is absent, a fresh descriptor
// is opened relative to the pinned parent directory and verified against the
// original O_PATH (Dev, Ino) regular file before fchmod.
func chmodRegularAt(dfd int, name string, efd int, want *syscall.Stat_t, mode uint32) error {
	proc := "/proc/self/fd/" + strconv.Itoa(efd)
	if f, err := os.OpenFile(proc, os.O_RDONLY|syscall.O_CLOEXEC, 0); err == nil {
		return errors.Join(syscall.Fchmod(int(f.Fd()), mode), f.Close())
	}
	if err := syscall.Chmod(proc, mode); err == nil {
		return nil
	} else if !errors.Is(err, syscall.ENOENT) {
		return err
	}
	return chmodRegularAtFallback(dfd, name, want, mode)
}

func chmodRegularAtFallback(dfd int, name string, want *syscall.Stat_t, mode uint32) error {
	fd, err := syscall.Openat(dfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.EACCES) {
		fd, err = syscall.Openat(dfd, name, syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	}
	if skippedEntryErr(err) || errors.Is(err, syscall.EISDIR) {
		return nil // now a symlink/directory or gone: never follow it
	}
	if err != nil {
		return err
	}
	var got syscall.Stat_t
	if err := syscall.Fstat(fd, &got); err != nil {
		_ = syscall.Close(fd)
		return err
	}
	if got.Mode&syscall.S_IFMT != syscall.S_IFREG || got.Dev != want.Dev || got.Ino != want.Ino {
		return syscall.Close(fd) // swapped to dir/FIFO/another inode: never chmod it
	}
	return errors.Join(syscall.Fchmod(fd, mode), syscall.Close(fd))
}

func skippedEntryErr(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ENOENT)
}

func joinRel(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}
