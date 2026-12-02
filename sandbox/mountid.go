package sandbox

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// fileID is what a path is, as the kernel sees it through a handle: its
// path in this namespace, its inode (Dev, Ino), and its place in its
// filesystem (SBDev, the filesystem's major:minor; SBPath, its path from
// that filesystem's root): two mounts of one filesystem (a bind mount)
// show the same directory at two paths, with one SBDev and one SBPath.
type fileID struct {
	Path     string
	Dev, Ino uint64
	SBDev    string
	SBPath   string
}

// holds reports a is b or above it: by path, by inode (the same file;
// an identity with no inode, a mount read from mountinfo, has none to
// compare), or by place in one filesystem (a bind mount of b or of a
// directory above it).
func (a fileID) holds(b fileID) bool {
	return WithinDir(a.Path, b.Path) || a.Ino != 0 && a.Dev == b.Dev && a.Ino == b.Ino || a.sbHolds(b)
}

// sbHolds reports a is b or above it by place in one filesystem only,
// never by path: a mount below a kept path shows, whatever its path, the
// directory of its filesystem it was bound from.
func (a fileID) sbHolds(b fileID) bool {
	return a.SBDev != "" && a.SBDev == b.SBDev && a.SBPath != "" && b.SBPath != "" && WithinDir(a.SBPath, b.SBPath)
}

// placedIn reports a inside g by path and showing what that path names
// in g's filesystem (its place there is g's joined with its path below
// g): a directory of g where it is, not an alias of another one.
func (a fileID) placedIn(g fileID) bool {
	rel, err := filepath.Rel(g.Path, a.Path)
	return err == nil && WithinDir(g.Path, a.Path) && g.SBDev != "" && a.SBDev == g.SBDev && g.SBPath != "" &&
		a.SBPath == filepath.Join(g.SBPath, rel)
}

// overlaps reports a over or under b (holds either way).
func (a fileID) overlaps(b fileID) bool { return a.holds(b) || b.holds(a) }

// fdinfoMntID is the mnt_id of /proc/self/fdinfo/<fd>.
func fdinfoMntID(b []byte) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "mnt_id:"); ok {
			if v = strings.TrimSpace(v); v != "" {
				return v, nil
			}
		}
	}
	return "", errors.New("fdinfo: no mnt_id")
}

// mountsBelow is every mount of ms at path or below it, each as what it
// shows: its mount point, its filesystem's device, and the directory of
// that filesystem it shows (no inode).
func mountsBelow(ms []mountEntry, path string) []fileID {
	var out []fileID
	for _, m := range ms {
		if WithinDir(path, m.MountPoint) {
			out = append(out, fileID{Path: m.MountPoint, SBDev: m.Dev, SBPath: filepath.Join("/", m.Root)})
		}
	}
	return out
}

// guardedMounts is roots and, below each, every mount (mountsBelow) no
// allowed path is or holds: another filesystem below a guarded directory
// is guarded as a whole on its own (its place in its filesystem is not
// below the root's), unless kept whole.
func guardedMounts(ms []mountEntry, roots, allowed []fileID) []fileID {
	return withMountsBelow(ms, roots, func(m fileID) bool {
		return slices.ContainsFunc(allowed, func(a fileID) bool { return WithinDir(a.Path, m.Path) })
	})
}

// maskMounts is masks and, below each, every mount: another filesystem
// below a masked directory is masked as a whole on its own, nothing below
// a mask ever kept.
func maskMounts(ms []mountEntry, masks []fileID) []fileID {
	return withMountsBelow(ms, masks, func(fileID) bool { return false })
}

// withMountsBelow is roots and every mount strictly below one of them
// (mountsBelow) that skip does not leave out.
func withMountsBelow(ms []mountEntry, roots []fileID, skip func(fileID) bool) []fileID {
	out := slices.Clone(roots)
	for _, r := range roots {
		for _, m := range mountsBelow(ms, r.Path) {
			if m.Path != r.Path && !skip(m) {
				out = append(out, m)
			}
		}
	}
	return out
}

// mountBelowConflict is an error naming the first mount at or below an
// allowed path (the slot and the kept paths: a recursive bind of one
// brings each mount below it along) that is or holds a guarded path; that
// shows a directory from inside a guarded one (sbHolds) not itself
// allowed; or that is over or under a mask. nil if none. A mount from
// inside a guarded directory is allowed when it shows (is or is below,
// by place) an allowed path placed in that directory (placedIn: a kept
// path of the home where it is, bound back there or shown again below
// another). An alias of the guarded directory's contents is not: an
// allowed path that is itself one covers nothing, so two aliases of one
// unkept directory do not cover each other.
func mountBelowConflict(ms []mountEntry, allowed, guarded, masks []fileID) error {
	covered := func(d, g fileID) bool {
		return slices.ContainsFunc(allowed, func(a fileID) bool { return a.placedIn(g) && a.sbHolds(d) })
	}
	for _, k := range allowed {
		for _, d := range mountsBelow(ms, k.Path) {
			for _, g := range guarded {
				if d.holds(g) {
					return fmt.Errorf("the mount %s below %s is or holds %s (guarded)", d.Path, k.Path, g.Path)
				}
				if g.sbHolds(d) && !covered(d, g) {
					return fmt.Errorf("the mount %s below %s shows %s from inside %s (guarded), not kept", d.Path, k.Path, d.SBPath, g.Path)
				}
			}
			for _, m := range masks {
				if d.overlaps(m) {
					return fmt.Errorf("the mount %s below %s is over or under the mask %s", d.Path, k.Path, m.Path)
				}
			}
		}
	}
	return nil
}

// maskAlias is a path where a mount shows a mask's files.
type maskAlias struct {
	path string
	mask fileID
}

// maskAliases is every place a mount of ms shows (a part of) a mask of
// masks: a mount of the mask's filesystem rooted at or above the mask's
// place in it shows the mask below its mount point; one rooted inside
// the mask shows it at its mount point. The mask's own directory is among
// them (and hidden once the mask is mounted over it).
func maskAliases(ms []mountEntry, masks []fileID) []maskAlias {
	var out []maskAlias
	for _, e := range ms {
		root := filepath.Join("/", e.Root)
		for _, m := range masks {
			if m.SBDev == "" || e.Dev != m.SBDev || m.SBPath == "" {
				continue
			}
			switch {
			case WithinDir(root, m.SBPath):
				rel, err := filepath.Rel(root, m.SBPath)
				if err != nil {
					continue
				}
				out = append(out, maskAlias{path: filepath.Join(e.MountPoint, rel), mask: m})
			case WithinDir(m.SBPath, root):
				out = append(out, maskAlias{path: e.MountPoint, mask: m})
			}
		}
	}
	return out
}

// visibleMaskAlias is an error naming the first alias whose path, looked
// up as the gate would (lookup), reaches its mask's files (by place in
// their filesystem). An alias that cannot be reached (not there under a
// shield, below a mode-000 mask: ENOENT, ENOTDIR, EACCES, EPERM, ELOOP)
// or reaches something else (the mask mounted over it) is hidden; any
// other lookup failure fails closed. One covered (covered, when given:
// a kept path that puts that part back there) is allowed.
func visibleMaskAlias(aliases []maskAlias, lookup func(string) (fileID, error), covered func(maskAlias, fileID) bool) error {
	for _, a := range aliases {
		id, err := lookup(a.path)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission),
			errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ELOOP):
			continue
		case err != nil:
			return fmt.Errorf("mask alias %s: %w", a.path, err)
		case a.mask.sbHolds(id) && (covered == nil || !covered(a, id)):
			return fmt.Errorf("%s shows the mask %s inside the sandbox", a.path, a.mask.Path)
		}
	}
	return nil
}

// deletedBindPlace is the place in its filesystem of what a handle on
// mount m names when the kernel calls it kpath, for a file bound at m's
// mount point from a file unlinked since (an optional or sensitive file
// mask's stub): the kernel names it "<mount point> (deleted)", and what
// it shows is m's root itself.
func deletedBindPlace(m mountEntry, kpath string) (string, bool) {
	p, ok := strings.CutSuffix(kpath, " (deleted)")
	if !ok || p != m.MountPoint {
		return "", false
	}
	return filepath.Join("/", m.Root), true
}

// superblockPath is path (on mount m, in this namespace) as a path from
// its filesystem's root: m's Root joined with path below m's mount point.
func superblockPath(m mountEntry, path string) (string, bool) {
	if !WithinDir(m.MountPoint, path) {
		return "", false
	}
	rel, err := filepath.Rel(m.MountPoint, path)
	if err != nil {
		return "", false
	}
	return filepath.Join("/", m.Root, rel), true
}
