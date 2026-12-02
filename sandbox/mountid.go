package sandbox

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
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
	if WithinDir(a.Path, b.Path) || a.Ino != 0 && a.Dev == b.Dev && a.Ino == b.Ino {
		return true
	}
	return a.SBDev != "" && a.SBDev == b.SBDev && a.SBPath != "" && b.SBPath != "" && WithinDir(a.SBPath, b.SBPath)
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

// mountBelowConflict is an error naming the first mount at or below a
// kept path (mountsBelow: a recursive bind of it brings each along) that
// is or holds a guarded path, or is over or under a mask; nil if none.
func mountBelowConflict(ms []mountEntry, kept, guarded, masks []fileID) error {
	for _, k := range kept {
		for _, d := range mountsBelow(ms, k.Path) {
			for _, g := range guarded {
				if d.holds(g) {
					return fmt.Errorf("the mount %s below kept %s is or holds %s (guarded)", d.Path, k.Path, g.Path)
				}
			}
			for _, m := range masks {
				if d.overlaps(m) {
					return fmt.Errorf("the mount %s below kept %s is over or under the mask %s", d.Path, k.Path, m.Path)
				}
			}
		}
	}
	return nil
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
