package sandbox

import (
	"bufio"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
)

// mountEntry is one line of /proc/self/mountinfo: the mount, its parent,
// its filesystem's device (major:minor) and the directory of that
// filesystem it shows (Root), where it sits, whether it is writable (per
// mount and per superblock) and its filesystem type.
type mountEntry struct {
	ID         string
	ParentID   string
	Dev        string
	Root       string
	MountPoint string
	Writable   bool
	FSType     string
}

// parseMountinfo reads /proc/self/mountinfo (proc(5)): mount ID, parent
// ID, major:minor, root, mount point, mount options, optional fields up to
// "-", filesystem type, source, super options. Mount points are decoded
// (\040 and other octal escapes).
func parseMountinfo(r io.Reader) ([]mountEntry, error) {
	var out []mountEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.Trim(line, " ") == "" {
			continue
		}
		// Fields are separated by ASCII spaces only: other (Unicode)
		// whitespace is part of a path the kernel left unescaped.
		f := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' })
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if len(f) < 6 || sep < 0 || sep+1 >= len(f) {
			return nil, fmt.Errorf("mountinfo: malformed line %q", line)
		}
		// Writable: "rw" per mount, and a superblock not mounted "ro".
		writable := slices.Contains(strings.Split(f[5], ","), "rw")
		if sep+3 < len(f) && slices.Contains(strings.Split(f[sep+3], ","), "ro") {
			writable = false
		}
		out = append(out, mountEntry{ID: f[0], ParentID: f[1], Dev: f[2], Root: unescapeMountPath(f[3]), MountPoint: unescapeMountPath(f[4]),
			Writable: writable, FSType: f[sep+1]})
	}
	return out, sc.Err()
}

// unescapeMountPath decodes the kernel's octal escapes (\040 space, \011
// tab, \012 newline, \134 backslash, any \ooo).
func unescapeMountPath(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && isOctal(s, i+1) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(s string, i int) bool {
	if i+3 > len(s) {
		return false
	}
	for _, c := range []byte(s[i : i+3]) {
		if c < '0' || c > '7' {
			return false
		}
	}
	return s[i] <= '3' // a byte
}

// topmostMounts keeps the mounts a path lookup can reach (in mountinfo
// order), walking the mount tree down from the root: a mount with a child
// at its very mount point is covered by it (and its children elsewhere are
// hidden with it), so only its last such child is walked; an uncovered
// mount is reachable, and of its children only those no later sibling
// covers (mounted at the same point or a directory above it) are walked.
// Mounts of a hidden subtree never count, whatever their path.
func topmostMounts(ms []mountEntry) []mountEntry {
	byID := map[string]int{}
	for i, m := range ms {
		byID[m.ID] = i
	}
	children := map[string][]int{}
	var roots []int
	for i, m := range ms {
		if p, ok := byID[m.ParentID]; ok && p != i {
			children[m.ParentID] = append(children[m.ParentID], i)
		} else {
			roots = append(roots, i)
		}
	}
	// uncovered keeps, of idx (siblings, or the roots), each entry no later
	// one covers: mounted at the same point or at a directory above it (a
	// later /a hides an earlier /a/b under the same parent).
	uncovered := func(idx []int) []int {
		var out []int
		for k1, i := range idx {
			covered := false
			for _, j := range idx[k1+1:] {
				if p, q := ms[i].MountPoint, ms[j].MountPoint; p == q || strings.HasPrefix(p, strings.TrimSuffix(q, "/")+"/") {
					covered = true
					break
				}
			}
			if !covered {
				out = append(out, i)
			}
		}
		return out
	}
	// Each mount has one parent: a walk down from the roots never meets
	// a mount twice (a malformed cycle has no root and is never reached).
	visible := make([]bool, len(ms))
	var walk func(i int)
	walk = func(i int) {
		top := -1
		for _, c := range children[ms[i].ID] {
			if ms[c].MountPoint == ms[i].MountPoint {
				top = c
			}
		}
		if top >= 0 {
			walk(top)
			return
		}
		visible[i] = true
		for _, c := range uncovered(children[ms[i].ID]) {
			walk(c)
		}
	}
	for _, r := range uncovered(roots) {
		walk(r)
	}
	var out []mountEntry
	for i, m := range ms {
		if visible[i] {
			out = append(out, m)
		}
	}
	return out
}

// pseudoFS are filesystem types that hold no job-writable data: left as
// they are.
var pseudoFS = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "cgroup": true, "cgroup2": true,
	"pstore": true, "securityfs": true, "debugfs": true, "tracefs": true, "configfs": true, "fusectl": true,
	"bpf": true, "autofs": true, "rpc_pipefs": true, "efivarfs": true,
	"nsfs": true, "binfmt_misc": true, "selinuxfs": true,
}

// readOnlyTargets are the mount points to remount read-only so the gate
// writes only its slot: "/" first, then every other reachable writable
// mount that is not a pseudo filesystem, not slotReal itself, and not a
// masked path or below one. A mount below slotReal (a bind replicated with
// its submounts) is a target too. ms is /proc/self/mountinfo.
func readOnlyTargets(ms []mountEntry, slotReal string, masks []string) []string {
	under := func(p, dir string) bool {
		return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
	}
	out := []string{"/"}
	for _, m := range topmostMounts(ms) {
		mp := filepath.Clean(m.MountPoint)
		if mp == "/" || !m.Writable || pseudoFS[m.FSType] || mp == slotReal {
			continue
		}
		masked := false
		for _, k := range masks {
			if under(mp, filepath.Clean(k)) {
				masked = true
				break
			}
		}
		if !masked {
			out = append(out, mp)
		}
	}
	return out
}

// mountPointOf is the mount point path lies on: the longest (topmost)
// mount point that is path or a directory above it.
func mountPointOf(ms []mountEntry, path string) string {
	best := ""
	for _, m := range topmostMounts(ms) {
		mp := filepath.Clean(m.MountPoint)
		if (path == mp || mp == "/" || strings.HasPrefix(path, mp+"/")) && len(mp) > len(best) {
			best = mp
		}
	}
	return best
}
