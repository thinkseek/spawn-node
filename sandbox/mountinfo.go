package sandbox

import (
	"bufio"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// mountEntry is one line of /proc/self/mountinfo: where a mount sits, its
// per-mount options (rw/ro) and its filesystem type.
type mountEntry struct {
	ID         string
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
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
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
		writable := false
		for _, o := range strings.Split(f[5], ",") {
			if o == "rw" {
				writable = true
			}
		}
		out = append(out, mountEntry{ID: f[0], MountPoint: unescapeMountPath(f[4]), Writable: writable, FSType: f[sep+1]})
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

// topmostMounts keeps, for each mount point, the mount listed last (the one
// on top: an earlier mount at the same point is shadowed).
func topmostMounts(ms []mountEntry) []mountEntry {
	last := map[string]int{}
	for i, m := range ms {
		last[m.MountPoint] = i
	}
	var out []mountEntry
	for i, m := range ms {
		if last[m.MountPoint] == i {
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
	"bpf": true, "mqueue": true, "hugetlbfs": true, "autofs": true, "rpc_pipefs": true, "efivarfs": true,
	"nsfs": true, "binfmt_misc": true, "selinuxfs": true,
}

// readOnlyTargets are the mount points to remount read-only so the gate
// writes only its slot: "/" first, then every other writable mount that is
// not a pseudo filesystem, not slotReal or below it, and not a masked path
// or below one. ms is /proc/self/mountinfo, shadowed mounts dropped.
func readOnlyTargets(ms []mountEntry, slotReal string, masks []string) []string {
	under := func(p, dir string) bool {
		return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
	}
	out := []string{"/"}
	for _, m := range topmostMounts(ms) {
		mp := filepath.Clean(m.MountPoint)
		if mp == "/" || !m.Writable || pseudoFS[m.FSType] || under(mp, slotReal) {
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
