package hostdisk

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// ParseMountinfo reads a /proc/<pid>/mountinfo text (proc(5)):
//
//	36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
//
// that is the mount's id and its parent's, major:minor, the root of the mount within
// its filesystem, the mount point, per-mount options, optional fields up
// to "-", the filesystem type, the source and per-superblock options. Paths
// escape space, tab, newline and backslash in octal (\040). A line that
// does not parse is an error: a mount table read wrong must place nothing.
func ParseMountinfo(r io.Reader) ([]Mount, error) {
	var out []Mount
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		f := strings.Fields(sc.Text())
		sep := -1 // the "-" ending the optional fields, which start at the 7th
		if len(f) > 6 {
			if i := slices.Index(f[6:], "-"); i >= 0 {
				sep = 6 + i
			}
		}
		if sep < 0 || sep+3 >= len(f) {
			return nil, fmt.Errorf("hostdisk: mountinfo line %d: %d fields, no separator", n, len(f))
		}
		id, err1 := strconv.Atoi(f[0])
		parent, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("hostdisk: mountinfo line %d: mount ids %q %q", n, f[0], f[1])
		}
		root, err := unescape(f[3])
		if err != nil {
			return nil, fmt.Errorf("hostdisk: mountinfo line %d: %w", n, err)
		}
		mp, err := unescape(f[4])
		if err != nil {
			return nil, fmt.Errorf("hostdisk: mountinfo line %d: %w", n, err)
		}
		out = append(out, Mount{
			ID: id, Parent: parent, Dev: f[2], Root: root, MountPoint: mp, FSType: f[sep+1],
			ReadOnly: hasOption(f[5], "ro") || hasOption(f[sep+3], "ro"),
		})
	}
	return out, sc.Err()
}

func hasOption(opts, o string) bool { return slices.Contains(strings.Split(opts, ","), o) }

// unescape decodes the octal escapes (\040) the kernel writes in paths.
func unescape(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+4 > len(s) {
			return "", fmt.Errorf("bad escape in %q", s)
		}
		v, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
		if err != nil {
			return "", fmt.Errorf("bad escape in %q", s)
		}
		b.WriteByte(byte(v))
		i += 3
	}
	return b.String(), nil
}
