//go:build linux

package nodegc

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ReadLive reads /proc: every inspectable process's cwd, root, executable
// and open files, and /proc/locks. Another user's process cannot be read
// without privilege and is not in the view; a candidate is the daemon's
// own, which such a process cannot reach behind a 0700 directory.
func ReadLive() (Live, error) {
	b, err := os.ReadFile("/proc/locks")
	if err != nil {
		return Live{}, err
	}
	lockedFiles, err := parseLocks(b)
	if err != nil {
		return Live{}, err
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return Live{}, err
	}
	var paths []string
	add := func(link string) {
		if t, err := os.Readlink(link); err == nil && strings.HasPrefix(t, "/") && t != "/" {
			paths = append(paths, strings.TrimSuffix(t, " (deleted)"))
		}
	}
	for _, e := range ents {
		if _, err := strconv.ParseUint(e.Name(), 10, 32); err != nil {
			continue
		}
		base := "/proc/" + e.Name()
		add(base + "/cwd")
		add(base + "/root")
		add(base + "/exe")
		fds, err := os.ReadDir(base + "/fd")
		if err != nil {
			continue // another user's process, or gone
		}
		for _, fd := range fds {
			add(base + "/fd/" + fd.Name())
		}
	}
	return Live{Paths: paths, Locked: lockedFiles}, nil
}

// parseLocks reads /proc/locks (proc(5)):
//
//	1: FLOCK  ADVISORY  WRITE 2341 08:01:1835023 0 EOF
//	2: -> POSIX  ADVISORY  WRITE 2342 08:01:1835023 0 EOF
//
// a blocked waiter carries "->". The device is MAJOR:MINOR in hex, the
// inode decimal.
func parseLocks(b []byte) (map[FileID]bool, error) {
	out := map[FileID]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 1 && f[1] == "->" {
			f = append(f[:1], f[2:]...)
		}
		if len(f) < 6 {
			return nil, fmt.Errorf("nodegc: /proc/locks line %q", sc.Text())
		}
		parts := strings.Split(f[5], ":")
		if len(parts) != 3 {
			return nil, fmt.Errorf("nodegc: /proc/locks file %q", f[5])
		}
		major, err1 := strconv.ParseUint(parts[0], 16, 32)
		minor, err2 := strconv.ParseUint(parts[1], 16, 32)
		ino, err3 := strconv.ParseUint(parts[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, fmt.Errorf("nodegc: /proc/locks file %q", f[5])
		}
		out[FileID{Dev: mkdev(major, minor), Ino: ino}] = true
	}
	return out, sc.Err()
}

// mkdev encodes major and minor as stat's st_dev on Linux.
func mkdev(major, minor uint64) uint64 {
	return minor&0xff | (major&0xfff)<<8 | (minor&^0xff)<<12 | (major&^0xfff)<<32
}
