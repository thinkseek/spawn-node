//go:build linux

package nodegc

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/thinkseek/spawn-node/internal/hostdisk"
)

// ReadLive reads /proc: every inspectable process's cwd, root, executable,
// open files and mapped files (a file mapped and its descriptor closed —
// a linker's output, an mmap'd database — is still in use), /proc/locks,
// and the mount points of the daemon's mount namespace. Another user's
// process cannot be read without privilege and is not in the view; a
// candidate is the daemon's own, which such a process cannot reach behind
// a 0700 directory.
func ReadLive() (Live, error) {
	b, err := os.ReadFile("/proc/locks")
	if err != nil {
		return Live{}, err
	}
	lockedFiles, err := parseLocks(b)
	if err != nil {
		return Live{}, err
	}
	mounts, err := readMounts()
	if err != nil {
		return Live{}, err
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return Live{}, err
	}
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSuffix(p, " (deleted)")
		if strings.HasPrefix(p, "/") && p != "/" {
			seen[p] = true
		}
	}
	link := func(l string) {
		if t, err := os.Readlink(l); err == nil {
			add(t)
		}
	}
	for _, e := range ents {
		if _, err := strconv.ParseUint(e.Name(), 10, 32); err != nil {
			continue
		}
		base := "/proc/" + e.Name()
		link(base + "/cwd")
		link(base + "/root")
		link(base + "/exe")
		if b, err := os.ReadFile(base + "/maps"); err == nil {
			for _, p := range mappedFiles(b) {
				add(p)
			}
		}
		fds, err := os.ReadDir(base + "/fd")
		if err != nil {
			continue // another user's process, or gone
		}
		for _, fd := range fds {
			link(base + "/fd/" + fd.Name())
		}
	}
	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	return Live{Paths: paths, Locked: lockedFiles, Mounts: mounts}, nil
}

// readMounts lists the mount points of /proc/self/mountinfo.
func readMounts() ([]string, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ms, err := hostdisk.ParseMountinfo(f)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.MountPoint
	}
	return out, nil
}

// mappedFiles reads the file paths of a /proc/<pid>/maps text (proc(5)):
//
//	7f2c4c021000-7f2c4c042000 r--s 00000000 00:2b 9    /dev/shm/spawn-x/blob
//
// address, permissions, offset, device and inode, then the path, which may
// hold spaces; the kernel writes a newline in it as \012. Anonymous
// mappings ([heap], [stack], none) have no path.
func mappedFiles(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		rest := sc.Text()
		for range 5 {
			_, rest, _ = strings.Cut(strings.TrimLeft(rest, " "), " ")
		}
		if p := strings.TrimLeft(rest, " "); strings.HasPrefix(p, "/") {
			out = append(out, strings.ReplaceAll(p, `\012`, "\n"))
		}
	}
	return out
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
