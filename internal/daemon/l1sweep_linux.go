package daemon

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// mountID is the mount f (an open directory) is on: mnt_id in
// /proc/self/fdinfo/<fd>, read for that descriptor (a bind mount has its
// own, though it shares its source's device).
func mountID(f *os.File) (uint64, error) {
	info, err := os.Open("/proc/self/fdinfo/" + strconv.FormatUint(uint64(f.Fd()), 10))
	if err != nil {
		return 0, err
	}
	defer info.Close()
	sc := bufio.NewScanner(info)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "mnt_id:"); ok {
			return strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("fdinfo %d: no mnt_id", f.Fd())
}
