//go:build linux

package agentexec

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// procStat returns the /proc/<pid>/stat fields after the command name:
// index 0 is field 3 (state), index 19 is field 22 (starttime).
func procStat(pid int) ([]string, bool) {
	if pid <= 1 {
		return nil, false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil, false
	}
	rparen := bytes.LastIndexByte(b, ')')
	if rparen < 0 || rparen+1 >= len(b) {
		return nil, false
	}
	fields := strings.Fields(string(b[rparen+1:]))
	if len(fields) <= 19 {
		return nil, false
	}
	return fields, true
}

// processStartID returns the Linux /proc/<pid>/stat field 22 (starttime in clock ticks)
// as a stable process-identity token to guard against PID reuse before fencing signals.
func processStartID(pid int) (string, bool) {
	fields, ok := procStat(pid)
	if !ok {
		return "", false
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", false
	}
	return "linux:" + fields[19], true
}

// processExited reports a pid whose process has exited but is not reaped
// yet (state Z, zombie) or is being torn down (X, x): kill(pid, 0) still
// succeeds and its starttime still matches, yet nothing runs.
func processExited(pid int) bool {
	fields, ok := procStat(pid)
	if !ok {
		return false // gone entirely: kill(pid, 0) says so
	}
	switch fields[0] {
	case "Z", "X", "x":
		return true
	}
	return false
}
