//go:build linux

package agentexec

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// processStartID returns the Linux /proc/<pid>/stat field 22 (starttime in clock ticks)
// as a stable process-identity token to guard against PID reuse before fencing signals.
func processStartID(pid int) (string, bool) {
	if pid <= 1 {
		return "", false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", false
	}
	rparen := bytes.LastIndexByte(b, ')')
	if rparen < 0 || rparen+1 >= len(b) {
		return "", false
	}
	// Fields after ") " start at field 3 (state = index 0); field 22 (starttime) is index 19.
	fields := strings.Fields(string(b[rparen+1:]))
	if len(fields) <= 19 {
		return "", false
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", false
	}
	return "linux:" + fields[19], true
}
