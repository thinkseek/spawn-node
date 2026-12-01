//go:build linux

package agentexec

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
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

// reapJobProcesses SIGKILLs every live process whose environment holds
// all of markers (the launch identity set on the pane by terminal.run,
// inherited by bwrap and its children) and reports how many it found. A
// process whose start time changed between the read and the kill is a
// reused pid and is left alone; one whose environment is unreadable (gone,
// or another user's) is skipped.
func reapJobProcesses(markers []string) (int, error) {
	if len(markers) == 0 {
		return 0, errors.New("reap: no launch identity")
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	want := make([][]byte, len(markers))
	for i, m := range markers {
		want[i] = []byte(m)
	}
	self, n := os.Getpid(), 0
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == self {
			continue
		}
		sid, ok := processStartID(pid)
		if !ok {
			continue
		}
		env, err := os.ReadFile("/proc/" + e.Name() + "/environ")
		if err != nil || !hasEnv(env, want) || processExited(pid) {
			continue
		}
		if cur, ok := processStartID(pid); !ok || cur != sid {
			continue
		}
		n++
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return n, nil
}

// hasEnv reports whether the NUL-separated environment holds every entry.
func hasEnv(env []byte, want [][]byte) bool {
	for _, w := range want {
		found := false
		for kv := range bytes.SplitSeq(env, []byte{0}) {
			if bytes.Equal(kv, w) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
