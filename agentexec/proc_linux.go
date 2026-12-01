//go:build linux

package agentexec

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

// userHZ is the clock-tick rate of /proc times (USER_HZ: 100 on Linux).
const userHZ = 100

// procTicksNow is the time since boot in /proc starttime ticks (0 when
// /proc/uptime cannot be read: no watermark).
func procTicksNow() uint64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	secs, err := strconv.ParseFloat(f[0], 64)
	if err != nil || secs < 0 {
		return 0
	}
	return uint64(secs * userHZ)
}

// reapJobProcesses SIGKILLs this user's live processes carrying the
// launch identity (see reapJobProcessesAt) in /proc.
func reapJobProcesses(q ReapQuery) (int, error) {
	return reapJobProcessesAt("/proc", os.Getuid(), q.MinStartTick, q.Markers, func(pid int) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})
}

// vanished reports a /proc read failure meaning the process exited meanwhile.
func vanished(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// reapJobProcessesAt scans procDir for live processes of uid whose
// environment holds all of markers (the launch identity set on the pane
// by terminal.run, inherited by bwrap and its children), kills each and
// reports how many it found. The scan is complete or an error:
//   - a process gone mid-scan (ENOENT, ESRCH) or a zombie is skipped, as
//     is another user's (neither its real nor its effective uid is uid);
//   - an environment uid's own process does not let it read (EACCES,
//     EPERM: not dumpable) is skipped only when the process started before
//     minStartTick (it predates the launch); otherwise it may be the
//     launch, and its exit cannot be confirmed: an error;
//   - any other read failure is an error.
//
// A process whose start time changed between the reads is a reused pid
// and is left alone.
func reapJobProcessesAt(procDir string, uid int, minStartTick uint64, markers []string, kill func(pid int)) (int, error) {
	if len(markers) == 0 {
		return 0, errors.New("reap: no launch identity")
	}
	ents, err := os.ReadDir(procDir)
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
		dir := filepath.Join(procDir, e.Name())
		state, start, err := readStat(dir)
		if vanished(err) {
			continue
		}
		if err != nil {
			return n, fmt.Errorf("reap: pid %d stat: %w", pid, err)
		}
		if state == "Z" || state == "X" || state == "x" {
			continue
		}
		mine, err := ownedBy(dir, uid)
		if vanished(err) {
			continue
		}
		if err != nil {
			return n, fmt.Errorf("reap: pid %d owner: %w", pid, err)
		}
		if !mine {
			continue
		}
		env, err := os.ReadFile(filepath.Join(dir, "environ"))
		switch {
		case vanished(err):
			continue
		case errors.Is(err, fs.ErrPermission) && minStartTick > 0 && start < minStartTick:
			continue // predates the launch (a non-dumpable agent of the user's)
		case err != nil:
			return n, fmt.Errorf("reap: pid %d environ: %w", pid, err)
		}
		if !hasEnv(env, want) {
			continue
		}
		_, again, err := readStat(dir)
		switch {
		case vanished(err):
			continue // exited meanwhile
		case err != nil:
			return n, fmt.Errorf("reap: pid %d recheck stat: %w", pid, err)
		case again != start:
			continue // the pid was reused meanwhile
		}
		n++
		if kill != nil {
			kill(pid)
		}
	}
	return n, nil
}

// readStat is statAt (a test replaces it to fail one read).
var readStat = statAt

// statAt reads <dir>/stat: the state (field 3) and starttime (field 22).
func statAt(dir string) (string, uint64, error) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return "", 0, err
	}
	rparen := bytes.LastIndexByte(b, ')')
	if rparen < 0 {
		return "", 0, errors.New("malformed stat")
	}
	f := strings.Fields(string(b[rparen+1:]))
	if len(f) <= 19 {
		return "", 0, errors.New("malformed stat")
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return "", 0, errors.New("malformed stat starttime")
	}
	return f[0], start, nil
}

// ownedBy reports whether the process's real or effective uid (status
// "Uid:") is uid; without that line, the owner of its /proc directory.
func ownedBy(dir string, uid int) (bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return false, err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		rest, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 2 {
			break
		}
		want := strconv.Itoa(uid)
		return f[0] == want || f[1] == want, nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return false, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid, nil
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
