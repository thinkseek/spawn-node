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

// The scan of a /proc for a launch's processes (reapJobProcessesAt): only
// files are read, so it runs, and is tested, over a fake /proc anywhere;
// the real one is Linux's (reapJobProcesses).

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
//     EPERM: not dumpable) is skipped when the process started before
//     q.MinStartTick (it predates the launch); otherwise it is decided by
//     undumpable (its ancestry, then for a jailed launch its PID
//     namespace and name), and one undecided may be the launch, whose
//     exit cannot be confirmed: an error;
//   - any other read failure is an error.
//
// A process whose start time changed between the reads is a reused pid
// and is left alone.
func reapJobProcessesAt(procDir string, uid int, q ReapQuery, kill func(pid int)) (int, error) {
	if len(q.Markers) == 0 {
		return 0, errors.New("reap: no launch identity")
	}
	ents, err := os.ReadDir(procDir)
	if err != nil {
		return 0, err
	}
	want := make([][]byte, len(q.Markers))
	for i, m := range q.Markers {
		want[i] = []byte(m)
	}
	selfDepth := nsDepth(filepath.Join(procDir, "self"))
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
		case errors.Is(err, fs.ErrPermission) && q.MinStartTick > 0 && start < q.MinStartTick:
			continue // predates the launch (a non-dumpable agent of the user's)
		case errors.Is(err, fs.ErrPermission):
			switch undumpable(procDir, pid, q, want, selfDepth) {
			case notOurs:
				continue
			case undecided:
				return n, fmt.Errorf("reap: pid %d environ: %w", pid, err)
			}
		case err != nil:
			return n, fmt.Errorf("reap: pid %d environ: %w", pid, err)
		case !hasEnv(env, want):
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

// ownership is what is known of an unreadable process's launch.
type ownership int

const (
	undecided ownership = iota
	ours                // a descendant of this launch
	notOurs             // another launch's, or no jailed launch's
)

// maxAncestors bounds the walk up a process's parents.
const maxAncestors = 64

// undumpable decides a process of the user's that started after the
// watermark and whose environment cannot be read (not dumpable):
//   - by its ancestry: the nearest parent whose environment can be read
//     and names a launch (SPAWN_LAUNCH=) makes it ours when that parent
//     holds every marker, another launch's when it names another one;
//   - else, for a jailed launch: in the host's PID namespace (NSpid as
//     deep as this process's own) nothing of the launch runs but bwrap,
//     so one under another name is not ours; bwrap itself, or one in a
//     nested PID namespace, stays undecided;
//   - else undecided (an unjailed launch, or no NSpid to read).
func undumpable(procDir string, pid int, q ReapQuery, want [][]byte, selfDepth int) ownership {
	if o := ancestry(procDir, pid, want); o != undecided {
		return o
	}
	if !q.Jailed || selfDepth == 0 {
		return undecided
	}
	dir := filepath.Join(procDir, strconv.Itoa(pid))
	comm, err := commAt(dir)
	if err != nil {
		return undecided
	}
	jail := q.JailComm
	if jail == "" {
		jail = "bwrap"
	}
	if nsDepth(dir) == selfDepth && comm != jail {
		return notOurs
	}
	return undecided
}

// ancestry walks pid's parents (PPid, at most maxAncestors, no cycle) to
// the nearest whose environment can be read and names a launch: ours
// when it holds every entry of want, notOurs when its SPAWN_LAUNCH is
// another; undecided when none does.
func ancestry(procDir string, pid int, want [][]byte) ownership {
	launch := launchEntry(want)
	seen := map[int]bool{pid: true}
	for i := 0; i < maxAncestors; i++ {
		p, err := ppidAt(filepath.Join(procDir, strconv.Itoa(pid)))
		if err != nil || p <= 1 || seen[p] {
			return undecided
		}
		seen[p], pid = true, p
		env, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "environ"))
		if err != nil {
			continue // not dumpable either (or gone): look further up
		}
		switch got := envValue(env, "SPAWN_LAUNCH="); {
		case got == nil:
			continue
		case hasEnv(env, want):
			return ours
		case launch != nil && !bytes.Equal(got, launch):
			return notOurs
		default:
			return undecided // this launch's nonce, not all of its markers
		}
	}
	return undecided
}

// launchEntry is want's SPAWN_LAUNCH= value (nil without one).
func launchEntry(want [][]byte) []byte {
	for _, w := range want {
		if v, ok := bytes.CutPrefix(w, []byte("SPAWN_LAUNCH=")); ok {
			return v
		}
	}
	return nil
}

// envValue is the value of the first entry of env starting with key (nil
// without one).
func envValue(env []byte, key string) []byte {
	for kv := range bytes.SplitSeq(env, []byte{0}) {
		if v, ok := bytes.CutPrefix(kv, []byte(key)); ok {
			return v
		}
	}
	return nil
}

// statusField is the first line of <dir>/status starting with key, cut
// after it (ok false without one).
func statusField(dir, key string) (string, bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return "", false, err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, key); ok {
			return rest, true, nil
		}
	}
	return "", false, nil
}

// ppidAt is the process's parent (status PPid:).
func ppidAt(dir string) (int, error) {
	v, ok, err := statusField(dir, "PPid:")
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, errors.New("no PPid")
	}
	return strconv.Atoi(strings.TrimSpace(v))
}

// nsDepth is how many PID namespaces the process is seen in (status
// NSpid:, one pid per namespace from this /proc's down); 0 when unknown.
func nsDepth(dir string) int {
	v, ok, err := statusField(dir, "NSpid:")
	if err != nil || !ok {
		return 0
	}
	return len(strings.Fields(v))
}

// commAt is the process's command name (stat, between the parentheses).
func commAt(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return "", err
	}
	l, r := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if l < 0 || r < l {
		return "", errors.New("malformed stat")
	}
	return string(b[l+1 : r]), nil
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
