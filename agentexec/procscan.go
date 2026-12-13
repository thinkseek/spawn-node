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
// reports how many it found:
//   - a process gone mid-scan (ENOENT, ESRCH) or a zombie is skipped, as
//     is another user's (neither its real nor its effective uid is uid);
//   - an environment uid's own process does not let it read (EACCES,
//     EPERM: not dumpable) proves nothing of its launch, so it is
//     skipped: never killed, never an error. One that started before
//     q.MinStartTick predates the launch anyway; after it, the process is
//     killed only when undumpable (its ancestry, then for a jailed launch
//     its PID namespace and name) shows it is this launch's. Another
//     job's sandbox or a login session of the user's, which a shared host
//     starts at any time, must not fail the reap;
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
		st, err := readStat(dir)
		state, start := st.state, st.start
		if vanished(err) {
			continue
		}
		if err != nil {
			return n, fmt.Errorf("reap: pid %d stat: %w", pid, err)
		}
		if exited(state) {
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
			if undumpable(procDir, pid, start, q, want, selfDepth) != ours {
				continue // not this launch's, or no proof: never killed
			}
		case err != nil:
			return n, fmt.Errorf("reap: pid %d environ: %w", pid, err)
		case !hasEnv(env, want):
			continue
		}
		again, err := readStat(dir)
		switch {
		case vanished(err):
			continue // exited meanwhile
		case err != nil:
			return n, fmt.Errorf("reap: pid %d recheck stat: %w", pid, err)
		case again.start != start:
			continue // the pid was reused meanwhile
		}
		n++
		if kill != nil {
			kill(pid)
		}
	}
	return n, nil
}

// ownership is what is known of an unreadable process's launch: only ours
// is killed; undecided is skipped (nothing proves it is this launch's).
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
//   - else undecided (an unjailed launch, or no NSpid to read): skipped.
func undumpable(procDir string, pid int, start uint64, q ReapQuery, want [][]byte, selfDepth int) ownership {
	if o := ancestry(procDir, pid, start, want); o != undecided {
		return o
	}
	if !q.Jailed || selfDepth == 0 {
		return undecided
	}
	dir := procPath(procDir, pid)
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

// ancestry walks pid's parents (stat's ppid, at most maxAncestors, no
// cycle) to the nearest whose environment can be read and names a
// launch: ours when it holds every entry of want, notOurs when its
// SPAWN_LAUNCH is another; undecided when none does. pid is the process
// that started at start. A pid read for a parent may have been reused:
// a parent is trusted only while not a zombie and not started after its
// child, and a decision only if every hop walked (each child's start and
// parent, the deciding parent's start) reads the same again after its
// environment was read (stableChain).
func ancestry(procDir string, pid int, start uint64, want [][]byte) ownership {
	launch := launchEntry(want)
	seen := map[int]bool{pid: true}
	var chain []ancestryHop
	for i := 0; i < maxAncestors; i++ {
		cur, err := readStat(procPath(procDir, pid))
		if err != nil || cur.start != start || cur.ppid <= 1 || seen[cur.ppid] {
			return undecided
		}
		p := cur.ppid
		par, err := readStat(procPath(procDir, p))
		if err != nil || exited(par.state) || par.start > start {
			return undecided // gone, dying, or a reused pid (younger than its child)
		}
		chain = append(chain, ancestryHop{child: pid, parent: p, childStart: start})
		seen[p], pid, start = true, p, par.start
		env, err := os.ReadFile(filepath.Join(procPath(procDir, p), "environ"))
		if err != nil {
			continue // not dumpable either (or gone): look further up
		}
		var o ownership
		switch got := envValue(env, "SPAWN_LAUNCH="); {
		case got == nil:
			continue
		case hasEnv(env, want):
			o = ours
		case launch != nil && !bytes.Equal(got, launch):
			o = notOurs
		default:
			return undecided // this launch's nonce, not all of its markers
		}
		if !stableChain(procDir, chain, p, par.start) {
			return undecided
		}
		return o
	}
	return undecided
}

// ancestryHop is one step of ancestry: child, started at childStart, had
// parent as its parent.
type ancestryHop struct {
	child, parent int
	childStart    uint64
}

// stableChain reports every hop of chain still as read (each child alive,
// with its start and parent) and the deciding parent p still alive with
// its start.
func stableChain(procDir string, chain []ancestryHop, p int, pStart uint64) bool {
	again, err := readStat(procPath(procDir, p))
	if err != nil || exited(again.state) || again.start != pStart {
		return false
	}
	for _, h := range chain {
		c, err := readStat(procPath(procDir, h.child))
		if err != nil || exited(c.state) || c.start != h.childStart || c.ppid != h.parent {
			return false
		}
	}
	return true
}

// procPath is pid's directory in procDir.
func procPath(procDir string, pid int) string { return filepath.Join(procDir, strconv.Itoa(pid)) }

// exited reports a stat state of a process that runs nothing (a zombie,
// or one being torn down).
func exited(state string) bool { return state == "Z" || state == "X" || state == "x" }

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

// procStatus is what statAt reads of a process.
type procStatus struct {
	state string // field 3
	ppid  int    // field 4
	start uint64 // field 22, starttime
}

// readStat is statAt (a test replaces it to fail one read).
var readStat = statAt

// statAt reads <dir>/stat: the state, parent and starttime.
func statAt(dir string) (procStatus, error) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return procStatus{}, err
	}
	rparen := bytes.LastIndexByte(b, ')')
	if rparen < 0 {
		return procStatus{}, errors.New("malformed stat")
	}
	f := strings.Fields(string(b[rparen+1:]))
	if len(f) <= 19 {
		return procStatus{}, errors.New("malformed stat")
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return procStatus{}, errors.New("malformed stat ppid")
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return procStatus{}, errors.New("malformed stat starttime")
	}
	return procStatus{state: f[0], ppid: ppid, start: start}, nil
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
