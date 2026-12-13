package agentexec

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// fakeProc writes a /proc/<pid> entry: its state and start tick, its
// real/effective uid, and its environment (env "" with unreadable: mode
// 0; a nil env: no environ file).
func fakeProc(t *testing.T, root string, pid int, state string, start uint64, uid int, env []string, unreadable bool) {
	t.Helper()
	fakeProcess(t, root, fakeP{pid: pid, state: state, start: start, uid: uid, env: env, unreadable: unreadable})
}

// fakeP is a fake /proc/<pid>: fakeProc's fields, and its parent (stat
// field 4 and status PPid:, 0: none), command name ("" is "agent") and
// NSpid (nil: no such line).
type fakeP struct {
	pid, ppid  int
	comm       string
	state      string
	start      uint64
	uid        int
	env        []string
	unreadable bool
	nspid      []int
}

func fakeProcess(t *testing.T, root string, p fakeP) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(p.pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	comm := p.comm
	if comm == "" {
		comm = "agent"
	}
	stat := fmt.Sprintf("%d (%s) %s %d%s %d 0 0\n", p.pid, comm, p.state, p.ppid, strings.Repeat(" 0", 17), p.start)
	status := fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", comm, p.uid, p.uid, p.uid, p.uid)
	if p.ppid > 0 {
		status += fmt.Sprintf("PPid:\t%d\n", p.ppid)
	}
	if p.nspid != nil {
		ids := make([]string, len(p.nspid))
		for i, id := range p.nspid {
			ids[i] = strconv.Itoa(id)
		}
		status += "NSpid:\t" + strings.Join(ids, "\t") + "\n"
	}
	for name, body := range map[string]string{"stat": stat, "status": status} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if p.env == nil {
		return
	}
	mode := os.FileMode(0o600)
	if p.unreadable {
		mode = 0
	}
	if err := os.WriteFile(filepath.Join(dir, "environ"), []byte(strings.Join(p.env, "\x00")+"\x00"), mode); err != nil {
		t.Fatal(err)
	}
}

// P1-3: a process of the user whose environment cannot be read proves
// nothing of its launch and is skipped, never killed; one that predates the
// launch, another user's, a zombie and one gone mid-scan are skipped too,
// and only the launch's own marked processes are killed. A stat or status
// that cannot be read for another reason is still an error.
func TestReapJobProcessesAtCompleteness(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-0 files")
	}
	uid := os.Getuid()
	ids := []string{"SPAWN_JOB_ID=agent-a", "SPAWN_JOB_EPOCH=7", "SPAWN_LAUNCH=n1"}
	const min = 50_000
	scan := func(build func(root string)) (int, []int, error) {
		root := t.TempDir()
		build(root)
		var killed []int
		n, err := reapJobProcessesAt(root, uid, ReapQuery{Markers: ids, MinStartTick: min}, func(pid int) { killed = append(killed, pid) })
		return n, killed, err
	}
	n, killed, err := scan(func(root string) {
		fakeProc(t, root, 100, "S", min+10, uid, ids, false)                 // the launch
		fakeProc(t, root, 101, "S", min+10, uid+1, ids, false)               // another user's
		fakeProc(t, root, 102, "Z", min+10, uid, ids, false)                 // a zombie
		fakeProc(t, root, 103, "S", min-10, uid, []string{"X=1"}, true)      // predates the launch, not dumpable
		fakeProc(t, root, 104, "S", min+10, uid, nil, false)                 // gone before its environ was read
		fakeProc(t, root, 105, "S", min+10, uid, []string{"OTHER=1"}, false) // not this launch
		_ = os.MkdirAll(filepath.Join(root, "106"), 0o755)                   // gone before its stat was read
		_ = os.MkdirAll(filepath.Join(root, "self"), 0o755)
	})
	if err != nil || n != 1 || len(killed) != 1 || killed[0] != 100 {
		t.Fatalf("scan = %d %v %v; want only pid 100", n, killed, err)
	}
	for name, build := range map[string]func(string){
		"unreadable stat": func(root string) {
			fakeProc(t, root, 201, "S", min+10, uid, ids, false)
			_ = os.Chmod(filepath.Join(root, "201", "stat"), 0)
		},
		"unreadable status": func(root string) {
			fakeProc(t, root, 202, "S", min+10, uid, ids, false)
			_ = os.Chmod(filepath.Join(root, "202", "status"), 0)
		},
	} {
		if n, _, err := scan(build); err == nil {
			t.Errorf("%s: scan claimed complete (%d found)", name, n)
		}
	}
	// No watermark (no /proc clock): an unreadable environ of the user's
	// is still skipped, never killed.
	root := t.TempDir()
	fakeProc(t, root, 300, "S", 1, uid, ids, true)
	var skipped []int
	if n, err := reapJobProcessesAt(root, uid, ReapQuery{Markers: ids}, func(pid int) { skipped = append(skipped, pid) }); err != nil || n != 0 || len(skipped) != 0 {
		t.Fatalf("without a watermark: %d %v %v; want a skip", n, skipped, err)
	}
}

// A shared host runs other jobs' sandboxes and the user's own login
// sessions, whose environments this user cannot read: they must not abort
// the reap, and must never be killed, while the launch's own marked
// processes still are.
func TestReapJobProcessesAtSkipsUnreadableProcesses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-0 files")
	}
	uid := os.Getuid()
	ids := []string{"SPAWN_JOB_ID=agent-a", "SPAWN_JOB_EPOCH=7", "SPAWN_LAUNCH=n1"}
	const min = 50_000
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "self"), 0o755)
	fakeProc(t, root, 100, "S", min+10, uid, ids, false)
	// Unreadable, started after the watermark, of the user's, and of no
	// launch the scan can name: another job's sandbox, a login session.
	fakeProcess(t, root, fakeP{pid: 200, ppid: 1, comm: "bwrap", state: "S", start: min + 10, uid: uid, env: []string{"SECRET=x"}, unreadable: true})
	fakeProcess(t, root, fakeP{pid: 201, ppid: 1, comm: "sshd", state: "S", start: min + 20, uid: uid, env: []string{"SECRET=y"}, unreadable: true})
	for round := 1; round <= 2; round++ {
		var killed []int
		n, err := reapJobProcessesAt(root, uid, ReapQuery{Markers: ids, MinStartTick: min}, func(pid int) { killed = append(killed, pid) })
		if err != nil || n != 1 || !slices.Equal(killed, []int{100}) {
			t.Fatalf("round %d: %d %v %v; want only pid 100", round, n, killed, err)
		}
	}
}

// P1-3: a process carrying all three launch markers whose stat then
// cannot be read again for a reason other than its exit fails the scan:
// its exit is not confirmed.
func TestReapJobProcessesAtRecheckError(t *testing.T) {
	uid := os.Getuid()
	ids := []string{"SPAWN_JOB_ID=agent-a", "SPAWN_JOB_EPOCH=7", "SPAWN_LAUNCH=n1"}
	root := t.TempDir()
	fakeProc(t, root, 400, "S", 100, uid, ids, false)
	reads := 0
	readStat = func(dir string) (procStatus, error) {
		if filepath.Base(dir) == "400" {
			if reads++; reads == 2 {
				return procStatus{}, syscall.EIO
			}
		}
		return statAt(dir)
	}
	t.Cleanup(func() { readStat = statAt })
	n, err := reapJobProcessesAt(root, uid, ReapQuery{Markers: ids}, nil)
	if err == nil || !errors.Is(err, syscall.EIO) {
		t.Fatalf("recheck failure: %d %v, want an EIO error", n, err)
	}
	// Gone at the recheck (ENOENT) is no error: it exited.
	reads = 0
	readStat = func(dir string) (procStatus, error) {
		if filepath.Base(dir) == "400" {
			if reads++; reads == 2 {
				return procStatus{}, fs.ErrNotExist
			}
		}
		return statAt(dir)
	}
	if n, err := reapJobProcessesAt(root, uid, ReapQuery{Markers: ids}, nil); err != nil || n != 0 {
		t.Fatalf("exited at the recheck: %d %v", n, err)
	}
}

// Soak F-17: a jailed launch (bwrap --unshare-pid) is settled although
// processes of the user's that started after it cannot be read (not
// dumpable): one whose parents show it is this launch's is killed; one
// whose parents name another launch, or one in the host's PID namespace
// under a name other than bwrap's, is not this launch's. bwrap itself, a
// nested-namespace process of unknown parentage, and any of them for an
// unjailed launch, are skipped: nothing proves them this launch's, and a
// reap the shared host's other processes must not fail never kills them.
func TestReapJailedUndumpableOwnership(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-0 files")
	}
	uid := os.Getuid()
	ids := []string{"SPAWN_JOB_ID=agent-a", "SPAWN_JOB_EPOCH=7", "SPAWN_LAUNCH=n1"}
	other := []string{"SPAWN_JOB_ID=agent-b", "SPAWN_JOB_EPOCH=3", "SPAWN_LAUNCH=n2"}
	const min = 50_000
	undumpable := []string{"SECRET=x"}
	host := func(pid int) []int { return []int{pid} }
	jailed := func(pid, inner int) []int { return []int{pid, inner} }
	scan := func(q ReapQuery, ps ...fakeP) (int, []int, error) {
		root := t.TempDir()
		fakeProcess(t, root, fakeP{pid: 9999, ppid: 1, state: "S", start: 1, uid: uid, nspid: host(9999)})
		os.Rename(filepath.Join(root, "9999"), filepath.Join(root, "self"))
		for _, p := range ps {
			if p.state == "" {
				p.state = "S"
			}
			p.uid = uid
			fakeProcess(t, root, p)
		}
		var killed []int
		n, err := reapJobProcessesAt(root, uid, q, func(pid int) { killed = append(killed, pid) })
		return n, killed, err
	}
	q := ReapQuery{Markers: ids, MinStartTick: min, Jailed: true, JailComm: "bwrap"}
	// 1. An unrelated undumpable host process (spawn, ssh-agent): skipped.
	n, killed, err := scan(q, fakeP{pid: 30, ppid: 1, comm: "spawn", start: 70_000, env: undumpable, unreadable: true, nspid: host(30)})
	if err != nil || n != 0 || len(killed) != 0 {
		t.Fatalf("unrelated host process: n=%d killed=%v %v", n, killed, err)
	}
	// 2. A sibling jail's undumpable child: its parents name n2.
	n, killed, err = scan(q,
		fakeP{pid: 40, ppid: 1, start: 60_000, env: other, nspid: host(40)},
		fakeP{pid: 41, ppid: 40, comm: "bwrap", start: 60_001, env: undumpable, unreadable: true, nspid: host(41)},
		fakeP{pid: 42, ppid: 41, comm: "claude", start: 60_002, env: undumpable, unreadable: true, nspid: jailed(42, 2)})
	if err != nil || n != 0 || len(killed) != 0 {
		t.Fatalf("sibling jail: n=%d killed=%v %v", n, killed, err)
	}
	// 3. This jail's undumpable bwrap and inner child: found and killed.
	n, killed, err = scan(q,
		fakeP{pid: 20, ppid: 1, start: 60_000, env: ids, nspid: host(20)},
		fakeP{pid: 21, ppid: 20, comm: "bwrap", start: 60_001, env: undumpable, unreadable: true, nspid: host(21)},
		fakeP{pid: 22, ppid: 21, comm: "claude", start: 60_002, env: undumpable, unreadable: true, nspid: jailed(22, 2)})
	if err != nil || n != 3 || !slices.Equal(killed, []int{20, 21, 22}) {
		t.Fatalf("own jail: n=%d killed=%v %v", n, killed, err)
	}
	// 4. bwrap of unknown parentage in the host namespace: skipped.
	skips := func(name string, q ReapQuery, ps ...fakeP) {
		t.Helper()
		if n, killed, err := scan(q, ps...); err != nil || n != 0 || len(killed) != 0 {
			t.Errorf("%s: n=%d killed=%v %v; want a skip", name, n, killed, err)
		}
	}
	skips("an unknown bwrap", q, fakeP{pid: 50, ppid: 1, comm: "bwrap", start: 70_000, env: undumpable, unreadable: true, nspid: host(50)})
	// A nested-namespace process of unknown parentage: skipped.
	skips("an unknown jailed process", q, fakeP{pid: 51, ppid: 1, comm: "claude", start: 70_000, env: undumpable, unreadable: true, nspid: jailed(51, 2)})
	// A jail named otherwise (JailComm): its name, not bwrap's, is skipped.
	qc := q
	qc.JailComm = "bwrap-1.9"
	skips("the configured jail name", qc, fakeP{pid: 52, ppid: 1, comm: "bwrap-1.9", start: 70_000, env: undumpable, unreadable: true, nspid: host(52)})
	// This launch's nonce on a parent without all of its markers: not
	// proof either way (a nested-namespace child of it is skipped).
	skips("a parent with this nonce but other markers", q,
		fakeP{pid: 60, ppid: 1, start: 60_000, env: []string{"SPAWN_JOB_ID=agent-z", "SPAWN_JOB_EPOCH=7", "SPAWN_LAUNCH=n1"}, nspid: host(60)},
		fakeP{pid: 61, ppid: 60, comm: "claude", start: 60_001, env: undumpable, unreadable: true, nspid: jailed(61, 2)})
	// No JailComm: bwrap's own name, which is skipped.
	qd := q
	qd.JailComm = ""
	skips("bwrap with the default jail name", qd, fakeP{pid: 53, ppid: 1, comm: "bwrap", start: 70_000, env: undumpable, unreadable: true, nspid: host(53)})
	// 5. Unjailed: the unrelated host process is skipped too.
	unjailed := ReapQuery{Markers: ids, MinStartTick: min}
	skips("unjailed", unjailed, fakeP{pid: 30, ppid: 1, comm: "spawn", start: 70_000, env: undumpable, unreadable: true, nspid: host(30)})
	// Jailed but without NSpid (an old kernel, or no self entry): as unjailed.
	root := t.TempDir()
	fakeProcess(t, root, fakeP{pid: 30, ppid: 1, comm: "spawn", state: "S", start: 70_000, uid: uid, env: undumpable, unreadable: true})
	var skipped []int
	if n, err := reapJobProcessesAt(root, uid, q, func(pid int) { skipped = append(skipped, pid) }); err != nil || n != 0 || len(skipped) != 0 {
		t.Fatalf("no NSpid: %d %v %v; want a skip", n, skipped, err)
	}
}

// Soak F-17: the jail's command name is what the kernel keeps of the
// bwrap binary's name (15 bytes), and a launch's record carries the jail
// so a scan after a restart decides as the first did.
func TestJailCommAndRecordedReapQuery(t *testing.T) {
	if got := jailComm("/usr/bin/bwrap"); got != "bwrap" {
		t.Fatalf("jailComm %q", got)
	}
	if got := jailComm("/opt/x/bubblewrap-sandboxed"); got != "bubblewrap-sand" {
		t.Fatalf("jailComm cut %q", got)
	}
	if got := jailComm("/opt/x/abcdefghijklmnop"); got != "abcdefghijklmno" {
		t.Fatalf("jailComm of 16 bytes %q", got)
	}
	j := &Job{g: &proto.Grant{JobID: "a", LeaseEpoch: 2}, launch: "n", r2: &r2{jail: &Jail{Bwrap: "/usr/bin/bwrap"}}}
	if rec := j.record(); !rec.Jailed || rec.JailComm != "bwrap" {
		t.Fatalf("a jailed job's record %+v", rec)
	}
	if rec := (&Job{g: &proto.Grant{JobID: "a", LeaseEpoch: 2}, launch: "n", r2: &r2{}}).record(); rec.Jailed || rec.JailComm != "" {
		t.Fatalf("an unjailed job's record %+v", rec)
	}
	r := launchRecord{JobID: "a", LeaseEpoch: 2, Launch: "n", MinStartTick: 9, Jailed: true, JailComm: "bwrap"}
	b, _ := json.Marshal(r)
	var back launchRecord
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if q := back.reapQuery(); !q.Jailed || q.JailComm != "bwrap" || q.MinStartTick != 9 || len(q.Markers) != 3 {
		t.Fatalf("recorded query %+v (%s)", q, b)
	}
}

// Review round 22 (P2-1): a parent's pid may be reused while the scan
// walks up. A "parent" younger than its child is a reused pid: no
// decision (an undumpable child of it fails closed, never killed nor
// left). A decision stands only if the parent and every child walked
// read the same again after the environment was read.
func TestReapAncestryRefusesReusedParents(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-0 files")
	}
	uid := os.Getuid()
	ids := []string{"SPAWN_JOB_ID=agent-a", "SPAWN_JOB_EPOCH=7", "SPAWN_LAUNCH=n1"}
	other := []string{"SPAWN_JOB_ID=agent-b", "SPAWN_JOB_EPOCH=3", "SPAWN_LAUNCH=n2"}
	undumpable := []string{"SECRET=x"}
	q := ReapQuery{Markers: ids, MinStartTick: 50_000, Jailed: true}
	build := func(parentEnv []string, parentStart uint64) string {
		root := t.TempDir()
		fakeProcess(t, root, fakeP{pid: 9999, ppid: 1, state: "S", start: 1, uid: uid, nspid: []int{9999}})
		os.Rename(filepath.Join(root, "9999"), filepath.Join(root, "self"))
		fakeProcess(t, root, fakeP{pid: 20, ppid: 1, state: "S", start: parentStart, uid: uid, env: parentEnv, nspid: []int{20}})
		fakeProcess(t, root, fakeP{pid: 21, ppid: 20, comm: "bwrap", state: "S", start: 60_001, uid: uid, env: undumpable, unreadable: true, nspid: []int{21}})
		fakeProcess(t, root, fakeP{pid: 22, ppid: 21, comm: "claude", state: "S", start: 60_002, uid: uid, env: undumpable, unreadable: true, nspid: []int{22, 2}})
		return root
	}
	want := [][]byte{[]byte(ids[0]), []byte(ids[1]), []byte(ids[2])}
	// The parents as they are: decided.
	if o := ancestry(build(ids, 60_000), 22, 60_002, want); o != ours {
		t.Fatalf("own launch: %v", o)
	}
	if o := ancestry(build(other, 60_000), 22, 60_002, want); o != notOurs {
		t.Fatalf("sibling launch: %v", o)
	}
	// The process itself not the one the scan read (its start differs), or
	// its parent a zombie: undecided.
	if o := ancestry(build(ids, 60_000), 22, 60_001, want); o != undecided {
		t.Fatalf("another process at the pid decided %v", o)
	}
	zroot := build(ids, 60_000)
	zstat := fmt.Sprintf("21 (bwrap) Z 20%s 60001 0 0\n", strings.Repeat(" 0", 17))
	if err := os.WriteFile(filepath.Join(zroot, "21", "stat"), []byte(zstat), 0o644); err != nil {
		t.Fatal(err)
	}
	if o := ancestry(zroot, 22, 60_002, want); o != undecided {
		t.Fatalf("a zombie parent decided %v", o)
	}
	// A reused parent pid (started after its child): undecided either
	// way, and the scan skips it (no kill).
	for _, env := range [][]string{ids, other} {
		root := build(env, 70_000)
		if o := ancestry(root, 22, 60_002, want); o != undecided {
			t.Fatalf("a reused parent decided %v", o)
		}
		var killed []int
		if _, err := reapJobProcessesAt(root, uid, q, func(pid int) { killed = append(killed, pid) }); err != nil || slices.Contains(killed, 22) {
			t.Fatalf("a reused parent: killed %v, %v", killed, err)
		}
	}
	// Changed at the recheck: the deciding parent's start, an
	// intermediate child's parent or start.
	// (Reads before the recheck: 20 once, 21 twice, 22 once.)
	for _, c := range []struct {
		name  string
		pid   string
		after int
		edit  func(procStatus) procStatus
	}{
		{"the parent's start", "20", 1, func(s procStatus) procStatus { s.start++; return s }},
		{"the parent a zombie", "20", 1, func(s procStatus) procStatus { s.state = "Z"; return s }},
		{"a child's parent", "21", 2, func(s procStatus) procStatus { s.ppid = 77; return s }},
		{"a child's start", "21", 2, func(s procStatus) procStatus { s.start++; return s }},
		{"an intermediate parent a zombie", "21", 2, func(s procStatus) procStatus { s.state = "Z"; return s }},
		{"the process's own parent", "22", 1, func(s procStatus) procStatus { s.ppid = 77; return s }},
	} {
		root := build(ids, 60_000)
		reads := map[string]int{}
		readStat = func(dir string) (procStatus, error) {
			st, err := statAt(dir)
			b := filepath.Base(dir)
			if reads[b]++; b == c.pid && reads[b] > c.after && err == nil {
				st = c.edit(st)
			}
			return st, err
		}
		o := ancestry(root, 22, 60_002, want)
		readStat = statAt
		if o != undecided {
			t.Errorf("%s changed at the recheck: %v", c.name, o)
		}
	}
}
