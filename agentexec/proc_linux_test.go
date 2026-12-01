//go:build linux

package agentexec

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A real unreaped zombie child: kill(pid, 0) succeeds and its starttime is
// unchanged, yet it runs nothing; liveness must say gone.
func TestProcessAliveRejectsZombie(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	reaped := false
	defer func() {
		if !reaped {
			_ = cmd.Wait()
		}
	}()
	start, ok := processStartID(pid)
	if !ok {
		t.Fatal("no start id for a fresh child")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !processExited(pid) {
		if time.Now().After(deadline) {
			t.Fatal("child never became a zombie")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cur, ok := processStartID(pid); !ok || cur != start {
		t.Fatalf("zombie start id %q %v, want unchanged %q", cur, ok, start)
	}
	if processAlive(pid) {
		t.Fatal("zombie reported alive")
	}
	_ = cmd.Wait()
	reaped = true
}

// P1-2: reapJobProcesses kills only the launch whose identity it is given:
// another job sharing the terminal name and the epoch (another job id and
// launch nonce) is left alone, as is the same job's other epoch.
func TestReapJobProcessesKillsOwnLaunchOnly(t *testing.T) {
	start := func(job, epoch, launch string) *exec.Cmd {
		c := exec.Command("sleep", "60")
		c.Env = []string{"SPAWN_AGENT_TERMINAL=shared", "SPAWN_JOB_ID=" + job, "SPAWN_JOB_EPOCH=" + epoch, "SPAWN_LAUNCH=" + launch}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	q := ReapQuery{Markers: []string{"SPAWN_JOB_ID=agent-a", "SPAWN_JOB_EPOCH=7", "SPAWN_LAUNCH=n1"}, MinStartTick: procTicksNow()}
	mine := start("agent-a", "7", "n1")
	sameTermEpoch := start("agent-b", "7", "n2")
	otherEpoch := start("agent-a", "8", "n3")
	defer func() {
		for _, c := range []*exec.Cmd{sameTermEpoch, otherEpoch} {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
	}()
	n, err := reapJobProcesses(q)
	if err != nil || n != 1 {
		t.Fatalf("reap = %d, %v; want 1", n, err)
	}
	if err := mine.Wait(); err == nil {
		t.Fatal("marked process exited cleanly instead of being killed")
	}
	for name, c := range map[string]*exec.Cmd{"same terminal and epoch": sameTermEpoch, "other epoch": otherEpoch} {
		if !processAlive(c.Process.Pid) {
			t.Fatalf("%s: killed", name)
		}
	}
	if n, err := reapJobProcesses(q); n != 0 || err != nil {
		t.Fatalf("second scan found %d (%v)", n, err)
	}
	if _, err := reapJobProcesses(ReapQuery{}); err == nil {
		t.Fatal("an empty identity matched everything")
	}
	if procTicksNow() == 0 {
		t.Fatal("no /proc clock")
	}
}

// fakeProc writes a /proc/<pid> entry: its state and start tick, its
// real/effective uid, and its environment (env "" with unreadable: mode
// 0; a nil env: no environ file).
func fakeProc(t *testing.T, root string, pid int, state string, start uint64, uid int, env []string, unreadable bool) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (agent) %s%s %d 0 0\n", pid, state, strings.Repeat(" 0", 18), start)
	status := fmt.Sprintf("Name:\tagent\nUid:\t%d\t%d\t%d\t%d\n", uid, uid, uid, uid)
	for name, body := range map[string]string{"stat": stat, "status": status} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if env == nil {
		return
	}
	mode := os.FileMode(0o600)
	if unreadable {
		mode = 0
	}
	if err := os.WriteFile(filepath.Join(dir, "environ"), []byte(strings.Join(env, "\x00")+"\x00"), mode); err != nil {
		t.Fatal(err)
	}
}

// P1-3: the scan is complete or an error. A process of the user that may
// be the launch and whose environment cannot be read fails the scan (its
// exit cannot be confirmed); one that predates the launch, another user's,
// a zombie and one gone mid-scan are skipped.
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
		n, err := reapJobProcessesAt(root, uid, min, ids, func(pid int) { killed = append(killed, pid) })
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
		"unreadable environ of a process started after the watermark": func(root string) {
			fakeProc(t, root, 200, "S", min+10, uid, ids, true)
		},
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
	// is never assumed to predate the launch.
	root := t.TempDir()
	fakeProc(t, root, 300, "S", 1, uid, ids, true)
	if _, err := reapJobProcessesAt(root, uid, 0, ids, nil); err == nil {
		t.Fatal("without a watermark an unreadable process was skipped")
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
	readStat = func(dir string) (string, uint64, error) {
		if filepath.Base(dir) == "400" {
			if reads++; reads == 2 {
				return "", 0, syscall.EIO
			}
		}
		return statAt(dir)
	}
	t.Cleanup(func() { readStat = statAt })
	n, err := reapJobProcessesAt(root, uid, 0, ids, nil)
	if err == nil || !errors.Is(err, syscall.EIO) {
		t.Fatalf("recheck failure: %d %v, want an EIO error", n, err)
	}
	// Gone at the recheck (ENOENT) is no error: it exited.
	reads = 0
	readStat = func(dir string) (string, uint64, error) {
		if filepath.Base(dir) == "400" {
			if reads++; reads == 2 {
				return "", 0, fs.ErrNotExist
			}
		}
		return statAt(dir)
	}
	if n, err := reapJobProcessesAt(root, uid, 0, ids, nil); err != nil || n != 0 {
		t.Fatalf("exited at the recheck: %d %v", n, err)
	}
}
