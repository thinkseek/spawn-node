package agentexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// quiesceAt stops every process the engine left in the jail before the
// hand-back reads the workspace (none may change it after the check). It
// acts only inside the jail's own PID namespace, with procDir that
// namespace's /proc (bwrap --unshare-pid --proc /proc: bwrap's init is 1,
// agent-wrap 2): self is 2, procDir/self names 2 and its NSpid's last pid
// is 2. In the host's namespace no process of ours is ever 2 (kthreadd
// is), and a /proc of an outer namespace names self by another pid: both
// left alone, never a kill outside the jail. There killAll (kill(-1):
// every process of the namespace but its init and this one) ends them,
// and it waits until no other process but 1 is alive in procDir (zombies
// are dead: their parent, init, reaps them). One still alive after
// timeout is an error.
func quiesceAt(procDir string, self int, killAll func() error, timeout time.Duration) (bool, error) {
	if self != 2 {
		return false, nil
	}
	link, err := os.Readlink(filepath.Join(procDir, "self"))
	if err != nil {
		return false, fmt.Errorf("quiesce: %w", err)
	}
	if link != "2" {
		return false, nil // a /proc of another namespace
	}
	v, ok, err := statusField(filepath.Join(procDir, "self"), "NSpid:")
	if err != nil {
		return false, fmt.Errorf("quiesce: %w", err)
	}
	f := strings.Fields(v)
	if !ok || len(f) < 1 || f[len(f)-1] != "2" {
		return false, nil
	}
	if err := killAll(); err != nil && !errors.Is(err, syscall.ESRCH) {
		return true, fmt.Errorf("quiesce: kill: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		alive, err := othersAlive(procDir, self)
		if err != nil {
			return true, fmt.Errorf("quiesce: %w", err)
		}
		if len(alive) == 0 {
			return true, nil
		}
		if time.Now().After(deadline) {
			return true, fmt.Errorf("quiesce: still alive after %v: %v", timeout, alive)
		}
		_ = killAll() // one forked meanwhile
		time.Sleep(10 * time.Millisecond)
	}
}

// othersAlive is every process in procDir but 1 and self not exited.
func othersAlive(procDir string, self int) ([]int, error) {
	ents, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == self {
			continue
		}
		st, err := statAt(procPath(procDir, pid))
		switch {
		case vanished(err):
		case err != nil:
			return nil, err
		case !exited(st.state):
			out = append(out, pid)
		}
	}
	return out, nil
}
