//go:build linux

package agentexec

import (
	"os/exec"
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
