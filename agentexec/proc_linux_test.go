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

// reapJobProcesses kills a process carrying the job's markers and leaves
// one of another epoch alone.
func TestReapJobProcessesKillsMarkedOnly(t *testing.T) {
	start := func(epoch string) *exec.Cmd {
		c := exec.Command("sleep", "60")
		c.Env = []string{"SPAWN_AGENT_TERMINAL=a-reap", "SPAWN_JOB_EPOCH=" + epoch}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	mine, other := start("7"), start("8")
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	n, err := reapJobProcesses("a-reap", "7")
	if err != nil || n != 1 {
		t.Fatalf("reap = %d, %v; want 1", n, err)
	}
	if err := mine.Wait(); err == nil {
		t.Fatal("marked process exited cleanly instead of being killed")
	}
	if !processAlive(other.Process.Pid) {
		t.Fatal("another epoch's process was killed")
	}
	if n, _ := reapJobProcesses("a-reap", "7"); n != 0 {
		t.Fatalf("second scan found %d", n)
	}
}
