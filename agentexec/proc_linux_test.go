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
