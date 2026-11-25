package executor

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/thinkseek/spawn-node/internal/testrepo"
)

// TestLeftoverGroupKilledBeforeRelease: a gate that exits 0 but leaves a
// background child in its process group (holding the job's namespace, and
// so its tmpfs, on Linux) gets that child SIGKILLed after the gate exits,
// and the child is gone before the job's tmpfs budget and slot return.
func TestLeftoverGroupKilledBeforeRelease(t *testing.T) {
	h := newHarness(t)
	pidFile := filepath.Join(t.TempDir(), "bg.pid")
	script := fmt.Sprintf(`#!/bin/sh
sleep 300 </dev/null >/dev/null 2>&1 &
echo $! >'%s'
echo "| left a child behind"
exit 0
`, pidFile)
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: script, Exec: true}})

	type seen struct {
		pid      int
		alive    bool
		reserved bool
		slotHeld bool
	}
	var mu sync.Mutex
	var at *seen
	total := h.exec.cfg.Budget.Free()
	h.exec.beforeRelease = func(j *Job) {
		s := &seen{}
		if b, err := os.ReadFile(pidFile); err == nil {
			s.pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		s.alive = s.pid > 0 && syscall.Kill(s.pid, 0) == nil
		s.reserved = h.exec.cfg.Budget.Free() < total
		h.exec.mu.Lock()
		s.slotHeld = h.exec.slots[j.slot]
		h.exec.mu.Unlock()
		mu.Lock()
		at = s
		mu.Unlock()
	}
	g := h.grant(1, ctl, 60, nil)
	jj, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	j := jj.(*Job)
	h.wait(j)
	mu.Lock()
	s := at
	mu.Unlock()
	if s == nil || s.pid <= 0 {
		t.Fatalf("the gate's background child was never seen: %+v\n%s", s, h.logs.String())
	}
	if s.alive {
		// Only a child seen alive is ours to kill: a dead one's pid may
		// already belong to another process (another test binary's).
		_ = syscall.Kill(s.pid, syscall.SIGKILL)
	}
	if !s.reserved || !s.slotHeld {
		t.Fatalf("the hook ran after the budget or the slot returned: %+v", s)
	}
	if s.alive {
		t.Fatalf("background child %d still alive when the budget and slot were about to return", s.pid)
	}
	if code := j.ExitCode(); code != 0 {
		t.Fatalf("exit %d", code)
	}
}
