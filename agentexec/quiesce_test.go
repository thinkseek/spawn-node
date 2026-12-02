package agentexec

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Review rounds 25 (P2-1) and 26 (P2-1): before the hand-back, every
// process the engine left in the jail's PID namespace is killed and waited
// for. The jail's layout is bwrap's (--unshare-pid --proc /proc): self is
// 2, /proc/self names 2, NSpid is "2" (that /proc's own namespace only).
// A /proc of an outer namespace (self named by its pid there, NSpid of
// two pids) and the host's namespace are left alone: nothing killed.
func TestQuiesceOnlyInNestedPIDNamespace(t *testing.T) {
	mk := func(selfLink string, selfPid int, nspid []int) string {
		proc := t.TempDir()
		fakeProcess(t, proc, fakeP{pid: 1, state: "S", nspid: []int{1}})
		fakeProcess(t, proc, fakeP{pid: selfPid, state: "R", nspid: nspid})
		fakeProcess(t, proc, fakeP{pid: 3, state: "S", nspid: []int{3}}) // left by the engine
		fakeProcess(t, proc, fakeP{pid: 9, state: "Z", nspid: []int{9}}) // dead already
		if err := os.Symlink(selfLink, filepath.Join(proc, "self")); err != nil {
			t.Fatal(err)
		}
		return proc
	}
	for _, c := range []struct {
		name    string
		link    string
		linkPid int
		nspid   []int
		self    int
	}{
		{"an outer /proc", "48123", 48123, []int{48123, 2}, 2},
		{"the host namespace", "1234", 1234, []int{1234}, 1234},
		{"pid 2 by NSpid only", "2", 2, []int{2}, 7},
		{"self named 2, NSpid not 2", "2", 2, []int{5}, 2},
	} {
		proc := mk(c.link, c.linkPid, c.nspid)
		acted, err := quiesceAt(proc, c.self, func() error { t.Fatalf("%s: killed", c.name); return nil }, time.Second)
		if acted || err != nil {
			t.Fatalf("%s: %v %v", c.name, acted, err)
		}
	}
	// bwrap's layout: the leftover process 3 is killed (here: becomes a
	// zombie) and waited for.
	proc := mk("2", 2, []int{2})
	kills := 0
	acted, err := quiesceAt(proc, 2, func() error {
		kills++
		fakeProcess(t, proc, fakeP{pid: 3, state: "Z", nspid: []int{3}})
		return nil
	}, 5*time.Second)
	if !acted || err != nil || kills == 0 {
		t.Fatalf("jail: %v %v (kills %d)", acted, err, kills)
	}
	// One that never dies: an error, never a hand-back over it.
	proc = mk("2", 2, []int{2})
	if acted, err := quiesceAt(proc, 2, func() error { return nil }, 50*time.Millisecond); !acted || err == nil {
		t.Fatalf("a process still alive passed: %v %v", acted, err)
	}
}
