package agentexec

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Review round 25 (P2-1): before the hand-back, every process the engine
// left in the jail's PID namespace is killed and waited for; outside a
// nested PID namespace (or as any pid but 2) nothing is ever killed.
func TestQuiesceOnlyInNestedPIDNamespace(t *testing.T) {
	mk := func(nspid []int) string {
		proc := t.TempDir()
		fakeProcess(t, proc, fakeP{pid: 1, state: "S", nspid: []int{100, 1}})
		fakeProcess(t, proc, fakeP{pid: 2, state: "R", nspid: nspid})
		fakeProcess(t, proc, fakeP{pid: 7, state: "S", nspid: []int{107, 7}}) // left by the engine
		fakeProcess(t, proc, fakeP{pid: 9, state: "Z", nspid: []int{109, 9}}) // dead already
		if err := os.Symlink("2", filepath.Join(proc, "self")); err != nil {
			t.Fatal(err)
		}
		return proc
	}
	for _, c := range []struct {
		name  string
		nspid []int
		self  int
	}{
		{"host namespace", []int{2}, 2},
		{"not pid 2", []int{4100, 2}, 3},
		{"pid 3 in the namespace", []int{4100, 3}, 2},
	} {
		proc := mk(c.nspid)
		acted, err := quiesceAt(proc, c.self, func() error { t.Fatalf("%s: killed", c.name); return nil }, time.Second)
		if acted || err != nil {
			t.Fatalf("%s: %v %v", c.name, acted, err)
		}
	}
	// In the jail: the leftover process is killed (here: becomes a
	// zombie) and waited for.
	proc := mk([]int{4100, 2})
	kills := 0
	acted, err := quiesceAt(proc, 2, func() error {
		kills++
		fakeProcess(t, proc, fakeP{pid: 7, state: "Z", nspid: []int{107, 7}})
		return nil
	}, 5*time.Second)
	if !acted || err != nil || kills == 0 {
		t.Fatalf("jail: %v %v (kills %d)", acted, err, kills)
	}
	// One that never dies: an error, never a hand-back over it.
	proc = mk([]int{4100, 2})
	if acted, err := quiesceAt(proc, 2, func() error { return nil }, 50*time.Millisecond); !acted || err == nil {
		t.Fatalf("a process still alive passed: %v %v", acted, err)
	}
}
