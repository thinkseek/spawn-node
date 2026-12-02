package agentexec

import "testing"

// recWatch records Watch calls.
type recWatch struct {
	charges map[string]int64
	kills   map[string]bool // a kill registered
}

func (r *recWatch) Watch(id string, charge int64, kill func(string)) {
	r.charges[id], r.kills[id] = charge, kill != nil
}
func (r *recWatch) Unwatch(id string) { delete(r.charges, id) }

// Review round 18 (P2-5): a recovered tainted L0 job keeps its Shmem
// charge under the watchdog with no kill (nothing to kill: the tier rules
// pass over it instead of stopping at it).
func TestTaintedL0JobWatchedWithNoKill(t *testing.T) {
	w := &recWatch{charges: map[string]int64{}, kills: map[string]bool{}}
	e, err := New(Config{WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_claude": 1}, Herdr: &procHerdr{}, Watchdog: w})
	if err != nil {
		t.Fatal(err)
	}
	r := e.holdTainted(launchRecord{JobID: "agent-0123456789", LeaseEpoch: 3, ScratchTier: "l0", ScratchMB: 64, ShmemBytes: 64 << 20})
	id := r.id()
	if w.charges[id] != 64<<20 || w.kills[id] {
		t.Fatalf("charge %d, kill registered %v", w.charges[id], w.kills[id])
	}
}
