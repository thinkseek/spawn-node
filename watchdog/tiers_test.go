package watchdog

import (
	"testing"
	"time"
)

type fakeTiers struct {
	preOOM  bool
	l1Roots []string
	l0      string
	l1      map[string]string // root -> newest job on it
}

func (f *fakeTiers) PreOOM() bool          { return f.preOOM }
func (f *fakeTiers) L1Pressured() []string { return f.l1Roots }
func (f *fakeTiers) NewestL0() (string, bool) {
	return f.l0, f.l0 != ""
}
func (f *fakeTiers) NewestL1On(roots []string) (string, bool) {
	for _, r := range roots {
		if id := f.l1[r]; id != "" {
			return id, true
		}
	}
	return "", false
}

type shmem struct{ v int64 }

func (s *shmem) Shmem() (int64, error)                { return s.v, nil }
func (*shmem) Slot(int, string) (int64, int64, error) { return 0, 0, nil }

// W3 kills the newest L0 job with tmpfs_budget_exceeded and D2 the newest
// L1 job on the pressured mount with scratch_budget_exceeded; a victim is
// killed once, and the next one only after it is gone.
func TestTierRules(t *testing.T) {
	ft := &fakeTiers{l1: map[string]string{}}
	w := New(&shmem{})
	w.Tiers = ft
	w.Now = func() time.Time { return time.Unix(0, 0) }
	kills := map[string]string{}
	for _, id := range []string{"old.1", "new.1", "l1.1", "l1.2"} {
		w.Watch(id, 0, func(r string) { kills[id] = r })
	}
	if got := w.Tick(); got != "" {
		t.Fatalf("no pressure, killed %q", got)
	}
	ft.preOOM, ft.l0 = true, "new.1"
	if got := w.Tick(); got != "new.1" || kills["new.1"] != Reason {
		t.Fatalf("W3: %q %v", got, kills)
	}
	if got := w.Tick(); got != "" {
		t.Fatalf("W3 killed again while the victim dies: %q", got)
	}
	w.Unwatch("new.1")
	ft.l0 = "old.1"
	if got := w.Tick(); got != "old.1" || kills["old.1"] != Reason {
		t.Fatalf("W3 after the first victim left: %q %v", got, kills)
	}
	// D2 on /data00 only: the newer job on the healthy /data01 survives.
	ft.preOOM = false
	ft.l1 = map[string]string{"/data01": "l1.2", "/data00": "l1.1"}
	ft.l1Roots = []string{"/data00"}
	if got := w.Tick(); got != "l1.1" || kills["l1.1"] != ReasonScratch || kills["l1.2"] != "" {
		t.Fatalf("D2: %q %v", got, kills)
	}
	// A gate added for the Shmem rule is killed through its own Kill.
	ft.l1Roots, ft.preOOM, ft.l0 = nil, true, "gate.1"
	w.Add(Job{ID: "gate.1", Pid: 1, Kill: func(r string) { kills["gate.1"] = r }})
	if got := w.Tick(); got != "gate.1" || kills["gate.1"] != Reason {
		t.Fatalf("W3 on a gate: %q %v", got, kills)
	}
}

// An agent's L0 charge counts in what Shmem may grow by: a healthy agent
// filling its own tmpfs never gets a gate killed.
func TestAgentChargeInShmemBudget(t *testing.T) {
	sh := &shmem{v: 1 << 30}
	w := New(sh)
	w.Now = func() time.Time { return time.Unix(0, 0) }
	if err := w.Baseline(); err != nil {
		t.Fatal(err)
	}
	gateKilled := ""
	w.Add(Job{ID: "gate.1", Pid: 1, ChargeBytes: 2 << 30, Kill: func(r string) { gateKilled = r }})
	w.Watch("agent.1", 4<<30, func(string) {})
	sh.v += 5 << 30 // the agent's tmpfs holds 4 GiB, the gate 1 GiB
	if got := w.Tick(); got != "" || gateKilled != "" {
		t.Fatalf("a healthy agent's tmpfs got %q killed", got)
	}
	sh.v += 2 << 30 // now over both charges
	if got := w.Tick(); got != "gate.1" {
		t.Fatalf("over every charge: killed %q", got)
	}
}
