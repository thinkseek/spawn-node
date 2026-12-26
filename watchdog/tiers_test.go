package watchdog

import (
	"testing"
	"time"
)

type fakeTiers struct {
	preOOM  bool
	l1Roots []string
	l0      string
	l0Older []string          // the L0 jobs older than l0, newest first
	l1      map[string]string // root -> newest job on it
}

func (f *fakeTiers) PreOOM() bool          { return f.preOOM }
func (f *fakeTiers) L1Pressured() []string { return f.l1Roots }
func (f *fakeTiers) L0ByAge() []string {
	if f.l0 == "" {
		return nil
	}
	return append([]string{f.l0}, f.l0Older...)
}
func (f *fakeTiers) L1ByAgeOn(roots []string) []string {
	var out []string
	for _, r := range roots {
		if id := f.l1[r]; id != "" {
			out = append(out, id)
		}
	}
	return out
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

// Review round 17 (P2-2): a newer reservation with no kill registered yet
// (a gate still before its watch) does not hold eviction up: the newest
// job that can be killed is; while that victim dies, nothing else is.
func TestTierRulesSkipUnwatchedReservation(t *testing.T) {
	ft := &fakeTiers{l1: map[string]string{}}
	w := New(&shmem{})
	w.Tiers = ft
	w.Now = func() time.Time { return time.Unix(0, 0) }
	kills := map[string]string{}
	w.Watch("old.1", 0, func(r string) { kills["old.1"] = r })
	ft.preOOM, ft.l0, ft.l0Older = true, "new-unwatched.1", []string{"old.1"}
	if got := w.Tick(); got != "old.1" || kills["old.1"] != Reason {
		t.Fatalf("W3 with a newer unwatched reservation: %q %v", got, kills)
	}
	if got := w.Tick(); got != "" {
		t.Fatalf("killed again while the victim dies: %q", got)
	}
	w.Watch("new-unwatched.1", 0, func(r string) { kills["new-unwatched.1"] = r })
	if got := w.Tick(); got != "" || kills["new-unwatched.1"] != "" {
		t.Fatalf("second victim while old.1 is dying: %q %v", got, kills)
	}
	w.Unwatch("old.1")
	if got := w.Tick(); got != "new-unwatched.1" || kills[got] != Reason {
		t.Fatalf("after old.1 left, the newest is the victim: %q %v", got, kills)
	}
	ft.l0, ft.l0Older = "only-unwatched.1", nil
	if got := w.Tick(); got != "" {
		t.Fatalf("nothing to kill: %q", got)
	}
}

func TestTierRulesWaitForShmemVictim(t *testing.T) {
	sh := &shmem{}
	w := New(sh)
	w.Tick() // idle baseline
	w.Add(Job{ID: "gate", Kill: func(string) {}})
	sh.v++
	if got := w.Tick(); got != "gate" {
		t.Fatalf("Shmem victim: %q", got)
	}
	w.Tiers = &fakeTiers{preOOM: true, l0: "agent", l0Older: []string{"gate"}}
	w.Watch("agent", 0, func(string) { t.Fatal("second victim while gate is dying") })
	if got := w.Tick(); got != "" {
		t.Fatalf("W3 victim: %q", got)
	}
}

// Review round 17 (P2-2): Add takes over a job's pre-launch watch (no
// charge): its charge counts once, a tier kill already sent marks it
// killed, and Remove then Unwatch leave one exit, not two.
func TestAddTakesOverPreLaunchWatch(t *testing.T) {
	ft := &fakeTiers{l1: map[string]string{}}
	w := New(&shmem{})
	w.Tiers = ft
	w.Now = func() time.Time { return time.Unix(0, 0) }
	killed := 0
	w.Watch("g.1", 0, func(string) { killed++ })
	ft.preOOM, ft.l0 = true, "g.1"
	if got := w.Tick(); got != "g.1" || killed != 1 {
		t.Fatalf("pre-launch W3: %q %d", got, killed)
	}
	w.Add(Job{ID: "g.1", ChargeBytes: 64 << 20, Kill: func(string) { killed++ }})
	w.mu.Lock()
	_, watched := w.killers["g.1"]
	e := w.jobs["g.1"]
	w.mu.Unlock()
	if watched || e == nil || !e.killed {
		t.Fatalf("not taken over: watched=%v entry=%+v", watched, e)
	}
	w.Remove("g.1")
	w.Unwatch("g.1")
	w.mu.Lock()
	exits := len(w.exits)
	charge := w.exits[0].charge
	w.mu.Unlock()
	if exits != 1 || charge != 64<<20 {
		t.Fatalf("exits %d charge %d", exits, charge)
	}
}

// Review round 18 (P2-5): the newest L0 entry a charge with no kill (a
// recovered tainted job) is passed over: the older killable job is the
// victim; the charge still counts for the Shmem rule.
func TestTierRulesSkipNilKill(t *testing.T) {
	ft := &fakeTiers{l1: map[string]string{}}
	w := New(&shmem{})
	w.Tiers = ft
	w.Now = func() time.Time { return time.Unix(0, 0) }
	killed := ""
	w.Watch("old.1", 0, func(r string) { killed = r })
	w.Watch("tainted.1", 64<<20, nil)
	ft.preOOM, ft.l0, ft.l0Older = true, "tainted.1", []string{"old.1"}
	if got := w.Tick(); got != "old.1" || killed != Reason {
		t.Fatalf("W3: %q %q", got, killed)
	}
	w.mu.Lock()
	charge := w.killers["tainted.1"].charge
	w.mu.Unlock()
	if charge != 64<<20 {
		t.Fatalf("the tainted charge: %d", charge)
	}
	ft.l0Older = nil
	if got := w.Tick(); got != "" {
		t.Fatalf("killed a charge with no kill: %q", got)
	}
	// A launched job with no kill is passed over the same way.
	killed = ""
	w.Add(Job{ID: "nokill.1", Slot: "/nonexistent"})
	w.Watch("old.2", 0, func(r string) { killed = r })
	ft.l0, ft.l0Older = "nokill.1", []string{"old.2"}
	if got := w.Tick(); got != "old.2" || killed != Reason {
		t.Fatalf("a job with no kill: %q %q", got, killed)
	}
}
