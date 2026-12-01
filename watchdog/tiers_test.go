package watchdog

import (
	"testing"
	"time"
)

type fakeTiers struct {
	preOOM, l1Kill bool
	l0, l1         string
}

func (f *fakeTiers) PreOOM() bool { return f.preOOM }
func (f *fakeTiers) L1Kill() bool { return f.l1Kill }
func (f *fakeTiers) NewestL0() (string, bool) {
	return f.l0, f.l0 != ""
}
func (f *fakeTiers) NewestL1() (string, bool) {
	return f.l1, f.l1 != ""
}

type noShmem struct{}

func (noShmem) Shmem() (int64, error)                  { return 0, nil }
func (noShmem) Slot(int, string) (int64, int64, error) { return 0, 0, nil }

// W3 kills the newest L0 job with tmpfs_budget_exceeded and D2 the newest
// L1 job with scratch_budget_exceeded; a victim is killed once, and the
// next one only after it is gone.
func TestTierRules(t *testing.T) {
	ft := &fakeTiers{}
	w := New(noShmem{})
	w.Tiers = ft
	w.Now = func() time.Time { return time.Unix(0, 0) }
	kills := map[string]string{}
	for _, id := range []string{"old.1", "new.1", "l1.1"} {
		w.Watch(id, func(r string) { kills[id] = r })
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
	ft.preOOM, ft.l1Kill, ft.l1 = false, true, "l1.1"
	if got := w.Tick(); got != "l1.1" || kills["l1.1"] != ReasonScratch {
		t.Fatalf("D2: %q %v", got, kills)
	}
	// A gate added for the Shmem rule is killed through its own Kill.
	ft.l1Kill, ft.preOOM, ft.l0 = false, true, "gate.1"
	w.Add(Job{ID: "gate.1", Pid: 1, Kill: func(r string) { kills["gate.1"] = r }})
	if got := w.Tick(); got != "gate.1" || kills["gate.1"] != Reason {
		t.Fatalf("W3 on a gate: %q %v", got, kills)
	}
}
