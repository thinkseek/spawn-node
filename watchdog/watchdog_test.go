package watchdog

import (
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func TestBudget(t *testing.T) {
	b := NewBudget(262144)
	for i := 0; i < 12; i++ {
		if err := b.Reserve(string(rune('a'+i)), 20480); err != nil {
			t.Fatalf("gate %d: %v", i, err)
		}
	}
	if err := b.Reserve("m", 20480); !errors.Is(err, ErrInsufficient) {
		t.Fatalf("13th gate: %v", err)
	}
	if err := b.Reserve("a", 1); err == nil {
		t.Fatal("double reservation")
	}
	b.Release("a")
	if b.Free() != 262144-11*20480 {
		t.Fatalf("free %d", b.Free())
	}
	if err := b.Reserve("m", 20480); err != nil {
		t.Fatal(err)
	}
}

func TestReserveOverflow(t *testing.T) {
	b := NewBudget(proto.MaxTmpfsBudgetMB)
	// Model many recovered holds without allocating a million entries.
	b.used["holds"] = math.MaxInt64
	if err := b.Reserve("new", 1); !errors.Is(err, ErrInsufficient) {
		t.Fatalf("overflow adding request: %v", err)
	}
	b.Hold("extra", 1)
	if err := b.Reserve("new", 1); !errors.Is(err, ErrInsufficient) {
		t.Fatalf("overflow summing holds: %v", err)
	}
	if b.Used() != math.MaxInt64 || b.Free() != 0 {
		t.Fatalf("used %d, free %d", b.Used(), b.Free())
	}
}

func TestSlotOverflow(t *testing.T) {
	const unit = math.MaxInt64 / 100
	for _, tc := range []struct {
		used, size int64
		pct        int
		over       bool
	}{
		{95 * unit, 100 * unit, 95, false},
		{95*unit + 1, 100 * unit, 95, true},
		{math.MaxInt64 - 1, math.MaxInt64, 99, true},
		{math.MaxInt64, math.MaxInt64, 100, true},
		{math.MaxInt64, 1, 100, true},
		{math.MaxInt64, 0, 0, false},
		{-1, math.MaxInt64, 0, false},
	} {
		pct, over := slotPct(tc.used, tc.size), slotOver95(tc.used, tc.size)
		if pct != tc.pct || over != tc.over {
			t.Errorf("%d/%d: got %d%% over=%v, want %d%% over=%v", tc.used, tc.size, pct, over, tc.pct, tc.over)
		}
	}
}

type fakeProbe struct {
	mu       sync.Mutex
	shmem    int64
	used     int64
	slotSize int64
}

func (f *fakeProbe) set(v int64) { f.mu.Lock(); f.shmem = v; f.mu.Unlock() }
func (f *fakeProbe) setSlot(used, size int64) {
	f.mu.Lock()
	f.used, f.slotSize = used, size
	f.mu.Unlock()
}
func (f *fakeProbe) Shmem() (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.shmem, nil
}
func (f *fakeProbe) Slot(int, string) (int64, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	size := f.slotSize
	if size <= 0 {
		size = 100
	}
	return f.used, size, nil
}

const gib = int64(1) << 30

// Growth beyond the running jobs' charges kills the newest job, once; the
// next newest only after the first victim is gone and past the grace, if
// the host is still over.
func TestKillsNewestOverCharges(t *testing.T) {
	p := &fakeProbe{shmem: 10 * gib}
	w := New(p)
	now := time.Unix(0, 0)
	w.Now = func() time.Time { return now }
	if err := w.Baseline(); err != nil {
		t.Fatal(err)
	}
	var killed []string
	kill := func(id string) func(string) {
		return func(r string) {
			if r != Reason {
				t.Errorf("reason %q", r)
			}
			killed = append(killed, id)
		}
	}
	w.Add(Job{ID: "old", ChargeBytes: 20 * gib, Kill: kill("old")})
	w.Add(Job{ID: "new", ChargeBytes: 20 * gib, Kill: kill("new")})
	p.set(10*gib + 40*gib) // exactly the charges: fine
	if w.Tick() != "" {
		t.Fatal("killed at the limit")
	}
	p.set(10*gib + 41*gib)
	if got := w.Tick(); got != "new" {
		t.Fatalf("killed %q", got)
	}
	// Still over on the next ticks (the victim is in its SIGTERM grace and
	// its pages are not freed): nobody else is blamed.
	for i := 0; i < 5; i++ {
		now = now.Add(w.Interval)
		if got := w.Tick(); got != "" {
			t.Fatalf("tick %d during the victim's grace killed %q", i, got)
		}
	}
	w.Remove("new")
	now = now.Add(w.Grace / 2)
	if got := w.Tick(); got != "" {
		t.Fatalf("within the post-exit grace killed %q", got)
	}
	// Gone and past the grace, yet still over: then the next newest.
	now = now.Add(w.Grace)
	if got := w.Tick(); got != "old" {
		t.Fatalf("second kill %q", got)
	}
	if w.Tick() != "" || len(killed) != 2 {
		t.Fatalf("killed %v", killed)
	}
}

// NB1: five running jobs and one overrun kill exactly one job across the
// whole SIGTERM grace (10 s = 5 ticks), not one per tick.
func TestNoCascadeWhileVictimDies(t *testing.T) {
	p := &fakeProbe{shmem: 1 * gib}
	w := New(p)
	now := time.Unix(0, 0)
	w.Now = func() time.Time { return now }
	w.Baseline()
	var killed []string
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		w.Add(Job{ID: id, ChargeBytes: 20 * gib, Kill: func(string) { killed = append(killed, id) }})
	}
	p.set(1*gib + 101*gib)
	for elapsed := time.Duration(0); elapsed <= 10*time.Second; elapsed += w.Interval {
		w.Tick()
		now = now.Add(w.Interval)
	}
	if len(killed) != 1 || killed[0] != "e" {
		t.Fatalf("killed %v, want only the newest", killed)
	}
	// The victim ends and its pages go: nothing more.
	w.Remove("e")
	p.set(1*gib + 60*gib)
	now = now.Add(w.Grace + time.Millisecond)
	if got := w.Tick(); got != "" || len(killed) != 1 {
		t.Fatalf("after the victim ended: killed %q (%v)", got, killed)
	}
}

// Linux 5.4's delayed_mntput: a job that just ended still holds its pages
// for a while. Within the grace (2 s, one tick) its charge still counts,
// so the residue is not blamed on the job still running; after the grace
// it no longer counts.
func TestPostExitGrace(t *testing.T) {
	p := &fakeProbe{shmem: 1 * gib}
	w := New(p)
	if w.Grace != 2*time.Second || w.Grace < w.Interval {
		t.Fatalf("grace %v, interval %v", w.Grace, w.Interval)
	}
	now := time.Unix(100, 0)
	w.Now = func() time.Time { return now }
	w.Baseline()
	var killed []string
	w.Add(Job{ID: "a", ChargeBytes: 20 * gib, Kill: func(string) { killed = append(killed, "a") }})
	w.Add(Job{ID: "b", ChargeBytes: 20 * gib, Kill: func(string) { killed = append(killed, "b") }})
	p.set(1*gib + 35*gib) // a uses 19, b 16
	w.Tick()
	w.Remove("a") // a exits; its 19 GiB of a full slot are reclaimed later
	now = now.Add(70 * time.Millisecond)
	if w.Tick() != "" {
		t.Fatalf("residue of an exited job blamed on another within the grace: %v", killed)
	}
	now = now.Add(1500 * time.Millisecond) // a slow reclaim, still inside 2 s
	if w.Tick() != "" {
		t.Fatalf("residue blamed at 1.57 s: %v", killed)
	}
	p.set(1*gib + 16*gib) // reclaimed
	now = now.Add(500 * time.Millisecond)
	if w.Tick() != "" {
		t.Fatal("killed after reclaim")
	}
	// Past the grace, a still-unreclaimed residue counts against b.
	p.set(1*gib + 35*gib)
	if got := w.Tick(); got != "b" {
		t.Fatalf("after the grace: killed %q", got)
	}
}

// Idle, the baseline follows the host (another service's Shmem is not a
// job's), but not within a grace window.
func TestRebaselineWhenIdle(t *testing.T) {
	p := &fakeProbe{shmem: 1 * gib}
	w := New(p)
	now := time.Unix(0, 0)
	w.Now = func() time.Time { return now }
	w.Baseline()
	p.set(30 * gib) // the live database grew
	w.Tick()
	w.Add(Job{ID: "j", ChargeBytes: 20 * gib, Kill: func(string) { t.Error("killed") }})
	p.set(45 * gib)
	if w.Tick() != "" {
		t.Fatal("killed against a stale baseline")
	}
}

func TestParseShmem(t *testing.T) {
	v, err := ParseShmem([]byte("MemTotal:       16000000 kB\nShmem:            927512 kB\n"))
	if err != nil || v != 927512<<10 {
		t.Fatalf("%d %v", v, err)
	}
	if _, err := ParseShmem([]byte("MemTotal: 1 kB\n")); err == nil {
		t.Fatal("no Shmem line accepted")
	}
}

// SetTotal moves the total without touching reservations: lowered under
// what is held, nothing is free and nothing new fits until enough is
// released; a negative total is refused and changes nothing.
func TestBudgetSetTotalKeepsReservations(t *testing.T) {
	b := NewBudget(65536)
	if err := b.Reserve("a", 20480); err != nil {
		t.Fatal(err)
	}
	if err := b.SetTotal(16384); err != nil {
		t.Fatal(err)
	}
	if b.Total() != 16384 || b.Free() != 0 {
		t.Fatalf("free %d of %d", b.Free(), b.Total())
	}
	if err := b.Reserve("b", 1); !errors.Is(err, ErrInsufficient) {
		t.Fatalf("reserve on an over-committed budget: %v", err)
	}
	if err := b.SetTotal(-1); err == nil || b.Total() != 16384 {
		t.Fatalf("negative total: %v, total %d", err, b.Total())
	}
	b.Release("a")
	if b.Free() != 16384 {
		t.Fatalf("free %d after release", b.Free())
	}
	if err := b.Reserve("b", 16384); err != nil {
		t.Fatal(err)
	}
	if err := b.SetTotal(32768); err != nil || b.Free() != 16384 {
		t.Fatalf("raised: %v, free %d", err, b.Free())
	}
}

// Budgets and charges are bounded so that their bytes (mb << 20) fit
// int64; the watchdog's sums of charges saturate instead of wrapping.
func TestBudgetBoundsAndSaturatingCharges(t *testing.T) {
	b := NewBudget(0)
	if err := b.SetTotal(proto.MaxTmpfsBudgetMB); err != nil {
		t.Fatal(err)
	}
	if err := b.SetTotal(proto.MaxTmpfsBudgetMB + 1); err == nil || b.Total() != proto.MaxTmpfsBudgetMB {
		t.Fatalf("total over the bound: %v, total %d", err, b.Total())
	}
	if err := b.Reserve("over", proto.MaxTmpfsBudgetMB+1); err == nil {
		t.Fatal("a charge over the bound was reserved")
	}
	if err := b.Reserve("max", proto.MaxTmpfsBudgetMB); err != nil {
		t.Fatal(err)
	}
	if b.Used() != proto.MaxTmpfsBudgetMB || b.Free() != 0 {
		t.Fatalf("used %d free %d", b.Used(), b.Free())
	}
	if addBytes(math.MaxInt64-1, 5) != math.MaxInt64 || addBytes(3, 4) != 7 {
		t.Fatal("addBytes does not saturate")
	}
	w := New(nil)
	w.Add(Job{ID: "huge", ChargeBytes: math.MaxInt64})
	w.Add(Job{ID: "negative", ChargeBytes: -1})
	if got := w.jobs["huge"].ChargeBytes; got != int64(proto.MaxTmpfsBudgetMB)<<20 {
		t.Fatalf("huge charge held at %d", got)
	}
	if got := w.jobs["negative"].ChargeBytes; got != 0 {
		t.Fatalf("negative charge held at %d", got)
	}
}

// A budget made over the bound is held at it: nothing past
// MaxTmpfsBudgetMB is ever reserved, in one charge or in several.
func TestNewBudgetHeldWithinBound(t *testing.T) {
	b := NewBudget(proto.MaxTmpfsBudgetMB + 1)
	if b.Total() != proto.MaxTmpfsBudgetMB {
		t.Fatalf("total %d", b.Total())
	}
	if err := b.Reserve("over", proto.MaxTmpfsBudgetMB+1); err == nil {
		t.Fatal("reserved past the bound in one charge")
	}
	if err := b.Reserve("max", proto.MaxTmpfsBudgetMB); err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve("one", 1); err == nil {
		t.Fatal("reserved past the bound in two charges")
	}
	if b.Used() != proto.MaxTmpfsBudgetMB {
		t.Fatalf("used %d", b.Used())
	}
	if NewBudget(-5).Total() != 0 {
		t.Fatal("a negative total was kept")
	}
}

func TestPeakUsedMB(t *testing.T) {
	p := &fakeProbe{shmem: 1 * gib}
	w := New(p)
	w.Baseline()
	if got := w.PeakUsedMB("missing"); got != 0 {
		t.Fatalf("missing peak = %d, want 0", got)
	}
	w.Add(Job{ID: "j", ChargeBytes: 20 * gib})
	if got := w.PeakUsedMB("j"); got != 0 {
		t.Fatalf("initial peak = %d, want 0", got)
	}
	for _, tc := range []struct {
		used, wantMB int64
	}{
		{1, 1},
		{1 << 20, 1},
		{1<<20 + 1, 2},
		{512<<20 + 1, 513},
		{128 << 20, 513},
	} {
		p.setSlot(tc.used, 16*gib)
		w.Tick()
		if got := w.PeakUsedMB("j"); got != tc.wantMB {
			t.Fatalf("used=%d: PeakUsedMB=%d, want %d", tc.used, got, tc.wantMB)
		}
	}
	w.Remove("j")
	if got := w.PeakUsedMB("j"); got != 0 {
		t.Fatalf("after remove peak = %d, want 0", got)
	}
}
