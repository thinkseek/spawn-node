package watchdog

import (
	"errors"
	"sync"
	"testing"
	"time"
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

type fakeProbe struct {
	mu    sync.Mutex
	shmem int64
	used  int64
}

func (f *fakeProbe) set(v int64) { f.mu.Lock(); f.shmem = v; f.mu.Unlock() }
func (f *fakeProbe) Shmem() (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.shmem, nil
}
func (f *fakeProbe) Slot(int, string) (int64, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.used, 100, nil
}

const gib = int64(1) << 30

// Growth beyond the running jobs' charges kills the newest job, once.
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
	// Still over on the next tick (the kill takes time): the next newest.
	if got := w.Tick(); got != "old" {
		t.Fatalf("second kill %q", got)
	}
	if w.Tick() != "" || len(killed) != 2 {
		t.Fatalf("killed %v", killed)
	}
}

// Linux 5.4's delayed_mntput: a job that just ended still holds its pages
// for tens of ms. Within the grace its charge still counts, so the residue
// is not blamed on the job still running; after the grace it no longer
// counts.
func TestPostExitGrace(t *testing.T) {
	p := &fakeProbe{shmem: 1 * gib}
	w := New(p)
	now := time.Unix(100, 0)
	w.Now = func() time.Time { return now }
	w.Baseline()
	var killed []string
	w.Add(Job{ID: "a", ChargeBytes: 20 * gib, Kill: func(string) { killed = append(killed, "a") }})
	w.Add(Job{ID: "b", ChargeBytes: 20 * gib, Kill: func(string) { killed = append(killed, "b") }})
	p.set(1*gib + 35*gib) // a uses 19, b 16
	w.Tick()
	w.Remove("a") // a exits; its 19 GiB are reclaimed ~70 ms later
	now = now.Add(70 * time.Millisecond)
	if w.Tick() != "" {
		t.Fatalf("residue of an exited job blamed on another within the grace: %v", killed)
	}
	now = now.Add(100 * time.Millisecond)
	p.set(1*gib + 16*gib) // reclaimed
	now = now.Add(400 * time.Millisecond)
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
