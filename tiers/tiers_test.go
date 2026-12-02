package tiers

import (
	"errors"
	"testing"

	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/watchdog"
)

const tib = 1024 * gib

func memOf(s hostmem.Sample) func() (hostmem.Sample, error) {
	return func() (hostmem.Sample, error) { return s, nil }
}

// The fleet's idle budgets (§1.2): Mac24 lends nothing, N199 about
// 364 GiB, N252 about 1.49 TiB; a cgroup memory.max below the host's wins.
func TestBudgetFixtures(t *testing.T) {
	for _, c := range []struct {
		name     string
		host     hostmem.Sample
		cg       hostmem.Cgroup
		wantGiB  uint64
		wantFree int64 // L0 free MiB under a huge cap
	}{
		{"Mac24 24 GiB", hostmem.Sample{TotalBytes: 24 * gib, AvailBytes: 20 * gib}, hostmem.Cgroup{Unlimited: true}, 0, 0},
		{"N199 495 GiB idle", hostmem.Sample{TotalBytes: 495 * gib, AvailBytes: 488 * gib}, hostmem.Cgroup{Unlimited: true}, 364, 0},
		{"N252 2 TiB idle", hostmem.Sample{TotalBytes: 2 * tib, AvailBytes: 2*tib - 10*gib}, hostmem.Cgroup{Unlimited: true}, 1526, 0},
		{"N252 in a 64 GiB slice", hostmem.Sample{TotalBytes: 2 * tib, AvailBytes: 2*tib - 10*gib}, hostmem.Cgroup{Max: 64 * gib, Current: 4 * gib}, 28, 0},
		{"N199 in a 16 GiB slice: under the floor", hostmem.Sample{TotalBytes: 495 * gib, AvailBytes: 488 * gib}, hostmem.Cgroup{Max: 16 * gib}, 0, 0},
	} {
		s := c.host.Bound(c.cg)
		b := s.EphemeralBudget()
		if b/gib != c.wantGiB {
			t.Errorf("%s: B = %d GiB, want %d", c.name, b/gib, c.wantGiB)
		}
		tr := New(Config{L0: watchdog.NewBudget(1 << 30), Memory: memOf(s)})
		l0, _ := tr.Free()
		if l0.Free != int64(b/mib) || l0.Total != 1<<30 {
			t.Errorf("%s: L0 free %+v, want %d MiB", c.name, l0, b/mib)
		}
	}
	// N252 ≈ 1.49 TiB idle, as the blueprint table says.
	if b := (hostmem.Sample{TotalBytes: 2 * tib, AvailBytes: 2*tib - 10*gib}).EphemeralBudget(); b < 149*tib/100 || b > 150*tib/100 {
		t.Fatalf("N252 B = %d GiB", b/gib)
	}
}

// L0 free = max(0, min(l0_cap - R0, B/MiB - R0)), and W1 refuses what B
// cannot hold even under the cap.
func TestL0FreeAndW1(t *testing.T) {
	s := hostmem.Sample{TotalBytes: 128 * gib, AvailBytes: 72 * gib} // B = 40 GiB
	tr := New(Config{L0: watchdog.NewBudget(100 * 1024), Memory: memOf(s)})
	if l0, _ := tr.Free(); l0.Free != 40*1024 || l0.Total != 100*1024 {
		t.Fatalf("idle L0 %+v", l0)
	}
	if _, err := tr.Reserve("a.1", Ask{L0, 32 * 1024}); err != nil {
		t.Fatal(err)
	}
	if l0, _ := tr.Free(); l0.Free != 8*1024 {
		t.Fatalf("L0 after 32 GiB held: %+v", l0)
	}
	if _, err := tr.Reserve("b.1", Ask{L0, 9 * 1024}); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("W1: a 9 GiB job over 8 GiB left: %v", err)
	}
	// A gate charging the shared ledger directly counts in R0.
	if err := tr.L0().Reserve("gate.1", 8*1024); err != nil {
		t.Fatal(err)
	}
	if l0, _ := tr.Free(); l0.Free != 0 {
		t.Fatalf("L0 with the gate's charge: %+v", l0)
	}
	tr.Release("a.1")
	tr.L0().Release("gate.1")
	if l0, _ := tr.Free(); l0.Free != 40*1024 {
		t.Fatalf("L0 after release: %+v", l0)
	}
	// A cap under B binds.
	_ = tr.L0().SetTotal(10 * 1024)
	if l0, _ := tr.Free(); l0.Free != 10*1024 {
		t.Fatalf("L0 under a 10 GiB cap: %+v", l0)
	}
	// Memory that cannot be read closes L0.
	tr = New(Config{L0: watchdog.NewBudget(1024), Memory: func() (hostmem.Sample, error) { return hostmem.Sample{}, errors.New("x") }})
	if l0, _ := tr.Free(); l0.Free != 0 {
		t.Fatalf("unmeasured memory: %+v", l0)
	}
	if _, err := tr.Reserve("c.1", Ask{L0, 1}); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("unmeasured memory reserved: %v", err)
	}
}

type disks map[string]uint64 // root -> avail bytes

func (d disks) statfs(p string) (hostdisk.Usage, error) {
	a, ok := d[p]
	if !ok {
		return hostdisk.Usage{}, errors.New("no such root")
	}
	return hostdisk.Usage{TotalBytes: 4 * tib, FreeBytes: a, AvailBytes: a}, nil
}

// L1 free = max(0, min(l1_cap - R1, (avail - F_L1)/MiB - R1)) on the root
// with the most room; reservations go to that root.
func TestL1(t *testing.T) {
	d := disks{"/data00": 500 * gib, "/data01": 3 * tib}
	floor := uint64(64 * gib)
	tr := New(Config{L1CapMB: 1 << 20, L1Roots: []string{"/data01", "/data00", "/gone"}, Statfs: d.statfs,
		FloorL1: func() uint64 { return floor }})
	_, l1 := tr.Free()
	if want := int64((3*tib - 64*gib) / mib); l1.Free != min(want, 1<<20) || l1.Total != 1<<20 {
		t.Fatalf("L1 %+v", l1)
	}
	l, err := tr.Reserve("a.1", Ask{L1, 32 * 1024})
	if err != nil || l.Root != "/data01" {
		t.Fatalf("reserve: %+v %v", l, err)
	}
	if _, l1 := tr.Free(); l1.Free != 1<<20-32*1024 {
		t.Fatalf("L1 after a lease: %+v", l1)
	}
	// /data01 fills: /data00 is now the roomiest.
	d["/data01"] = 10 * gib
	l, err = tr.Reserve("b.1", Ask{L1, 1024})
	if err != nil || l.Root != "/data00" {
		t.Fatalf("second reserve: %+v %v", l, err)
	}
	// D2: a root a lease holds under F_L1/2, and only that root.
	if p := tr.L1Pressured(); len(p) != 1 || p[0] != "/data01" {
		t.Fatalf("D2 not seen with /data01 at 10 GiB under a 64 GiB floor: %v", p)
	}
	if id, ok := tr.Newest(L1); !ok || id != "b.1" {
		t.Fatalf("newest L1 %q %v", id, ok)
	}
	// The victim is on the pressured mount, never the newer job on the
	// healthy one.
	if id, ok := tr.NewestL1On(tr.L1Pressured()); !ok || id != "a.1" {
		t.Fatalf("newest L1 on /data01 %q %v", id, ok)
	}
	tr.Release("a.1")
	if p := tr.L1Pressured(); len(p) != 0 {
		t.Fatalf("D2 on a root no lease holds: %v", p)
	}
	// No root measurable: L1 closed.
	tr = New(Config{L1CapMB: 1024, L1Roots: []string{"/gone"}, Statfs: d.statfs})
	if _, l1 := tr.Free(); l1.Free != 0 {
		t.Fatalf("unmeasurable L1: %+v", l1)
	}
	if _, err := tr.Reserve("c.1", Ask{L1, 1}); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("unmeasurable L1 reserved: %v", err)
	}
}

func TestOf(t *testing.T) {
	if a, ok, err := Of(map[string]int64{"agent_claude": 1, "tmpfs_mb": 32768}); err != nil || !ok || a != (Ask{L0, 32768}) {
		t.Fatalf("tmpfs_mb: %+v %v %v", a, ok, err)
	}
	if a, ok, err := Of(map[string]int64{"scratch_mb": 2048}); err != nil || !ok || a != (Ask{L1, 2048}) {
		t.Fatalf("scratch_mb: %+v %v %v", a, ok, err)
	}
	if _, ok, err := Of(map[string]int64{"agent_claude": 1}); err != nil || ok {
		t.Fatalf("neither: %v %v", ok, err)
	}
	if _, _, err := Of(map[string]int64{"tmpfs_mb": 1, "scratch_mb": 1}); !errors.Is(err, ErrBothTiers) {
		t.Fatalf("both: %v", err)
	}
}

// W2 and W3 floors at the fleet's sizes.
func TestWatermarks(t *testing.T) {
	for _, c := range []struct {
		total         uint64
		memLow, preOO uint64
	}{
		{24 * gib, 4 * gib, 2 * gib},
		{495 * gib, 495 * gib / 16, 495 * gib / 32},
		{2 * tib, 128 * gib, 64 * gib},
	} {
		if got := MemLowFloor(c.total); got != c.memLow {
			t.Errorf("MemLowFloor(%d GiB) = %d", c.total/gib, got)
		}
		if got := PreOOMFloor(c.total); got != c.preOO {
			t.Errorf("PreOOMFloor(%d GiB) = %d", c.total/gib, got)
		}
		if MemLowClear(c.memLow) != 2*c.memLow {
			t.Error("W2 clears at twice its floor")
		}
	}
	if !PreOOM(hostmem.Sample{TotalBytes: 2 * tib, AvailBytes: 63 * gib}) || PreOOM(hostmem.Sample{TotalBytes: 2 * tib, AvailBytes: 64 * gib}) {
		t.Error("W3 at N252 is A < 64 GiB")
	}
	if !L1Kill(31*gib, 64*gib) || L1Kill(32*gib, 64*gib) {
		t.Error("D2 is avail < F_L1/2")
	}
	tr := New(Config{L0: watchdog.NewBudget(1 << 20), Memory: memOf(hostmem.Sample{TotalBytes: 2 * tib, AvailBytes: 10 * gib})})
	if !tr.PreOOM() {
		t.Fatal("W3 not seen")
	}
}

// Slots that are not RAM (the direct-unsafe launcher) are bounded by the
// cap alone.
func TestNoRAMBound(t *testing.T) {
	tr := New(Config{L0: watchdog.NewBudget(4096), NoRAMBound: true, Memory: memOf(hostmem.Sample{TotalBytes: 24 * gib, AvailBytes: 20 * gib})})
	if l0, _ := tr.Free(); l0.Free != 4096 {
		t.Fatalf("L0 %+v", l0)
	}
	if _, err := tr.Reserve("a.1", Ask{L0, 4096}); err != nil {
		t.Fatal(err)
	}
}

// P1-5c: a restored hold never fails under a smaller cap or pressure,
// charges its full size (Free clamps at 0), stays on its recorded L1
// root and is refunded by Release.
func TestForceHold(t *testing.T) {
	d := disks{"/data00": 500 * gib, "/data01": 3 * tib}
	tr := New(Config{L0: watchdog.NewBudget(1024), NoRAMBound: true, L1CapMB: 2048,
		L1Roots: []string{"/data01", "/data00"}, Statfs: d.statfs})
	// L0: 4096 MiB over a 1024 MiB cap; Reserve would refuse it.
	if _, err := tr.Reserve("x.1", Ask{L0, 4096}); err == nil {
		t.Fatal("Reserve held more than the cap")
	}
	if l := tr.ForceHold("a.1", Ask{L0, 4096}, ""); l.Tier != L0 || l.MB != 4096 {
		t.Fatalf("L0 hold %+v", l)
	}
	if l0, _ := tr.Free(); l0.Free != 0 || tr.L0().Used() != 4096 {
		t.Fatalf("L0 after the hold: %+v used %d", l0, tr.L0().Used())
	}
	// L1: pinned to the recorded root, not the roomiest; over the cap.
	if l := tr.ForceHold("b.1", Ask{L1, 3000}, "/data00"); l.Tier != L1 || l.MB != 3000 || l.Root != "/data00" {
		t.Fatalf("L1 hold %+v", l)
	}
	if _, l1 := tr.Free(); l1.Free != 0 {
		t.Fatalf("L1 after the hold: %+v", l1)
	}
	if id, ok := tr.NewestL1On([]string{"/data00"}); !ok || id != "b.1" {
		t.Fatalf("the hold is not on /data00: %q %v", id, ok)
	}
	if again := tr.ForceHold("b.1", Ask{L1, 1}, "/data01"); again.Root != "/data00" || again.MB != 3000 {
		t.Fatalf("a second hold replaced the first: %+v", again)
	}
	// Under pressure (no root measurable) a hold still holds its directory.
	tr2 := New(Config{L1CapMB: 0, L1Roots: []string{"/gone"}, Statfs: d.statfs})
	if l := tr2.ForceHold("c.1", Ask{L1, 0}, ""); l.Root != "/gone" {
		t.Fatalf("unmeasurable hold %+v", l)
	}
	held := false
	tr2.Exclusive(func(h func(string) bool) { held = h("c.1") })
	if !held {
		t.Fatal("the hold is not seen by the sweep")
	}
	tr.Release("a.1")
	tr.Release("b.1")
	if l0, l1 := tr.Free(); l0.Free != 1024 || l1.Free != 2048 || tr.L0().Used() != 0 {
		t.Fatalf("after release: %+v %+v", l0, l1)
	}
}

// Round 8 (P2-5): the L1 root of a job directory path: the longest
// configured root above it (on a directory boundary), else the root of the
// <root>/spawn-node/{agent,gate}/<entry> layout.
func TestRootForPath(t *testing.T) {
	tr := New(Config{L1Roots: []string{"/data", "/data/nvme1", "/data0"}})
	for path, want := range map[string]string{
		"/data/nvme1/spawn-node/agent/a.1":  "/data/nvme1",
		"/data/spawn-node/agent/a.1":        "/data",
		"/data0/spawn-node/gate/g.1/":       "/data0",
		"/data01/spawn-node/agent/a.1":      "/data01", // not under /data0: the layout
		"/old/root/spawn-node/gate/g.2":     "/old/root",
		"/elsewhere/agent-work/a.1":         "",
		"/data01/spawn-node/other/a.1":      "",
		"/data/nvme1/../nvme2/spawn-node/x": "/data",
	} {
		if got := tr.RootForPath(path); got != want {
			t.Errorf("RootForPath(%q) = %q, want %q", path, got, want)
		}
	}
}

// Round 9 (P2): a job directory laid out <root>/spawn-node/agent/<entry>
// names its root even when that root is no longer configured and a
// configured one lies above it: the hold, and the pressure, are its own.
func TestRootForPathPrefersLayoutOverConfiguredAncestor(t *testing.T) {
	d := disks{"/data": 3 * tib, "/data/ssd": 1 * gib}
	tr := New(Config{L1CapMB: 1 << 20, L1Roots: []string{"/data"}, Statfs: d.statfs, FloorL1: func() uint64 { return 64 * gib }})
	root := tr.RootForPath("/data/ssd/spawn-node/agent/job.1")
	if root != "/data/ssd" {
		t.Fatalf("RootForPath = %q, want /data/ssd", root)
	}
	if l := tr.ForceHold("job.1", Ask{L1, 4096}, root); l.Root != "/data/ssd" {
		t.Fatalf("hold %+v", l)
	}
	if p := tr.L1Pressured(); len(p) != 1 || p[0] != "/data/ssd" {
		t.Fatalf("pressure checked on %v, want /data/ssd", p)
	}
}
