package hostmem

import "testing"

// Bound takes the cgroup's limit where it is tighter than the host's.
func TestBound(t *testing.T) {
	host := Sample{TotalBytes: 2048 * gib, AvailBytes: 1843 * gib}
	for _, c := range []struct {
		name  string
		cg    Cgroup
		want  Sample
		budge uint64
	}{
		{"no limit", Cgroup{Unlimited: true, Current: 10 * gib}, host, 1331 * gib},
		{"a 64 GiB slice, 10 used", Cgroup{Max: 64 * gib, Current: 10 * gib}, Sample{64 * gib, 54 * gib}, 22 * gib},
		{"over its limit", Cgroup{Max: 64 * gib, Current: 70 * gib}, Sample{64 * gib, 0}, 0},
		{"a limit over the host", Cgroup{Max: 4096 * gib, Current: 0}, host, 1331 * gib},
		{"a 64 GiB slice, memory.current unknown", Cgroup{Max: 64 * gib, NoCurrent: true}, Sample{64 * gib, 64 * gib}, 32 * gib},
	} {
		got := host.Bound(c.cg)
		if got != c.want {
			t.Errorf("%s: Bound = %+v, want %+v", c.name, got, c.want)
		}
		if b := got.EphemeralBudget(); b != c.budge {
			t.Errorf("%s: budget %d GiB, want %d GiB", c.name, b/gib, c.budge/gib)
		}
	}
}

func TestParseCgroup(t *testing.T) {
	p, err := ParseCgroupPath([]byte("12:cpu:/x\n0::/system.slice/spawn-node.service\n"))
	if err != nil || p != "/system.slice/spawn-node.service" {
		t.Fatalf("path %q %v", p, err)
	}
	if _, err := ParseCgroupPath([]byte("12:memory:/x\n")); err == nil {
		t.Fatal("a v1-only host parsed")
	}
	cg, err := ParseCgroupMax([]byte("max\n"), []byte("123\n"))
	if err != nil || !cg.Unlimited || cg.Current != 123 {
		t.Fatalf("max: %+v %v", cg, err)
	}
	cg, err = ParseCgroupMax([]byte("68719476736\n"), []byte("1024\n"))
	if err != nil || cg.Unlimited || cg.Max != 64*gib || cg.Current != 1024 {
		t.Fatalf("bytes: %+v %v", cg, err)
	}
	for _, bad := range [][2]string{{"-1", "0"}, {"", "0"}, {"64G", "0"}} {
		if _, err := ParseCgroupMax([]byte(bad[0]), []byte(bad[1])); err == nil {
			t.Errorf("%q/%q parsed", bad[0], bad[1])
		}
	}
	// M3: a finite memory.max binds when memory.current is absent or
	// malformed.
	for _, cur := range [][]byte{nil, []byte("x"), []byte("")} {
		cg, err := ParseCgroupMax([]byte("68719476736\n"), cur)
		if err != nil || cg.Unlimited || cg.Max != 64*gib || !cg.NoCurrent {
			t.Fatalf("memory.current %q: %+v %v", cur, cg, err)
		}
		if b := (Sample{TotalBytes: 2048 * gib, AvailBytes: 2000 * gib}).Bound(cg); b.TotalBytes != 64*gib || b.AvailBytes != 64*gib {
			t.Fatalf("memory.current %q: bound %+v", cur, b)
		}
	}
}

func TestParseCgroupInactiveFile(t *testing.T) {
	if got := ParseCgroupInactiveFile([]byte("anon 100\nfile 8192\ninactive_file 4096\nactive_file 4096\n")); got != 4096 {
		t.Fatalf("inactive_file = %d", got)
	}
	for _, bad := range [][]byte{nil, []byte("anon 100\n"), []byte("inactive_file x\n"), []byte("inactive_file -1\n")} {
		if got := ParseCgroupInactiveFile(bad); got != 0 {
			t.Errorf("ParseCgroupInactiveFile(%q) = %d, want 0", bad, got)
		}
	}
}

func TestBoundSubtractsInactiveFile(t *testing.T) {
	host := Sample{TotalBytes: 2048 * gib, AvailBytes: 2000 * gib}
	for _, c := range []struct {
		cg   Cgroup
		want Sample
	}{
		{Cgroup{Max: 64 * gib, Current: 30 * gib, InactiveFile: 20 * gib}, Sample{64 * gib, 54 * gib}},
		{Cgroup{Max: 64 * gib, Current: 10 * gib, InactiveFile: 20 * gib}, Sample{64 * gib, 64 * gib}},
		{Cgroup{Max: 64 * gib, Current: 30 * gib}, Sample{64 * gib, 34 * gib}},
		{Cgroup{Max: 64 * gib, Current: 70 * gib, InactiveFile: 2 * gib}, Sample{64 * gib, 0}},
	} {
		if got := host.Bound(c.cg); got != c.want {
			t.Errorf("Bound(%+v) = %+v, want %+v", c.cg, got, c.want)
		}
	}
}
