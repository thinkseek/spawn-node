package sandbox

import (
	"slices"
	"strings"
	"testing"
)

const mountinfoFixture = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:5 / /proc rw,nosuid,nodev,noexec - proc proc rw
24 22 0:6 / /dev rw,nosuid - devtmpfs udev rw
25 24 0:20 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw
26 22 0:21 / /sys rw - sysfs sysfs rw
27 26 0:22 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw
30 22 259:1 / /data00 rw,noatime shared:5 - xfs /dev/nvme0n1 rw
31 22 0:30 / /tmp rw,nosuid - tmpfs tmpfs rw
32 22 259:2 / /data\040two rw - ext4 /dev/nvme1n1 rw
33 22 0:31 / /run rw - tmpfs tmpfs rw
34 33 0:32 / /run rw,nosuid - tmpfs tmpfs2 rw
35 22 8:2 / /boot ro,relatime - ext4 /dev/sda2 ro
40 30 259:1 /spawn-node/gate/g04 /data00/spawn-node/gate/g04 rw,noatime - xfs /dev/nvme0n1 rw
41 30 0:40 / /data00/secret ro,nosuid,nodev - tmpfs tmpfs ro
42 40 259:1 /mirror /data00/spawn-node/gate/g04/node_modules ro - xfs /dev/nvme0n1 rw
`

// Round 11 (P1-1): mountinfo lines decode (octal escapes, options, the
// filesystem type after "-"); a malformed line is an error.
func TestParseMountinfo(t *testing.T) {
	ms, err := parseMountinfo(strings.NewReader(mountinfoFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 15 {
		t.Fatalf("%d entries", len(ms))
	}
	two := ms[8]
	if two.MountPoint != "/data two" || !two.Writable || two.FSType != "ext4" {
		t.Fatalf("escaped entry %+v", two)
	}
	if boot := ms[11]; boot.Writable || boot.MountPoint != "/boot" {
		t.Fatalf("ro entry %+v", boot)
	}
	if nm := ms[14]; nm.Writable || nm.MountPoint != "/data00/spawn-node/gate/g04/node_modules" {
		t.Fatalf("ro per mount, rw superblock %+v", nm)
	}
	if _, err := parseMountinfo(strings.NewReader("22 1 8:1 / / rw\n")); err == nil {
		t.Fatal("a line without the separator parsed")
	}
	for in, want := range map[string]string{
		`/a\040b`:        "/a b",
		`/tab\011x`:      "/tab\tx",
		`/nl\012`:        "/nl\n",
		`/back\134slash`: `/back\slash`,
		`/plain`:         "/plain",
		`/not\9octal`:    `/not\9octal`,
		`/short\04`:      `/short\04`,
		`/big\477`:       `/big\477`, // above \377: no byte
	} {
		if got := unescapeMountPath(in); got != want {
			t.Errorf("unescape(%q) = %q, want %q", in, got, want)
		}
	}
}

// Round 11 (P1-1): a mount point mounted over keeps only its top mount.
func TestTopmostMounts(t *testing.T) {
	ms, _ := parseMountinfo(strings.NewReader(mountinfoFixture))
	var run []mountEntry
	for _, m := range topmostMounts(ms) {
		if m.MountPoint == "/run" {
			run = append(run, m)
		}
	}
	if len(run) != 1 || run[0].ID != "34" {
		t.Fatalf("/run: %+v", run)
	}
}

// Round 11 (P1-1): the read-only targets are "/" and every other writable,
// non-pseudo mount but the slot (and below it) and the masks: the rest of
// the L1 data mount, /tmp, /dev/shm, /run, an escaped mount point.
func TestReadOnlyTargets(t *testing.T) {
	ms, _ := parseMountinfo(strings.NewReader(mountinfoFixture))
	slot := "/data00/spawn-node/gate/g04"
	got := readOnlyTargets(ms, slot, []string{"/data00/secret", "/data00/state"})
	want := []string{"/", "/dev/shm", "/data00", "/tmp", "/data two", "/run"}
	if !slices.Equal(got, want) {
		t.Fatalf("targets %q, want %q", got, want)
	}
	if mp := mountPointOf(ms, "/data00/spawn-node/gate"); mp != "/data00" {
		t.Fatalf("mount of the slot's parent %q", mp)
	}
	if mp := mountPointOf(ms, slot); mp != slot {
		t.Fatalf("mount of the slot %q", mp)
	}
	if mp := mountPointOf(ms, "/data001/x"); mp != "/" {
		t.Fatalf("a sibling prefix %q", mp)
	}
}

// Round 11 (edge case B): a mount "rw" per mount but whose superblock is
// "ro" is not writable; children of a mount shadowed by another at the
// same point are hidden (never remounted), as is a mount stacked on such
// a hidden child (65); the mount stacked on the shadowed one, and that
// mount's own children, are kept.
func TestMountinfoSuperblockROAndHiddenChildren(t *testing.T) {
	const fixture = `22 1 8:1 / / rw - ext4 /dev/sda1 rw
50 22 259:3 / /srv rw - ext4 /dev/nvme2n1 ro,errors=remount-ro
60 22 0:50 / /run rw - tmpfs tmpfs rw
61 60 0:51 / /run/user rw - tmpfs tmpfs rw
62 61 0:52 / /run/user/1000 rw - tmpfs tmpfs rw
63 60 0:53 / /run rw - tmpfs tmpfs rw
64 63 0:54 / /run/lock rw - tmpfs tmpfs rw
65 61 0:55 / /run/user rw - tmpfs tmpfs rw
`
	ms, err := parseMountinfo(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if ms[1].Writable || ms[1].ParentID != "22" {
		t.Fatalf("superblock ro: %+v", ms[1])
	}
	var ids []string
	for _, m := range topmostMounts(ms) {
		ids = append(ids, m.ID)
	}
	if want := []string{"22", "50", "63", "64"}; !slices.Equal(ids, want) {
		t.Fatalf("reachable mounts %v, want %v", ids, want)
	}
	if got, want := readOnlyTargets(ms, "/data/slot", nil), []string{"/", "/run", "/run/lock"}; !slices.Equal(got, want) {
		t.Fatalf("targets %q, want %q", got, want)
	}
}

// Review round 11 (P1-1): reachability is a walk down the mount tree. A
// mount at /a/x on the mount over /a is reachable even though a hidden
// subtree (on the covered /a) lists a later /a/x; a path holding a
// non-ASCII space (U+00A0) is one field; of a chain of mounts over /c only
// the last counts, and nothing on the covered ones.
func TestTopmostMountsTreeWalk(t *testing.T) {
	const fixture = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"10 1 0:10 / /a rw - tmpfs a1 rw\n" +
		"11 10 0:11 / /a rw - tmpfs a2 rw\n" +
		"12 11 0:12 / /a/x rw - tmpfs vis rw\n" +
		"13 10 0:13 / /a/x rw - tmpfs hid rw\n" +
		"20 1 0:20 / /n b rw - tmpfs nb rw\n" +
		"30 1 0:30 / /c rw - tmpfs c1 rw\n" +
		"31 30 0:31 / /c rw - tmpfs c2 rw\n" +
		"33 30 0:33 / /c/sub rw - tmpfs c1sub rw\n" +
		"32 31 0:32 / /c rw - tmpfs c3 rw\n" +
		"35 31 0:35 / /c/mid rw - tmpfs c2sub rw\n" +
		"34 32 0:34 / /c/k rw - tmpfs c3k rw\n"
	ms, err := parseMountinfo(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if nb := ms[5]; nb.MountPoint != "/n b" || nb.FSType != "tmpfs" || !nb.Writable {
		t.Fatalf("NBSP entry %+v", nb)
	}
	var ids []string
	for _, m := range topmostMounts(ms) {
		ids = append(ids, m.ID)
	}
	if want := []string{"1", "11", "12", "20", "32", "34"}; !slices.Equal(ids, want) {
		t.Fatalf("reachable mounts %v, want %v", ids, want)
	}
	if got, want := readOnlyTargets(ms, "/slot", nil), []string{"/", "/a", "/a/x", "/n b", "/c", "/c/k"}; !slices.Equal(got, want) {
		t.Fatalf("targets %q, want %q", got, want)
	}
}

// Review round 11 (P1-2): a writable mount below the slot (a bind's
// replicated submounts) and a writable /dev/mqueue are read-only targets;
// the slot's own mount is not.
func TestReadOnlyTargetsBelowSlotAndMqueue(t *testing.T) {
	const fixture = `1 0 8:1 / / rw - ext4 /dev/sda1 rw
70 1 0:70 / /data/slot rw - tmpfs slot rw
71 70 8:2 /nm /data/slot/c/web/node_modules rw - ext4 /dev/sdb rw
72 71 0:72 / /data/slot/c/web/node_modules/sub rw - tmpfs sub rw
73 1 0:73 / /dev/mqueue rw,nosuid - mqueue mqueue rw
74 1 0:74 / /dev/hugepages rw - hugetlbfs hugetlbfs rw
`
	ms, err := parseMountinfo(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	got := readOnlyTargets(ms, "/data/slot", nil)
	want := []string{"/", "/data/slot/c/web/node_modules", "/data/slot/c/web/node_modules/sub", "/dev/mqueue", "/dev/hugepages"}
	if !slices.Equal(got, want) {
		t.Fatalf("targets %q, want %q", got, want)
	}
}

// Review round 11 (P1-1): of two root entries at "/" only the last is
// walked; of sibling mounts at one point only the last (the earlier one's
// children are hidden with it); of two mounts over one mount only the
// last, and nothing on the covered one.
func TestTopmostMountsSiblingsAndRoots(t *testing.T) {
	const fixture = `1 0 8:1 / / rw - ext4 /dev/sda1 rw
5 1 0:5 / /old rw - tmpfs old rw
2 0 8:2 / / rw - ext4 /dev/sda2 rw
80 2 0:80 / /s rw - tmpfs s1 rw
82 80 0:82 / /s/k rw - tmpfs s1k rw
81 2 0:81 / /s rw - tmpfs s2 rw
90 2 0:90 / /m rw - tmpfs m0 rw
91 90 0:91 / /m rw - tmpfs m1 rw
93 91 0:93 / /m/z rw - tmpfs m1z rw
92 90 0:92 / /m rw - tmpfs m2 rw
`
	ms, err := parseMountinfo(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range topmostMounts(ms) {
		ids = append(ids, m.ID)
	}
	if want := []string{"2", "81", "92"}; !slices.Equal(ids, want) {
		t.Fatalf("reachable mounts %v, want %v", ids, want)
	}
}

// Review round 11 (P1-1): mounts in a parent cycle (no root above them)
// are unreachable; the walk ends.
func TestTopmostMountsCycleUnreachable(t *testing.T) {
	ms, err := parseMountinfo(strings.NewReader("1 0 8:1 / / rw - ext4 a rw\n7 8 0:7 / /x rw - tmpfs x rw\n8 7 0:8 / /x/y rw - tmpfs y rw\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := topmostMounts(ms); len(got) != 1 || got[0].ID != "1" {
		t.Fatalf("reachable %+v", got)
	}
}

// Review round 12 (P1-1): a sibling at /a mounted after /a/b (same parent)
// hides /a/b; /a/b stacked on /a is reachable.
func TestTopmostMountsLaterSiblingAboveHides(t *testing.T) {
	const fixture = `1 0 8:1 / / rw - ext4 a rw
10 1 0:10 / /a/b rw - tmpfs hidden rw
11 1 0:11 / /a rw - tmpfs a rw
12 11 0:12 / /a/b rw - tmpfs stacked rw
`
	ms, err := parseMountinfo(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range topmostMounts(ms) {
		ids = append(ids, m.ID)
	}
	if want := []string{"1", "11", "12"}; !slices.Equal(ids, want) {
		t.Fatalf("reachable mounts %v, want %v", ids, want)
	}
}
