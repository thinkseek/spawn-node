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
