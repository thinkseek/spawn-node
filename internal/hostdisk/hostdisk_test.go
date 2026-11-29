package hostdisk_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/proto"
)

const gib = 1 << 30

// recorder notes every filesystem Discover measures.
type recorder struct {
	hostdisk.Host
	statfs []string
}

func (r *recorder) Statfs(p string) (hostdisk.Usage, error) {
	r.statfs = append(r.statfs, p)
	return r.Host.Statfs(p)
}

// N252: "/" first, then the two data disks, /dev/shm as Tier-0 memory and
// the EFI partition as other. The bind of a /data01 directory at
// /home/spawn/work is /data01 again, and pseudo, runtime, snap, NFS, sshfs,
// overlay and namespace mounts are never even measured (a hung NFS server
// cannot stall a beat).
func TestDiscoverN252(t *testing.T) {
	r := &recorder{Host: fakehost.N252()}
	got, err := hostdisk.Discover(r)
	if err != nil {
		t.Fatal(err)
	}
	want := []proto.Disk{
		{MountPoint: "/", FSType: "ext4", Role: proto.DiskRoot, TotalBytes: 99 * gib, AvailBytes: 300 << 20, UsedPct: 100},
		{MountPoint: "/data00", FSType: "xfs", Role: proto.DiskData, TotalBytes: 3_500_000_000_000, AvailBytes: 1_680_000_000_000, UsedPct: 52},
		{MountPoint: "/data01", FSType: "xfs", Role: proto.DiskData, TotalBytes: 3_500_000_000_000, AvailBytes: 3_290_000_000_000, UsedPct: 6},
		{MountPoint: "/dev/shm", FSType: "tmpfs", Role: proto.DiskMemory, TotalBytes: 1 << 40, AvailBytes: 1 << 40, UsedPct: 0},
		{MountPoint: "/boot/efi", FSType: "vfat", Role: proto.DiskOther, TotalBytes: 512 << 20, AvailBytes: 500 << 20, UsedPct: 3},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered\n%+v\nwant\n%+v", got, want)
	}
	measured := []string{"/", "/dev/shm", "/boot/efi", "/data00", "/data01"}
	if !reflect.DeepEqual(r.statfs, measured) {
		t.Fatalf("measured %v, want only %v", r.statfs, measured)
	}
	if err := proto.ValidateDisks(got); err != nil {
		t.Fatalf("the beat would refuse the disks: %v", err)
	}
}

// One filesystem is reported once, whatever order its mounts come in: "/"
// over any other mount of its device, then a mount of the whole filesystem
// over a bind of a directory in it, then the shortest mount point.
func TestDiscoverDedupesBindMounts(t *testing.T) {
	for _, c := range []struct {
		name      string
		mountinfo string
		want      []string
	}{
		{"bind before the whole mount", `
1 0 8:2 / / rw - ext4 /dev/sda2 rw
2 1 8:32 /spawn/work /home/spawn/work rw - xfs /dev/sdc rw
3 1 8:32 / /data01 rw - xfs /dev/sdc rw
`, []string{"/", "/data01"}},
		{"binds only: the shortest", `
1 0 8:2 / / rw - ext4 /dev/sda2 rw
2 1 8:32 /a/b /srv/work rw - xfs /dev/sdc rw
3 1 8:32 /a /data rw - xfs /dev/sdc rw
`, []string{"/", "/data"}},
		{"root's device mounted again", `
1 0 8:2 / /var/lib/kubelet/pods/x rw - ext4 /dev/sda2 rw
2 0 8:2 / / rw - ext4 /dev/sda2 rw
3 1 8:2 /home /home rw - ext4 /dev/sda2 rw
`, []string{"/"}},
		{"container: overlay root, bind-mounted data", `
1 0 0:50 / / rw - overlay overlay rw,lowerdir=/l
2 1 0:51 / /proc rw - proc proc rw
3 1 8:32 /spawn /data rw - xfs /dev/sdc rw
4 1 8:2 /etc/hosts /etc/hosts rw - ext4 /dev/sda2 rw
5 1 8:2 /var/lib/docker/containers/x/resolv.conf /etc/resolv.conf rw - ext4 /dev/sda2 rw
`, []string{"/", "/data"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := fakehost.New(c.mountinfo)
			ms, _ := h.Mounts()
			for _, m := range ms {
				h.Size(m.MountPoint, 100*gib, 50*gib, 50*gib)
			}
			ds, err := hostdisk.Discover(h)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, d := range ds {
				got = append(got, d.MountPoint)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("discovered %v, want %v", got, c.want)
			}
		})
	}
}

// Only mounts a path lookup reaches are reported or measured: one mount
// point is reported once, by the mount on top, and nothing overmounted, or
// mounted on an overmounted mount, is ever statfs'd.
func TestDiscoverOvermounts(t *testing.T) {
	for _, c := range []struct {
		name      string
		mountinfo string
		want      []string // mount point and type of each disk
	}{
		{"overmounted /: the initramfs rootfs under the real root", `
1 1 0:1 / / rw - rootfs rootfs rw
20 1 8:2 / / rw - ext4 /dev/sda2 rw
21 20 8:16 / /data rw - xfs /dev/sdb rw
22 1 8:32 / /old rw - xfs /dev/sdc rw
`, []string{"/ ext4", "/data xfs"}},
		{"NFS over a local disk, with a disk mounted below it", `
1 0 8:2 / / rw - ext4 /dev/sda2 rw
2 1 8:16 / /data rw - xfs /dev/sdb rw
3 2 8:17 / /data/scratch rw - xfs /dev/sdb1 rw
4 2 0:50 / /data rw - nfs4 fs1:/export rw,vers=4.2
`, []string{"/ ext4"}},
		{"a local disk over NFS", `
1 0 8:2 / / rw - ext4 /dev/sda2 rw
2 1 0:50 / /data rw - nfs4 fs1:/export rw
3 2 8:16 / /data rw - xfs /dev/sdb rw
`, []string{"/ ext4", "/data xfs"}},
		{"overmount listed before the mount it covers (moved)", `
1 0 8:2 / / rw - ext4 /dev/sda2 rw
9 5 8:32 / /data rw - xfs /dev/sdc rw
5 1 0:50 / /data rw - fuse.sshfs box:/ rw
`, []string{"/ ext4", "/data xfs"}},
		{"bound over itself", `
1 0 8:2 / / rw - ext4 /dev/sda2 rw
2 1 8:16 / /data rw - xfs /dev/sdb rw
3 2 8:16 / /data rw - xfs /dev/sdb rw
`, []string{"/ ext4", "/data xfs"}},
		{"unrelated mounts at one point: the last", `
1 0 8:2 / / rw - ext4 /dev/sda2 rw
2 1 8:16 / /data rw - xfs /dev/sdb rw
3 1 8:32 / /data rw - btrfs /dev/sdc rw
`, []string{"/ ext4", "/data btrfs"}},
		{"a parent cycle reaches nothing", `
1 0 8:2 / / rw - ext4 /dev/sda2 rw
7 8 8:16 / /a rw - xfs /dev/sdb rw
8 7 8:32 / /b rw - xfs /dev/sdc rw
`, []string{"/ ext4"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := fakehost.New(c.mountinfo)
			ms, _ := h.Mounts()
			for _, m := range ms {
				h.Size(m.MountPoint, 100*gib, 50*gib, 50*gib)
			}
			r := &recorder{Host: h}
			ds, err := hostdisk.Discover(r)
			if err != nil {
				t.Fatal(err)
			}
			var got, reported []string
			for _, d := range ds {
				got = append(got, d.MountPoint+" "+d.FSType)
				reported = append(reported, d.MountPoint)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("discovered %v, want %v", got, c.want)
			}
			slices.Sort(reported)
			slices.Sort(r.statfs)
			if !reflect.DeepEqual(r.statfs, reported) {
				t.Fatalf("measured %v: only the reported disks %v may be statfs'd", r.statfs, reported)
			}
			if err := proto.ValidateDisks(ds); err != nil {
				t.Fatalf("the beat would refuse the disks: %v", err)
			}
		})
	}
}

// Roles: a writable tmpfs of at least 1 GiB is memory, a smaller one or
// one under a runtime path is left out; a read-only or boot filesystem is
// other; "/" is root whatever its type.
func TestDiscoverRoles(t *testing.T) {
	h := fakehost.New(`
1 0 0:50 / / ro - overlay overlay ro
2 1 0:60 / /tmp rw - tmpfs tmpfs rw
3 1 0:61 / /scratch/small rw - tmpfs tmpfs rw
4 1 0:62 / /mnt/ro-tmpfs ro - tmpfs tmpfs ro
5 1 8:1 / /boot rw - ext4 /dev/sda1 rw
6 1 8:3 / /efi rw - vfat /dev/sda3 rw
7 1 8:16 / /srv/archive rw - xfs /dev/sdb ro
8 1 8:32 / /data rw - btrfs /dev/sdc rw
9 1 0:63 / /run/shm rw - tmpfs tmpfs rw
`)
	for mp, size := range map[string]uint64{"/": 50 * gib, "/tmp": 64 * gib, "/scratch/small": 512 << 20, "/mnt/ro-tmpfs": 8 * gib,
		"/boot": gib, "/efi": gib, "/srv/archive": 100 * gib, "/data": 100 * gib, "/run/shm": 8 * gib} {
		h.Size(mp, size, size/2, size/2)
	}
	ds, err := hostdisk.Discover(h)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]proto.DiskRole{}
	var order []string
	for _, d := range ds {
		got[d.MountPoint] = d.Role
		order = append(order, d.MountPoint)
	}
	want := map[string]proto.DiskRole{"/": proto.DiskRoot, "/data": proto.DiskData, "/tmp": proto.DiskMemory,
		"/boot": proto.DiskOther, "/efi": proto.DiskOther, "/srv/archive": proto.DiskOther}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("roles %v, want %v", got, want)
	}
	if strings.Join(order, " ") != "/ /data /tmp /boot /efi /srv/archive" {
		t.Fatalf("order %v: want root, data, memory, other, each by mount point", order)
	}
	if !ds[0].ReadOnly || !ds[len(ds)-1].ReadOnly {
		t.Fatalf("read-only flags lost: %+v", ds)
	}
}

// A filesystem statfs cannot measure is left out; a mount table that
// cannot be read is an error.
func TestDiscoverErrors(t *testing.T) {
	h := fakehost.N252()
	h.Fail("/data00", errors.New("EIO"))
	ds, err := hostdisk.Discover(h)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		if d.MountPoint == "/data00" {
			t.Fatal("an unmeasurable filesystem was reported")
		}
	}
	if len(ds) != 4 {
		t.Fatalf("%d disks, want 4", len(ds))
	}
	if _, err := hostdisk.Discover(badMounts{}); err == nil {
		t.Fatal("a mount table read error was not reported")
	}
}

type badMounts struct{ hostdisk.Local }

func (badMounts) Mounts() ([]hostdisk.Mount, error) { return nil, errors.New("EACCES") }

// N252's advisory: the CAS and TMPDIR sit on the full root disk; /data01
// (3.29 TB available) is recommended over /data00 (1.68 TB). work_root,
// already on /data00, and agent_work_root, under the bind of /data01 at
// /home/spawn/work (it lands on /data01), are not named.
func TestRootMisuseN252(t *testing.T) {
	h := fakehost.N252()
	ds, _ := hostdisk.Discover(h)
	got := hostdisk.RootMisuse(h, ds, []hostdisk.Path{
		{Name: proto.PathCAS, Dir: "/home/spawn/.spawn-node/cas"},
		{Name: proto.PathWorkRoot, Dir: "/data00/spawn/work"},
		{Name: proto.PathTmpdir, Dir: "/tmp"},
		{Name: proto.PathAgentWorkRoot, Dir: "/home/spawn/work/agent-work"},
	})
	want := &proto.RootDiskMisuse{Paths: []string{proto.PathCAS, proto.PathTmpdir}, Recommend: "/data01"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("advisory %+v, want %+v", got, want)
	}
	if err := proto.ValidateRootDiskMisuse(got); err != nil {
		t.Fatalf("the beat would refuse the advisory: %v", err)
	}
}

// When there is nothing to advise, there is no advisory; a data disk
// qualifies by twice the root's capacity or 100 GiB more available, and
// never with less available than the root.
func TestRootMisuseQualifies(t *testing.T) {
	disk := func(mp string, role proto.DiskRole, total, avail uint64) proto.Disk {
		return proto.Disk{MountPoint: mp, FSType: "xfs", Role: role, TotalBytes: int64(total), AvailBytes: int64(avail)}
	}
	h := fakehost.New("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n2 1 8:16 / /data rw - xfs /dev/sdb rw\n3 1 8:32 / /data2 rw - xfs /dev/sdc rw\n")
	onRoot := []hostdisk.Path{{Name: proto.PathCAS, Dir: "/var/lib/spawn/cas"}}
	for _, c := range []struct {
		name  string
		disks []proto.Disk
		paths []hostdisk.Path
		want  string // recommended mount point; "" for none
	}{
		{"twice the capacity", []proto.Disk{disk("/", proto.DiskRoot, 100*gib, 50*gib), disk("/data", proto.DiskData, 200*gib, 60*gib)}, onRoot, "/data"},
		{"100 GiB more available", []proto.Disk{disk("/", proto.DiskRoot, 1000*gib, 50*gib), disk("/data", proto.DiskData, 1500*gib, 150*gib)}, onRoot, "/data"},
		{"neither", []proto.Disk{disk("/", proto.DiskRoot, 500*gib, 400*gib), disk("/data", proto.DiskData, 800*gib, 450*gib)}, onRoot, ""},
		{"big but fuller than root", []proto.Disk{disk("/", proto.DiskRoot, 100*gib, 90*gib), disk("/data", proto.DiskData, 4000*gib, 10*gib)}, onRoot, ""},
		{"memory disk never", []proto.Disk{disk("/", proto.DiskRoot, 100*gib, gib), disk("/data", proto.DiskMemory, 1000*gib, 1000*gib)}, onRoot, ""},
		{"other disk never", []proto.Disk{disk("/", proto.DiskRoot, 100*gib, gib), disk("/data", proto.DiskOther, 1000*gib, 1000*gib)}, onRoot, ""},
		{"tie: first mount point", []proto.Disk{disk("/", proto.DiskRoot, 100*gib, gib), disk("/data2", proto.DiskData, 1000*gib, 900*gib), disk("/data", proto.DiskData, 1000*gib, 900*gib)}, onRoot, "/data"},
		{"nothing on root", []proto.Disk{disk("/", proto.DiskRoot, 100*gib, gib), disk("/data", proto.DiskData, 1000*gib, 900*gib)},
			[]hostdisk.Path{{Name: proto.PathCAS, Dir: "/data/cas"}, {Name: proto.PathTmpdir, Dir: ""}}, ""},
		{"no root disk", []proto.Disk{disk("/data", proto.DiskData, 1000*gib, 900*gib)}, onRoot, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := hostdisk.RootMisuse(h, c.disks, c.paths)
			switch {
			case c.want == "" && m != nil:
				t.Fatalf("advisory %+v, want none", m)
			case c.want != "" && (m == nil || m.Recommend != c.want):
				t.Fatalf("advisory %+v, want %s", m, c.want)
			}
		})
	}
}

func TestParseMountinfo(t *testing.T) {
	ms, err := hostdisk.ParseMountinfo(strings.NewReader(
		"36 35 98:0 /mnt1 /mnt\\040two rw,noatime master:1 shared:7 - ext3 /dev/root rw,errors=continue\n" +
			"37 35 98:1 / /ro-mount ro,relatime - xfs /dev/sdb rw\n" +
			"38 35 98:2 / /ro-super rw - ext4 /dev/sdc ro,errors=remount-ro\n" +
			"39 35 98:3 /a\\134b /back\\134slash rw - ext4 /dev/sdd rw\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []hostdisk.Mount{
		{ID: 36, Parent: 35, Dev: "98:0", Root: "/mnt1", MountPoint: "/mnt two", FSType: "ext3"},
		{ID: 37, Parent: 35, Dev: "98:1", Root: "/", MountPoint: "/ro-mount", FSType: "xfs", ReadOnly: true},
		{ID: 38, Parent: 35, Dev: "98:2", Root: "/", MountPoint: "/ro-super", FSType: "ext4", ReadOnly: true},
		{ID: 39, Parent: 35, Dev: "98:3", Root: `/a\b`, MountPoint: `/back\slash`, FSType: "ext4"},
	}
	if !reflect.DeepEqual(ms, want) {
		t.Fatalf("parsed\n%+v\nwant\n%+v", ms, want)
	}
	for name, line := range map[string]string{
		"no separator":          "36 35 98:0 / /mnt rw shared:1 ext3 /dev/root rw",
		"nothing after it":      "36 35 98:0 / /mnt rw - ext3 /dev/root",
		"too short":             "36 35 98:0 / /mnt",
		"separator too early":   "36 35 - / /mnt rw ext3 /dev/root rw",
		"truncated escape":      "36 35 98:0 / /mnt\\04 rw - ext3 /dev/root rw",
		"non-octal escape":      "36 35 98:0 / /mnt\\999 rw - ext3 /dev/root rw",
		"escape over one byte":  "36 35 98:0 / /mnt\\777 rw - ext3 /dev/root rw",
		"mount id not a number": "x6 35 98:0 / /mnt rw - ext3 /dev/root rw",
		"parent not a number":   "36 3y 98:0 / /mnt rw - ext3 /dev/root rw",
	} {
		if _, err := hostdisk.ParseMountinfo(strings.NewReader("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n" + line + "\n")); err == nil {
			t.Errorf("%s: parsed, want an error (a mount table read wrong places nothing)", name)
		}
	}
}

// UsedPct is df's Use%: used / (used + available) rounded up, root's
// reserve counted as neither.
func TestUsedPct(t *testing.T) {
	for _, c := range []struct {
		name string
		u    hostdisk.Usage
		want uint8
	}{
		{"empty filesystem", hostdisk.Usage{}, 0},
		{"nothing used", hostdisk.Usage{TotalBytes: 100, FreeBytes: 100, AvailBytes: 100}, 0},
		{"one byte used rounds up", hostdisk.Usage{TotalBytes: 1000, FreeBytes: 999, AvailBytes: 999}, 1},
		{"exactly half", hostdisk.Usage{TotalBytes: 100, FreeBytes: 50, AvailBytes: 50}, 50},
		{"full", hostdisk.Usage{TotalBytes: 100, FreeBytes: 0, AvailBytes: 0}, 100},
		{"only root's reserve left", hostdisk.Usage{TotalBytes: 100, FreeBytes: 5, AvailBytes: 0}, 100},
		{"reserve counted as neither", hostdisk.Usage{TotalBytes: 100, FreeBytes: 55, AvailBytes: 50}, 48},
		{"avail over free (clamped)", hostdisk.Usage{TotalBytes: 100, FreeBytes: 40, AvailBytes: 90}, 60},
		{"free over total (clamped)", hostdisk.Usage{TotalBytes: 100, FreeBytes: 200, AvailBytes: 200}, 0},
		{"near 2^64, no overflow", hostdisk.Usage{TotalBytes: ^uint64(0), FreeBytes: ^uint64(0) / 2, AvailBytes: ^uint64(0) / 2}, 51},
	} {
		if got := c.u.UsedPct(); got != c.want {
			t.Errorf("%s: UsedPct(%+v) = %d, want %d", c.name, c.u, got, c.want)
		}
	}
}

// The real probe on the machine the test runs on: "/" comes first as root,
// and a directory not made yet is measured, and has the device of, the
// filesystem it will be made on.
func TestLocal(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		if _, err := hostdisk.Discover(hostdisk.Local{}); !errors.Is(err, hostdisk.ErrUnsupported) {
			t.Fatalf("Discover on %s: %v, want ErrUnsupported", runtime.GOOS, err)
		}
		return
	}
	ds, err := hostdisk.Discover(hostdisk.Local{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) == 0 || ds[0].MountPoint != "/" || ds[0].Role != proto.DiskRoot || ds[0].TotalBytes == 0 {
		t.Fatalf("discovered %+v: want / first, as root", ds)
	}
	dir := t.TempDir()
	notYet := filepath.Join(dir, "a", "b")
	l := hostdisk.Local{}
	d1, err1 := l.Dev(dir)
	d2, err2 := l.Dev(notYet)
	u, err3 := l.Statfs(notYet)
	if err1 != nil || err2 != nil || err3 != nil || d1 != d2 || u.TotalBytes == 0 {
		t.Fatalf("a directory not made yet: dev %d/%d, usage %+v, errors %v %v %v", d1, d2, u, err1, err2, err3)
	}
	if _, err := os.Stat(notYet); err == nil {
		t.Fatal("probing made the directory")
	}
}
