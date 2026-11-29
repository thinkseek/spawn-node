// Package hostdisk discovers the host's real filesystems — their size,
// what is available, and their part in placement: the root filesystem,
// writable data disks, Tier-0 tmpfs held in RAM — and advises when node
// data sits on the root disk beside a far roomier data disk (on N252, a
// 99 GB "/" filled up next to two 3.5 TB data disks).
package hostdisk

import (
	"errors"
	"math/bits"
	"sort"
	"strings"

	"github.com/thinkseek/spawn-node/proto"
)

// ErrUnsupported is a Host's error on a platform without the probe.
var ErrUnsupported = errors.New("hostdisk: not supported on this platform")

// Usage is a filesystem's size in bytes: Free counts the blocks reserved
// for root, Avail only what an unprivileged writer (the daemon) gets.
type Usage struct {
	TotalBytes uint64
	FreeBytes  uint64
	AvailBytes uint64
}

// UsedPct is df's Use%: used / (used + available), rounded up, exact for
// any size. Available is held within free, as statfs always reports it, so
// the denominator stays within the total.
func (u Usage) UsedPct() uint8 {
	free := min(u.FreeBytes, u.TotalBytes)
	used := u.TotalBytes - free
	d := used + min(u.AvailBytes, free)
	if d == 0 {
		return 0
	}
	hi, lo := bits.Mul64(used, 100)
	lo, carry := bits.Add64(lo, d-1, 0)
	q, _ := bits.Div64(hi+carry, lo, d) // the quotient is at most 101: no overflow
	return uint8(min(q, 100))
}

// Mount is one entry of the mount table.
type Mount struct {
	ID, Parent int    // mount ids: Parent is the mount this one is mounted on
	Dev        string // "major:minor": every mount of one filesystem shares it
	Root       string // the directory of the filesystem the mount shows: "/" for all of it
	MountPoint string
	FSType     string
	ReadOnly   bool
}

// Host is the operating system's view of filesystems (tests script one).
type Host interface {
	// Mounts is the mount table.
	Mounts() ([]Mount, error)
	// Statfs measures the filesystem holding path, or its nearest existing
	// ancestor: a directory not made yet will be made on that filesystem.
	Statfs(path string) (Usage, error)
	// Dev is the device of path, or of its nearest existing ancestor.
	Dev(path string) (uint64, error)
}

// Local is this machine: /proc/self/mountinfo and statfs(2) on Linux; on
// darwin, for development, "/" alone.
type Local struct{}

// MinMemoryBytes is the least size of a tmpfs reported as Tier-0 storage:
// smaller ones hold runtime state, not data.
const MinMemoryBytes = 1 << 30

// localFS are the disk filesystems discovery reports. An allowlist, not a
// denylist: pseudo filesystems (proc, sysfs, cgroup2, devtmpfs, overlay,
// squashfs, tracefs, nsfs, autofs, …), network and FUSE filesystems are
// never statfs'd, so a hung NFS server cannot stall the beat that asks.
var localFS = map[string]bool{
	"apfs": true, "bcachefs": true, "btrfs": true, "exfat": true, "ext2": true, "ext3": true,
	"ext4": true, "f2fs": true, "hfs": true, "hfsplus": true, "jfs": true, "msdos": true,
	"nilfs2": true, "ntfs": true, "ntfs3": true, "reiserfs": true, "ufs": true, "vfat": true,
	"xfs": true, "zfs": true,
}

// Discover lists the host's filesystems, one per device and mount point:
// "/" always (role root, whatever its type: overlay in a container), sized
// writable tmpfs (role memory), and local disk filesystems (role data when
// writable and not a boot partition, other otherwise). Only mounts a path
// lookup reaches count: an overmounted one, and everything mounted on it,
// is never measured (statfs of its path would measure the mount on top,
// perhaps a hung NFS server). Mount points under /etc, /dev (but
// /dev/shm), /proc, /sys and /run hold runtime state or a container's
// bind-mounted files, never storage. Root comes first, then data, memory
// and other, each by mount point; a filesystem statfs cannot measure is
// left out.
func Discover(h Host) ([]proto.Disk, error) {
	mounts, err := h.Mounts()
	if err != nil {
		return nil, err
	}
	var out []proto.Disk
	for _, m := range pick(mounts) {
		role, _ := roleOf(m)
		u, err := h.Statfs(m.MountPoint)
		if err != nil || role == proto.DiskMemory && u.TotalBytes < MinMemoryBytes {
			continue
		}
		out = append(out, proto.Disk{
			MountPoint: m.MountPoint, FSType: m.FSType, Role: role, ReadOnly: m.ReadOnly,
			TotalBytes: proto.WireSize(u.TotalBytes), AvailBytes: proto.WireSize(min(u.AvailBytes, u.TotalBytes)),
			UsedPct: u.UsedPct(),
		})
	}
	rank := map[proto.DiskRole]int{proto.DiskRoot: 0, proto.DiskData: 1, proto.DiskMemory: 2, proto.DiskOther: 3}
	sort.Slice(out, func(i, j int) bool {
		if ri, rj := rank[out[i].Role], rank[out[j].Role]; ri != rj {
			return ri < rj
		}
		return out[i].MountPoint < out[j].MountPoint
	})
	return out, nil
}

// pick keeps the mounts discovery reports: the visible ones, then one per
// device: "/" before any other mount of its device, then a mount of the
// whole filesystem (Root "/"), then the shortest mount point; the others
// are bind mounts.
func pick(mounts []Mount) []Mount {
	at := map[string]int{}
	var kept []Mount
	for _, m := range visible(mounts) {
		if _, ok := roleOf(m); !ok {
			continue
		}
		i, seen := at[m.Dev]
		switch {
		case !seen:
			at[m.Dev] = len(kept)
			kept = append(kept, m)
		case better(m, kept[i]):
			kept[i] = m
		}
	}
	return kept
}

// visible keeps the mounts a path lookup reaches, at most one per mount
// point. A mount is overmounted when another is mounted at its very mount
// point on top of it (its parent is the mount it covers); among mounts at
// one mount point that none covers, the last in the table is on top. A
// mount is reachable when its parent is: a table root (a parent outside
// the table, or itself), or a reachable parent it is either on top of, or
// mounted on while that parent is on top. A mount on a directory of an
// overmounted mount is hidden with it.
func visible(mounts []Mount) []Mount {
	byID := make(map[int]int, len(mounts))
	for i, m := range mounts {
		byID[m.ID] = i
	}
	parent := func(i int) (int, bool) {
		p, ok := byID[mounts[i].Parent]
		return p, ok && p != i
	}
	covered := make([]bool, len(mounts))
	for i, m := range mounts {
		if p, ok := parent(i); ok && mounts[p].MountPoint == m.MountPoint {
			covered[p] = true
		}
	}
	top := map[string]int{}
	for i, m := range mounts {
		if !covered[i] {
			top[m.MountPoint] = i
		}
	}
	const (
		unknown = iota
		visiting
		reachable
		unreachable
	)
	state := make([]uint8, len(mounts))
	var reach func(i int) bool
	reach = func(i int) bool {
		switch state[i] {
		case reachable:
			return true
		case visiting, unreachable: // a cycle reaches nothing
			return false
		}
		state[i] = visiting
		ok := true
		if p, has := parent(i); has {
			pmp := mounts[p].MountPoint
			ok = reach(p) && (pmp == mounts[i].MountPoint || top[pmp] == p)
		}
		state[i] = unreachable
		if ok {
			state[i] = reachable
		}
		return ok
	}
	var out []Mount
	for i, m := range mounts {
		if t, ok := top[m.MountPoint]; ok && t == i && reach(i) {
			out = append(out, m)
		}
	}
	return out
}

func better(a, b Mount) bool {
	if (a.MountPoint == "/") != (b.MountPoint == "/") {
		return a.MountPoint == "/"
	}
	if (a.Root == "/") != (b.Root == "/") {
		return a.Root == "/"
	}
	if len(a.MountPoint) != len(b.MountPoint) {
		return len(a.MountPoint) < len(b.MountPoint)
	}
	return a.MountPoint < b.MountPoint
}

// roleOf classifies a mount; false leaves it out.
func roleOf(m Mount) (proto.DiskRole, bool) {
	switch {
	case m.MountPoint == "/":
		return proto.DiskRoot, true
	case runtimePath(m.MountPoint):
		return "", false
	case m.FSType == "tmpfs":
		return proto.DiskMemory, !m.ReadOnly
	case localFS[m.FSType]:
		if m.ReadOnly || under(m.MountPoint, "/boot") || m.MountPoint == "/efi" {
			return proto.DiskOther, true
		}
		return proto.DiskData, true
	}
	return "", false
}

func runtimePath(mp string) bool {
	if mp == "/dev/shm" {
		return false
	}
	for _, p := range []string{"/etc", "/dev", "/proc", "/sys", "/run"} {
		if under(mp, p) {
			return true
		}
	}
	return false
}

// under reports whether p is dir or below it.
func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
