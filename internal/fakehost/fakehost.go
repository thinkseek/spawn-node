// Package fakehost scripts a host's filesystems and memory for tests: a
// mount table given as mountinfo text (parsed as the real one is), the size
// of each filesystem, the device of a path by its longest mount-point
// prefix, and a memory sample. It is test support only; nothing in the
// daemon imports it.
package fakehost

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/hostmem"
)

// Host is a scripted hostdisk.Host with a memory probe. It is safe for
// concurrent use, so a test may fill or free a disk under a running daemon.
type Host struct {
	mu     sync.Mutex
	mounts []hostdisk.Mount
	usage  map[string]hostdisk.Usage // by device ("8:2")
	failed map[string]error          // Statfs's error, by device
	mem    hostmem.Sample
	memErr error
}

// New parses a mountinfo text, without the blank lines around it; it
// panics on a bad one (a test's own input).
func New(mountinfo string) *Host {
	ms, err := hostdisk.ParseMountinfo(strings.NewReader(strings.TrimSpace(mountinfo) + "\n"))
	if err != nil {
		panic(err)
	}
	return &Host{mounts: ms, usage: map[string]hostdisk.Usage{}, failed: map[string]error{}}
}

// Size sets the filesystem mounted at mp: its total, what is free (counting
// root's reserve) and what the daemon may take.
func (h *Host) Size(mp string, total, free, avail uint64) *Host {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.usage[h.devAt(mp)] = hostdisk.Usage{TotalBytes: total, FreeBytes: free, AvailBytes: avail}
	return h
}

// SetAvail fills or frees the filesystem holding path: avail becomes what
// the daemon may take, root's reserve stays.
func (h *Host) SetAvail(path string, avail uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	dev := h.devAt(path)
	u := h.usage[dev]
	u.FreeBytes, u.AvailBytes = avail+(u.FreeBytes-u.AvailBytes), avail
	h.usage[dev] = u
}

// Fail makes Statfs of the filesystem holding path fail with err (nil:
// succeed again).
func (h *Host) Fail(path string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failed[h.devAt(path)] = err
}

// SetMemory sets the memory sample and the probe's error.
func (h *Host) SetMemory(s hostmem.Sample, err error) *Host {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.mem, h.memErr = s, err
	return h
}

// Memory is the memory probe (hostmem.Read's shape).
func (h *Host) Memory() (hostmem.Sample, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mem, h.memErr
}

// Mounts is the mount table.
func (h *Host) Mounts() ([]hostdisk.Mount, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]hostdisk.Mount(nil), h.mounts...), nil
}

// Statfs is the size of the filesystem holding path.
func (h *Host) Statfs(path string) (hostdisk.Usage, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	dev := h.devAt(path)
	if err := h.failed[dev]; err != nil {
		return hostdisk.Usage{}, err
	}
	u, ok := h.usage[dev]
	if !ok {
		return hostdisk.Usage{}, fmt.Errorf("fakehost: %s: filesystem %q has no size", path, dev)
	}
	return u, nil
}

// Dev is the device of the filesystem holding path, major<<32 | minor.
func (h *Host) Dev(path string) (uint64, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	maj, min, ok := strings.Cut(h.devAt(path), ":")
	a, err1 := strconv.ParseUint(maj, 10, 32)
	b, err2 := strconv.ParseUint(min, 10, 32)
	if !ok || err1 != nil || err2 != nil {
		return 0, fmt.Errorf("fakehost: %s: no filesystem", path)
	}
	return a<<32 | b, nil
}

// devAt is the device of the mount whose mount point is the longest prefix
// of path, the last of several at one mount point (the one on top), or ""
// when none is.
func (h *Host) devAt(path string) string {
	p := filepath.Clean(path)
	best, dev := -1, ""
	for _, m := range h.mounts {
		if (p == m.MountPoint || m.MountPoint == "/" || strings.HasPrefix(p, m.MountPoint+"/")) && len(m.MountPoint) >= best {
			best, dev = len(m.MountPoint), m.Dev
		}
	}
	return dev
}

// N252Mountinfo is N252's mount table: "/" on a 99 GiB ext4 disk, two
// 3.5 TB XFS data disks, /dev/shm, the EFI partition, a bind mount of a
// /data01 directory at /home/spawn/work, and what discovery must leave out:
// pseudo and runtime filesystems, a snap's squashfs, NFS, sshfs, a
// container's overlay and a network namespace.
const N252Mountinfo = `22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro
23 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
24 22 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
25 22 0:5 / /dev rw,nosuid,relatime shared:3 - devtmpfs udev rw,size=1056816844k,nr_inodes=264204211,mode=755
26 25 0:23 / /dev/pts rw,nosuid,noexec,relatime shared:4 - devpts devpts rw,gid=5,mode=620,ptmxmode=000
27 25 0:24 / /dev/shm rw,nosuid,nodev shared:5 - tmpfs tmpfs rw
28 22 0:25 / /run rw,nosuid,nodev,noexec,relatime shared:6 - tmpfs tmpfs rw,size=211363372k,mode=755
29 24 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw,nsdelegate
30 24 0:12 / /sys/kernel/tracing rw,nosuid,nodev,noexec,relatime shared:20 - tracefs tracefs rw
31 22 8:1 / /boot/efi rw,relatime shared:30 - vfat /dev/sda1 rw,fmask=0077,dmask=0077
32 22 8:16 / /data00 rw,relatime shared:31 - xfs /dev/sdb rw,attr2,inode64,noquota
33 22 8:32 / /data01 rw,relatime shared:32 - xfs /dev/sdc rw,attr2,inode64,noquota
34 22 8:32 /spawn/work /home/spawn/work rw,relatime shared:32 - xfs /dev/sdc rw,attr2,inode64,noquota
35 22 7:0 / /snap/core22/1380 ro,nodev,relatime shared:40 - squashfs /dev/loop0 ro
36 22 0:40 / /mnt/nfs rw,relatime shared:41 - nfs4 fs1:/export rw,vers=4.2
37 22 0:41 / /home/spawn/remote rw,nosuid,nodev,relatime shared:42 - fuse.sshfs spawn@box:/ rw,user_id=1000,group_id=1000
38 22 0:42 / /var/lib/docker/overlay2/4f1c/merged rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
39 28 0:4 net:[4026532483] /run/netns/n1 rw shared:43 - nsfs nsfs rw
40 28 0:44 / /run/user/1000 rw,nosuid,nodev,relatime shared:44 - tmpfs tmpfs rw,size=211363368k,mode=700,uid=1000
`

// N252 sizes, in bytes.
const (
	N252RootTotal  = 99 << 30
	N252RootFree   = 5 << 30   // root's 5% reserve included
	N252RootAvail  = 300 << 20 // what the daemon gets: "/" is full
	N252DataTotal  = 3_500_000_000_000
	N252Data00Free = 1_680_000_000_000 // 52% used
	N252Data01Free = 3_290_000_000_000 // 6% used
	N252ShmTotal   = 1 << 40
	N252EFITotal   = 512 << 20
	N252MemTotal   = 2 << 40
	N252MemAvail   = 1843 << 30
)

// N252 is the host whose root disk filled up beside two roomy data disks.
func N252() *Host {
	return New(N252Mountinfo).
		Size("/", N252RootTotal, N252RootFree, N252RootAvail).
		Size("/data00", N252DataTotal, N252Data00Free, N252Data00Free).
		Size("/data01", N252DataTotal, N252Data01Free, N252Data01Free).
		Size("/dev/shm", N252ShmTotal, N252ShmTotal, N252ShmTotal).
		Size("/boot/efi", N252EFITotal, 500<<20, 500<<20).
		SetMemory(hostmem.Sample{TotalBytes: N252MemTotal, AvailBytes: N252MemAvail}, nil)
}
