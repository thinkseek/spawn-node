package hostdisk

import (
	"slices"

	"github.com/thinkseek/spawn-node/proto"
)

// MisuseSlackBytes is how much more available than the root a data disk
// needs to make data on the root a misuse (as does twice its capacity).
const MisuseSlackBytes = 100 << 30

// Path is a node path the placement advisory checks, by the name an
// operator moves it by (proto.PathCAS, …).
type Path struct {
	Name string
	Dir  string
}

// RootMisuse is the placement advisory: the paths on the root filesystem
// (by device, so symlinks and bind mounts count where they land) while a
// writable data disk has twice the root's capacity or 100 GiB more
// available, and the roomiest such disk. A disk with less available than
// the root never qualifies, whatever its size: moving there gains nothing.
// Nil when no path is on the root or no disk qualifies.
func RootMisuse(h Host, disks []proto.Disk, paths []Path) *proto.RootDiskMisuse {
	i := slices.IndexFunc(disks, func(d proto.Disk) bool { return d.Role == proto.DiskRoot })
	if i < 0 {
		return nil
	}
	root := disks[i]
	var best *proto.Disk
	for i := range disks {
		d := &disks[i]
		roomier := d.TotalBytes >= 2*root.TotalBytes || d.AvailBytes >= root.AvailBytes+MisuseSlackBytes
		if d.Role != proto.DiskData || d.AvailBytes <= root.AvailBytes || !roomier {
			continue
		}
		if best == nil || d.AvailBytes > best.AvailBytes || d.AvailBytes == best.AvailBytes && d.MountPoint < best.MountPoint {
			best = d
		}
	}
	if best == nil {
		return nil
	}
	rootDev, err := h.Dev("/")
	if err != nil {
		return nil
	}
	var names []string
	for _, p := range paths {
		if p.Dir == "" || slices.Contains(names, p.Name) {
			continue
		}
		if dev, err := h.Dev(p.Dir); err == nil && dev == rootDev {
			names = append(names, p.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	return &proto.RootDiskMisuse{Paths: names, Recommend: best.MountPoint}
}
