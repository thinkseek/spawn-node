package proto_test

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// healthBeat is a beat with every readiness and storage field set.
func healthBeat(t *testing.T) proto.Heartbeat {
	hb := buildBeat(t)
	hb.State = "draining"
	hb.UnreadyReasons = []proto.UnreadyReason{proto.UnreadyDiskLowRoot, proto.UnreadyMemLow}
	hb.Memory = &proto.Memory{MemTotalBytes: 2 << 40, MemAvailBytes: 1 << 40, EphemeralRAMBudgetBytes: 512 << 30}
	hb.Disks = []proto.Disk{
		{MountPoint: "/", FSType: "ext4", Role: proto.DiskRoot, TotalBytes: 99 << 30, AvailBytes: 300 << 20, UsedPct: 100},
		{MountPoint: "/data01", FSType: "xfs", Role: proto.DiskData, TotalBytes: 3_500_000_000_000, AvailBytes: 3_290_000_000_000, UsedPct: 6},
		{MountPoint: "/dev/shm", FSType: "tmpfs", Role: proto.DiskMemory, TotalBytes: 1 << 40, AvailBytes: 1 << 40},
		{MountPoint: "/boot/efi", FSType: "vfat", Role: proto.DiskOther, ReadOnly: true, TotalBytes: 512 << 20, AvailBytes: 500 << 20, UsedPct: 3},
	}
	hb.RootDiskMisuse = &proto.RootDiskMisuse{Paths: []string{proto.PathCAS, proto.PathWorkRoot}, Recommend: "/data01"}
	return hb
}

// The new fields are additive: a beat without them encodes as before, and
// one with them carries memory flat and parses back whole.
func TestHeartbeatHealthFieldsAdditive(t *testing.T) {
	raw, err := buildBeat(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"unready_reasons", "mem_", "ephemeral_ram_budget_bytes", "disks", "root_disk_misuse"} {
		if bytes.Contains(raw, []byte(k)) {
			t.Fatalf("a beat without health fields carries %q: %s", k, raw)
		}
	}
	hb := healthBeat(t)
	raw, err = hb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := `"edge":"timer","unready_reasons":["disk_low_root","mem_low"],` +
		`"mem_total_bytes":2199023255552,"mem_avail_bytes":1099511627776,"ephemeral_ram_budget_bytes":549755813888,` +
		`"disks":[{"mount_point":"/","fs_type":"ext4","role":"root","total_bytes":106300440576,"avail_bytes":314572800,"used_pct":100},` +
		`{"mount_point":"/data01","fs_type":"xfs","role":"data","total_bytes":3500000000000,"avail_bytes":3290000000000,"used_pct":6},` +
		`{"mount_point":"/dev/shm","fs_type":"tmpfs","role":"memory","total_bytes":1099511627776,"avail_bytes":1099511627776,"used_pct":0},` +
		`{"mount_point":"/boot/efi","fs_type":"vfat","role":"other","read_only":true,"total_bytes":536870912,"avail_bytes":524288000,"used_pct":3}],` +
		`"root_disk_misuse":{"paths":["cas","work_root"],"recommend":"/data01"}}` + "\n"
	if !bytes.HasSuffix(raw, []byte(want)) && !bytes.HasSuffix(raw, []byte(strings.TrimSuffix(want, "\n"))) {
		t.Fatalf("unexpected encoding:\n got %s\nwant suffix %s", raw, want)
	}
	got, err := proto.ParseHeartbeat(raw)
	if err != nil {
		t.Fatalf("ParseHeartbeat: %v\n%s", err, raw)
	}
	if !reflect.DeepEqual(got.UnreadyReasons, hb.UnreadyReasons) || !reflect.DeepEqual(got.Memory, hb.Memory) ||
		!reflect.DeepEqual(got.Disks, hb.Disks) || !reflect.DeepEqual(got.RootDiskMisuse, hb.RootDiskMisuse) {
		t.Fatalf("round trip lost a field: %+v", got)
	}
}

func TestHeartbeatHealthFieldsRefused(t *testing.T) {
	for name, mut := range map[string]func(*proto.Heartbeat){
		"unknown reason": func(h *proto.Heartbeat) { h.UnreadyReasons = []proto.UnreadyReason{"disk_full"} },
		"unsorted reasons": func(h *proto.Heartbeat) {
			h.UnreadyReasons = []proto.UnreadyReason{proto.UnreadyMemLow, proto.UnreadyDiskLowRoot}
		},
		"repeated reason": func(h *proto.Heartbeat) {
			h.UnreadyReasons = []proto.UnreadyReason{proto.UnreadyMemLow, proto.UnreadyMemLow}
		},
		"reasons while idle":   func(h *proto.Heartbeat) { h.State = "idle" },
		"reasons while active": func(h *proto.Heartbeat) { h.State = "active" },
		"avail over total":     func(h *proto.Heartbeat) { h.Memory.MemAvailBytes = h.Memory.MemTotalBytes + 1 },
		"budget over avail":    func(h *proto.Heartbeat) { h.Memory.EphemeralRAMBudgetBytes = h.Memory.MemAvailBytes + 1 },
		"memory over 2^53":     func(h *proto.Heartbeat) { h.Memory.MemTotalBytes = 1 << 53 },
		"negative memory":      func(h *proto.Heartbeat) { h.Memory.MemAvailBytes = -1 },
		"nine disks": func(h *proto.Heartbeat) {
			h.Disks = append(h.Disks, h.Disks[1:]...)
			h.Disks = append(h.Disks, h.Disks[1:3]...)
		},
		"disk listed twice":     func(h *proto.Heartbeat) { h.Disks = append(h.Disks, h.Disks[1]) },
		"relative mount point":  func(h *proto.Heartbeat) { h.Disks[1].MountPoint = "data01" },
		"unclean mount point":   func(h *proto.Heartbeat) { h.Disks[1].MountPoint = "/data01/" },
		"dotted mount point":    func(h *proto.Heartbeat) { h.Disks[1].MountPoint = "/data01/../etc" },
		"control mount point":   func(h *proto.Heartbeat) { h.Disks[1].MountPoint = "/data\n01" },
		"long mount point":      func(h *proto.Heartbeat) { h.Disks[1].MountPoint = "/" + strings.Repeat("d", proto.MaxMountPointLen) },
		"empty fs type":         func(h *proto.Heartbeat) { h.Disks[1].FSType = "" },
		"fs type with space":    func(h *proto.Heartbeat) { h.Disks[1].FSType = "x fs" },
		"long fs type":          func(h *proto.Heartbeat) { h.Disks[1].FSType = strings.Repeat("x", proto.MaxFSTypeLen+1) },
		"unknown role":          func(h *proto.Heartbeat) { h.Disks[1].Role = "scratch" },
		"root role elsewhere":   func(h *proto.Heartbeat) { h.Disks[1].Role = proto.DiskRoot },
		"/ not root":            func(h *proto.Heartbeat) { h.Disks[0].Role = proto.DiskData },
		"read-only data":        func(h *proto.Heartbeat) { h.Disks[1].ReadOnly = true },
		"disk avail over total": func(h *proto.Heartbeat) { h.Disks[1].AvailBytes = h.Disks[1].TotalBytes + 1 },
		"used over 100":         func(h *proto.Heartbeat) { h.Disks[1].UsedPct = 101 },
		"disk over 2^53":        func(h *proto.Heartbeat) { h.Disks[1].TotalBytes = 1 << 53 },
		"misuse without paths":  func(h *proto.Heartbeat) { h.RootDiskMisuse.Paths = nil },
		"misuse unknown path":   func(h *proto.Heartbeat) { h.RootDiskMisuse.Paths = []string{"home"} },
		"misuse unsorted paths": func(h *proto.Heartbeat) { h.RootDiskMisuse.Paths = []string{proto.PathWorkRoot, proto.PathCAS} },
		"misuse repeated path":  func(h *proto.Heartbeat) { h.RootDiskMisuse.Paths = []string{proto.PathCAS, proto.PathCAS} },
		"misuse recommends /":   func(h *proto.Heartbeat) { h.RootDiskMisuse.Recommend = "/" },
		"misuse relative":       func(h *proto.Heartbeat) { h.RootDiskMisuse.Recommend = "data01" },
	} {
		t.Run(name, func(t *testing.T) {
			hb := healthBeat(t)
			mut(&hb)
			if err := proto.ValidateHeartbeat(hb); err == nil {
				t.Fatal("ValidateHeartbeat accepted an invalid health field")
			}
			raw, err := hb.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := proto.ParseHeartbeat(raw); err == nil {
				t.Fatalf("ParseHeartbeat accepted an invalid health field: %s", raw)
			}
		})
	}
}

// A mount point that is not UTF-8 is refused before it is sent: encoding
// would turn it into U+FFFD, a different path.
func TestDiskMountPointNotUTF8Refused(t *testing.T) {
	hb := healthBeat(t)
	hb.Disks[1].MountPoint = "/data\xff"
	if err := proto.ValidateHeartbeat(hb); err == nil {
		t.Fatal("ValidateHeartbeat accepted a mount point that is not UTF-8")
	}
}

// The wire sizes hold rule 6: integers stay below 2^53.
func TestWireSize(t *testing.T) {
	for _, c := range []struct {
		in   uint64
		want int64
	}{
		{0, 0}, {1 << 40, 1 << 40}, {proto.MaxWireSize, proto.MaxWireSize}, {1 << 53, proto.MaxWireSize}, {^uint64(0), proto.MaxWireSize},
	} {
		if got := proto.WireSize(c.in); got != c.want {
			t.Errorf("WireSize(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}
