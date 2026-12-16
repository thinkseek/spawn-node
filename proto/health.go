package proto

import (
	"errors"
	"fmt"
	"path"
	"unicode/utf8"
)

// UnreadyReason says why a running node takes no new grant (a closed enum,
// additive to v1). A node with any beats state "draining": the ledger
// grants it nothing and its work goes to sibling nodes. The reasons say
// why, because a node that beats fine (the control plane's view) can still
// be unable to run a job (the execution plane's).
type UnreadyReason string

const (
	// UnreadyDiskLowRoot: "/" is under its floor, where mktemp, TMPDIR
	// and git would soon fail with ENOSPC.
	UnreadyDiskLowRoot UnreadyReason = "disk_low_root"
	// UnreadyDiskLowWorkdir: a filesystem holding node data (the state
	// root with the store, work_root, agent_work_root) is under its floor.
	UnreadyDiskLowWorkdir UnreadyReason = "disk_low_workdir"
	// UnreadyExecutorMissing: a program the offered gate executor needs is
	// missing, so every gate would fail before it judged anything.
	UnreadyExecutorMissing UnreadyReason = "executor_missing"
	// UnreadyMemLow: available memory is under its floor; a new job would
	// bring the OOM killer to the running ones.
	UnreadyMemLow UnreadyReason = "mem_low"
	// UnreadyGateToolchainUnhealthy: the managed Gate Toolchain failed fast
	// inspection, live probe, or sync and must be repaired before taking gates.
	UnreadyGateToolchainUnhealthy UnreadyReason = "gate_toolchain_unhealthy"
)

// ValidUnreadyReason reports whether r is one of the closed values.
func ValidUnreadyReason(r UnreadyReason) bool {
	switch r {
	case UnreadyDiskLowRoot, UnreadyDiskLowWorkdir, UnreadyExecutorMissing, UnreadyMemLow, UnreadyGateToolchainUnhealthy:
		return true
	}
	return false
}

// DiskRole is a filesystem's part in placement (a closed enum).
type DiskRole string

const (
	DiskRoot   DiskRole = "root"   // "/"
	DiskData   DiskRole = "data"   // a writable local disk: where node data belongs
	DiskMemory DiskRole = "memory" // a sized tmpfs: Tier-0 storage, held in RAM
	DiskOther  DiskRole = "other"  // a read-only or boot filesystem
)

// Disk is one filesystem of a beat's optional disks. UsedPct is df's Use%:
// used / (used + available), rounded up.
type Disk struct {
	MountPoint string   `json:"mount_point"`
	FSType     string   `json:"fs_type"`
	Role       DiskRole `json:"role"`
	ReadOnly   bool     `json:"read_only,omitempty"`
	TotalBytes int64    `json:"total_bytes"`
	AvailBytes int64    `json:"avail_bytes"`
	UsedPct    uint8    `json:"used_pct"`
}

// RootDiskMisuse is a beat's optional placement advisory: node paths on the
// root filesystem while a writable data disk is far roomier, named by what
// the operator moves, and the roomiest such disk.
type RootDiskMisuse struct {
	Paths     []string `json:"paths"`
	Recommend string   `json:"recommend"`
}

// Names in RootDiskMisuse.Paths.
const (
	PathAgentWorkRoot = "agent_work_root"
	PathCAS           = "cas" // <root>/cas: --root moves it, with the mirror and the results
	PathTmpdir        = "tmpdir"
	PathWorkRoot      = "work_root"
)

// Memory is a beat's optional memory telemetry. Heartbeat embeds it as
// *Memory, so its fields sit flat in the beat and are absent together when
// the node cannot measure memory.
type Memory struct {
	MemTotalBytes int64 `json:"mem_total_bytes"`
	// MemAvailBytes is what new work may take without swapping
	// (MemAvailable).
	MemAvailBytes int64 `json:"mem_avail_bytes"`
	// EphemeralRAMBudgetBytes is how much RAM Tier-0 (tmpfs) storage may
	// hold: what is available beyond max(32 GiB, total/4), 0 below it.
	EphemeralRAMBudgetBytes int64 `json:"ephemeral_ram_budget_bytes"`
}

// Bounds of a beat's storage telemetry, which keep it a small part of the
// 4 KiB beat.
const (
	MaxBeatDisks     = 8
	MaxMountPointLen = 256
	MaxFSTypeLen     = 32
	// MaxWireSize is the largest size a beat carries: its integers stay
	// below 2^53 (rule 6 of section 2.2).
	MaxWireSize = 1<<53 - 1
)

// WireSize is a size as a beat carries it, capped at MaxWireSize.
func WireSize(v uint64) int64 { return int64(min(v, MaxWireSize)) }

// ValidateUnready checks unready_reasons: closed values, sorted and
// distinct, and only on a beat whose state is "draining".
func ValidateUnready(state string, rs []UnreadyReason) error {
	for i, r := range rs {
		if !ValidUnreadyReason(r) {
			return fmt.Errorf("heartbeat: unready reason %q", r)
		}
		if i > 0 && rs[i-1] >= r {
			return errors.New("heartbeat: unready_reasons must be sorted and distinct")
		}
	}
	if len(rs) > 0 && state != "draining" {
		return errors.New("heartbeat: an unready node must beat draining")
	}
	return nil
}

// ValidateMemory bounds memory telemetry: available within the total, the
// ephemeral budget within available, every size below 2^53.
func ValidateMemory(m *Memory) error {
	if m == nil {
		return nil
	}
	if !wireSize(m.MemTotalBytes) || !wireSize(m.MemAvailBytes) || !wireSize(m.EphemeralRAMBudgetBytes) ||
		m.MemAvailBytes > m.MemTotalBytes || m.EphemeralRAMBudgetBytes > m.MemAvailBytes {
		return errors.New("heartbeat: memory telemetry out of bounds")
	}
	return nil
}

// ValidateDisk checks one disk: a clean absolute mount point of at most
// MaxMountPointLen printable bytes, a short filesystem type, a closed role
// ("root" exactly for "/", "data" never read-only), available within the
// total and used_pct at most 100.
func ValidateDisk(d Disk) error {
	if !validMountPoint(d.MountPoint) {
		return fmt.Errorf("heartbeat: disk mount point %q", d.MountPoint)
	}
	if !validFSType(d.FSType) {
		return fmt.Errorf("heartbeat: disk %s: fs type %q", d.MountPoint, d.FSType)
	}
	switch d.Role {
	case DiskRoot, DiskData, DiskMemory, DiskOther:
	default:
		return fmt.Errorf("heartbeat: disk %s: role %q", d.MountPoint, d.Role)
	}
	if (d.Role == DiskRoot) != (d.MountPoint == "/") || d.Role == DiskData && d.ReadOnly {
		return fmt.Errorf("heartbeat: disk %s: role %s does not fit", d.MountPoint, d.Role)
	}
	if !wireSize(d.TotalBytes) || !wireSize(d.AvailBytes) || d.AvailBytes > d.TotalBytes || d.UsedPct > 100 {
		return fmt.Errorf("heartbeat: disk %s: sizes out of bounds", d.MountPoint)
	}
	return nil
}

// ValidateDisks checks a beat's disks: at most MaxBeatDisks, each valid,
// no mount point twice.
func ValidateDisks(ds []Disk) error {
	if len(ds) > MaxBeatDisks {
		return fmt.Errorf("heartbeat: %d disks, at most %d", len(ds), MaxBeatDisks)
	}
	seen := make(map[string]bool, len(ds))
	for _, d := range ds {
		if err := ValidateDisk(d); err != nil {
			return err
		}
		if seen[d.MountPoint] {
			return fmt.Errorf("heartbeat: disk %s listed twice", d.MountPoint)
		}
		seen[d.MountPoint] = true
	}
	return nil
}

// ValidateRootDiskMisuse checks the placement advisory: one to four path
// names from the closed set, sorted and distinct, and a mount point other
// than "/" to move them to.
func ValidateRootDiskMisuse(m *RootDiskMisuse) error {
	if m == nil {
		return nil
	}
	if len(m.Paths) == 0 || m.Recommend == "/" || !validMountPoint(m.Recommend) {
		return errors.New("heartbeat: root_disk_misuse needs paths and a data disk")
	}
	for i, p := range m.Paths {
		switch p {
		case PathAgentWorkRoot, PathCAS, PathTmpdir, PathWorkRoot:
		default:
			return fmt.Errorf("heartbeat: root_disk_misuse path %q", p)
		}
		if i > 0 && m.Paths[i-1] >= p {
			return errors.New("heartbeat: root_disk_misuse paths must be sorted and distinct")
		}
	}
	return nil
}

func wireSize(v int64) bool { return v >= 0 && v <= MaxWireSize }

func validMountPoint(p string) bool {
	if p == "" || len(p) > MaxMountPointLen || p[0] != '/' || path.Clean(p) != p || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validFSType(s string) bool {
	if s == "" || len(s) > MaxFSTypeLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(isASCIIAlnum(c) || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
