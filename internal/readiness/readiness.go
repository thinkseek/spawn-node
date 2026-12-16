// Package readiness decides whether the node can take new work now: room
// on "/" and on every filesystem holding node data, available memory, and
// the programs the offered gate executor runs. A node that cannot reports
// itself unready, with reasons, and the ledger routes its work to sibling
// nodes, instead of granting jobs that would die of ENOSPC halfway or
// bring the OOM killer to the jobs already running.
package readiness

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

// Default floors, below which the node goes unready.
const (
	DefaultRootFloor uint64 = 4 << 30  // "/": room for mktemp, TMPDIR, git and the logs
	DefaultWorkFloor uint64 = 16 << 30 // node data: a fetch, a mirror update, an agent's checkout
	MinMemFloor             = tiers.MinMemLow
)

// DefaultMemFloor is the memory floor when none is configured: W2 of the
// storage tiers, a sixteenth of RAM, at least 4 GiB (tiers.MemLowFloor).
// It lies well under the Tier-0 reserve (hostmem.Reserve), so a small host
// still takes work.
func DefaultMemFloor(total uint64) uint64 { return tiers.MemLowFloor(total) }

// Recovery is where a low disk is ready again: 5/4 of its floor, so usage
// hovering at the floor does not flap the node. Memory clears at twice its
// floor (W2, tiers.MemLowClear).
func Recovery(floor uint64) uint64 { return floor + floor/4 }

// PressureLevel is under which a resource is under pressure: twice its
// floor, where the GC reclaims so the node need not go unready.
func PressureLevel(floor uint64) uint64 { return 2 * floor }

// Floors are the free-space floors in bytes; 0 selects the default.
type Floors struct {
	Root uint64 // "/"
	Work uint64 // each filesystem holding node data
	Mem  uint64 // MemAvailable
}

// Pressure says which resources are under PressureLevel.
type Pressure struct {
	Disk   bool // "/" or a filesystem holding node data
	Memory bool
}

// Any reports whether some resource is under pressure.
func (p Pressure) Any() bool { return p.Disk || p.Memory }

// Config is one node's readiness.
type Config struct {
	Floors
	// WorkDirs hold node data: the state root (store, mirror, results),
	// work_root, and agent_work_root when agent jobs are offered. One not
	// made yet counts as the filesystem it will be made on (Statfs's
	// nearest existing ancestor).
	WorkDirs []string
	Statfs   func(path string) (hostdisk.Usage, error)
	Memory   func() (hostmem.Sample, error)
	// Missing lists the programs the offered gate executor lacks (nil: no
	// gate executor is offered).
	Missing func() []string
	// GateToolchainUnhealthy reports whether the managed Gate Toolchain is
	// currently drifted, probe-failed, or unusable (nil: unmanaged).
	GateToolchainUnhealthy func() bool
	// OnPressure is told, from Check, which resources are under pressure
	// (it must not block).
	OnPressure func(Pressure)
	Logf       func(format string, a ...any)
}

// level is one resource's verdict with hysteresis.
type level struct{ low bool }

// update applies a reading and reports whether the verdict changed: low
// under the floor, ready again only at clear.
func (l *level) update(avail, floor, clear uint64) bool {
	next := nextLow(l.low, avail, floor, clear)
	changed := next != l.low
	l.low = next
	return changed
}

// nextLow is the verdict after a reading, from low before it.
func nextLow(low bool, avail, floor, clear uint64) bool {
	switch {
	case !low && avail < floor:
		return true
	case low && avail >= clear:
		return false
	}
	return low
}

// clearAt is where r's resource is ready again.
func (r reading) clearAt() uint64 {
	if r.memory {
		return tiers.MemLowClear(r.floor)
	}
	return Recovery(r.floor)
}

// Monitor is a node's readiness, kept between checks for the hysteresis.
type Monitor struct {
	cfg Config

	mu          sync.Mutex
	root, work  level
	mem         level
	missing     []string
	tcUnhealthy bool
	memAbsent   bool // logged once: this platform has no memory probe
}

// New builds a monitor; every resource starts ready.
func New(cfg Config) *Monitor {
	cfg.Floors = withDefaults(cfg.Floors)
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Monitor{cfg: cfg}
}

func withDefaults(f Floors) Floors {
	if f.Root == 0 {
		f.Root = DefaultRootFloor
	}
	if f.Work == 0 {
		f.Work = DefaultWorkFloor
	}
	return f
}

// SetFloors replaces the floors (config reload; 0 selects the default)
// and, when workDirs is not nil, the filesystems holding node data. The
// verdicts keep their hysteresis: the next Check measures against them.
func (m *Monitor) SetFloors(f Floors, workDirs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.Floors = withDefaults(f)
	if workDirs != nil {
		m.cfg.WorkDirs = append([]string(nil), workDirs...)
	}
}

// Floors are the floors in force (defaults filled in).
func (m *Monitor) Floors() Floors {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.Floors
}

// reading is one resource measured now. A filesystem statfs fails on
// (EIO, EACCES) counts as full (err set, avail 0): fail-closed, since a job
// could not write there either. Memory that cannot be read keeps its
// verdict, since a failed read says nothing new about the host. Absent:
// this platform cannot measure the resource at all, so it has no gate.
type reading struct {
	name   string
	reason proto.UnreadyReason
	lvl    *level
	memory bool
	avail  uint64
	floor  uint64
	err    error
	absent bool
}

// read measures "/", the filesystems holding workDirs (the least
// available counts) and memory against the floors f.
func (m *Monitor) read(f Floors, workDirs []string) []reading {
	root := reading{name: "/", reason: proto.UnreadyDiskLowRoot, lvl: &m.root, floor: f.Root}
	root.avail, root.absent, root.err = m.diskAvail([]string{"/"})
	work := reading{name: "node data (" + strings.Join(workDirs, ", ") + ")", reason: proto.UnreadyDiskLowWorkdir, lvl: &m.work, floor: f.Work}
	work.avail, work.absent, work.err = m.diskAvail(workDirs)
	mem := reading{name: "memory", reason: proto.UnreadyMemLow, lvl: &m.mem, memory: true, absent: m.cfg.Memory == nil}
	if !mem.absent {
		s, err := m.cfg.Memory()
		mem.absent = errors.Is(err, hostmem.ErrUnsupported)
		mem.err = err
		mem.avail, mem.floor = s.AvailBytes, f.Mem
		if mem.floor == 0 {
			mem.floor = DefaultMemFloor(s.TotalBytes)
		}
	}
	return []reading{root, work, mem}
}

// diskAvail is the least available among the filesystems holding dirs.
func (m *Monitor) diskAvail(dirs []string) (avail uint64, absent bool, err error) {
	if m.cfg.Statfs == nil || len(dirs) == 0 {
		return 0, true, nil
	}
	least := ^uint64(0)
	for _, d := range dirs {
		u, err := m.cfg.Statfs(d)
		if errors.Is(err, hostdisk.ErrUnsupported) {
			return 0, true, nil
		}
		if err != nil {
			return 0, false, fmt.Errorf("%s: %w", d, err)
		}
		least = min(least, u.AvailBytes)
	}
	return least, false, nil
}

// Check measures every resource and returns the sorted unready reasons
// (none: ready). It tells OnPressure which resources are under pressure.
func (m *Monitor) Check() []proto.UnreadyReason {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []proto.UnreadyReason
	var p Pressure
	for _, r := range m.read(m.cfg.Floors, m.cfg.WorkDirs) {
		switch {
		case r.absent:
			if r.memory && !m.memAbsent {
				m.memAbsent = true
				m.cfg.Logf("readiness: memory cannot be measured on this platform: no mem_low gate")
			}
			continue
		case r.memory && r.err != nil:
		default:
			if r.lvl.update(r.avail, r.floor, r.clearAt()) {
				if r.lvl.low {
					m.cfg.Logf("readiness: %s under its floor (%s available, floor %s%s): %s", r.name, size(r.avail), size(r.floor), cause(r.err), r.reason)
				} else {
					m.cfg.Logf("readiness: %s back at %s available (ready from %s): %s cleared", r.name, size(r.avail), size(r.clearAt()), r.reason)
				}
			}
			if r.avail < PressureLevel(r.floor) {
				p.Memory = p.Memory || r.memory
				p.Disk = p.Disk || !r.memory
			}
		}
		if r.lvl.low {
			out = append(out, r.reason)
		}
	}
	var missing []string
	if m.cfg.Missing != nil {
		missing = m.cfg.Missing()
	}
	if !slices.Equal(missing, m.missing) {
		if len(missing) > 0 {
			m.cfg.Logf("readiness: the gate executor lacks %s: %s", strings.Join(missing, ", "), proto.UnreadyExecutorMissing)
		} else {
			m.cfg.Logf("readiness: the gate executor has its programs again: %s cleared", proto.UnreadyExecutorMissing)
		}
		m.missing = missing
	}
	if len(missing) > 0 {
		out = append(out, proto.UnreadyExecutorMissing)
	}
	var tcUnhealthy bool
	if m.cfg.GateToolchainUnhealthy != nil {
		tcUnhealthy = m.cfg.GateToolchainUnhealthy()
	}
	if tcUnhealthy != m.tcUnhealthy {
		if tcUnhealthy {
			m.cfg.Logf("readiness: managed gate toolchain is unhealthy: %s", proto.UnreadyGateToolchainUnhealthy)
		} else {
			m.cfg.Logf("readiness: managed gate toolchain is healthy again: %s cleared", proto.UnreadyGateToolchainUnhealthy)
		}
		m.tcUnhealthy = tcUnhealthy
	}
	if tcUnhealthy {
		out = append(out, proto.UnreadyGateToolchainUnhealthy)
	}
	slices.Sort(out)
	if p.Any() && m.cfg.OnPressure != nil {
		m.cfg.OnPressure(p)
	}
	return out
}

// Preview is the verdict Check would return now under the floors f (0:
// the defaults) for the node data in workDirs, with missing as the gate
// executor's missing programs, measured from the verdicts held now but
// changing nothing: no verdict moves, nothing is logged, OnPressure is not
// called. A config reload asks it before committing new floors.
func (m *Monitor) Preview(f Floors, workDirs, missing []string) []proto.UnreadyReason {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []proto.UnreadyReason
	for _, r := range m.read(withDefaults(f), workDirs) {
		low := r.lvl.low
		switch {
		case r.absent:
			continue
		case r.memory && r.err != nil:
		default:
			low = nextLow(low, r.avail, r.floor, r.clearAt())
		}
		if low {
			out = append(out, r.reason)
		}
	}
	if len(missing) > 0 {
		out = append(out, proto.UnreadyExecutorMissing)
	}
	if m.tcUnhealthy {
		out = append(out, proto.UnreadyGateToolchainUnhealthy)
	}
	slices.Sort(out)
	return out
}

// Relieved reports whether every resource p names is back at its pressure
// level, measured now without touching the verdicts: the GC's cue to stop.
// A resource that cannot be read is not relieved.
func (m *Monitor) Relieved(p Pressure) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.relieved(m.cfg.Floors, m.cfg.WorkDirs, p)
}

// RelievedAt is Relieved against the floors f (0: the defaults) and the
// node data in workDirs rather than those in force: a GC pass measures
// against the policy it started with, whatever a config reload swaps in
// meanwhile (new floors, or an agent work volume joining the node data).
func (m *Monitor) RelievedAt(f Floors, workDirs []string, p Pressure) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.relieved(withDefaults(f), workDirs, p)
}

// WorkDirs are the node data directories in force (a copy).
func (m *Monitor) WorkDirs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.cfg.WorkDirs...)
}

func (m *Monitor) relieved(f Floors, workDirs []string, p Pressure) bool {
	for _, r := range m.read(f, workDirs) {
		if r.absent || r.memory && !p.Memory || !r.memory && !p.Disk {
			continue
		}
		if r.err != nil || r.avail < PressureLevel(r.floor) {
			return false
		}
	}
	return true
}

func cause(err error) string {
	if err == nil {
		return ""
	}
	return "; cannot measure: " + err.Error()
}

// size prints bytes in GiB with one decimal.
func size(b uint64) string { return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30)) }
