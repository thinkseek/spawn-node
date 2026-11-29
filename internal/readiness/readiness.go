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
)

// Default floors, below which the node goes unready.
const (
	DefaultRootFloor uint64 = 4 << 30  // "/": room for mktemp, TMPDIR, git and the logs
	DefaultWorkFloor uint64 = 16 << 30 // node data: a fetch, a mirror update, an agent's checkout
	MinMemFloor      uint64 = 2 << 30
)

// DefaultMemFloor is the memory floor when none is configured: a sixteenth
// of RAM, at least 2 GiB. It lies well under the Tier-0 reserve
// (hostmem.Reserve), so a small host still takes work.
func DefaultMemFloor(total uint64) uint64 { return max(MinMemFloor, total/16) }

// Recovery is where a low resource is ready again: 5/4 of its floor, so
// usage hovering at the floor does not flap the node.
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
	// OnPressure is told, from Check, which resources are under pressure
	// (it must not block).
	OnPressure func(Pressure)
	Logf       func(format string, a ...any)
}

// level is one resource's verdict with hysteresis.
type level struct{ low bool }

// update applies a reading and reports whether the verdict changed: low
// under the floor, ready again only at Recovery(floor).
func (l *level) update(avail, floor uint64) bool {
	switch {
	case !l.low && avail < floor:
		l.low = true
		return true
	case l.low && avail >= Recovery(floor):
		l.low = false
		return true
	}
	return false
}

// Monitor is a node's readiness, kept between checks for the hysteresis.
type Monitor struct {
	cfg Config

	mu         sync.Mutex
	root, work level
	mem        level
	missing    []string
	memAbsent  bool // logged once: this platform has no memory probe
}

// New builds a monitor; every resource starts ready.
func New(cfg Config) *Monitor {
	if cfg.Root == 0 {
		cfg.Root = DefaultRootFloor
	}
	if cfg.Work == 0 {
		cfg.Work = DefaultWorkFloor
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Monitor{cfg: cfg}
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

// read measures "/", the work filesystems (the least available counts)
// and memory.
func (m *Monitor) read() []reading {
	root := reading{name: "/", reason: proto.UnreadyDiskLowRoot, lvl: &m.root, floor: m.cfg.Root}
	root.avail, root.absent, root.err = m.diskAvail([]string{"/"})
	work := reading{name: "node data (" + strings.Join(m.cfg.WorkDirs, ", ") + ")", reason: proto.UnreadyDiskLowWorkdir, lvl: &m.work, floor: m.cfg.Work}
	work.avail, work.absent, work.err = m.diskAvail(m.cfg.WorkDirs)
	mem := reading{name: "memory", reason: proto.UnreadyMemLow, lvl: &m.mem, memory: true, absent: m.cfg.Memory == nil}
	if !mem.absent {
		s, err := m.cfg.Memory()
		mem.absent = errors.Is(err, hostmem.ErrUnsupported)
		mem.err = err
		mem.avail, mem.floor = s.AvailBytes, m.cfg.Mem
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
	for _, r := range m.read() {
		switch {
		case r.absent:
			if r.memory && !m.memAbsent {
				m.memAbsent = true
				m.cfg.Logf("readiness: memory cannot be measured on this platform: no mem_low gate")
			}
			continue
		case r.memory && r.err != nil:
		default:
			if r.lvl.update(r.avail, r.floor) {
				if r.lvl.low {
					m.cfg.Logf("readiness: %s under its floor (%s available, floor %s%s): %s", r.name, size(r.avail), size(r.floor), cause(r.err), r.reason)
				} else {
					m.cfg.Logf("readiness: %s back at %s available (ready from %s): %s cleared", r.name, size(r.avail), size(Recovery(r.floor)), r.reason)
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
	slices.Sort(out)
	if p.Any() && m.cfg.OnPressure != nil {
		m.cfg.OnPressure(p)
	}
	return out
}

// Relieved reports whether every resource p names is back at its pressure
// level, measured now without touching the verdicts: the GC's cue to stop.
// A resource that cannot be read is not relieved.
func (m *Monitor) Relieved(p Pressure) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.read() {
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
