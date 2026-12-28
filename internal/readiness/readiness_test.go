package readiness_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/proto"
)

const gib = 1 << 30

// memTotal makes the default memory floor 16 GiB (a sixteenth).
const memTotal = 256 * gib

// host has "/", two data disks and 256 GiB of RAM, all roomy.
func host() *fakehost.Host {
	return fakehost.New(`
1 0 8:2 / / rw - ext4 /dev/sda2 rw
2 1 8:16 / /data rw - xfs /dev/sdb rw
3 1 8:32 / /data2 rw - xfs /dev/sdc rw
`).Size("/", 100*gib, 50*gib, 50*gib).
		Size("/data", 1000*gib, 500*gib, 500*gib).
		Size("/data2", 1000*gib, 500*gib, 500*gib).
		SetMemory(hostmem.Sample{TotalBytes: memTotal, AvailBytes: 200 * gib}, nil)
}

// probe is a monitor over h with what it logged and was told of pressure.
type probe struct {
	*readiness.Monitor
	mu       sync.Mutex
	logs     []string
	pressure []readiness.Pressure
	missing  []string
	floors   readiness.Floors
}

func newProbe(h *fakehost.Host, f readiness.Floors) *probe {
	p := &probe{floors: f}
	p.Monitor = readiness.New(readiness.Config{
		Floors:     f,
		WorkDirs:   []string{"/data/spawn", "/data2/agent-work"},
		Statfs:     h.Statfs,
		Memory:     h.Memory,
		Missing:    func() []string { p.mu.Lock(); defer p.mu.Unlock(); return p.missing },
		OnPressure: func(pr readiness.Pressure) { p.mu.Lock(); p.pressure = append(p.pressure, pr); p.mu.Unlock() },
		Logf:       func(f string, a ...any) { p.mu.Lock(); p.logs = append(p.logs, fmt.Sprintf(f, a...)); p.mu.Unlock() },
	})
	return p
}

func (p *probe) logged(sub string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, l := range p.logs {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func (p *probe) takePressure() []readiness.Pressure {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.pressure
	p.pressure = nil
	return out
}

func reasons(rs ...proto.UnreadyReason) []proto.UnreadyReason { return rs }

func (p *probe) relieved(pr readiness.Pressure) bool {
	return p.RelievedAt(p.floors, []string{"/data/spawn", "/data2/agent-work"}, pr)
}

// Each resource drains the node under its floor and makes it ready again
// only at 5/4 of it for a disk, twice it for memory (W2; hysteresis), with
// one log line each way: "/", the
// fullest filesystem holding node data, and available memory (mem_low,
// before the OOM killer would pick a running job).
func TestSelfDrainAndRecovery(t *testing.T) {
	for _, c := range []struct {
		name   string
		reason proto.UnreadyReason
		floor  uint64
		clear  uint64
		set    func(h *fakehost.Host, avail uint64)
	}{
		{"root", proto.UnreadyDiskLowRoot, 4 * gib, readiness.Recovery(4 * gib), func(h *fakehost.Host, a uint64) { h.SetAvail("/", a) }},
		{"workdir", proto.UnreadyDiskLowWorkdir, 16 * gib, readiness.Recovery(16 * gib), func(h *fakehost.Host, a uint64) { h.SetAvail("/data2", a) }},
		{"memory", proto.UnreadyMemLow, memTotal / 16, memTotal / 8, func(h *fakehost.Host, a uint64) {
			h.SetMemory(hostmem.Sample{TotalBytes: memTotal, AvailBytes: a}, nil)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := host()
			p := newProbe(h, readiness.Floors{})
			for i, s := range []struct {
				avail uint64
				want  []proto.UnreadyReason
			}{
				{c.floor, nil},                   // at the floor: ready
				{c.floor - 1, reasons(c.reason)}, // under it: unready
				{c.clear - 1, reasons(c.reason)}, // back over it, under where it clears: still unready
				{c.clear, nil},                   // where it clears: ready
				{c.floor, nil},                   // down to the floor again: still ready
			} {
				c.set(h, s.avail)
				if got := p.Check(); !reflect.DeepEqual(got, s.want) {
					t.Fatalf("step %d, %d bytes available: %v, want %v", i, s.avail, got, s.want)
				}
			}
			if p.logged(string(c.reason)+" cleared") != 1 || p.logged("under its floor") != 1 {
				t.Fatalf("transitions logged %q", p.logs)
			}
		})
	}
}

// The default memory floor is W2, RAM/16, at least 4 GiB; configured floors
// replace the defaults.
func TestMemFloor(t *testing.T) {
	for _, c := range []struct {
		name         string
		total, avail uint64
		floor        uint64
		low          bool
	}{
		{"N252, 2 TiB: 1.8 TiB available", 2048 * gib, 1843 * gib, 0, false},
		{"N252, 2 TiB: 100 GiB available (floor 128 GiB)", 2048 * gib, 100 * gib, 0, true},
		{"Mac24, 24 GiB: 5 GiB available (floor 4 GiB)", 24 * gib, 5 * gib, 0, false},
		{"Mac24, 24 GiB: 3 GiB available", 24 * gib, 3 * gib, 0, true},
		{"configured 64 GiB on N252", 2048 * gib, 100 * gib, 64 * gib, false},
		{"configured 8 GiB on a 64 GiB host", 64 * gib, 6 * gib, 8 * gib, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := host().SetMemory(hostmem.Sample{TotalBytes: c.total, AvailBytes: c.avail}, nil)
			got := newProbe(h, readiness.Floors{Mem: c.floor}).Check()
			if low := reflect.DeepEqual(got, reasons(proto.UnreadyMemLow)); low != c.low {
				t.Fatalf("%v, want mem_low %v", got, c.low)
			}
		})
	}
	if readiness.DefaultMemFloor(2048*gib) != 128*gib || readiness.DefaultMemFloor(24*gib) != 4*gib {
		t.Fatal("DefaultMemFloor is not max(4 GiB, RAM/16)")
	}
}

// Fail-closed: a filesystem statfs fails on counts as full, so the node
// drains; it is ready again once measured with room.
func TestDiskErrorFailsClosed(t *testing.T) {
	h := host()
	p := newProbe(h, readiness.Floors{})
	h.Fail("/data", errors.New("input/output error"))
	if got := p.Check(); !reflect.DeepEqual(got, reasons(proto.UnreadyDiskLowWorkdir)) {
		t.Fatalf("an unmeasurable work filesystem: %v, want disk_low_workdir", got)
	}
	if p.logged("cannot measure: /data/spawn: input/output error") != 1 {
		t.Fatalf("the cause was not logged: %q", p.logs)
	}
	h.Fail("/", errors.New("permission denied"))
	if got := p.Check(); !reflect.DeepEqual(got, reasons(proto.UnreadyDiskLowRoot, proto.UnreadyDiskLowWorkdir)) {
		t.Fatalf("an unmeasurable root: %v", got)
	}
	h.Fail("/", nil)
	h.Fail("/data", nil)
	if got := p.Check(); got != nil {
		t.Fatalf("measured with room again: %v, want ready", got)
	}
}

// A memory read that fails says nothing new: the verdict stays, ready or
// not. A platform without a memory probe has no mem_low gate (logged once).
func TestMemoryReadErrorKeepsVerdict(t *testing.T) {
	h := host()
	p := newProbe(h, readiness.Floors{})
	h.SetMemory(hostmem.Sample{}, errors.New("EIO"))
	if got := p.Check(); got != nil {
		t.Fatalf("a failed read drained a ready node: %v", got)
	}
	h.SetMemory(hostmem.Sample{TotalBytes: memTotal, AvailBytes: gib}, nil)
	p.Check()
	h.SetMemory(hostmem.Sample{}, errors.New("EIO"))
	if got := p.Check(); !reflect.DeepEqual(got, reasons(proto.UnreadyMemLow)) {
		t.Fatalf("a failed read made a low node ready: %v", got)
	}

	h = host()
	p = newProbe(h, readiness.Floors{})
	h.SetMemory(hostmem.Sample{}, hostmem.ErrUnsupported)
	for range 2 {
		if got := p.Check(); got != nil {
			t.Fatalf("no memory probe: %v, want ready", got)
		}
	}
	if p.logged("no mem_low gate") != 1 {
		t.Fatalf("logged %q, want the missing probe once", p.logs)
	}
	if !p.relieved(readiness.Pressure{Memory: true}) {
		t.Fatal("no memory probe: memory pressure can never be relieved")
	}
}

// A platform without statfs, or a node without a statfs probe, has no disk
// gate at all.
func TestNoDiskProbe(t *testing.T) {
	m := readiness.New(readiness.Config{
		Statfs: func(string) (hostdisk.Usage, error) { return hostdisk.Usage{}, hostdisk.ErrUnsupported },
		Memory: host().Memory, WorkDirs: []string{"/data"},
	})
	if got := m.Check(); got != nil {
		t.Fatalf("unsupported statfs: %v, want ready", got)
	}
	if got := readiness.New(readiness.Config{WorkDirs: []string{"/data"}}).Check(); got != nil {
		t.Fatalf("no probes at all: %v, want ready", got)
	}
}

// A gate executor that lacks a program drains the node until it has them
// all again; each change is logged once.
func TestExecutorMissing(t *testing.T) {
	p := newProbe(host(), readiness.Floors{})
	p.missing = []string{"bwrap", "cargo"}
	for range 2 {
		if got := p.Check(); !reflect.DeepEqual(got, reasons(proto.UnreadyExecutorMissing)) {
			t.Fatalf("%v, want executor_missing", got)
		}
	}
	if p.logged("lacks bwrap, cargo") != 1 {
		t.Fatalf("logged %q", p.logs)
	}
	p.missing = nil
	if got := p.Check(); got != nil || p.logged("executor_missing cleared") != 1 {
		t.Fatalf("%v, logged %q", got, p.logs)
	}
}

// Every reason at once comes sorted.
func TestAllReasonsSorted(t *testing.T) {
	h := host()
	p := newProbe(h, readiness.Floors{})
	p.missing = []string{"rustc"}
	h.SetAvail("/", gib)
	h.SetAvail("/data", gib)
	h.SetMemory(hostmem.Sample{TotalBytes: memTotal, AvailBytes: gib}, nil)
	want := reasons(proto.UnreadyDiskLowRoot, proto.UnreadyDiskLowWorkdir, proto.UnreadyExecutorMissing, proto.UnreadyMemLow)
	if got := p.Check(); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
	if err := proto.ValidateUnready("draining", want); err != nil {
		t.Fatal(err)
	}
}

// Under twice its floor a resource is under pressure, still ready: Check
// tells OnPressure which tier, so the GC reclaims before the node drains.
func TestPressure(t *testing.T) {
	h := host()
	p := newProbe(h, readiness.Floors{Root: 4 * gib})
	if p.Check(); p.takePressure() != nil {
		t.Fatal("pressure reported on a roomy host")
	}
	h.SetAvail("/", 6*gib)
	if got := p.Check(); got != nil {
		t.Fatalf("under pressure but over the floor: %v, want ready", got)
	}
	if got := p.takePressure(); !reflect.DeepEqual(got, []readiness.Pressure{{Disk: true}}) {
		t.Fatalf("pressure %v, want disk", got)
	}
	h.SetAvail("/", 50*gib)
	h.SetMemory(hostmem.Sample{TotalBytes: memTotal, AvailBytes: 20 * gib}, nil) // under 2 × 16 GiB
	p.Check()
	if got := p.takePressure(); !reflect.DeepEqual(got, []readiness.Pressure{{Memory: true}}) {
		t.Fatalf("pressure %v, want memory", got)
	}
}

// Relieved measures without touching the verdicts: the GC's cue to stop.
func TestRelieved(t *testing.T) {
	h := host()
	p := newProbe(h, readiness.Floors{Root: 4 * gib})
	h.SetAvail("/", 3*gib)
	if got := p.Check(); !reflect.DeepEqual(got, reasons(proto.UnreadyDiskLowRoot)) {
		t.Fatalf("%v", got)
	}
	if p.relieved(readiness.Pressure{Disk: true}) || !p.relieved(readiness.Pressure{Memory: true}) {
		t.Fatal("Relieved: disk relieved under the floor, or memory not relieved with room")
	}
	h.SetAvail("/", 9*gib)
	if !p.relieved(readiness.Pressure{Disk: true}) {
		t.Fatal("over twice the floor: not relieved")
	}
	// Had Relieved updated the verdict at 9 GiB, 4.5 GiB (over the floor)
	// would be ready; under 5/4 of the floor the node is still unready.
	h.SetAvail("/", 4*gib+gib/2)
	if got := p.Check(); !reflect.DeepEqual(got, reasons(proto.UnreadyDiskLowRoot)) {
		t.Fatalf("Relieved touched the verdict: %v", got)
	}
	h.Fail("/data2", errors.New("EIO"))
	if p.relieved(readiness.Pressure{Disk: true}) {
		t.Fatal("an unmeasurable filesystem counts as relieved")
	}
}
