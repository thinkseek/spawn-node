// Package watchdog is the node's local hold on memory (sections 3.4, 9.2,
// F3, addendum 16.5).
//
// The budget: every job reserves its cost.tmpfs_mb (a gate: 16 GiB cap +
// 4 GiB headroom = 20 480 MB) before anything starts; a grant that does not
// fit is refused locally even though the ledger already checked (the second
// lock), and the reservation is refunded when the job's namespace is gone.
//
// The watchdog: the outer tmpfs is sized, but a gate's own --tmpfs mounts
// are not. Every 2 s it reads the host's Shmem (/proc/meminfo) and each
// running job's slot (statfs through /proc/<leader>/root). A slot over 95 %
// full is left alone (the gate sees ENOSPC and says so). When Shmem has
// grown since the idle baseline by more than the sum of the charges of the
// running jobs, the newest job is killed and reported
// wrapper_error: tmpfs_budget_exceeded. One victim at a time: while a job
// the watchdog killed is still running (its SIGTERM grace) and then within
// the post-exit grace, no other job is chosen, since its pages are not
// freed yet and the next tick would otherwise blame the next newest job
// for them. A job that ended less than the grace (2 s, one Interval) ago
// still counts its charge: on Linux 5.4 the pages of an unshared tmpfs are
// reclaimed asynchronously by delayed_mntput, measured at 40–71 ms after
// the last process exits with 278 MiB in it (addendum 16.5); a full 16 GiB
// slot was not measured, so the grace is one whole tick, which costs
// nothing but one tick of attribution delay.
package watchdog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// ErrInsufficient is a reservation that does not fit.
var ErrInsufficient = errors.New("tmpfs budget: not enough free")

// Budget is tmpfs_budget_mb as the node accounts it.
type Budget struct {
	mu    sync.Mutex
	total int64
	used  map[string]int64
}

// NewBudget makes a budget of totalMB, held within [0, MaxTmpfsBudgetMB]
// (callers validate it first; this only keeps a direct caller in range).
func NewBudget(totalMB int64) *Budget {
	return &Budget{total: SpawnWatchdogPolicyClampBudgetMb(totalMB), used: map[string]int64{}}
}

// Reserve charges mb to id, or refuses with ErrInsufficient.
func (b *Budget) Reserve(id string, mb int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, alreadyHeld := b.used[id]
	sum := b.usedLocked()
	switch SpawnWatchdogPolicyDecideReserve(b.total, sum, mb, alreadyHeld) {
	case SpawnWatchdogPolicyReserveVerdictOutOfBounds:
		return fmt.Errorf("tmpfs budget: charge %d MB out of bounds (0 to %d)", mb, int64(proto.MaxTmpfsBudgetMB))
	case SpawnWatchdogPolicyReserveVerdictAlreadyHeld:
		return fmt.Errorf("tmpfs budget: %s already holds a reservation", id)
	case SpawnWatchdogPolicyReserveVerdictInsufficient:
		return fmt.Errorf("%w: %d MB asked, %d of %d free", ErrInsufficient, mb, SpawnWatchdogPolicyBudgetFreeMb(b.total, sum), b.total)
	}
	b.used[id] = mb
	return nil
}

// Hold charges mb to id unconditionally (clamped to [0, MaxTmpfsBudgetMB]),
// whatever the total: a reservation a previous run of the node made and
// may still be in use, restored at startup. Used may then exceed Total
// (Free is 0). A charge id already holds is raised to mb, never lowered.
func (b *Budget) Hold(id string, mb int64) {
	mb = SpawnWatchdogPolicyClampBudgetMb(mb)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used[id] = max(b.used[id], mb)
}

// Release refunds id's reservation.
func (b *Budget) Release(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.used, id)
}

// SetTotal replaces the budget's total (a config reload). Reservations
// already held are kept as they are, even when they now exceed the new
// total: no running job is refunded or killed, and new reservations fit
// only once enough of them are released. A negative total is refused.
func (b *Budget) SetTotal(totalMB int64) error {
	if SpawnWatchdogPolicyClampBudgetMb(totalMB) != totalMB {
		return fmt.Errorf("tmpfs budget: total %d MB out of bounds (0 to %d)", totalMB, int64(proto.MaxTmpfsBudgetMB))
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total = totalMB
	return nil
}

// Total is the budget's total.
func (b *Budget) Total() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}

// Used is the sum of the reservations held (it may exceed Total after a
// reload lowered the total).
func (b *Budget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.usedLocked()
}

func (b *Budget) usedLocked() int64 {
	var sum int64
	for _, v := range b.used {
		sum = addBytes(sum, v)
	}
	return sum
}

// Free is what is not reserved (0 when reservations held from before a
// smaller total exceed it).
func (b *Budget) Free() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return SpawnWatchdogPolicyBudgetFreeMb(b.total, b.usedLocked())
}

// addBytes sums non-negative sizes, saturating at MaxInt64.
func addBytes(a, b int64) int64 {
	return SpawnWatchdogPolicyAddBytesSat(a, b)
}

// Probe reads the host.
type Probe interface {
	// Shmem is /proc/meminfo's Shmem in bytes.
	Shmem() (int64, error)
	// Slot is statfs of slot as the process pid sees it (used and size in
	// bytes).
	Slot(pid int, slot string) (used, size int64, err error)
}

// Job is one running job the watchdog watches.
type Job struct {
	ID          string
	Pid         int    // the namespace's leader
	Slot        string // the tmpfs mount point
	ChargeBytes int64  // cap + headroom
	Kill        func(reason string)
}

type entry struct {
	Job
	added    time.Time
	seq      uint64
	killed   bool
	full     bool
	fill     int   // the most of its slot seen used, in percent
	peakUsed int64 // the most of its slot seen used, in bytes
}

type exited struct {
	charge int64
	at     time.Time
	killed bool // the watchdog's own victim
}

// Watchdog watches the running jobs.
type Watchdog struct {
	Probe    Probe
	Interval time.Duration // 2 s
	Grace    time.Duration // 2 s (DefaultGrace)
	Now      func() time.Time
	Logf     func(format string, a ...any)

	// Tiers, when set, adds the storage-tier rules (AR-5C §1.3): W3
	// pre-OOM kills the newest L0 job (Reason), D2 kills the newest L1 job
	// (ReasonScratch). Set it before Run.
	Tiers Tiers

	mu       sync.Mutex
	killers  map[string]watched // jobs watched for the tier rules only (agents)
	victims  map[string]bool    // tier victims not yet gone
	jobs     map[string]*entry
	exits    []exited
	baseline int64
	haveBase bool
	seq      uint64
}

// Reason is the wrapper_error of a job the watchdog kills.
const Reason = "tmpfs_budget_exceeded"

// Defaults: the tick, and the post-exit grace of an ended job's charge (one
// tick: a full 16 GiB tmpfs's delayed_mntput was never measured).
const (
	DefaultInterval = 2 * time.Second
	DefaultGrace    = 2 * time.Second
)

// New makes a watchdog with the calibrated defaults.
func New(p Probe) *Watchdog {
	return &Watchdog{Probe: p, Interval: DefaultInterval, Grace: DefaultGrace, Now: time.Now,
		Logf: func(string, ...any) {}, jobs: map[string]*entry{}}
}

// Baseline records the host's Shmem with no job running (at start).
func (w *Watchdog) Baseline() error {
	s, err := w.Probe.Shmem()
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.baseline, w.haveBase = s, true
	w.mu.Unlock()
	return nil
}

// Add starts watching j. A watch of j from before it launched (Watch with
// no charge: a gate preparing its inputs) is taken over: its charge is
// counted once, from here, and a tier kill already sent marks it killed.
func (w *Watchdog) Add(j Job) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	// A charge is at most MaxTmpfsBudgetMB << 20 bytes; held within that
	// range so the sums below cannot wrap.
	j.ChargeBytes = min(max(j.ChargeBytes, 0), int64(proto.MaxTmpfsBudgetMB)<<20)
	e := &entry{Job: j, added: w.Now(), seq: w.seq}
	if k, ok := w.killers[j.ID]; ok && k.charge == 0 {
		delete(w.killers, j.ID)
		e.killed = w.victims[j.ID]
	}
	w.jobs[j.ID] = e
}

// Fill is the most of id's slot seen used, in percent (0: never
// measured): a gate that fails at OverflowPct or more ran out of L0.
func (w *Watchdog) Fill(id string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e, ok := w.jobs[id]; ok {
		return e.fill
	}
	return 0
}

// PeakUsedMB is the most of id's slot seen used, rounded up to MiB
// (0: never measured or 0 bytes used).
func (w *Watchdog) PeakUsedMB(id string) int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e, ok := w.jobs[id]; ok {
		return SpawnWatchdogPolicyPeakUsedMb(e.peakUsed)
	}
	return 0
}

// Remove stops watching a job whose namespace is gone; its charge still
// counts for the grace window.
func (w *Watchdog) Remove(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.victims, id)
	if e, ok := w.jobs[id]; ok {
		delete(w.jobs, id)
		w.exits = append(w.exits, exited{e.ChargeBytes, w.Now(), e.killed})
	}
}

// Tick is one check; it returns the id of a job it killed, if any.
func (w *Watchdog) Tick() string {
	if id := w.tierTick(); id != "" {
		return id
	}
	return w.shmemTick()
}

func slotPct(used, size int64) int {
	return int(SpawnWatchdogPolicySlotPct(used, size))
}

func slotOver95(used, size int64) bool {
	return SpawnWatchdogPolicySlotOver95(used, size)
}

func clampCountI32(n int) int32 {
	if n <= 0 {
		return 0
	}
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(n)
}

func (w *Watchdog) shmemTick() string {
	shmem, err := w.Probe.Shmem()
	w.mu.Lock()
	now := w.Now()
	kept := w.exits[:0]
	for _, x := range w.exits {
		if now.Sub(x.at) < w.Grace {
			kept = append(kept, x)
		}
	}
	w.exits = kept
	if err != nil {
		w.mu.Unlock()
		return ""
	}
	var allowed int64
	var newest *entry
	dying := false // a victim still running, or ended within the grace
	for _, e := range w.jobs {
		allowed = addBytes(allowed, e.ChargeBytes)
		dying = dying || e.killed
		if !e.killed && (newest == nil || e.seq > newest.seq) {
			newest = e
		}
	}
	for _, x := range w.exits {
		allowed = addBytes(allowed, x.charge)
		dying = dying || x.killed
	}
	for _, k := range w.killers {
		allowed = addBytes(allowed, k.charge) // an agent's own tmpfs
	}
	growth := shmem - w.baseline
	action := SpawnWatchdogPolicyDecideShmemAction(
		w.haveBase,
		clampCountI32(len(w.jobs)),
		clampCountI32(len(w.exits)),
		clampCountI32(len(w.killers)),
		growth,
		allowed,
		newest != nil,
		dying,
	)
	if action == SpawnWatchdogPolicyShmemActionRebaseline {
		// Idle (and past every grace): the host's own Shmem, whatever it
		// is now, is the baseline.
		w.baseline, w.haveBase = shmem, true
		w.mu.Unlock()
		return ""
	}
	jobs := make([]*entry, 0, len(w.jobs))
	for _, e := range w.jobs {
		jobs = append(jobs, e)
	}
	var victim *entry
	if action == SpawnWatchdogPolicyShmemActionKillNewest && newest != nil {
		victim = newest
		victim.killed = true
	}
	w.mu.Unlock()

	for _, e := range jobs {
		if used, size, err := w.Probe.Slot(e.Pid, e.Slot); err == nil && size > 0 {
			pct := slotPct(used, size)
			full := slotOver95(used, size)
			w.mu.Lock()
			e.fill = max(e.fill, pct)
			e.peakUsed = max(e.peakUsed, used)
			wasFull := e.full
			e.full = full
			w.mu.Unlock()
			if full && !wasFull {
				w.Logf("watchdog: %s: slot %d%% full; left alone (the gate sees ENOSPC)", e.ID, pct)
			}
		}
	}
	if victim == nil {
		return ""
	}
	w.Logf("watchdog: host Shmem grew %d MiB over the baseline, more than the %d MiB the running jobs may use: killing the newest, %s",
		growth>>20, allowed>>20, victim.ID)
	if victim.Kill != nil {
		victim.Kill(Reason)
	}
	return victim.ID
}

// Run ticks every Interval until ctx ends.
func (w *Watchdog) Run(ctx context.Context) {
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Tick()
		}
	}
}

// ParseShmem reads the Shmem line (kB) of a /proc/meminfo text.
func ParseShmem(b []byte) (int64, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "Shmem:" {
			kb, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return kb << 10, nil
		}
	}
	return 0, errors.New("meminfo: no Shmem line")
}
