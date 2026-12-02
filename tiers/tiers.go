// Package tiers is the node's storage-tier contract (AR-5C §1): where a
// job's scratch lives and how much of each tier is free.
//
//   - L0 is RAM: a job's own sized tmpfs (a gate's sandbox tmpfs, an
//     agent's `bwrap --size --tmpfs`). The cost key tmpfs_mb names it.
//   - L1 is a directory on an NVMe data mount (l1_roots), what L0 spills
//     into. The cost key scratch_mb names it.
//
// The budget is computed on the node, cgroup-aware (hostmem.Read):
//
//	T  = min(MemTotal, memory.max)
//	A  = min(MemAvailable, memory.max - memory.current)
//	B  = max(0, A - max(32 GiB, T/4))
//	R0 = Σ tmpfs_mb held;  R1 = Σ scratch_mb held
//	L0 free = max(0, min(l0_cap - R0, B/MiB - R0))
//	L1 free = max(0, min(l1_cap - R1, (statfs(L1).avail - F_L1)/MiB - R1))
//
// The L0 ledger is the watchdog's Budget (its total is tmpfs_budget_mb,
// which is l0_cap: one knob, hot-reloadable), so the gate executor and the
// agent executor share one R0.
package tiers

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/watchdog"
)

const (
	mib = 1 << 20
	gib = 1 << 30
)

// Tier is where a job's scratch lives (a closed sum: L0 | L1).
type Tier uint8

const (
	L0 Tier = iota // RAM: the job's own sized tmpfs
	L1             // a directory on an L1 data mount
)

// Cost keys naming the tiers. A grant carries the chosen cost: the node
// routes by key.
const (
	KeyL0 = "tmpfs_mb"
	KeyL1 = "scratch_mb"
)

func (t Tier) String() string {
	if t == L1 {
		return "l1"
	}
	return "l0"
}

// Key is the cost key of t.
func (t Tier) Key() string {
	if t == L1 {
		return KeyL1
	}
	return KeyL0
}

// Ask is one job's scratch: its tier and size in MiB.
type Ask struct {
	Tier Tier
	MB   int64
}

// ErrBothTiers: a cost names both tiers (the control plane grants one).
var ErrBothTiers = errors.New("tiers: a cost names both tmpfs_mb and scratch_mb")

// Of reads cost's tier: tmpfs_mb is L0, scratch_mb is L1; ok is false
// when it names neither (or names one at 0).
func Of(cost map[string]int64) (a Ask, ok bool, err error) {
	l0, l1 := cost[KeyL0], cost[KeyL1]
	switch {
	case l0 > 0 && l1 > 0:
		return Ask{}, false, ErrBothTiers
	case l0 > 0:
		return Ask{L0, l0}, true, nil
	case l1 > 0:
		return Ask{L1, l1}, true, nil
	}
	return Ask{}, false, nil
}

// ErrNoRoom is a reservation the tier cannot hold now.
var ErrNoRoom = errors.New("tiers: no room")

// Config is one node's tiers.
type Config struct {
	// L0 is the L0 ledger (its total is l0_cap_mb, i.e. tmpfs_budget_mb).
	L0 *watchdog.Budget
	// L1CapMB bounds what L1 jobs may reserve in all (0: no L1 tier).
	L1CapMB int64
	// L1Roots are the L1 data mounts, in preference order.
	L1Roots []string
	// Memory samples T and A (nil or an error: B is 0, L0 is closed).
	Memory func() (hostmem.Sample, error)
	// NoRAMBound: L0 slots are not RAM (the direct-unsafe launcher puts a
	// gate in a plain directory: tests and development), so B does not
	// bound L0, only its cap does. W3 still reads memory.
	NoRAMBound bool
	// Statfs measures an L1 root (an error: that root is skipped).
	Statfs func(path string) (hostdisk.Usage, error)
	// FloorL1 is F_L1 in bytes, the readiness floor of node data.
	FloorL1 func() uint64
}

// Lease is one job's reservation.
type Lease struct {
	Ask
	// Root is the L1 root the job's directory goes under ("" for L0).
	Root string
	seq  uint64
}

// Tiers accounts both tiers.
type Tiers struct {
	cfg Config

	mu    sync.Mutex
	l1Cap int64
	roots []string
	held  map[string]Lease
	seq   uint64
	// retained are former L1 roots (no longer configured) whose job
	// directories are still there: kept in L1Roots (masked) until swept,
	// never in roots (never chosen, never evicted from).
	retained map[string]bool
}

// New makes the tiers of cfg (a nil L0 is an empty budget).
func New(cfg Config) *Tiers {
	if cfg.L0 == nil {
		cfg.L0 = watchdog.NewBudget(0)
	}
	return &Tiers{cfg: cfg, l1Cap: max(cfg.L1CapMB, 0), roots: slices.Clone(cfg.L1Roots), held: map[string]Lease{}}
}

// L0 is the L0 ledger (shared with the gate executor's watchdog).
func (t *Tiers) L0() *watchdog.Budget { return t.cfg.L0 }

// SetL1 replaces l1_cap_mb and l1_roots (a config reload); leases held keep
// their root.
func (t *Tiers) SetL1(capMB int64, roots []string) {
	t.mu.Lock()
	t.l1Cap, t.roots = max(capMB, 0), slices.Clone(roots)
	t.mu.Unlock()
}

// Roots are the L1 roots in force (a nil Tiers has none).
func (t *Tiers) Roots() []string {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.roots)
}

// L1Roots are every L1 root a job may sit under, sorted: the roots in
// force, the roots of leases still held (a reload keeps their root) and
// the retained former roots (RetainRoot). A nil Tiers has none.
func (t *Tiers) L1Roots() []string {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	out := slices.Clone(t.roots)
	for _, l := range t.held {
		if l.Root != "" {
			out = append(out, l.Root)
		}
	}
	for r := range t.retained {
		out = append(out, r)
	}
	t.mu.Unlock()
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// RetainRoot keeps root, a former L1 root still holding job directories,
// in L1Roots until ReleaseRetainedRoot (never a root jobs are placed on).
func (t *Tiers) RetainRoot(root string) {
	if t == nil || root == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.retained == nil {
		t.retained = map[string]bool{}
	}
	t.retained[filepath.Clean(root)] = true
}

// ReleaseRetainedRoot drops root from the retained roots (RetainRoot),
// reporting whether it was one.
func (t *Tiers) ReleaseRetainedRoot(root string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	root = filepath.Clean(root)
	was := t.retained[root]
	delete(t.retained, root)
	return was
}

// JobDirPaths are JobDirs' paths for roots, made nowhere: for a root
// that is not configured (held or retained), whose disk may not be
// mounted (a directory made on whatever is at its path would be wrong).
func JobDirPaths(roots []string) (gate, agent []string) {
	for _, r := range roots {
		gate = append(gate, filepath.Join(r, "spawn-node", "gate"))
		agent = append(agent, filepath.Join(r, "spawn-node", "agent"))
	}
	return gate, agent
}

// JobDirs are where L1 jobs live under each root, made now (0o700) so a
// sandbox can hide them whole before any job is there: gate holds the
// gates' slots (<r>/spawn-node/gate), agent the agent jobs'
// (<r>/spawn-node/agent).
func JobDirs(roots []string) (gate, agent []string, err error) {
	for _, r := range roots {
		g, a := filepath.Join(r, "spawn-node", "gate"), filepath.Join(r, "spawn-node", "agent")
		for _, d := range []string{g, a} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				return nil, nil, err
			}
		}
		gate, agent = append(gate, g), append(agent, a)
	}
	return gate, agent, nil
}

// l0Room is what B lets L0 hold, in MiB.
func (t *Tiers) l0Room() uint64 {
	if t.cfg.NoRAMBound {
		return uint64(proto.MaxTmpfsBudgetMB)
	}
	b, _, _ := t.budgetB()
	return b / mib
}

// budgetB is B in bytes: 0 when memory cannot be measured (fail-closed).
func (t *Tiers) budgetB() (uint64, hostmem.Sample, bool) {
	if t.cfg.Memory == nil {
		return 0, hostmem.Sample{}, false
	}
	s, err := t.cfg.Memory()
	if err != nil {
		return 0, hostmem.Sample{}, false
	}
	return s.EphemeralBudget(), s, true
}

// best is the L1 root with the most room above F_L1, and that room in
// bytes (ok false when no root can be measured).
func (t *Tiers) best(roots []string) (root string, room uint64, ok bool) {
	if t.cfg.Statfs == nil {
		return "", 0, false
	}
	var floor uint64
	if t.cfg.FloorL1 != nil {
		floor = t.cfg.FloorL1()
	}
	for _, r := range roots {
		u, err := t.cfg.Statfs(r)
		if err != nil {
			continue
		}
		var left uint64
		if u.AvailBytes > floor {
			left = u.AvailBytes - floor
		}
		if !ok || left > room {
			root, room, ok = r, left, true
		}
	}
	return root, room, ok
}

// sums are R0 and R1 (R0 is the L0 ledger's: a gate charge counts).
func (t *Tiers) sums() (r0, r1 int64) {
	for _, l := range t.held {
		if l.Tier == L1 {
			r1 += l.MB
		}
	}
	return t.cfg.L0.Used(), r1
}

func clampFree(capMB, held int64, roomMB uint64) int64 {
	free := capMB - held
	if r := int64(min(roomMB, uint64(proto.MaxWireSize))) - held; r < free {
		free = r
	}
	return max(free, 0)
}

// Free is the beat's tmpfs_budget_mb and scratch_budget_mb: each tier's
// free MiB (§1.2) and its cap.
func (t *Tiers) Free() (l0, l1 proto.FreeTotal) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r0, r1 := t.sums()
	l0Cap := t.cfg.L0.Total()
	l0 = proto.FreeTotal{Free: clampFree(l0Cap, r0, t.l0Room()), Total: l0Cap}
	l1 = proto.FreeTotal{Total: t.l1Cap}
	if _, room, ok := t.best(t.roots); ok {
		l1.Free = clampFree(t.l1Cap, r1, room/mib)
	}
	return l0, l1
}

// Reserve holds a's scratch for job id, or refuses with ErrNoRoom:
//   - L0 (W1): the L0 ledger takes it within l0_cap, and B/MiB − R0 must
//     hold it too;
//   - L1: within l1_cap, on the root with the most room above F_L1.
func (t *Tiers) Reserve(id string, a Ask) (Lease, error) {
	if a.MB <= 0 || a.MB > proto.MaxTmpfsBudgetMB {
		return Lease{}, fmt.Errorf("tiers: %s %d MiB out of bounds", a.Tier.Key(), a.MB)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, dup := t.held[id]; dup {
		return Lease{}, fmt.Errorf("tiers: %s already holds a reservation", id)
	}
	r0, r1 := t.sums()
	t.seq++
	l := Lease{Ask: a, seq: t.seq}
	switch a.Tier {
	case L0:
		room := int64(min(t.l0Room(), uint64(proto.MaxWireSize)))
		if a.MB > room-r0 {
			return Lease{}, fmt.Errorf("%w: L0 (W1): %d MiB asked, the ephemeral RAM budget leaves %d MiB", ErrNoRoom, a.MB, max(room-r0, 0))
		}
		if err := t.cfg.L0.Reserve(id, a.MB); err != nil {
			return Lease{}, fmt.Errorf("%w: L0: %v", ErrNoRoom, err)
		}
	case L1:
		root, room, ok := t.best(t.roots)
		if !ok {
			return Lease{}, fmt.Errorf("%w: L1: no l1_roots can be measured", ErrNoRoom)
		}
		if free := clampFree(t.l1Cap, r1, room/mib); a.MB > free {
			return Lease{}, fmt.Errorf("%w: L1: %d MiB asked, %d free", ErrNoRoom, a.MB, free)
		}
		l.Root = root
	default:
		return Lease{}, fmt.Errorf("tiers: tier %d", a.Tier)
	}
	t.held[id] = l
	return l, nil
}

// ForceHold restores, unconditionally, the reservation a previous run of
// the node made for job id and whose job may still run (an agent whose
// exit was never confirmed): it never fails, whatever the pressure or the
// caps now. Its full a.MB counts against its tier (Free clamps at 0); an
// L1 hold stays on root, the root the job's directory is under (when root
// is "", the roomiest root, else the first configured one); an L0 hold
// records root as given (its job directory's L1 root, "" for none). Release
// refunds it. A reservation id already holds is returned as is.
func (t *Tiers) ForceHold(id string, a Ask, root string) Lease {
	a.MB = min(max(a.MB, 0), proto.MaxTmpfsBudgetMB)
	t.mu.Lock()
	defer t.mu.Unlock()
	if l, dup := t.held[id]; dup {
		return l
	}
	t.seq++
	l := Lease{Ask: a, seq: t.seq}
	switch a.Tier {
	case L0:
		// Its job directory's L1 root, when it has one (L1Roots keeps it;
		// the L1 rules pass over an L0 lease): never one made up.
		t.cfg.L0.Hold(id, a.MB)
		l.Root = root
	default:
		l.Tier = L1
		if root == "" {
			root, _, _ = t.best(t.roots)
		}
		if root == "" && len(t.roots) > 0 {
			root = t.roots[0]
		}
		l.Root = root
	}
	t.held[id] = l
	return l
}

// RootForPath is the L1 root a job directory path is under: for a path
// laid out <root>/spawn-node/{agent,gate}/<entry>, that <root> (configured
// or not: a root since removed, nested in one still configured, is still
// its own); else the longest configured root that is path or a directory
// above it; "" when neither.
func (t *Tiers) RootForPath(path string) string {
	path = filepath.Clean(path)
	kind, node := filepath.Dir(path), filepath.Dir(filepath.Dir(path))
	if (filepath.Base(kind) == "agent" || filepath.Base(kind) == "gate") && filepath.Base(node) == "spawn-node" {
		return filepath.Dir(node)
	}
	t.mu.Lock()
	roots := slices.Clone(t.roots)
	t.mu.Unlock()
	best := ""
	for _, r := range roots {
		r = filepath.Clean(r)
		if (path == r || strings.HasPrefix(path, strings.TrimSuffix(r, "/")+"/")) && len(r) > len(best) {
			best = r
		}
	}
	return best
}

// Release refunds id's reservation (no-op when it holds none).
func (t *Tiers) Release(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	l, ok := t.held[id]
	if !ok {
		return
	}
	delete(t.held, id)
	if l.Tier == L0 {
		t.cfg.L0.Release(id)
	}
}

// Admit registers job id's directory on the roomiest L1 root with nothing
// reserved (an attended job: its scratch is the operator's disk). Like a
// reservation it is taken before the directory is made and held until
// Release, so the GC sweep (Exclusive) never takes a job directory being
// made; it is never a pressure victim (it holds no bytes).
func (t *Tiers) Admit(id string) (Lease, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, dup := t.held[id]; dup {
		return Lease{}, fmt.Errorf("tiers: %s already holds a reservation", id)
	}
	root, _, ok := t.best(t.roots)
	if !ok {
		return Lease{}, fmt.Errorf("%w: L1: no l1_roots can be measured", ErrNoRoom)
	}
	t.seq++
	l := Lease{Ask: Ask{Tier: L1}, Root: root, seq: t.seq}
	t.held[id] = l
	return l, nil
}

// Exclusive runs fn with every reservation and admission frozen: no
// Reserve, Admit or Release interleaves, and held reports an id holding
// one. The GC sweep takes job directories inside it, so a directory is
// either held (reserved or admitted before it was made) or claimable,
// never both.
func (t *Tiers) Exclusive(fn func(held func(id string) bool)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fn(func(id string) bool { _, ok := t.held[id]; return ok })
}

// Newest is the most recently reserved job on tier (the watchdog's
// victim: W3 for L0, D2 for L1).
func (t *Tiers) Newest(tier Tier) (id string, ok bool) {
	ids := t.ByAge(tier)
	if len(ids) == 0 {
		return "", false
	}
	return ids[0], true
}

// ByAge is the jobs holding a reservation on tier, newest first.
func (t *Tiers) ByAge(tier Tier) []string {
	return t.byAge(func(l Lease) bool { return l.Tier == tier })
}

// L1ByAgeOn is the L1 jobs on one of roots, newest first.
func (t *Tiers) L1ByAgeOn(roots []string) []string {
	return t.byAge(func(l Lease) bool { return l.Tier == L1 && slices.Contains(roots, l.Root) })
}

// byAge is the jobs whose reservation (of some MB) match accepts, the most
// recently reserved first.
func (t *Tiers) byAge(match func(Lease) bool) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	type aged struct {
		id  string
		seq uint64
	}
	var as []aged
	for k, l := range t.held {
		if l.MB > 0 && match(l) {
			as = append(as, aged{k, l.seq})
		}
	}
	slices.SortFunc(as, func(a, b aged) int { return cmp.Compare(b.seq, a.seq) })
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.id
	}
	return out
}

// PreOOM reports W3 now: available memory under max(2 GiB, T/32).
func (t *Tiers) PreOOM() bool {
	_, s, ok := t.budgetB()
	return ok && PreOOM(s)
}

// L1Pressured lists, sorted, the L1 roots some lease holds whose free
// space is under F_L1/2 now (D2): the watchdog evicts only from these.
func (t *Tiers) L1Pressured() []string {
	if t.cfg.Statfs == nil {
		return nil
	}
	var floor uint64
	if t.cfg.FloorL1 != nil {
		floor = t.cfg.FloorL1()
	}
	t.mu.Lock()
	roots := map[string]bool{}
	for _, l := range t.held {
		if l.Tier == L1 {
			roots[l.Root] = true
		}
	}
	t.mu.Unlock()
	var out []string
	for r := range roots {
		if u, err := t.cfg.Statfs(r); err == nil && L1Kill(u.AvailBytes, floor) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

// NewestL1On is the most recently reserved L1 job on one of roots.
func (t *Tiers) NewestL1On(roots []string) (id string, ok bool) {
	ids := t.L1ByAgeOn(roots)
	if len(ids) == 0 {
		return "", false
	}
	return ids[0], true
}

// Watch adapts t to the watchdog's tier rules.
func Watch(t *Tiers) watchdog.Tiers { return watch{t} }

type watch struct{ t *Tiers }

func (w watch) PreOOM() bool                      { return w.t.PreOOM() }
func (w watch) L1Pressured() []string             { return w.t.L1Pressured() }
func (w watch) L0ByAge() []string                 { return w.t.ByAge(L0) }
func (w watch) L1ByAgeOn(roots []string) []string { return w.t.L1ByAgeOn(roots) }

// Best is the L1 root with the most room above F_L1 now.
func (t *Tiers) Best() (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	root, _, ok := t.best(t.roots)
	return root, ok
}
