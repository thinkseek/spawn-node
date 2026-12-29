// Package executor runs `gate` (and `gate_shadow`) grants (sections 3.4,
// 3.5, 6, 9.2): reserve the tmpfs budget and a slot, pin and fetch the
// inputs, bring the mirror to hold base and candidate, unpack and verify
// the controller pack, check the node holds what the job requires, launch
// `sh <slot>/c/scripts/rsi/gate.sh <slot>/r.git <base> <candidate> <slot>/c/<scenarios>` in the
// sandbox with a cleared environment, enforce the wall clock, and leave
// results/<job>.<epoch>/{log,meta.json} for the uploader. The node reports
// facts only; the primary classifies them with gate.rs::decide.
package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/heartbeat"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/mirror"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/sandbox"
	nodesync "github.com/thinkseek/spawn-node/sync"
	"github.com/thinkseek/spawn-node/tiers"
	"github.com/thinkseek/spawn-node/watchdog"
)

// Defaults of a gate on Tier 1 (section 9.2, F3, F4).
const (
	DefaultGateCapMB   = 16384
	HeadroomMB         = 4096
	DefaultMinFreeGB   = 8
	DefaultTimeout     = 7200 * time.Second
	DefaultGrace       = 10 * time.Second
	DefaultGatePGBin   = "/usr/lib/postgresql/16/bin"
	DefaultPath        = "/usr/local/bin:/usr/bin:/bin"
	DefaultGit         = "git"
	DefaultRepo        = "spawn"
	GateScript         = "c/scripts/rsi/gate.sh"
	PinOwnerLease      = "lease"
	PinOwnerWarm       = "warm"
	maxConcurrentSlots = 100
)

// Config is one node's gate executor.
type Config struct {
	Root     string // $HOME/.spawn-node
	WorkRoot string // slots are <WorkRoot>/w/<slot>
	Store    *cas.Store
	Fetcher  *artifacts.Fetcher
	Syncer   *nodesync.Syncer
	Launcher sandbox.Launcher
	Budget   *watchdog.Budget
	Watchdog *watchdog.Watchdog // nil: none
	Git      string
	// Tiers, when set, reserves a gate's tmpfs_mb on L0 (W1: within the
	// ephemeral RAM budget too) and its scratch_mb on L1, where the gate's
	// slot is a directory <L1>/spawn-node/gate/<job>.<epoch> (Backing Dir).
	// Its L0 ledger must be Budget.
	Tiers *tiers.Tiers
	// FormerRoots are L1 roots no longer configured whose job trees are
	// still masked by gates and prewarm (the agent jail's FormerRoots).
	FormerRoots []string
	// EnsureL1JobDirs makes the gate and agent job directories of the L1
	// roots in force before a gate is planned (nil: tiers.JobDirs); the
	// daemon makes them only on each root's own disk (its id checked).
	EnsureL1JobDirs func(roots []string) (gate, agent []string, err error)
	// fsOf is the filesystem and mount of a held directory (tests;
	// nil: safedir.OpenedFS).
	fsOf safedir.FSIDFunc
	// Cores sizes the gate's build jobs (0: runtime.NumCPU()).
	Cores int

	ForbidReadable []string // masked ro000 and asserted unreadable
	StateDir       string   // masked too (the node key)
	// ExtraMasks, when set, names more directories each gate masks (the
	// node's engine homes, active and retired), asked at each start.
	ExtraMasks func() []string
	// HerdrSocket is spawn-hc's configured socket: its directory (and
	// every one spawn-hc may listen in) is masked in each gate.
	HerdrSocket string
	// KeepAgentSocket is the configured keep-agent socket: its directory
	// and the host Keep dirs are masked in each gate and prewarm.
	KeepAgentSocket string
	// GuardianWorkdir is a custom Guardian workdir outside <root>/guardian:
	// masked in each gate and prewarm. A reload updates it through
	// SetGuardianWorkdir, which also keeps every retired workdir masked.
	GuardianWorkdir string

	// The gate's environment (the node sets these itself; a grant may not).
	Path          string
	Home          string
	RustupHome    string
	GatePGBin     string // SPAWN_GATE_PG_BIN (N252: /data00/spawn-toolchain/bin, F18)
	GateCapMB     int64  // upper ceiling on a gate's outer tmpfs (0: auto-derived from TmpfsBudgetMB)
	TmpfsBudgetMB int64  // node tmpfs_budget_mb used when GateCapMB == 0 (auto)
	MinFreeGB     int64  // SPAWN_GATE_MIN_FREE_GB unless the grant sets it (8)

	Env   result.Env // reported in the metadata
	Grace time.Duration
	Now   func() time.Time
	Logf  func(format string, a ...any)
	// IncludeTelemetryInMeta embeds result.Telemetry inside meta.json. Left false
	// by default so strict meta fixture tests remain untouched; daemon sets true.
	IncludeTelemetryInMeta bool
	// OnFinished is called when a job's result directory is complete.
	OnFinished func(je proto.JobEpoch)
	// OnGateFault is called (must not block) when a gate ends with a
	// wrapper_error, exit 126/127, or a host_fault verdict so the managed
	// Gate Toolchain controller can trigger an immediate deep probe.
	OnGateFault func(reason string)
	// AgentWorkRoot is the agent jobs' directory off L1 (agent_work_root,
	// or its <work_root>/agent-work fallback): every gate masks it.
	AgentWorkRoot string
	// GateTargetCache is the gate-only warm Rust target/ cache directory.
	GateTargetCache string
	// GateTimesDir is the node's persistent gate timing and LPT weights
	// directory: read-only in each gate (gate-times-ro), harvested from an
	// accepted gate's slot.
	GateTimesDir string
}

// ExecutorTelemetry aggregates work-time and CAS dedup metrics across finished jobs.
type ExecutorTelemetry struct {
	JobsCompleted int64 `json:"jobs_completed"`
	TotalWallMs   int64 `json:"total_wall_ms"`
	transport.Counters
}

// Executor implements heartbeat.Runner.
type Executor struct {
	cfg Config

	mu      sync.Mutex
	slots   map[string]bool
	mirrors map[string]*mirror.Mirror
	inUseR  map[string]int
	inUseW  map[string]int
	tel     ExecutorTelemetry
	// The gate's limits (config reload): new grants snapshot them at Start.
	explicitGateCapMB int64 // 0: auto-derived from tmpfsBudgetMB
	tmpfsBudgetMB     int64
	minFreeGB         int64
	gateSlots         int64 // gate_sandbox total (SetGateSlots)

	// beforeRelease (tests) runs just before a job's budget and slot
	// return.
	beforeRelease func(j *Job)
	prewarm       *gatePrewarm

	// guardianMu guards the Guardian workdir in force and every workdir
	// seen since boot (active or retired), masked by gates and prewarm.
	guardianMu      sync.RWMutex
	guardianWorkdir string
	guardianSeen    map[string]bool
	guardianInit    bool
}

// TelemetrySnapshot returns a snapshot of finished-job telemetry accumulated by Executor.
func (e *Executor) TelemetrySnapshot() ExecutorTelemetry {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tel
}

// New checks the configuration.
func New(cfg Config) (*Executor, error) {
	if cfg.Store == nil || cfg.Fetcher == nil || cfg.Syncer == nil || cfg.Launcher == nil || cfg.Budget == nil {
		return nil, errors.New("executor: store, fetcher, syncer, launcher and budget are required")
	}
	if cfg.WorkRoot == "" || !filepath.IsAbs(cfg.WorkRoot) {
		return nil, fmt.Errorf("executor: work root %q must be absolute", cfg.WorkRoot)
	}
	for _, p := range cfg.ForbidReadable {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("executor: forbid_readable_paths: %q is not absolute", p)
		}
	}
	if cfg.MinFreeGB == 0 {
		cfg.MinFreeGB = DefaultMinFreeGB
	}
	if cfg.GatePGBin == "" {
		cfg.GatePGBin = DefaultGatePGBin
	}
	if cfg.Path == "" {
		cfg.Path = DefaultPath
	}
	if cfg.Grace == 0 {
		cfg.Grace = DefaultGrace
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Git == "" {
		cfg.Git = DefaultGit
	}
	if err := os.MkdirAll(filepath.Join(cfg.WorkRoot, "w"), 0o700); err != nil {
		return nil, err
	}
	e := &Executor{cfg: cfg, slots: map[string]bool{}, mirrors: map[string]*mirror.Mirror{},
		inUseR: map[string]int{}, inUseW: map[string]int{},
		explicitGateCapMB: max(cfg.GateCapMB, 0), tmpfsBudgetMB: max(cfg.TmpfsBudgetMB, 0), minFreeGB: cfg.MinFreeGB}
	e.prewarm = newGatePrewarm(e)
	e.initGuardianWorkdir(cfg.GuardianWorkdir)
	return e, nil
}

// What a gate needs on its node besides git. In the gate's PATH: sh, which
// runs gate.sh; bwrap, without which gate.sh refuses to run candidate code;
// cargo and rustc, which every gate builds with. In gate_pg_bin: postgres
// and initdb, from which gate-pg.sh starts the gate's own server.
var (
	gatePathPrograms = []string{"sh", "bwrap", "cargo", "rustc"}
	gatePGPrograms   = []string{"postgres", "initdb"}
)

// MissingPrograms lists, sorted, what a gate executor configured with
// path, git and pgBin ("": the defaults) needs and does not find: git in
// the daemon's PATH (the mirror and the sandbox's clone run it),
// gatePathPrograms in path, gatePGPrograms in pgBin. A gate on a node
// missing one fails before it judges anything, so readiness reports the
// node executor_missing instead of taking gates.
func MissingPrograms(path, git, pgBin string) []string {
	if path == "" {
		path = DefaultPath
	}
	if git == "" {
		git = DefaultGit
	}
	if pgBin == "" {
		pgBin = DefaultGatePGBin
	}
	var missing []string
	if _, err := exec.LookPath(git); err != nil {
		missing = append(missing, git)
	}
	env := []string{"PATH=" + path}
	for _, p := range gatePathPrograms {
		if _, err := sandbox.LookPath(p, env); err != nil {
			missing = append(missing, p)
		}
	}
	for _, p := range gatePGPrograms {
		f := filepath.Join(pgBin, p)
		if fi, err := os.Stat(f); err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
			missing = append(missing, f)
		}
	}
	sort.Strings(missing)
	return missing
}

// MissingPrograms is MissingPrograms of this executor's configuration.
func (e *Executor) MissingPrograms() []string {
	path, pgBin, _, git := e.GatePaths()
	return MissingPrograms(path, git, pgBin)
}

// SetGatePaths atomically updates the gate execution paths (PATH, PG bin,
// RUSTUP_HOME, git) for newly started gates and MissingPrograms without
// disturbing in-flight jobs. Empty path/pgBin/git fall back to defaults.
func (e *Executor) SetGatePaths(path, pgBin, rustupHome, git string) {
	if path == "" {
		path = DefaultPath
	}
	if pgBin == "" {
		pgBin = DefaultGatePGBin
	}
	if git == "" {
		git = DefaultGit
	}
	e.mu.Lock()
	e.cfg.Path = path
	e.cfg.GatePGBin = pgBin
	e.cfg.RustupHome = rustupHome
	e.cfg.Git = git
	e.mu.Unlock()
}

// GatePaths returns the current (path, pgBin, rustupHome, git) snapshot.
func (e *Executor) GatePaths() (path, pgBin, rustupHome, git string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.Path, e.cfg.GatePGBin, e.cfg.RustupHome, e.cfg.Git
}

// SetToolchainVersion updates the reported toolchain version in result metadata
// and target-cache keys after a zero-restart Gate Toolchain hot-swap.
func (e *Executor) SetToolchainVersion(version string) {
	e.mu.Lock()
	e.cfg.Env.Toolchain = version
	e.mu.Unlock()
}

func (e *Executor) toolchainVersion() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.Env.Toolchain
}

// Mirror opens (once) the mirror of repo.
func (e *Executor) Mirror(ctx context.Context, repo string) (*mirror.Mirror, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if m, ok := e.mirrors[repo]; ok {
		return m, nil
	}
	m, err := mirror.Open(ctx, filepath.Join(e.cfg.Root, "repos"), repo, e.cfg.Git)
	if err != nil {
		return nil, err
	}
	e.mirrors[repo] = m
	return m, nil
}

// WarmBases returns up to mirror.MaxWarm unique warm base commits across all
// initialized repository mirrors, ordered by most recently updated warm list
// first (ties broken deterministically by repo name).
func (e *Executor) WarmBases() []string {
	reposDir := filepath.Join(e.cfg.Root, "repos")
	entries, err := os.ReadDir(reposDir)
	if err != nil {
		return nil
	}
	type warmRepo struct {
		name  string
		mtime time.Time
	}
	var cands []warmRepo
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		name, ok := strings.CutSuffix(ent.Name(), ".git")
		if !ok || name == "" {
			continue
		}
		dir := filepath.Join(reposDir, ent.Name())
		if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
			continue
		}
		fi, err := os.Stat(filepath.Join(dir, "spawn-warm-bases"))
		if err != nil {
			continue
		}
		cands = append(cands, warmRepo{name: name, mtime: fi.ModTime()})
	}
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].mtime.Equal(cands[j].mtime) {
			return cands[i].mtime.After(cands[j].mtime)
		}
		return cands[i].name < cands[j].name
	})
	ctx := context.Background()
	var out []string
	seen := make(map[string]struct{}, mirror.MaxWarm)
	for _, c := range cands {
		m, err := e.Mirror(ctx, c.name)
		if err != nil {
			continue
		}
		for _, base := range m.WarmBases(ctx) {
			if !mirror.ValidCommit(base) {
				continue
			}
			if _, dup := seen[base]; dup {
				continue
			}
			seen[base] = struct{}{}
			out = append(out, base)
			if len(out) >= mirror.MaxWarm {
				return out
			}
		}
	}
	return out
}

// InUse is the R and W of running jobs (GC keeps them).
func (e *Executor) InUse() nodesync.InUse {
	e.mu.Lock()
	defer e.mu.Unlock()
	u := nodesync.InUse{Registry: map[string]bool{}, Web: map[string]bool{}}
	for r := range e.inUseR {
		u.Registry[r] = true
	}
	for w := range e.inUseW {
		u.Web[w] = true
	}
	return u
}

func (e *Executor) takeSlot() (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := 0; i < maxConcurrentSlots; i++ {
		s := fmt.Sprintf("g%02d", i)
		if !e.slots[s] {
			e.slots[s] = true
			return s, true
		}
	}
	return "", false
}

// InFlight is how many gates hold a slot: started and not yet released
// (each runs with the masks its plan was made with).
func (e *Executor) InFlight() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.slots)
}

func (e *Executor) freeSlot(s string) {
	e.mu.Lock()
	delete(e.slots, s)
	e.mu.Unlock()
}

func (e *Executor) use(r, w string, delta int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, x := range []struct {
		m map[string]int
		k string
	}{{e.inUseR, r}, {e.inUseW, w}} {
		if x.k == "" {
			continue
		}
		x.m[x.k] += delta
		if x.m[x.k] <= 0 {
			delete(x.m, x.k)
		}
	}
}

// Charge is a grant's scheduler tmpfs charge in MB: cost.tmpfs_mb, or the
// gate's cap plus 4 GiB of headroom when the grant names none.
func (e *Executor) Charge(g *proto.Grant) int64 {
	capMB, _ := e.Limits()
	chargeMB, _ := resolveL0Budget(g, capMB)
	return chargeMB
}

// AutoGateCapMB derives the effective gate tmpfs ceiling from tmpfs_budget_mb
// when gate_cap_mb is 0 (auto): delegates to the Cairn-verified SSOT
// (`spec/cairn/l0_budget.ca` -> `l0_budget_verified.go`) for all int32-range
// budgets (up to 2 PB), keeping lossless int64 fallback above math.MaxInt32.
func AutoGateCapMB(tmpfsBudgetMB int64) int64 {
	if tmpfsBudgetMB >= math.MinInt32 && tmpfsBudgetMB <= math.MaxInt32 {
		return int64(SpawnL0BudgetAutoGateCapMb(int32(tmpfsBudgetMB)))
	}
	if tmpfsBudgetMB > DefaultGateCapMB+HeadroomMB {
		return tmpfsBudgetMB - HeadroomMB
	}
	return DefaultGateCapMB
}

// resolveL0Budget returns the scheduler budget charge (chargeMB) and actual
// outer tmpfs mount size (mountMB) for an L0 gate. A grant's cost.tmpfs_mb
// names both usable cap and HeadroomMB; the node's gate_cap_mb is strictly
// an upper ceiling on mountMB, never a refusal floor.
func resolveL0Budget(g *proto.Grant, capMB int64) (chargeMB, mountMB int64) {
	costMB, ok := g.Cost["tmpfs_mb"]
	hasCost := ok && costMB > 0
	if capMB >= math.MinInt32 && capMB <= math.MaxInt32 &&
		costMB >= math.MinInt32 && costMB <= math.MaxInt32 &&
		(hasCost || capMB <= math.MaxInt32-HeadroomMB) {
		out := SpawnL0BudgetResolveL0Budget(hasCost, int32(costMB), int32(capMB))
		return int64(out.ChargeMb), int64(out.MountMb)
	}
	if hasCost {
		usable := costMB - HeadroomMB
		if usable <= 0 {
			usable = costMB
		}
		return costMB, min(capMB, usable)
	}
	if capMB > proto.MaxTmpfsBudgetMB-HeadroomMB {
		return proto.MaxTmpfsBudgetMB + 1, capMB
	}
	return capMB + HeadroomMB, capMB
}

// SetLimits replaces gate_cap_mb (0: auto-derived from tmpfs_budget_mb) and
// min_free_gb (0: the default) for grants started from now on; running gates
// keep the limits they began with.
func (e *Executor) SetLimits(gateCapMB, minFreeGB int64) {
	if minFreeGB == 0 {
		minFreeGB = DefaultMinFreeGB
	}
	e.mu.Lock()
	e.explicitGateCapMB, e.minFreeGB = max(gateCapMB, 0), minFreeGB
	e.mu.Unlock()
}

// SetTmpfsBudget updates the node's tmpfs_budget_mb used to derive the gate
// cap when gate_cap_mb is 0 (auto).
func (e *Executor) SetTmpfsBudget(mb int64) {
	e.mu.Lock()
	e.tmpfsBudgetMB = max(mb, 0)
	e.mu.Unlock()
}

// SetGateSlots sets gate_sandbox's total, which sizes each gate's build
// jobs (SPAWN_GATE_JOBS = cores / slots).
func (e *Executor) SetGateSlots(n int64) {
	e.mu.Lock()
	e.gateSlots = n
	e.mu.Unlock()
}

// SizedEnv is what the node sets for a gate's parallelism (§4.6), before
// the grant's env: SPAWN_GATE_BUILD_JOBS = SPAWN_GATE_JOBS =
// max(1, cores / gate_sandbox total), SPAWN_GATE_HOST_JOBS = cores.
func SizedEnv(cores int, slots int64) map[string]string {
	cores = max(cores, 1)
	per := int64(cores)
	if slots > 0 {
		per = max(int64(cores)/slots, 1)
	}
	jobs := strconv.FormatInt(per, 10)
	return map[string]string{
		"SPAWN_GATE_BUILD_JOBS": jobs,
		"SPAWN_GATE_JOBS":       jobs,
		"SPAWN_GATE_HOST_JOBS":  strconv.Itoa(cores),
	}
}

// Backing is a gate slot's storage (a closed sum): Tmpfs, the job's own
// sized tmpfs (L0), or Dir, a directory on an L1 data mount.
type Backing interface{ isBacking() }

// Tmpfs is an L0 slot: a tmpfs of SizeMB MiB mounted on the slot.
type Tmpfs struct{ SizeMB int64 }

// Dir is an L1 slot: the directory Path itself.
type Dir struct{ Path string }

func (Tmpfs) isBacking() {}
func (Dir) isBacking()   {}

// FloorOverCap reports a free-space floor of floorGB GiB that does not
// fit a capMB MiB cap (F4), without the overflow floorGB*1024 has for a
// grant's huge SPAWN_GATE_MIN_FREE_GB.
func FloorOverCap(floorGB, capMB int64) bool {
	if floorGB >= math.MinInt32 && floorGB <= math.MaxInt32 &&
		capMB >= math.MinInt32 && capMB <= math.MaxInt32 {
		return SpawnL0BudgetFloorOverCap(int32(floorGB), int32(capMB))
	}
	return floorGB > capMB/1024
}

// Limits are the effective gate_cap_mb and min_free_gb new grants get.
func (e *Executor) Limits() (gateCapMB, minFreeGB int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.explicitGateCapMB > 0 {
		return e.explicitGateCapMB, e.minFreeGB
	}
	return AutoGateCapMB(e.tmpfsBudgetMB), e.minFreeGB
}

// Start accepts a grant: the budget and a slot are reserved now (or the
// grant is refused locally), and everything else runs in the job.
func (e *Executor) Start(g *proto.Grant, resultDir string) (leases.Job, error) {
	if g.Kind != "gate" && g.Kind != "gate_shadow" {
		return nil, fmt.Errorf("%w: kind %q is not run by this node yet", heartbeat.ErrRefused, g.Kind)
	}
	id := g.JobID + "." + strconv.FormatUint(g.LeaseEpoch, 10)
	capMB, minFree := e.Limits()
	ask, hasAsk, err := tiers.Of(g.Cost)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	var backing Backing
	var charge int64
	mountMB := capMB
	if hasAsk && ask.Tier == tiers.L1 {
		// Spilled to L1 (scratch_mb): a directory, no tmpfs.
		if e.cfg.Tiers == nil {
			return nil, fmt.Errorf("%w: scratch_mb on a node without storage tiers", heartbeat.ErrRefused)
		}
		lease, err := e.cfg.Tiers.Reserve(id, ask)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", heartbeat.ErrRefused, err)
		}
		backing = Dir{Path: filepath.Join(lease.Root, "spawn-node", "gate", id)}
	} else {
		charge, mountMB = resolveL0Budget(g, capMB)
		if charge > proto.MaxTmpfsBudgetMB { // its bytes (charge << 20) would not fit int64
			return nil, fmt.Errorf("%w: tmpfs_mb %d over %d", heartbeat.ErrRefused, charge, int64(proto.MaxTmpfsBudgetMB))
		}
		if mountMB <= 0 {
			return nil, fmt.Errorf("%w: tmpfs mount %d MB must be positive", heartbeat.ErrRefused, mountMB)
		}
		if _, hasGrantFloor := g.Env["SPAWN_GATE_MIN_FREE_GB"]; !hasGrantFloor && FloorOverCap(minFree, mountMB) {
			return nil, fmt.Errorf("%w: tmpfs mount %d MB below min_free_gb %d GiB", heartbeat.ErrRefused, mountMB, minFree)
		}
		if e.cfg.Tiers != nil {
			_, err = e.cfg.Tiers.Reserve(id, tiers.Ask{Tier: tiers.L0, MB: charge})
		} else {
			err = e.cfg.Budget.Reserve(id, charge)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", heartbeat.ErrRefused, err)
		}
		backing = Tmpfs{SizeMB: mountMB}
	}
	slot, ok := e.takeSlot()
	if !ok {
		e.releaseTier(id)
		return nil, fmt.Errorf("%w: no free slot", heartbeat.ErrRefused)
	}
	if err := os.MkdirAll(resultDir, 0o700); err != nil {
		e.releaseTier(id)
		e.freeSlot(slot)
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	gatePath, gatePGBin, rustupHome, gitBin := e.GatePaths()
	j := &Job{e: e, g: g, id: id, dir: resultDir, slot: slot, charge: charge, backing: backing, gateCapMB: mountMB, minFreeGB: minFree,
		gatePath: gatePath, gatePGBin: gatePGBin, rustupHome: rustupHome, gitBin: gitBin,
		ctx: ctx, cancel: cancel, done: make(chan struct{}), started: e.cfg.Now(), code: -1}
	if e.cfg.Watchdog != nil {
		// Under the tier rules from its reservation on: a gate still
		// fetching or cloning its inputs is a victim (its kill cancels
		// the fetch), never a reservation pressure waits on. No charge
		// yet (no tmpfs before launch): launch's Add takes it over.
		e.cfg.Watchdog.Watch(id, 0, j.kill)
	}
	go j.run()
	return j, nil
}

// releaseTier refunds job id's reservation on whichever tier holds it.
func (e *Executor) releaseTier(id string) {
	if e.cfg.Tiers != nil {
		e.cfg.Tiers.Release(id)
	}
	e.cfg.Budget.Release(id)
}

// Job is one running gate; it implements leases.Job and leases.Canceler.
type Job struct {
	e       *Executor
	g       *proto.Grant
	id      string
	dir     string
	slot    string
	charge  int64
	backing Backing
	// gateCapMB is the resolved L0 mount size (the configured cap for L1);
	// minFreeGB is the executor's limit when the grant was accepted.
	gateCapMB  int64
	minFreeGB  int64
	gatePath   string
	gatePGBin  string
	rustupHome string
	gitBin     string
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	started    time.Time

	mu     sync.Mutex
	pid    int
	reason string // why the node killed it: fenced, self_fenced, revoked, timed_out, tmpfs_budget_exceeded
	code   int
	phase  string
	tel    result.Telemetry
}

// Pgid is the sandbox's group (0 while fetching).
func (j *Job) Pgid() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.pid
}

// Done is closed when the result directory is complete (or abandoned).
func (j *Job) Done() <-chan struct{} { return j.done }

// ExitCode is the gate's status, -1 otherwise.
func (j *Job) ExitCode() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.code
}

// Phase is fetching, running or collecting.
func (j *Job) Phase() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.phase
}

// Cancel stops the job for reason (leases calls it before signalling).
func (j *Job) Cancel(reason string) { j.kill(reason) }

func (j *Job) setReason(r string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.reason != "" {
		return false
	}
	j.reason = r
	return true
}

func (j *Job) getReason() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.reason
}

// kill records the first reason, stops any fetch, and signals the group
// (SIGTERM, grace, SIGKILL).
func (j *Job) kill(reason string) {
	first := j.setReason(reason)
	j.cancel()
	if !first {
		return
	}
	go func() {
		pid := j.Pgid()
		if pid <= 1 {
			return // still fetching: the context stops it
		}
		sandbox.KillProcessTree(pid, syscall.SIGTERM)
		_ = syscall.Kill(-pid, syscall.SIGTERM)
		select {
		case <-j.done:
			return
		case <-time.After(leases.KillGrace(reason, j.e.cfg.Grace)):
		}
		sandbox.KillProcessTree(pid, syscall.SIGKILL)
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}()
}

// groupGoneWait bounds how long killGroup waits for a SIGKILLed group to
// be gone (its members reaped by their parent or init).
const groupGoneWait = 2 * time.Second

// killGroup SIGKILLs whatever is left of the job's process group and any
// detached descendant tree once its leader has exited, waiting (bounded) until
// no member remains.
func (j *Job) killGroup() {
	pgid := j.Pgid()
	if pgid <= 1 {
		return // never init's group or "every process"
	}
	descendants := sandbox.KillProcessTree(pgid, syscall.SIGKILL)
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && len(descendants) == 0 {
		return // ESRCH: the group and descendant tree are already empty
	}
	deadline := time.Now().Add(groupGoneWait)
	for {
		groupAlive := syscall.Kill(-pgid, 0) == nil
		descAlive := false
		for _, p := range descendants {
			if p > 1 && syscall.Kill(p, 0) == nil {
				_ = syscall.Kill(p, syscall.SIGKILL)
				descAlive = true
			}
		}
		if more := sandbox.KillProcessTree(pgid, syscall.SIGKILL); len(more) > 0 {
			descendants = more
			descAlive = true
		}
		if !groupAlive && !descAlive {
			return
		}
		if time.Now().After(deadline) {
			j.logf("process group %d still has members %v after SIGKILL", pgid, groupGoneWait)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (j *Job) setPhase(p string) {
	j.mu.Lock()
	j.phase = p
	j.mu.Unlock()
}

// inputs is the grant's `inputs`.
type inputs struct {
	Repo            string  `json:"repo"`
	Base            string  `json:"base"`
	Candidate       string  `json:"candidate"`
	Controller      string  `json:"controller"`
	ControllerTree  string  `json:"controller_tree,omitempty"`
	ScenariosSHA256 string  `json:"scenarios_sha256"`
	Scenario        *string `json:"scenario"`
	ScenariosDir    string  `json:"scenarios_dir"`
}

type wrapErr struct {
	code string
	err  error
}

func (w *wrapErr) Error() string { return w.code + ": " + w.err.Error() }

func wrap(code string, err error) error { return &wrapErr{code, err} }

func (j *Job) logf(format string, a ...any) {
	j.e.cfg.Logf("job %s: "+format, append([]any{j.id}, a...)...)
}

func (j *Job) run() {
	e := j.e
	var cleanups []func()
	defer func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
		if e.beforeRelease != nil {
			e.beforeRelease(j)
		}
		if e.cfg.Watchdog != nil {
			e.cfg.Watchdog.Unwatch(j.id) // a pre-launch exit (no charge)
		}
		e.releaseTier(j.id)
		e.freeSlot(j.slot)
		close(j.done)
		if e.cfg.OnFinished != nil &&
			j.getReason() != leases.KillFenced &&
			j.getReason() != leases.KillSelfFenced &&
			j.getReason() != leases.KillDrainTimeout {
			e.cfg.OnFinished(proto.JobEpoch{JobID: j.g.JobID, LeaseEpoch: j.g.LeaseEpoch})
		}
	}()
	j.setPhase("fetching")
	meta := result.Meta{JobID: j.g.JobID, LeaseEpoch: j.g.LeaseEpoch}
	// Env is snapshotted in Config at daemon startup, before need_sync has
	// installed the toolchain; refresh the reported toolchain from the
	// syncer's current hold so meta.Env.Toolchain reflects the live synced
	// channel rather than the stale boot-time value. Only a non-empty live
	// hold overrides the configured snapshot.
	env := e.cfg.Env
	if tc := e.toolchainVersion(); tc != "" {
		env.Toolchain = tc
	}
	if e.cfg.Syncer != nil {
		if toolchain := e.cfg.Syncer.Holds()["toolchain"]; toolchain != "" {
			env.Toolchain = toolchain
		}
	}
	meta.Env = &env
	in, err := j.prepare(&cleanups, &meta)
	if err != nil {
		var we *wrapErr
		code := result.WrapSandboxFailed
		if errors.As(err, &we) {
			code = we.code
		}
		if r := j.getReason(); r == watchdog.Reason || r == watchdog.ReasonScratch {
			code = r // the tier rules stopped it (the fetch failed of that)
		}
		j.logf("%v", err)
		j.finish(meta, code, nil, nil)
		return
	}
	j.setPhase("running")
	j.launch(in, &cleanups, meta)
}

type prepared struct {
	plan   *sandbox.Plan
	commit struct{ base, candidate string }
}

// prepare fetches and checks everything before the sandbox starts. Any
// error is a wrapper_error: the gate never started.
func (j *Job) prepare(cleanups *[]func(), meta *result.Meta) (*prepared, error) {
	e, g, ctx := j.e, j.g, j.ctx
	var in inputs
	if err := json.Unmarshal(g.Inputs, &in); err != nil {
		return nil, wrap(result.WrapInputsMissing, fmt.Errorf("inputs: %v", err))
	}
	if in.Repo == "" {
		in.Repo = DefaultRepo
	}
	if in.ScenariosDir == "" {
		in.ScenariosDir = mirror.DefaultScenariosDir
	}
	if !mirror.ValidCommit(in.Base) || !mirror.ValidCommit(in.Candidate) || !mirror.ValidRelDir(in.ScenariosDir) {
		return nil, wrap(result.WrapInputsMissing, errors.New("inputs: base, candidate or scenarios_dir malformed"))
	}
	if in.Scenario != nil && (*in.Scenario == "" || *in.Scenario == "." || *in.Scenario == ".." || strings.HasPrefix(*in.Scenario, "-") || strings.ContainsAny(*in.Scenario, "/\x00")) {
		return nil, wrap(result.WrapInputsMissing, errors.New("inputs: scenario malformed"))
	}
	// Pins first: nothing this job names can be collected while it holds it.
	roles := map[string]proto.ArtifactURL{}
	var digests []cas.Digest
	var treeDigest d6cas.Digest
	hasControllerPack := false
	for _, a := range g.ArtifactURLs {
		d, err := cas.ParseDigest(a.Digest)
		if err != nil {
			return nil, wrap(result.WrapFetchFailed, err)
		}
		digests = append(digests, d)
		roles[a.Role] = a
		if a.Role == "controller_pack" {
			hasControllerPack = true
		}
	}
	if !hasControllerPack {
		if in.ControllerTree == "" {
			return nil, wrap(result.WrapInputsMissing, errors.New("no controller_pack or controller_tree"))
		}
		td, err := d6cas.ParseDigest(in.ControllerTree)
		if err != nil {
			return nil, wrap(result.WrapInputsMissing, fmt.Errorf("inputs: controller_tree malformed: %v", err))
		}
		treeDigest = td
		digests = append(digests, cas.MustDigest(treeDigest.String()))
	} else if in.ControllerTree != "" {
		td, err := d6cas.ParseDigest(in.ControllerTree)
		if err != nil {
			return nil, wrap(result.WrapInputsMissing, fmt.Errorf("inputs: controller_tree malformed: %v", err))
		}
		treeDigest = td
	}
	if err := e.cfg.Store.Pin(PinOwnerLease, j.id, digests); err != nil {
		return nil, wrap(result.WrapFetchFailed, err)
	}
	*cleanups = append(*cleanups, func() { _ = e.cfg.Store.Unpin(PinOwnerLease, j.id) })
	paths := map[string]string{}
	for _, role := range sortedRoles(roles) {
		fs, err := e.cfg.Fetcher.FetchWithStats(ctx, cas.NSArtifacts, roles[role])
		if err != nil {
			code := result.WrapFetchFailed
			var ae *artifacts.Error
			if errors.As(err, &ae) && ae.Code == artifacts.CodeDigestMismatch {
				code = result.WrapDigestMismatch
			}
			return nil, wrap(code, fmt.Errorf("%s: %v", role, err))
		}
		paths[role] = fs.Path
		j.mu.Lock()
		if fs.CacheHit {
			j.tel.CASHits++
			j.tel.BytesDeduped += fs.Bytes
		} else {
			j.tel.CASMisses++
			j.tel.BytesFetched += fs.Bytes
		}
		j.tel.TransientRefusals += fs.TransientRefusals
		j.tel.Gateway502 += fs.Gateway502
		j.tel.Gateway503 += fs.Gateway503
		if fs.BackoffMs > 0 {
			j.tel.BackoffEvents++
			j.tel.TotalBackoffMs += fs.BackoffMs
		}
		j.mu.Unlock()
	}
	// The mirror: a cold node's baseline first, then the delta.
	m, err := e.Mirror(ctx, in.Repo)
	if err != nil {
		return nil, wrap(result.WrapInputsMissing, err)
	}
	if p := paths["baseline_bundle"]; p != "" && !m.Has(ctx, in.Base) {
		if err := m.Unbundle(ctx, p); err != nil {
			return nil, wrap(result.WrapInputsMissing, fmt.Errorf("baseline_bundle: %v", err))
		}
	}
	if !m.Has(ctx, in.Base) {
		return nil, wrap(result.WrapInputsMissing, fmt.Errorf("base %s is not in the mirror and no baseline_bundle came", in.Base))
	}
	if p := paths["delta_bundle"]; p != "" && !m.Has(ctx, in.Candidate) {
		if err := m.Unbundle(ctx, p); err != nil {
			return nil, wrap(result.WrapInputsMissing, fmt.Errorf("delta_bundle: %v", err))
		}
	}
	if !m.Has(ctx, in.Candidate) {
		return nil, wrap(result.WrapInputsMissing, fmt.Errorf("candidate %s is not in the mirror", in.Candidate))
	}
	refBase := "job/" + j.id + "/base"
	refCand := "job/" + j.id + "/candidate"
	if err := m.Keep(ctx, refBase, in.Base); err != nil {
		return nil, wrap(result.WrapInputsMissing, err)
	}
	if err := m.Keep(ctx, refCand, in.Candidate); err != nil {
		return nil, wrap(result.WrapInputsMissing, err)
	}
	*cleanups = append(*cleanups, func() {
		_ = m.Release(context.Background(), refBase)
		_ = m.Release(context.Background(), refCand)
	})
	dropped, err := m.MarkWarm(ctx, in.Base)
	if err == nil {
		if a, ok := roles["baseline_bundle"]; ok {
			_ = e.cfg.Store.Pin(PinOwnerWarm, in.Base, []cas.Digest{cas.MustDigest(a.Digest)})
		}
		for _, b := range dropped {
			_ = e.cfg.Store.Unpin(PinOwnerWarm, b)
		}
	}
	// The controller pack (or d6-cas-v1 controller_tree), and the node's own scenarios_sha256.
	var ctl *mirror.Controller
	var untar []sandbox.Untar
	var materialize []sandbox.Materialize
	controllersDir := filepath.Join(e.cfg.Root, "controllers")
	if paths["controller_pack"] != "" {
		cd := cas.MustDigest(roles["controller_pack"].Digest)
		ctl, err = mirror.PrepareController(paths["controller_pack"], cd, controllersDir, in.ScenariosDir, in.ScenariosSHA256)
		untar = []sandbox.Untar{{Src: paths["controller_pack"], Dst: "c"}}
	} else {
		ctl, err = mirror.PrepareControllerFromTree(e.cfg.Store.Root, treeDigest, controllersDir, in.ScenariosDir, in.ScenariosSHA256)
		materialize = []sandbox.Materialize{{CASRoot: e.cfg.Store.Root, Tree: treeDigest.String(), Dst: "c"}}
	}
	sc := ""
	if ctl != nil {
		sc = ctl.ScenariosSHA256
	} else if mm, ok := err.(*mirror.ScenariosMismatchError); ok {
		sc = mm.Got
	}
	meta.Inputs = &result.Inputs{Base: in.Base, Candidate: in.Candidate, Controller: in.Controller, ScenariosSHA256: sc, Scenario: in.Scenario}
	if err != nil {
		var mm *mirror.ScenariosMismatchError
		if errors.As(err, &mm) {
			return nil, wrap(result.WrapScenariosMismatch, err)
		}
		return nil, wrap(result.WrapInputsMissing, err)
	}
	if ctl.LockSHA256 != "" && ctl.LockFile != "" {
		// The lockfile is the content-addressed web_lock: a later
		// web sync finds it here instead of fetching it.
		if b, err := os.ReadFile(filepath.Join(ctl.Dir, "web", ctl.LockFile)); err == nil {
			_, _ = e.cfg.Store.PutBytes(cas.NSArtifacts, b)
		}
	}
	// What the job requires, the node must hold now.
	for _, k := range sortedKeys(g.Requires) {
		if !e.cfg.Syncer.Has(k, g.Requires[k]) {
			return nil, wrap(result.WrapRequiresNotHeld, fmt.Errorf("requires %s = %s, not held", k, g.Requires[k]))
		}
	}
	holds := e.cfg.Syncer.Holds()
	r, w := g.Requires["registry"], g.Requires["web_lock"]
	if r == "" {
		r = holds["registry"]
	}
	if w == "" {
		w = holds["web_lock"]
	}
	e.use(r, w, 1)
	*cleanups = append(*cleanups, func() { e.use(r, w, -1) })
	// F4: the gate's free-space floor must fit in the cap.
	minFree := j.minFreeGB
	if v, ok := g.Env["SPAWN_GATE_MIN_FREE_GB"]; ok {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return nil, wrap(result.WrapFloorOverCap, fmt.Errorf("SPAWN_GATE_MIN_FREE_GB %q", v))
		}
		minFree = n
	}
	// The L1 roots' job directories are made first, before this gate's
	// slot (on L1, one of them) is: only on each root's own disk
	// (EnsureL1JobDirs), else the gate fails without making anything.
	inForce := e.cfg.Tiers.Roots()
	ensure := e.cfg.EnsureL1JobDirs
	if ensure == nil {
		ensure = tiers.JobDirs
	}
	l1Gate, l1Agent, err := ensure(inForce)
	if err != nil {
		return nil, wrap(result.WrapSandboxFailed, err)
	}
	tmpfsMB := int64(0)
	slotDir := filepath.Join(e.cfg.WorkRoot, "w", j.slot)
	switch b := j.backing.(type) {
	case Tmpfs:
		if FloorOverCap(minFree, j.gateCapMB) {
			return nil, wrap(result.WrapFloorOverCap, fmt.Errorf("floor %d GiB over the %d MiB cap", minFree, j.gateCapMB))
		}
		tmpfsMB = b.SizeMB
	case Dir:
		// L1: the slot is the job's own directory on the data mount,
		// made empty now and removed when the job ends.
		// Removed through handles pinned to its disk (safedir): a stale
		// slot holding a mount below fails the gate, the mount untouched.
		slotDir = b.Path
		if err := safedir.RemovePath(slotDir, e.cfg.fsOf); err != nil {
			return nil, wrap(result.WrapSandboxFailed, err)
		}
		dir := slotDir
		*cleanups = append(*cleanups, func() { _ = safedir.RemovePath(dir, e.cfg.fsOf) })
	}
	if !filepath.IsAbs(slotDir) {
		abs, err := filepath.Abs(slotDir)
		if err != nil {
			return nil, wrap(result.WrapSandboxFailed, err)
		}
		slotDir = abs
	}
	if err := os.MkdirAll(slotDir, 0o700); err != nil {
		return nil, wrap(result.WrapSandboxFailed, err)
	}
	if _, isDir := j.backing.(Dir); !isDir && !e.cfg.Launcher.Isolated() {
		// No tmpfs: the slot is a plain directory that must start empty.
		if err := safedir.RemovePath(slotDir, e.cfg.fsOf); err != nil {
			return nil, wrap(result.WrapSandboxFailed, err)
		}
		if err := os.MkdirAll(slotDir, 0o700); err != nil {
			return nil, wrap(result.WrapSandboxFailed, err)
		}
		dir := slotDir
		*cleanups = append(*cleanups, func() { _ = safedir.RemovePath(dir, e.cfg.fsOf); _ = os.MkdirAll(dir, 0o700) })
	}
	// The gate is handed its slot as it resolves (argv, HOME, TMPDIR, the
	// verdict, the plan): never a path through an alias in a directory the
	// sandbox shields.
	canon, err := filepath.EvalSymlinks(slotDir)
	if err != nil {
		return nil, wrap(result.WrapSandboxFailed, err)
	}
	slotDir = canon
	scenariosDir := filepath.Join(slotDir, "c", filepath.FromSlash(in.ScenariosDir))
	argv := []string{
		"sh",
		filepath.Join(slotDir, filepath.FromSlash(GateScript)),
		filepath.Join(slotDir, "r.git"),
		in.Base,
		in.Candidate,
		scenariosDir,
	}
	if in.Scenario != nil {
		argv = append(argv, filepath.Join(scenariosDir, *in.Scenario))
	}
	cargoHome := ""
	if r != "" {
		cargoHome = e.cfg.Syncer.RegistryDir(r)
	}
	rustup := j.rustupHome
	if rustup == "" && e.cfg.Home != "" {
		rustup = filepath.Join(e.cfg.Home, ".rustup")
	}
	if cargoHome == "" && e.cfg.Home != "" {
		cargoHome = filepath.Join(e.cfg.Home, ".cargo")
	}
	seedSrc, seedPath := e.gateTargetSeed(ctx, m, in.Base, cargoHome, rustup, slotDir)
	// The gate writes only its slot: HOME and the XDG directories (the
	// controller's caches) live in it; cargo and rustup still read the
	// host's toolchains and registries.
	home := filepath.Join(slotDir, "h")
	envm := map[string]string{
		"PATH":                   j.gatePath,
		"HOME":                   home,
		"XDG_CACHE_HOME":         filepath.Join(home, ".cache"),
		"XDG_CONFIG_HOME":        filepath.Join(home, ".config"),
		"XDG_STATE_HOME":         filepath.Join(home, ".state"),
		"LANG":                   "C.UTF-8",
		"TMPDIR":                 filepath.Join(slotDir, "t"),
		"CARGO_HOME":             cargoHome,
		"RUSTUP_HOME":            rustup,
		"SPAWN_GATE_PG_BIN":      j.gatePGBin,
		"SPAWN_GATE_VERDICT":     filepath.Join(slotDir, "o", "verdict"),
		"SPAWN_GATE_MIN_FREE_GB": strconv.FormatInt(j.minFreeGB, 10),
	}
	cores := e.cfg.Cores
	if cores <= 0 {
		cores = runtime.NumCPU()
	}
	e.mu.Lock()
	slots := e.gateSlots
	e.mu.Unlock()
	for k, v := range SizedEnv(cores, slots) {
		envm[k] = v
	}
	setCheckTestsShards(envm, g.Env)
	if err := proto.CheckGrantEnv(g.Env); err != nil {
		return nil, wrap(result.WrapSandboxFailed, err)
	}
	for k, v := range g.Env {
		envm[k] = v
	}
	plan := &sandbox.Plan{
		Slot: slotDir, TmpfsMB: tmpfsMB,
		Mask:        append(append([]string(nil), e.cfg.ForbidReadable...), e.cfg.StateDir),
		Mkdirs:      []string{"c", "t", "o", "h"},
		Untar:       untar,
		Materialize: materialize,
		Clone:       &sandbox.Clone{Git: j.gitBin, Mirror: m.Dir, Dst: "r.git", Heads: map[string]string{"base": in.Base, "candidate": in.Candidate}},
		Argv:        argv, Verdict: "o/verdict",
	}
	if e.cfg.StateDir == "" {
		plan.Mask = plan.Mask[:len(plan.Mask)-1]
	}
	// The gate's HOME is its slot. The node's home is shielded whole (what
	// the gate reads below it bound back: its toolchain, PATH, mirror);
	// credentials, spawn-hc's sockets and the engine homes are masked
	// wherever they resolve when the gate starts, without exception: no
	// kept path may be over or under one (gateKeep).
	var extra []string
	if e.cfg.ExtraMasks != nil {
		extra = e.cfg.ExtraMasks()
	}
	extra = append(extra, e.guardianWorkdirMasks()...)
	timesSrc := e.gateTimesRead()
	webNM := ""
	if w != "" {
		webNM = filepath.Join(e.cfg.Syncer.WebDir(w), "node_modules")
	}
	plan.SensitiveMasks = gateSensitiveMasksFor(e.cfg, slotDir, m.Dir, seedSrc, timesSrc, webNM, cargoHome, extra)
	plan.OptionalMasks = gateOptionalMasks(os.Environ())
	roots := shieldRoots(e.cfg.Home, os.Environ())
	// Every other gate's slot is hidden: the slot's parent, the tmpfs slots
	// (<WorkRoot>/w) and the L1 gates' directories are shielded (only this
	// slot put back); the L1 agent jobs' directories are masked.
	// The configured roots' directories were made (ensure, above); another
	// root's (held or retained: its disk perhaps not mounted) never: a
	// mask or shield not there is skipped, and resolved again by every
	// gate.
	others := slices.DeleteFunc(e.cfg.Tiers.L1Roots(), func(r string) bool { return slices.Contains(inForce, r) })
	g2, a2 := tiers.JobDirPaths(others)
	l1Gate, l1Agent = append(l1Gate, g2...), append(l1Agent, a2...)
	roots = append(roots, filepath.Dir(slotDir))
	if e.cfg.WorkRoot != "" {
		roots = append(roots, filepath.Join(e.cfg.WorkRoot, "w"))
	}
	roots = append(roots, l1Gate...)
	plan.Mask = append(plan.Mask, l1Agent...)
	if a := e.cfg.AgentWorkRoot; a != "" {
		// Absolute (a mask is), made now so the mask holds before any
		// agent job is there.
		a, err := filepath.Abs(a)
		if err != nil {
			return nil, wrap(result.WrapSandboxFailed, err)
		}
		if err := os.MkdirAll(a, 0o700); err != nil {
			return nil, wrap(result.WrapSandboxFailed, err)
		}
		plan.Mask = append(plan.Mask, a)
	}
	keep := keepFilter(gateGuarded(e.cfg.Home, cargoHome, roots), append(slices.Clone(plan.Mask), plan.SensitiveMasks...))
	if webNM != "" && isDir(webNM) {
		if keep(webNM) {
			plan.Binds = append(plan.Binds, sandbox.Bind{Src: webNM, Dst: "c/web/node_modules"})
		} else {
			e.cfg.Logf("gate %s: web deps %s is masked or guarded: not bound", g.JobID, webNM)
		}
	}
	if seedSrc != "" {
		if keep(seedSrc) {
			plan.Binds = append(plan.Binds, sandbox.Bind{Src: seedSrc, Dst: "target-seed"})
			envm["SPAWN_GATE_TARGET_SEED"] = seedPath
		}
	}
	if src := timesSrc; src != "" {
		// Masked or guarded (a root below the node's home, which it shields):
		// not bound, the same as a target seed there.
		if keep(src) {
			plan.Binds = append(plan.Binds, sandbox.Bind{Src: src, Dst: "gate-times-ro"})
			envm["SPAWN_GATE_TIMES_READ_DIR"] = filepath.Join(slotDir, "gate-times-ro")
		} else {
			e.cfg.Logf("gate %s: gate times %s is masked or guarded: not bound", g.JobID, src)
		}
		// What the accepted gate writes there is reported back by the
		// sandbox: a slot on tmpfs (L0) ends with the gate's namespace.
		plan.HarvestDir = gateTimesSlotDir
	}
	var envv []string
	for _, k := range sortedKeys(envm) {
		if envm[k] != "" {
			envv = append(envv, k+"="+envm[k])
		}
	}
	if err := sandbox.CheckZeroDatabaseEnv(envv); err != nil {
		return nil, wrap(result.WrapSandboxFailed, err)
	}
	plan.Env = envv
	plan.Keep = gateKeep(plan, e.cfg.Home, rustup, cargoHome, j.gatePGBin, j.gatePath, j.gitBin, roots)
	plan.Shields = gateShields(roots, plan.Slot)
	plan.Guarded = gateGuarded(e.cfg.Home, cargoHome, roots)
	if h := resolved(e.cfg.Home); h != "" && !slices.ContainsFunc(plan.Shields, func(sh string) bool { return sandbox.WithinDir(sh, h) }) {
		e.cfg.Logf("gate %s: the node's home %s holds the slot: not shielded (its credentials are masked)", g.JobID, e.cfg.Home)
	}
	if err := ctx.Err(); err != nil {
		return nil, wrap(result.WrapSandboxFailed, err)
	}
	p := &prepared{plan: plan}
	p.commit.base, p.commit.candidate = in.Base, in.Candidate
	return p, nil
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func sortedKeys[T any](m map[string]T) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// sortedRoles fetches the baseline before the delta (cold node) and the
// controller last.
func sortedRoles(m map[string]proto.ArtifactURL) []string {
	order := map[string]int{"baseline_bundle": 0, "delta_bundle": 1, "controller_pack": 2}
	ks := sortedKeys(m)
	sort.SliceStable(ks, func(a, b int) bool {
		oa, ok := order[ks[a]]
		if !ok {
			oa = 9
		}
		ob, ok := order[ks[b]]
		if !ok {
			ob = 9
		}
		return oa < ob
	})
	return ks
}

func (j *Job) launch(p *prepared, cleanups *[]func(), meta result.Meta) {
	e := j.e
	lim := result.DefaultLimits
	stdout, err := result.NewCapture(j.dir, "stdout", lim)
	if err != nil {
		j.finish(meta, result.WrapSandboxFailed, nil, nil)
		return
	}
	stderr, err := result.NewCapture(j.dir, "stderr", lim)
	if err != nil {
		stdout.Close()
		stdout.Remove()
		j.finish(meta, result.WrapSandboxFailed, nil, nil)
		return
	}
	proc, err := e.cfg.Launcher.Start(j.ctx, p.plan, stdout, stderr)
	if err != nil {
		j.logf("launch: %v", err)
		stdout.Close()
		stderr.Close()
		stdout.Remove()
		stderr.Remove()
		j.finish(meta, result.WrapSandboxFailed, nil, nil)
		return
	}
	j.mu.Lock()
	j.pid = proc.Pid()
	j.mu.Unlock()
	if e.cfg.Watchdog != nil && j.pid > 0 {
		if _, onL1 := j.backing.(Dir); onL1 {
			e.cfg.Watchdog.Watch(j.id, 0, j.kill) // D2 only: it holds no tmpfs
		} else {
			e.cfg.Watchdog.Add(watchdog.Job{ID: j.id, Pid: j.pid, Slot: p.plan.Slot, ChargeBytes: j.charge << 20, Kill: j.kill})
		}
	}
	// A cancel that arrived while launching still kills the group.
	if j.ctx.Err() != nil && j.getReason() != "" {
		j.mu.Lock()
		r := j.reason
		j.reason = ""
		j.mu.Unlock()
		j.kill(r)
	}
	timeout := DefaultTimeout
	if j.g.TimeoutS > 0 {
		timeout = time.Duration(j.g.TimeoutS) * time.Second
	}
	timer := time.AfterFunc(timeout, func() { j.kill("timed_out") })
	<-proc.Done()
	timer.Stop()
	// The helper is gone, but anything it or the gate left behind in the
	// group (a background child) would keep the job's mount namespace, and
	// with it the tmpfs, alive after the budget is refunded, and the
	// watchdog would blame the next job for it (section 9.2 step 6):
	// SIGKILL the whole group now, before the watchdog forgets the job and
	// before the budget and the slot return.
	j.killGroup()
	fill := 0
	var peakMB int64
	if e.cfg.Watchdog != nil {
		fill = e.cfg.Watchdog.Fill(j.id)
		peakMB = e.cfg.Watchdog.PeakUsedMB(j.id)
		e.cfg.Watchdog.Remove(j.id)
		e.cfg.Watchdog.Unwatch(j.id)
	}
	switch j.backing.(type) {
	case Tmpfs:
		if peakMB > 0 {
			meta.TmpfsPeakMB = peakMB
		}
	case Dir:
		if mb := dirUsedMB(p.plan.Slot); mb > 0 {
			meta.TmpfsPeakMB = mb
		}
	}
	j.setPhase("collecting")
	o := proc.Outcome()
	info, err := result.BuildLog(j.dir, stdout, stderr, lim)
	if err != nil {
		j.logf("log: %v", err)
		j.finish(meta, result.WrapSandboxFailed, nil, nil)
		return
	}
	code := o.WrapperError
	if r := j.getReason(); r == watchdog.Reason || r == watchdog.ReasonScratch {
		code = r
	}
	if code == "" && Overflowed(o, fill) {
		// L0 overflow: the gate failed with its tmpfs (nearly) full; it is
		// requeued on L1 (scratch_mb), never judged.
		j.logf("gate failed with its tmpfs %d%% full: %s", fill, result.WrapTmpfsBudgetExceeded)
		code = result.WrapTmpfsBudgetExceeded
	}
	if code == "" && !o.Started {
		code = result.WrapSandboxFailed
	}
	if code != "" {
		j.logf("sandbox: %s %s", code, o.Detail)
	}
	j.finishWith(meta, code, &o, &info)
	if e.cfg.GateTimesDir != "" && code == "" && j.getReason() == "" && gateAccepted(&o) {
		// What the accepted gate learned: the sandbox's harvest (read
		// before a tmpfs slot ended), or the slot's own directory.
		files := o.Harvest
		if files == nil && !e.cfg.Launcher.Isolated() {
			files = sandbox.ReadHarvestDir(filepath.Join(p.plan.Slot, filepath.FromSlash(p.plan.HarvestDir)))
		}
		if err := harvestGateTimesMap(files, e.cfg.GateTimesDir); err != nil {
			j.logf("gate times: %v", err)
		}
	}
}

// dirUsedMB returns the total regular-file bytes inside root rounded up to MiB
// (clamped to proto.MaxTmpfsBudgetMB) so L1 (scratch_mb) spills report real
// workspace peak usage for single-step adaptive L0 sizing.
func dirUsedMB(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			if info.Size() > math.MaxInt64-total {
				total = math.MaxInt64
				return fs.SkipAll
			}
			total += info.Size()
		}
		return nil
	})
	if total <= 0 {
		return 0
	}
	const mib = int64(1) << 20
	if total > math.MaxInt64-(mib-1) {
		return proto.MaxTmpfsBudgetMB
	}
	return min((total+mib-1)>>20, proto.MaxTmpfsBudgetMB)
}

// OverflowPct is how full a gate's tmpfs is, at least, when a failure
// counts as its L0 budget exceeded.
const OverflowPct = 99

// Overflowed reports a gate that ran and failed (any exit other than 0,
// or a signal) with its tmpfs at least OverflowPct full.
func Overflowed(o sandbox.Outcome, fillPct int) bool {
	failed := o.Signal != nil || o.ExitCode != nil && *o.ExitCode != 0
	return o.Started && failed && fillPct >= OverflowPct
}

// finish writes a result for a job whose gate never ran (empty log).
func (j *Job) finish(meta result.Meta, code string, o *sandbox.Outcome, info *result.LogInfo) {
	if info == nil {
		li, err := result.WriteEmptyLog(j.dir)
		if err != nil {
			j.logf("empty log: %v", err)
			return
		}
		info = &li
	}
	j.finishWith(meta, code, o, info)
}

func (j *Job) finishWith(meta result.Meta, code string, o *sandbox.Outcome, info *result.LogInfo) {
	reason := j.getReason()
	meta.WrapperError = code
	meta.TimedOut = reason == "timed_out"
	meta.SelfFenced = reason == leases.KillSelfFenced
	elapsed := j.e.cfg.Now().Sub(j.started)
	if elapsed < 0 {
		elapsed = 0
	}
	meta.Seconds = int64(elapsed / time.Second)
	wallMs := elapsed.Milliseconds()
	j.mu.Lock()
	j.tel.WallMs = wallMs
	jobTel := j.tel
	j.mu.Unlock()
	if err := result.WriteTelemetry(j.dir, jobTel); err != nil {
		j.logf("telemetry: %v", err)
	}
	if j.e.cfg.IncludeTelemetryInMeta {
		telCopy := jobTel
		meta.Telemetry = &telCopy
	}
	j.e.mu.Lock()
	j.e.tel.JobsCompleted++
	j.e.tel.TotalWallMs += jobTel.WallMs
	j.e.tel.CASHits += jobTel.CASHits
	j.e.tel.CASMisses += jobTel.CASMisses
	j.e.tel.BytesFetched += jobTel.BytesFetched
	j.e.tel.BytesDeduped += jobTel.BytesDeduped
	j.e.mu.Unlock()
	if o != nil && o.Started {
		// The gate ran: its status (or signal) is a fact even when the
		// node killed it; a verdict only when the node did not (no
		// wrapper_error and no kill reason: timed_out, fenced, revoked,
		// self_fenced or the watchdog's). A run the node killed never
		// carries a verdict the gate wrote before it was killed.
		meta.ExitCode, meta.Signal = o.ExitCode, o.Signal
		if code == "" && reason == "" {
			meta.VerdictRaw = result.VerdictString(o.Verdict, o.HasVerdict)
		}
	}
	meta.StdoutBytes, meta.LogBytes, meta.LogSHA256, meta.Truncated = info.StdoutBytes, info.Bytes, info.SHA256, info.Truncated
	line, err := meta.Marshal()
	if err != nil {
		j.logf("metadata: %v", err)
		return
	}
	if err := result.WriteMeta(j.dir, line); err != nil {
		j.logf("metadata: %v", err)
		return
	}
	j.mu.Lock()
	if meta.ExitCode != nil {
		j.code = *meta.ExitCode
	}
	j.mu.Unlock()
	if j.e.cfg.OnGateFault != nil {
		if fault := gateFaultReason(meta); fault != "" {
			j.e.cfg.OnGateFault(fault)
		}
	}
}

func gateFaultReason(meta result.Meta) string {
	if meta.WrapperError != "" {
		return "wrapper_error:" + meta.WrapperError
	}
	if meta.ExitCode != nil && (*meta.ExitCode == 126 || *meta.ExitCode == 127) {
		return fmt.Sprintf("exit_%d", *meta.ExitCode)
	}
	if meta.VerdictRaw != nil {
		var v struct {
			HostFault bool `json:"host_fault"`
		}
		if json.Unmarshal([]byte(*meta.VerdictRaw), &v) == nil && v.HostFault {
			return "host_fault"
		}
	}
	return ""
}

// gateSensitiveMasks are the paths a gate masks without exception
// (Plan.SensitiveMasks) if they exist when it starts (resolved then, by
// the sandbox): the node home's credentials (agentexec.CredentialMaskPaths,
// also shared with the agent jail), the whole ~/.spawn-node directory
// (filtered by gateSensitiveMasksFor when it holds the slot/mirror),
// $XDG_CONFIG_HOME's herdr, the spawn-hc socket and its directories
// (agentexec.HerdrMaskDirs), and extra (the engine homes); each as given
// and as it resolves now (an old target stays masked too).
func gateSensitiveMasks(home string, environ []string, herdrSock string, extra []string) []string {
	env := envMap(environ)
	var cands []string
	xdgConfig := env["XDG_CONFIG_HOME"]
	cands = append(cands, agentexec.CredentialMaskPaths(home, environ)...)
	if home != "" {
		cands = append(cands, filepath.Join(home, ".spawn-node"))
		if xdgConfig == "" {
			xdgConfig = filepath.Join(home, ".config")
		}
	}
	if xdgConfig != "" {
		cands = append(cands, filepath.Join(xdgConfig, "herdr"))
	}
	if herdrSock != "" {
		cands = append(cands, herdrSock) // the socket itself, wherever it is
	}
	if k := env["SPAWN_NODE_GATEWAY_KEY_FILE"]; k != "" {
		cands = append(cands, k)
	}
	cands = append(cands, agentexec.HerdrMaskDirs(herdrSock, environ)...)
	return maskForms(append(cands, extra...))
}

// gateOptionalMasks are the containers a gate masks if they exist when it
// starts (Plan.OptionalMasks: one holding the slot or a kept path is
// left, its shield covering it): $XDG_RUNTIME_DIR, /run/user/<uid> and
// the temporary directories.
func gateOptionalMasks(environ []string) []string {
	env := envMap(environ)
	var cands []string
	if x := env["XDG_RUNTIME_DIR"]; x != "" {
		cands = append(cands, x)
	}
	cands = append(cands, filepath.Join("/run/user", strconv.Itoa(os.Getuid())), os.TempDir(), "/tmp")
	if t := env["TMPDIR"]; t != "" {
		cands = append(cands, t)
	}
	return maskForms(cands)
}

// envMap is environ as a map.
func envMap(environ []string) map[string]string {
	env := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	return env
}

// maskForms is each absolute path of cands but /, clean and as it
// resolves now, deduplicated.
func maskForms(cands []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if filepath.IsAbs(p) && p != "/" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, c := range cands {
		c = filepath.Clean(c)
		add(c)
		if r, err := filepath.EvalSymlinks(c); err == nil {
			add(r)
		}
	}
	return out
}

// gateKeep is what a gate reads outside its slot: the mirror, the CAS
// roots, the tarballs, the bound directories, the toolchain (RUSTUP_HOME;
// CARGO_HOME, of which only cargoHomeKeepSubdirs that exist are kept;
// SPAWN_GATE_PG_BIN and, for a .../bin, its install prefix: pgPrefixKeep),
// PATH's directories and git; each clean and absolute, as given and as
// resolved. One filter decides every one (keepFilter): none may be or hold
// a shield root (roots: shieldRoots) or the node's home, nor CARGO_HOME
// (its credentials); none may be over or under a mask the plan already
// has (plan.Mask, plan.SensitiveMasks).
func gateKeep(plan *sandbox.Plan, home, rustup, cargoHome, pgBin, path, git string, roots []string) []string {
	var cands []string
	if plan.Clone != nil {
		cands = append(cands, plan.Clone.Mirror)
	}
	// Materialize.CASRoot and Untar.Src are read by the sandbox helper
	// before masks are mounted (staged inputs), never by the gate: the
	// CAS root can be masked whole.
	for _, b := range plan.Binds {
		cands = append(cands, b.Src)
	}
	cands = append(cands, rustup, pgBin, git)
	guarded := append([]string{home}, roots...)
	if cargoHome != "" {
		if abs, err := filepath.Abs(cargoHome); err == nil {
			cargoHome = abs
		}
		guarded = append(guarded, cargoHome)
		for _, d := range cargoHomeKeepSubdirs {
			if sub := filepath.Join(cargoHome, d); resolved(sub) != "" {
				cands = append(cands, sub) // one there now: resolved below
			}
		}
	}
	cands = append(cands, filepath.SplitList(path)...)
	keep := keepFilter(guarded, append(slices.Clone(plan.Mask), plan.SensitiveMasks...))
	cands = append(cands, pgPrefixKeep(pgBin, keep)...)
	seen := map[string]bool{}
	var out []string
	for _, c := range cands {
		if !keep(c) {
			continue
		}
		for _, p := range []string{filepath.Clean(c), resolved(c)} {
			if p != "" && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// keepFilter accepts an absolute path none of whose forms (as given, as
// resolved, as its deepest existing ancestor resolves: resolvedOrDeepest)
// is or holds a form of a guarded path, nor is over or under a form of a
// mask: a kept path is bound back whole, so one holding a shield root,
// the home or CARGO_HOME would undo the shield (and the masks below it),
// and one over or under a mask would be a way around it.
func keepFilter(guarded, masks []string) func(string) bool {
	forms := func(p string) []string {
		return []string{filepath.Clean(p), resolved(p), resolvedOrDeepest(p)}
	}
	all := func(ps []string) []string {
		var out []string
		for _, p := range ps {
			if p != "" && filepath.IsAbs(p) {
				for _, f := range forms(p) {
					if f != "" {
						out = append(out, f)
					}
				}
			}
		}
		return out
	}
	gs, ms := all(guarded), all(masks)
	return func(c string) bool {
		if c == "" || !filepath.IsAbs(c) {
			return false
		}
		for _, f := range forms(c) {
			if f == "" {
				continue
			}
			if slices.ContainsFunc(gs, func(g string) bool { return sandbox.WithinDir(f, g) }) ||
				slices.ContainsFunc(ms, func(m string) bool { return sandbox.WithinDir(f, m) || sandbox.WithinDir(m, f) }) {
				return false
			}
		}
		return true
	}
}

// gateGuarded is what no kept path may be or hold (Plan.Guarded): the
// node's home, CARGO_HOME, and the shield roots; each clean.
func gateGuarded(home, cargoHome string, roots []string) []string {
	var out []string
	add := func(p string) {
		if p != "" && filepath.IsAbs(p) && !slices.Contains(out, filepath.Clean(p)) {
			out = append(out, filepath.Clean(p))
		}
	}
	add(home)
	if cargoHome != "" {
		if abs, err := filepath.Abs(cargoHome); err == nil {
			cargoHome = abs
		}
		add(cargoHome)
	}
	for _, r := range roots {
		add(r)
	}
	return out
}

// pgPrefixKeep is what of SPAWN_GATE_PG_BIN's install prefix (for a
// .../bin) a gate reads: the prefix whole when it is no system root
// (systemRoot) and keep accepts it; otherwise its bin, lib and share that
// exist (gateKeep's filter decides each).
func pgPrefixKeep(pgBin string, keep func(string) bool) []string {
	if pgBin == "" || !filepath.IsAbs(pgBin) {
		return nil
	}
	clean := filepath.Clean(pgBin)
	if filepath.Base(clean) != "bin" {
		return nil
	}
	prefix := filepath.Dir(clean)
	if !systemRoot(prefix) && !systemRoot(resolved(prefix)) && keep(prefix) {
		return []string{prefix}
	}
	var out []string
	for _, d := range []string{"bin", "lib", "share"} {
		if sub := filepath.Join(prefix, d); resolved(sub) != "" {
			out = append(out, sub)
		}
	}
	return out
}

// resolvedOrDeepest is p with its symlinks followed; for a path not there
// (yet), its deepest existing ancestor resolved with the rest appended (a
// runtime directory not made yet under an aliased /var/run).
func resolvedOrDeepest(p string) string {
	p = filepath.Clean(p)
	rest := ""
	for {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filepath.Join(p, rest)
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

// systemRoot reports / or a directory right below it (/usr, /var, /opt,
// /home; on macOS also /private/var and the like): never kept whole.
func systemRoot(p string) bool {
	if p == "" {
		return false
	}
	p = filepath.Clean(p)
	if rest, ok := strings.CutPrefix(p, "/private/"); ok {
		p = "/" + rest
	}
	return strings.Count(p, "/") <= 1
}

// resolved is p with its symlinks followed, "" when it does not resolve.
func resolved(p string) string {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return ""
	}
	return r
}

// resolvedFromAncestor is p, not there (yet), as its deepest existing
// ancestor resolves with the rest of p joined below it: where p will be
// should it appear ("" when no ancestor resolves, or one cannot be read).
func resolvedFromAncestor(p string) string {
	if !filepath.IsAbs(p) {
		return ""
	}
	dir, rest := filepath.Clean(p), ""
	for {
		r, err := filepath.EvalSymlinks(dir)
		if err == nil {
			return filepath.Join(r, rest)
		}
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) || dir == "/" {
			return ""
		}
		rest = filepath.Join(filepath.Base(dir), rest)
		dir = filepath.Dir(dir)
	}
}

// inHome reports p (as given or as resolved) in the node's home.
func inHome(home, p string) bool {
	if home == "" || p == "" || !filepath.IsAbs(home) || !filepath.IsAbs(p) {
		return false
	}
	h, c := filepath.Clean(home), filepath.Clean(p)
	if sandbox.WithinDir(h, c) {
		return true
	}
	rh, rc := resolved(h), resolved(c)
	return rh != "" && rc != "" && sandbox.WithinDir(rh, rc)
}

// shieldRoots are the directories a gate may hide whole: the node's home,
// /tmp, the temporary directory, $TMPDIR, $XDG_RUNTIME_DIR and
// /run/user/<uid> (as given; "" left out).
func shieldRoots(home string, environ []string) []string {
	env := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	var out []string
	for _, c := range []string{home, "/tmp", os.TempDir(), env["TMPDIR"], env["XDG_RUNTIME_DIR"], filepath.Join("/run/user", strconv.Itoa(os.Getuid()))} {
		if c != "" && filepath.IsAbs(c) {
			out = append(out, filepath.Clean(c))
		}
	}
	return out
}

// gateShields are the directories a gate hides whole (of each only its
// slot and kept paths put back): the roots (shieldRoots), each as it
// resolves (one not there as its deepest ancestor resolves), one already inside another left out, and none that is the
// slot or below it. A kept path never drops a shield (gateKeep keeps none
// that is or holds a root; the sandbox checks that again).
func gateShields(roots []string, slot string) []string {
	needs := []string{slot}
	if r := resolved(slot); r != "" {
		needs = append(needs, r)
	}
	var rs []string
	for _, c := range roots {
		if c == "" || !filepath.IsAbs(c) {
			continue
		}
		r := resolved(c)
		if r == "" {
			// Not there now (a former L1 root's disk not mounted): kept,
			// where it would be, so a disk mounted before the gate's
			// namespace is made is shielded too (one mounted after never
			// propagates into it).
			r = resolvedFromAncestor(c)
		}
		if r == "" || r == "/" || slices.Contains(rs, r) {
			continue
		}
		if slices.ContainsFunc(needs, func(n string) bool { return sandbox.WithinDir(n, r) }) {
			continue
		}
		rs = append(rs, r)
	}
	slices.SortFunc(rs, func(a, b string) int { return len(a) - len(b) })
	var out []string
	for _, r := range rs {
		if !slices.ContainsFunc(out, func(o string) bool { return sandbox.WithinDir(o, r) }) {
			out = append(out, r)
		}
	}
	return out
}
