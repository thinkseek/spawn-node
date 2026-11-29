// Package daemon assembles `spawn-node run`: the beat loop, the lease
// table, the store, the syncer, the gate executor, the result uploader, the
// watchdog and the idle GC, around one enrolled identity.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/buildinfo"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/internal/nodegc"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/power"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/spec"
	nodesync "github.com/thinkseek/spawn-node/sync"
	"github.com/thinkseek/spawn-node/watchdog"
)

// Config is the node's configuration file (JSON). Every field is optional:
// without one, the enrolled spec says what the node is.
type Config struct {
	// Spec facts (section 3.3); empty fields come from the enrolled spec.
	Name          string               `json:"name"`
	CellID        string               `json:"cell_id"`
	Labels        []string             `json:"labels"`
	Resources     *spec.Resources      `json:"resources_total"`
	Capacities    spec.Ordered[int64]  `json:"capacities_total"`
	TmpfsBudgetMB int64                `json:"tmpfs_budget_mb"`
	Holds         map[string]string    `json:"holds"` // fixed at setup: pg (and toolchain)
	Versions      spec.Ordered[string] `json:"versions"`

	// Execution.
	WorkRoot            string   `json:"work_root"`             // slots at <work_root>/w/<slot>
	ForbidReadablePaths []string `json:"forbid_readable_paths"` // N252: /data00/spawn-postgres
	GatePGBin           string   `json:"gate_pg_bin"`           // N252: /data00/spawn-toolchain/bin (F18)
	GatePath            string   `json:"gate_path"`
	RustupHome          string   `json:"rustup_home"`
	GateCapMB           int64    `json:"gate_cap_mb"`
	MinFreeGB           int64    `json:"min_free_gb"`
	Tier                string   `json:"tier"`
	// Sandbox: "namespace" (default, Linux) or "direct-unsafe" (no
	// isolation at all: tests and development only).
	Sandbox            string            `json:"sandbox"`
	WebInstall         []string          `json:"web_install"`
	ToolchainInstall   []string          `json:"toolchain_install"`
	Git                string            `json:"git"`
	DrainTimeout       string            `json:"drain_timeout,omitempty"`
	HerdrSocket        string            `json:"herdr_socket,omitempty"`
	AgentEngines       map[string]string `json:"agent_engines,omitempty"`
	AgentWorkRoot      string            `json:"agent_work_root,omitempty"`
	RootMinFreeGB      int64             `json:"root_min_free_gb,omitempty"` // readiness floors: see Floors
	WorkMinFreeGB      int64             `json:"work_min_free_gb,omitempty"`
	MemMinFreeGB       int64             `json:"mem_min_free_gb,omitempty"`
	parsedDrainTimeout time.Duration     // populated by LoadConfig
}

// maxFloorGB bounds a readiness floor (1 PiB).
const maxFloorGB = 1 << 20

// Floors are the readiness floors in bytes: root_min_free_gb for "/",
// work_min_free_gb for each filesystem holding node data, mem_min_free_gb
// for available memory (0: the defaults, 4, 16 and max(2, RAM/16) GiB).
// Under its floor a resource makes the node unready, taking no grant; at
// 5/4 of it the node is ready again; under twice it the GC reclaims first.
func (c *Config) Floors() readiness.Floors {
	gib := func(v int64) uint64 { return uint64(max(v, 0)) << 30 }
	return readiness.Floors{Root: gib(c.RootMinFreeGB), Work: gib(c.WorkMinFreeGB), Mem: gib(c.MemMinFreeGB)}
}

// WorkRoots are the gate executor's work_root (default: the state root)
// and the agent executor's agent_work_root (default: <work_root>/agent-work).
func (c *Config) WorkRoots(root string) (work, agent string) {
	work = c.WorkRoot
	if work == "" {
		work = root
	}
	agent = c.AgentWorkRoot
	if agent == "" {
		agent = filepath.Join(work, "agent-work")
	}
	return work, agent
}

// ErrInvalidConfig marks a semantically invalid configuration field (mapped to exit code 2 by CLI).
var ErrInvalidConfig = errors.New("invalid config")

// ParsedDrainTimeout returns the validated drain timeout from LoadConfig (defaulting to heartbeat.DefaultDrainTimeout).
func (c *Config) ParsedDrainTimeout() time.Duration {
	if c != nil && c.parsedDrainTimeout > 0 {
		return c.parsedDrainTimeout
	}
	return heartbeat.DefaultDrainTimeout
}

// LoadConfig reads a configuration file ("" is the empty configuration).
func LoadConfig(path string) (*Config, error) {
	c := &Config{parsedDrainTimeout: heartbeat.DefaultDrainTimeout}
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	d, err := ParseDrainTimeout(c.DrainTimeout)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	c.parsedDrainTimeout = d
	for _, f := range []struct {
		name string
		gb   int64
	}{{"root_min_free_gb", c.RootMinFreeGB}, {"work_min_free_gb", c.WorkMinFreeGB}, {"mem_min_free_gb", c.MemMinFreeGB}} {
		if f.gb < 0 || f.gb > maxFloorGB {
			return nil, fmt.Errorf("config %s: %w: %s %d must be 0 (the default) to %d GiB", path, ErrInvalidConfig, f.name, f.gb, maxFloorGB)
		}
	}
	return c, nil
}

// ParseDrainTimeout validates a duration string from config ("" means use default).
func ParseDrainTimeout(raw string) (time.Duration, error) {
	if raw == "" {
		return heartbeat.DefaultDrainTimeout, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%w: drain_timeout %q must be a positive duration", ErrInvalidConfig, raw)
	}
	return d, nil
}

// Options are what the command line and tests decide.
type Options struct {
	Gateway  *transport.Gateway
	Root     string // $HOME/.spawn-node
	State    *identity.State
	Config   *Config
	Launcher sandbox.Launcher // nil: from Config.Sandbox
	HTTPS    *http.Client     // absolute artifact URLs
	Logf     func(format string, a ...any)
	// Heartbeat tuning for tests (zero: defaults).
	MinNextBeat       time.Duration
	EdgeSpacing       time.Duration
	Power             func() *proto.PowerTelemetry
	PowerPollInterval time.Duration
	// FetchSleep replaces the artifact retry sleep (tests).
	FetchSleep func(ctx context.Context, d time.Duration) bool
	// Drain and DrainTimeout coordinate graceful epoch drain on signals/tests.
	Drain        <-chan struct{}
	DrainTimeout time.Duration
	// TelemetryFlushInterval rate-limits background telemetry.json writes (zero: defaultTelemetryFlushInterval).
	TelemetryFlushInterval time.Duration
	// Agent readiness and platform hooks (primarily for tests).
	SandboxSupported       func() bool
	ProbeHerdr             func(ctx context.Context, sock string) agentexec.HerdrProbeResult
	ProbeEngine            func(ctx context.Context, engine, bin string) agentexec.EngineProbeResult
	HerdrClient            agentexec.HerdrAPI
	AgentEventPollInterval time.Duration
	// Storage and gate probes behind readiness, the beat's telemetry and
	// the GC (tests script them; nil: this host's, and the gate
	// executor's MissingPrograms).
	Disks     hostdisk.Host
	Memory    func() (hostmem.Sample, error)
	ProbeGate func() []string
	// Quotas are the store's per-namespace byte quotas (nil:
	// cas.DefaultQuotas); disk pressure the sweep does not relieve leaves
	// a quarter of each.
	Quotas map[string]int64
	// Ready is called once everything is assembled.
	Ready func(*Node)
}

// Node is the assembled daemon (exposed for tests).
type Node struct {
	Loop          *heartbeat.Loop
	Leases        *leases.Manager
	Store         *cas.Store
	Fetcher       *artifacts.Fetcher
	Syncer        *nodesync.Syncer
	Executor      *executor.Executor
	AgentExecutor *agentexec.Executor
	AgentPusher   *agentobs.Pusher
	AgentCursors  *agentobs.CursorStore
	Router        *KindRouter
	Submitter     *result.Submitter
	Budget        *watchdog.Budget
	Watchdog      *watchdog.Watchdog
	Readiness     *readiness.Monitor
	baseMu        sync.Mutex
	base          *spec.Spec
	results       string
	stateDir      string

	// Host storage, for the beat, readiness and the GC.
	disks     hostdisk.Host
	memory    func() (hostmem.Sample, error)
	placement []hostdisk.Path // what the root-disk advisory checks
	keep      []string        // the node's own directories: never swept
	agentWork string
	tmpDir    string

	quotas     map[string]int64 // the store's full quotas
	gcMu       sync.Mutex       // one GC pass at a time
	gcKick     chan struct{}
	pressureMu sync.Mutex
	pressure   readiness.Pressure // asked for, not yet collected

	telemetryMu     sync.Mutex
	telemetryNotify chan struct{}
	telemetryDirty  atomic.Bool
	telemetryWrites atomic.Int64
	syncWG          sync.WaitGroup
	syncMu          sync.Mutex
	syncing         bool
	syncErrs        int
}

// BaseSpec merges the configuration over the enrolled spec.
func BaseSpec(enrolled []byte, c *Config) (*spec.Spec, error) {
	s, err := spec.Parse(enrolled)
	if err != nil {
		return nil, err
	}
	if c.Name != "" {
		s.Name = c.Name
	}
	if c.CellID != "" {
		s.CellID = c.CellID
	}
	if c.Labels != nil {
		s.Labels = c.Labels
	}
	if c.Resources != nil {
		s.ResourcesTotal = *c.Resources
	}
	if c.Capacities != nil {
		s.CapacitiesTotal = c.Capacities
	}
	if c.TmpfsBudgetMB != 0 {
		s.TmpfsBudgetMB = c.TmpfsBudgetMB
	}
	if c.Versions != nil {
		s.Versions = c.Versions
	}
	if c.Holds != nil {
		s.Holds = spec.CanonicalHolds(c.Holds)
	}
	if s.CellID == "" {
		s.CellID = "c0"
	}
	return s, nil
}

func tierOf(s *spec.Spec, c *Config) string {
	if c.Tier != "" {
		return c.Tier
	}
	for _, l := range s.Labels {
		if t, ok := strings.CutPrefix(l, "tier:"); ok {
			return t
		}
	}
	return "tmpfs-bwrap"
}

// ForbiddenDatabaseEnvVars returns sorted names of environment variables in
// environ that carry database URLs or PostgreSQL credentials (*DATABASE_URL*,
// PGPASSWORD, PGPASSFILE). Values are never inspected or returned.
func ForbiddenDatabaseEnvVars(environ []string) []string {
	var found []string
	seen := map[string]bool{}
	for _, entry := range environ {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		upper := strings.ToUpper(k)
		if strings.Contains(upper, "DATABASE_URL") || upper == "PGPASSWORD" || upper == "PGPASSFILE" {
			if !seen[k] {
				seen[k] = true
				found = append(found, k)
			}
		}
	}
	sort.Strings(found)
	return found
}

// CheckZeroDatabaseEnv enforces that worker processes hold zero database
// credential environment variables without revealing any variable values.
func CheckZeroDatabaseEnv(environ []string) error {
	if vars := ForbiddenDatabaseEnvVars(environ); len(vars) > 0 {
		return fmt.Errorf("daemon: forbidden database environment variable(s) %s in worker process", strings.Join(vars, ", "))
	}
	return nil
}

// Run beats until ctx ends or the protocol demands an exit
// (*heartbeat.ExitError).
func Run(ctx context.Context, o Options) error {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return &heartbeat.ExitError{Code: 78, Reason: err.Error()}
	}
	logf := o.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	c := o.Config
	if c == nil {
		c = &Config{}
	}
	st := o.State
	key, err := st.LoadKey()
	if err != nil {
		return err
	}
	primary, err := st.PrimaryPub()
	if err != nil {
		return err
	}
	enrolled, err := os.ReadFile(filepath.Join(st.Dir, enroll.SpecFile))
	if err != nil {
		return err
	}
	base, err := BaseSpec(enrolled, c)
	if err != nil {
		return err
	}
	bootID, counter, err := st.NextBoot()
	if err != nil {
		return err
	}
	store, err := cas.Open(filepath.Join(o.Root, "cas"))
	if err != nil {
		return err
	}
	sandboxSupportedFn := o.SandboxSupported
	if sandboxSupportedFn == nil {
		sandboxSupportedFn = sandbox.Supported
	}
	nsSupported := sandboxSupportedFn()

	n := &Node{Store: store, base: base, results: filepath.Join(o.Root, "results"), stateDir: st.Dir}
	launcher := o.Launcher
	if launcher == nil {
		switch c.Sandbox {
		case "", "namespace":
			if !nsSupported {
				logf("sandbox: the namespace sandbox needs Linux; gate_sandbox capacity zeroed (agent PTY pools unaffected)")
			}
			launcher = sandbox.Namespace{}
		case "direct-unsafe":
			logf("sandbox: direct-unsafe: jobs run WITHOUT isolation (tests and development only)")
			launcher = sandbox.Direct{}
		default:
			return fmt.Errorf("config: sandbox %q", c.Sandbox)
		}
	}

	probeHerdrFn := o.ProbeHerdr
	if probeHerdrFn == nil {
		probeHerdrFn = agentexec.ProbeHerdr
	}
	probeEngineFn := o.ProbeEngine
	if probeEngineFn == nil {
		probeEngineFn = agentexec.ProbeEngine
	}
	workRoot, agentWorkRoot := c.WorkRoots(o.Root)

	var agentPoll bool
	n.baseMu.Lock()
	effSpec := prepareEffectiveSpec(ctx, n.base, c, nsSupported, o.Launcher == nil, probeHerdrFn, probeEngineFn, logf)
	n.base = effSpec
	agentCaps := agentCapacitiesFromSpec(effSpec)
	agentPoll = len(agentCaps) > 0 || len(c.AgentEngines) > 0 || o.HerdrClient != nil
	n.baseMu.Unlock()
	n.Budget = watchdog.NewBudget(base.TmpfsBudgetMB)
	n.Watchdog = watchdog.New(watchdog.HostProbe{})
	n.Watchdog.Logf = logf
	if watchdog.Supported() {
		if err := n.Watchdog.Baseline(); err != nil {
			logf("watchdog: %v", err)
		}
	}
	n.telemetryNotify = make(chan struct{}, 1)
	n.Submitter = &result.Submitter{
		Gateway:     o.Gateway,
		Primary:     primary,
		Logf:        logf,
		OnTelemetry: n.MarkTelemetryDirty,
	}
	n.Leases, err = leases.Open(st.Dir, n.results, leases.Options{
		Edge: func(e string) {
			if n.Loop != nil {
				n.Loop.Notify(e)
			}
			if e == proto.EdgeCompleted {
				n.Submitter.Notify()
			}
		},
		Logf: logf,
	})
	if err != nil {
		return err
	}
	defer n.Leases.Close()
	n.Submitter.Leases = n.Leases

	fetcher := &artifacts.Fetcher{
		Store:       store,
		Gateway:     o.Gateway,
		Primary:     primary,
		HTTPS:       o.HTTPS,
		Logf:        logf,
		Sleep:       o.FetchSleep,
		OnTelemetry: n.MarkTelemetryDirty,
	}
	n.Fetcher = fetcher
	n.Syncer, err = nodesync.New(nodesync.Config{
		Root: o.Root, Store: store, Fetcher: fetcher, Static: base.HoldsMap(),
		WebInstall: c.WebInstall, ToolchainInstall: c.ToolchainInstall, Logf: logf,
	})
	if err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	host, _ := os.Hostname()
	holds := n.Syncer.Holds()
	n.Executor, err = executor.New(executor.Config{
		Root: o.Root, WorkRoot: workRoot, Store: store, Fetcher: fetcher, Syncer: n.Syncer,
		Launcher: launcher, Budget: n.Budget, Watchdog: n.Watchdog, Git: c.Git,
		ForbidReadable: c.ForbidReadablePaths, StateDir: st.Dir,
		Path: c.GatePath, Home: home, RustupHome: c.RustupHome, GatePGBin: c.GatePGBin,
		GateCapMB: c.GateCapMB, MinFreeGB: c.MinFreeGB,
		Env:                    result.Env{Host: strings.SplitN(host, ".", 2)[0], Toolchain: holds["toolchain"], Node: base.Name, Tier: tierOf(base, c)},
		Logf:                   logf,
		IncludeTelemetryInMeta: true,
		OnFinished: func(proto.JobEpoch) {
			n.MarkTelemetryDirty()
			n.Submitter.Notify()
		},
	})
	if err != nil {
		return err
	}

	n.AgentCursors, err = agentobs.OpenCursorStore(filepath.Join(st.Dir, agentobs.CursorsFile))
	if err != nil {
		return err
	}
	n.Router = &KindRouter{
		Gate: n.Executor,
	}
	var runner heartbeat.Runner = n.Router
	powerProbe := o.Power
	if powerProbe == nil {
		powerProbe = power.Probe
	}
	if o.DrainTimeout < 0 {
		return errors.New("daemon: drain timeout must be non-negative")
	}
	drainTimeout := o.DrainTimeout
	if drainTimeout == 0 {
		var err error
		drainTimeout, err = ParseDrainTimeout(c.DrainTimeout)
		if err != nil {
			return err
		}
	}
	bg, stopBG := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { _ = n.PersistTelemetry() }()
	defer func() { stopBG(); wg.Wait(); n.syncWG.Wait() }()

	n.disks, n.memory = o.Disks, o.Memory
	if n.disks == nil {
		n.disks = hostdisk.Local{}
	}
	if n.memory == nil {
		n.memory = hostmem.Read
	}
	n.quotas = o.Quotas
	if n.quotas == nil {
		n.quotas = cas.DefaultQuotas
	}
	n.agentWork, n.tmpDir = agentWorkRoot, filepath.Clean(os.TempDir())
	n.keep = []string{o.Root, workRoot, agentWorkRoot}
	n.placement = []hostdisk.Path{
		{Name: proto.PathCAS, Dir: store.Root},
		{Name: proto.PathWorkRoot, Dir: workRoot},
		{Name: proto.PathTmpdir, Dir: n.tmpDir},
	}
	workDirs := []string{o.Root, workRoot}
	if agentPoll {
		n.placement = append(n.placement, hostdisk.Path{Name: proto.PathAgentWorkRoot, Dir: agentWorkRoot})
		workDirs = append(workDirs, agentWorkRoot)
	}
	probeGate := o.ProbeGate
	if probeGate == nil {
		probeGate = n.Executor.MissingPrograms
	}
	gateCap, _ := effSpec.CapacitiesTotal.Get("gate_sandbox")
	gateOffered := gateCap > 0
	n.gcKick = make(chan struct{}, 1)
	n.Readiness = readiness.New(readiness.Config{
		Floors:   c.Floors(),
		WorkDirs: workDirs,
		Statfs:   n.disks.Statfs,
		Memory:   n.memory,
		Missing: func() []string {
			if !gateOffered {
				return nil
			}
			return probeGate()
		},
		OnPressure: n.kickGC,
		Logf:       logf,
	})
	if st := n.storageTelemetry(); st.RootDiskMisuse != nil {
		logf("placement: %s on the root disk while %s is far roomier: move them there (--root moves cas)",
			strings.Join(st.RootDiskMisuse.Paths, ", "), st.RootDiskMisuse.Recommend)
	}
	n.baseMu.Lock()
	initPools := n.base.Pools()
	initTmpfs := n.base.TmpfsBudgetMB
	initCell := n.base.CellID
	n.baseMu.Unlock()

	n.Loop, err = heartbeat.New(heartbeat.Config{
		Gateway: o.Gateway, Key: key, BootID: bootID, Primary: primary, CellID: initCell, Spec: enrolled,
		Pools: initPools, TmpfsTotalMB: initTmpfs, Leases: n.Leases, Runner: runner,
		OnNeedSync: func(need map[string]string) {
			if n.Loop != nil && n.Loop.State() != heartbeat.WorkerRunning {
				return
			}
			n.needSync(bg, need, logf)
		},
		WarmBases: n.Executor.WarmBases,
		OnAck: func() {
			n.Submitter.Notify()
			n.AgentPusher.Notify()
		},
		OnTelemetry: n.MarkTelemetryDirty,
		Power:       powerProbe, PowerPollInterval: o.PowerPollInterval,
		Logf: logf, MinNextBeat: o.MinNextBeat, EdgeSpacing: o.EdgeSpacing,
		DrainTimeout: drainTimeout, Drain: o.Drain,
		BuildSHA: buildinfo.SHA(), NodeVersion: buildinfo.Version,
		Readiness: n.Readiness.Check, Storage: n.storageTelemetry,
	})
	if err != nil {
		return err
	}
	fetcher.Signer = n.Loop
	n.Submitter.Signer = n.Loop
	n.Submitter.Edge = n.Loop.Notify
	// Rebind Pusher Signer safely before starting AgentPusher goroutine.
	n.AgentPusher, err = agentobs.NewPusher(agentobs.PusherConfig{
		Gateway:     o.Gateway,
		Signer:      n.Loop,
		Primary:     primary,
		CellID:      initCell,
		Cursors:     n.AgentCursors,
		OnTelemetry: n.MarkTelemetryDirty,
		Logf:        logf,
	})
	if err != nil {
		return err
	}
	n.AgentExecutor, err = agentexec.New(agentexec.Config{
		WorkRoot:       agentWorkRoot,
		ForbiddenRoots: []string{st.Dir, filepath.Join(o.Root, "cas")},
		Host:           strings.SplitN(host, ".", 2)[0],
		Node:           effSpec.Name,
		Tier:           tierOf(effSpec, c),
		BootID:         bootID,
		Capacities:     agentCaps,
		Engines:        c.AgentEngines,
		Path:           c.GatePath,
		Home:           home,
		PollInterval:   o.AgentEventPollInterval,
		HerdrSocket:    c.HerdrSocket,
		Herdr:          o.HerdrClient,
		Pusher:         n.AgentPusher,
		Cursors:        n.AgentCursors,
		Logf:           logf,
		OnFinished: func(proto.JobEpoch) {
			n.MarkTelemetryDirty()
			n.Submitter.Notify()
		},
	})
	if err != nil {
		return err
	}
	if agentPoll {
		n.Router.Agent = n.AgentExecutor
	}
	if err := n.refreshSpec(); err != nil {
		return err
	}
	_ = n.PersistTelemetry()
	logf("node %s boot %d (%s), primary %s, sandbox isolated=%v", identity.NodeID(key), counter, bootID, proto.KeyID(primary), launcher.Isolated())

	wg.Add(5)
	go func() { defer wg.Done(); n.Submitter.Run(bg) }()
	go func() { defer wg.Done(); n.AgentPusher.Run(bg) }()
	go func() { defer wg.Done(); n.Watchdog.Run(bg) }()
	go func() { defer wg.Done(); n.gcLoop(bg, logf) }()
	go func() { defer wg.Done(); n.telemetryLoop(bg, o.TelemetryFlushInterval) }()
	if o.Ready != nil {
		o.Ready(n)
	}
	return n.Loop.Run(ctx)
}

// refreshSpec builds the spec from the base and what the node holds now,
// and hands it to the loop (posted before the next beat when it changed).
func (n *Node) refreshSpec() error {
	n.baseMu.Lock()
	sp := n.base.WithHolds(n.Syncer.Holds())
	n.baseMu.Unlock()
	b, err := sp.Marshal()
	if err != nil {
		return err
	}
	n.Loop.SetSpec(b)
	n.Loop.SetPools(sp.Pools())
	return nil
}

func isAgentCapacityKey(k string) bool {
	return k == "agent_session" || strings.HasPrefix(k, "agent_")
}

func agentCapacitiesFromSpec(s *spec.Spec) map[string]int64 {
	out := map[string]int64{}
	for _, kv := range s.CapacitiesTotal {
		if isAgentCapacityKey(kv.K) {
			out[kv.K] = kv.V
		}
	}
	return out
}

func prepareEffectiveSpec(
	ctx context.Context,
	base *spec.Spec,
	c *Config,
	nsSupported bool,
	defaultLauncher bool,
	probeHerdrFn func(context.Context, string) agentexec.HerdrProbeResult,
	probeEngineFn func(context.Context, string, string) agentexec.EngineProbeResult,
	logf func(string, ...any),
) *spec.Spec {
	out := base.Clone()
	capMap := map[string]int64{}
	var order []string
	setCap := func(k string, v int64) {
		if _, exists := capMap[k]; !exists {
			order = append(order, k)
		}
		capMap[k] = v
	}
	for _, kv := range out.CapacitiesTotal {
		setCap(kv.K, kv.V)
	}

	// Decouple gate_sandbox from JobKind::Agent on non-Linux hosts (e.g. Darwin Mac24).
	if defaultLauncher && !nsSupported && c.Sandbox != "direct-unsafe" {
		if _, hasGate := capMap["gate_sandbox"]; hasGate {
			setCap("gate_sandbox", 0)
		}
	}

	// Collect configured/advertised agent engines.
	engineSet := map[string]string{}
	hasAnyAgent := len(c.AgentEngines) > 0
	for k := range capMap {
		if isAgentCapacityKey(k) {
			hasAnyAgent = true
			if eng, ok := strings.CutPrefix(k, "agent_"); ok && eng != "session" {
				engineSet[eng] = c.AgentEngines[eng]
			}
		}
	}
	for eng, bin := range c.AgentEngines {
		engineSet[eng] = bin
		poolKey := "agent_" + eng
		if _, exists := capMap[poolKey]; !exists {
			setCap(poolKey, 1)
		}
	}

	if hasAnyAgent {
		verMap := map[string]string{}
		var verOrder []string
		setVer := func(k, v string) {
			if v == "" {
				return
			}
			if _, exists := verMap[k]; !exists {
				verOrder = append(verOrder, k)
			}
			verMap[k] = v
		}
		for _, kv := range out.Versions {
			setVer(kv.K, kv.V)
		}

		hp := probeHerdrFn(ctx, c.HerdrSocket)
		if !hp.OK {
			logf("agent probe: spawn-hc unavailable (%s); zeroing all agent capacities", hp.Error)
			for _, k := range order {
				if isAgentCapacityKey(k) {
					capMap[k] = 0
				}
			}
		} else {
			setVer("spawn-hc", hp.Version)
			engines := make([]string, 0, len(engineSet))
			for eng := range engineSet {
				engines = append(engines, eng)
			}
			sort.Strings(engines)
			for _, eng := range engines {
				ep := probeEngineFn(ctx, eng, engineSet[eng])
				if !ep.OK {
					logf("agent probe: engine %s unavailable (%s); zeroing agent_%s", eng, ep.Error, eng)
					setCap("agent_"+eng, 0)
					continue
				}
				setVer(eng, ep.Version)
			}
		}

		newVers := make(spec.Ordered[string], 0, len(verOrder))
		for _, k := range verOrder {
			newVers = append(newVers, spec.KV[string]{K: k, V: verMap[k]})
		}
		out = out.WithVersions(newVers)
	}

	newCaps := make(spec.Ordered[int64], 0, len(order))
	for _, k := range order {
		newCaps = append(newCaps, spec.KV[int64]{K: k, V: capMap[k]})
	}
	return out.WithCapacities(newCaps)
}

// needSync runs one sync at a time in the background; need_sync repeats on
// every answer until the node holds it.
func (n *Node) needSync(ctx context.Context, need map[string]string, logf func(string, ...any)) {
	if ctx.Err() != nil {
		return
	}
	n.syncMu.Lock()
	if n.syncing {
		n.syncMu.Unlock()
		return
	}
	n.syncing = true
	n.syncMu.Unlock()
	need = copyMap(need)
	n.syncWG.Add(1)
	go func() {
		defer n.syncWG.Done()
		defer func() {
			n.syncMu.Lock()
			n.syncing = false
			n.syncMu.Unlock()
		}()
		changed, err := n.Syncer.Sync(ctx, need)
		if err != nil {
			logf("need_sync: %v", err)
		}
		if changed {
			if err := n.refreshSpec(); err != nil {
				logf("spec: %v", err)
			}
		}
	}()
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// storageTelemetry is the beat's memory, disks (at most proto.MaxBeatDisks
// that a beat can carry) and root-disk advisory.
func (n *Node) storageTelemetry() heartbeat.Storage {
	var st heartbeat.Storage
	if s, err := n.memory(); err == nil {
		st.Memory = s.Telemetry()
	}
	disks, err := hostdisk.Discover(n.disks)
	if err != nil {
		return st
	}
	st.RootDiskMisuse = hostdisk.RootMisuse(n.disks, disks, n.placement)
	for _, d := range disks {
		if len(st.Disks) < proto.MaxBeatDisks && proto.ValidateDisk(d) == nil {
			st.Disks = append(st.Disks, d)
		}
	}
	return st
}

// GC timing and strength.
const (
	gcEvery = 10 * time.Minute
	// ScratchTTL: scratch nobody touched for a day is abandoned.
	ScratchTTL = 24 * time.Hour
	// PressureTTL: under pressure an hour untouched is enough, for the
	// tier under pressure; a lease, a live process or a lock still keep it.
	PressureTTL = time.Hour
	// pressureGCSpacing is the least time between two pressure passes.
	pressureGCSpacing = time.Minute
	// pressureQuotaDivisor: under disk pressure the store keeps a quarter
	// of its quotas (pinned objects stay whatever their namespace's use).
	pressureQuotaDivisor = 4
)

// kickGC asks gcLoop for a pressure pass (readiness's OnPressure; it never
// blocks: kicks coalesce, pressures accumulate until collected).
func (n *Node) kickGC(p readiness.Pressure) {
	n.pressureMu.Lock()
	n.pressure.Disk = n.pressure.Disk || p.Disk
	n.pressure.Memory = n.pressure.Memory || p.Memory
	n.pressureMu.Unlock()
	select {
	case n.gcKick <- struct{}{}:
	default:
	}
}

// takePressure collects the pressure asked for since the last pass.
func (n *Node) takePressure() readiness.Pressure {
	n.pressureMu.Lock()
	defer n.pressureMu.Unlock()
	p := n.pressure
	n.pressure = readiness.Pressure{}
	return p
}

// gcTargets are the sweep's targets, the tier under pressure first:
// Tier-0 tmpfs (spawn-* of each memory disk, and TMPDIR when it is one) for
// memory, agent scratch and TMPDIR for disk. The tier under pressure takes
// PressureTTL, the other ScratchTTL.
func (n *Node) gcTargets(p readiness.Pressure) []nodegc.Target {
	ttl := func(pressed bool) time.Duration {
		if pressed {
			return PressureTTL
		}
		return ScratchTTL
	}
	var mem []nodegc.Target
	tmpOnMemory := false
	tmpDev, tmpErr := n.disks.Dev(n.tmpDir)
	disks, _ := hostdisk.Discover(n.disks)
	for _, d := range disks {
		if d.Role != proto.DiskMemory {
			continue
		}
		if dev, err := n.disks.Dev(d.MountPoint); err == nil && tmpErr == nil && dev == tmpDev {
			tmpOnMemory = true // TMPDIR's leftovers hold RAM too
		}
		if d.MountPoint != n.tmpDir { // TMPDIR itself is swept as Temp below
			mem = append(mem, nodegc.Target{Dir: d.MountPoint, Kind: nodegc.L0, TTL: ttl(p.Memory)})
		}
	}
	var disk []nodegc.Target
	if tmpOnMemory {
		mem = append(mem, nodegc.Target{Dir: n.tmpDir, Kind: nodegc.Temp, TTL: ttl(p.Memory)})
	} else {
		disk = append(disk, nodegc.Target{Dir: n.tmpDir, Kind: nodegc.Temp, TTL: ttl(p.Disk)})
	}
	disk = append(disk, nodegc.Target{Dir: n.agentWork, Kind: nodegc.Scratch, TTL: ttl(p.Disk)})
	if p.Disk && !p.Memory {
		return append(disk, mem...)
	}
	return append(mem, disk...)
}

// GCOnce is one GC pass: the sweep of abandoned scratch, TMPDIR leftovers
// and Tier-0 tmpfs directories (nodegc), then the store's LRU, results, R
// and W versions. Under pressure (p) the tier under pressure is swept
// first and harder (PressureTTL), the sweep stops once that pressure is
// relieved, and a disk still under pressure after it leaves the store a
// quarter of its quotas.
func (n *Node) GCOnce(p readiness.Pressure, logf func(string, ...any)) {
	n.gcMu.Lock()
	defer n.gcMu.Unlock()
	running, pending := n.Leases.Snapshot()
	held := map[string]bool{}
	for _, h := range running {
		held[fmt.Sprintf("%s.%d", h.JobID, h.LeaseEpoch)] = true
	}
	for _, je := range pending {
		held[fmt.Sprintf("%s.%d", je.JobID, je.LeaseEpoch)] = true
	}
	cfg := nodegc.Config{Targets: n.gcTargets(p), Keep: n.keep, UID: os.Getuid()}
	for name := range held {
		cfg.Leases = append(cfg.Leases, name)
	}
	if p.Any() {
		cfg.Enough = func() bool { return n.Readiness.Relieved(p) }
	}
	sw := nodegc.Sweep(cfg)
	if p.Any() || sw.Reclaimed+sw.Failed > 0 {
		logf("gc: %s sweep: scanned %d, swept %d (%d MiB), %d failed; kept %d within TTL, %d leased, %d live, %d locked, %d not owned, %d unsafe, %d unverified%s",
			sweepCause(p), sw.Scanned, sw.Reclaimed, sw.ReclaimedBytes>>20, sw.Failed, sw.SkippedWithinTTL, sw.SkippedActiveLease,
			sw.SkippedLiveProcess, sw.SkippedLocked, sw.SkippedNotOwned, sw.SkippedUnsafe, sw.SkippedUnverified, relieved(sw.Stopped))
	}
	if len(sw.Removed) > 0 {
		logf("gc: removed %q", sw.Removed) // the first nodegc.MaxListed: an audit trail of what went
	}
	quotas := n.quotas
	if p.Disk && !n.Readiness.Relieved(readiness.Pressure{Disk: true}) {
		quotas = make(map[string]int64, len(n.quotas))
		for ns, q := range n.quotas {
			quotas[ns] = q / pressureQuotaDivisor
		}
	}
	rep, err := n.Store.GC(quotas)
	if err != nil {
		logf("gc: store: %v", err)
	} else if len(rep.Evicted) > 0 {
		logf("gc: evicted %d objects (%d MiB)", len(rep.Evicted), rep.FreedBytes>>20)
	}
	if rm := cas.GCResults(n.results, held, time.Now()); len(rm) > 0 {
		logf("gc: removed results %v", rm)
	}
	n.Leases.PruneGC()
	if rm := n.Syncer.GC(n.Executor.InUse()); len(rm) > 0 {
		logf("gc: removed versions %v", rm)
	}
}

// sweepCause names what a sweep ran for, as logged.
func sweepCause(p readiness.Pressure) string {
	switch {
	case p.Disk && p.Memory:
		return "disk and memory pressure"
	case p.Disk:
		return "disk pressure"
	case p.Memory:
		return "memory pressure"
	}
	return "idle"
}

func relieved(stopped bool) string {
	if stopped {
		return "; pressure relieved"
	}
	return ""
}

// gcLoop collects every 10 minutes when idle, and at once, busy or not
// (at most once a minute), when readiness reports pressure: a resource
// under twice its floor, reclaimed before the node has to go unready.
func (n *Node) gcLoop(ctx context.Context, logf func(string, ...any)) {
	t := time.NewTicker(gcEvery)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if running, _ := n.Leases.Snapshot(); len(running) == 0 {
				n.GCOnce(readiness.Pressure{}, logf)
			}
		case <-n.gcKick:
			if time.Since(last) < pressureGCSpacing {
				continue // the pressure stays asked for; the next check kicks again
			}
			last = time.Now()
			n.GCOnce(n.takePressure(), logf)
		}
	}
}

// ExitCode maps Run's error to the process exit status.
func ExitCode(err error) (int, bool) {
	var ee *heartbeat.ExitError
	if errors.As(err, &ee) {
		return ee.Code, true
	}
	return 0, false
}
