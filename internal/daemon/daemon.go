// Package daemon assembles `spawn-node run`: the beat loop, the lease
// table, the store, the syncer, the gate executor, the result uploader, the
// watchdog and the idle GC, around one enrolled identity.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/agentbackend"
	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/buildinfo"
	"github.com/thinkseek/spawn-node/internal/gatetoolchain"
	"github.com/thinkseek/spawn-node/internal/hostcpu"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/hostload"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/internal/nodegc"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/internal/upgrade"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/power"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/rawarchive"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/spec"
	nodesync "github.com/thinkseek/spawn-node/sync"
	"github.com/thinkseek/spawn-node/tiers"
	"github.com/thinkseek/spawn-node/watchdog"
)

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
	// KeepAgentSocket overrides Config.KeepAgentSocket (CLI flag / env).
	KeepAgentSocket string
	// TelemetryFlushInterval rate-limits background telemetry.json writes (zero: defaultTelemetryFlushInterval).
	TelemetryFlushInterval time.Duration
	// Agent readiness and platform hooks (primarily for tests).
	SandboxSupported func() bool
	ProbeHerdr       func(ctx context.Context, sock string) agentexec.HerdrProbeResult
	ProbeEngine      func(ctx context.Context, engine, bin string) agentexec.EngineProbeResult
	// ProbeJail replaces the agent jail's smoke probe (tests; nil: run it).
	ProbeJail              func(ctx context.Context, p agentexec.JailProbe) (string, error)
	HerdrClient            agentexec.HerdrAPI
	ObserveBackend         agentobs.BridgeBackend
	AgentEventPollInterval time.Duration
	GuardianPollInterval   time.Duration
	// Storage and gate probes behind readiness, the beat's telemetry and
	// the GC (tests script them; nil: this host's, and the gate
	// executor's MissingPrograms).
	Disks        hostdisk.Host
	Memory       func() (hostmem.Sample, error)
	Load1        func() (int64, error)
	CPUPctTenths func() (int64, error)
	ProbeGate    func() []string
	// Quotas are the store's per-namespace byte quotas (nil:
	// cas.DefaultQuotas); disk pressure the sweep does not relieve leaves
	// a quarter of each.
	Quotas map[string]int64
	// Ready is called once everything is assembled.
	Ready func(*Node)
	// ConfigPath is the configuration file Reload re-reads ("": the empty
	// configuration); each receive on Reload (SIGHUP) reloads it.
	ConfigPath string
	Reload     <-chan struct{}
	// Upgrade is the node auto-upgrade manager created by the run command
	// (its top-of-run trial Bootstrap already ran). Nil in tests that do not
	// exercise upgrades; the heartbeat hooks and worker are then inert.
	Upgrade *upgrade.Manager
	// Handover fires on SIGUSR2 (Hot Reload PR-C2): the daemon persists
	// the detached lease manifest and invokes OnHandover so the command
	// cancels the run and exits for systemd to restart the new image,
	// which adopts the live hc-* sessions.
	Handover   <-chan struct{}
	OnHandover func()
	// EnsureGateToolchain overrides gatetoolchain.Ensure in tests.
	EnsureGateToolchain func(context.Context, gatetoolchain.Spec, gatetoolchain.Options) (gatetoolchain.Status, error)
	// ProbeGateToolchain overrides gatetoolchain.Probe in tests.
	ProbeGateToolchain func(context.Context, string) (gatetoolchain.ProbeResult, error)
	// GateToolchainProbeInterval overrides the 30m periodic deep probe cadence in tests.
	GateToolchainProbeInterval time.Duration
}

// Node is the assembled daemon (exposed for tests).
type Node struct {
	Loop           *heartbeat.Loop
	Leases         *leases.Manager
	Store          *cas.Store
	Fetcher        *artifacts.Fetcher
	Syncer         *nodesync.Syncer
	Executor       *executor.Executor
	AgentExecutor  *agentexec.Executor
	Guardian       *agentexec.GuardianManager
	AgentPusher    *agentobs.Pusher
	TerminalBridge *agentobs.TerminalBridge
	RawArchiver    *rawarchive.Archiver
	AgentCursors   *agentobs.CursorStore
	Router         *KindRouter
	Submitter      *result.Submitter
	Budget         *watchdog.Budget
	Tiers          *tiers.Tiers
	Watchdog       *watchdog.Watchdog
	Readiness      *readiness.Monitor
	gateToolchain  *gateToolchainController
	localQuota     *localQuotaProber
	usageCollector *usageCollector
	baseMu         sync.Mutex
	base           *spec.Spec
	results        string
	stateDir       string
	// nodeID and bootID identify this process's enrollment and boot for
	// the PR-C2 handover manifest (set in Run).
	nodeID string
	bootID string
	// l1IDs is each known L1 root's id (RootIDFile; "": not known yet),
	// under l1Mu; l1Gen counts its changes, l1SavedGen the last one
	// L1RootsFile was saved at (a failed save leaves them apart: saved
	// again at the next sweep). fsOf replaces the filesystem read (tests).
	l1Mu       sync.Mutex
	l1IDs      map[string]string
	l1Gen      uint64
	l1SavedGen uint64
	fsOf       safedir.FSIDFunc
	// specBase is the configured spec for c (BaseSpec; tests replace it):
	// what a jail rebuilt after a sweep probes again from.
	specBase func(c *Config) (*spec.Spec, error)

	// Host storage, for the beat, readiness and the GC.
	disks     hostdisk.Host
	memory    func() (hostmem.Sample, error)
	placement []hostdisk.Path // what the root-disk advisory checks
	keep      []string        // the node's own directories: never swept
	agentWork string
	tmpDir    string

	policyMu sync.Mutex
	gcPol    gcPolicy // swapped whole by a config reload
	// afterGCPolicy (tests) runs right after a GC pass takes its policy.
	afterGCPolicy atomic.Pointer[func()]
	customQuotas  map[string]int64 // Options.Quotas when caller overrides defaults
	gcMu          sync.Mutex       // one GC pass at a time
	gcKick        chan struct{}
	pressureMu    sync.Mutex
	pressure      readiness.Pressure // asked for, not yet collected

	telemetryMu     sync.Mutex
	telemetryNotify chan struct{}
	telemetryDirty  atomic.Bool
	telemetryWrites atomic.Int64
	syncWG          sync.WaitGroup
	syncMu          sync.Mutex
	syncing         bool

	// Config reload (reload.go); reloadOpMu serializes whole reload/rejail
	// transactions (including blocking staging I/O), while reloadMu guards
	// only the in-memory cfg/canonHomes/jailVersion/agentRouted fields and is
	// never held across blocking I/O or Loop.Between.
	reloadOpMu  sync.Mutex
	reloadMu    sync.Mutex
	cfg         *Config
	enrolled    []byte
	tier        string
	zeroKeep    bool
	agentRouted bool
	dataDirs    []string // readiness's work dirs at boot
	gateOffered atomic.Bool
	probeGate   func() []string // the gate executor's missing programs
	reprobe     func(ctx context.Context, base *spec.Spec, c *Config, jailVersion string) (*spec.Spec, map[string]string)
	buildJail   func(ctx context.Context, c *Config) (*agentexec.Jail, string)
	jailMasks   func(c *Config) (agentexec.MaskSet, error) // what buildJail's jail hides for c
	// homesSeen is every engine home in force since boot, as configured
	// (with the directories it resolved to at boot or when staged) and as
	// resolved (homesMu): one a reload retired stays hidden (its logins,
	// its transcripts). Never resolved again.
	homesMu   sync.Mutex
	homesSeen map[string][]string
	// homePins pin the engine homes in force (homesMu): closed when a
	// reload replaces them and when the daemon exits.
	homePins map[string]agentexec.HomePin
	// guardianWorkdirs is every explicit Guardian workdir seen since boot
	// (active or retired across reloads), never unmasked again (guardianMu).
	guardianMu       sync.Mutex
	guardianWorkdirs map[string]bool
	// activeHomes is the engine homes in force, each engine with every
	// form (as configured, as resolved when committed): reloadMu.
	activeHomes []string
	// canonHomes is the engine homes in force as resolved when committed
	// (reloadMu): a reload resolving them otherwise publishes the spec
	// again (an engine's home there now, or gone).
	canonHomes map[string]string
	// gatesInFlight and agentsInFlight (tests; nil: the executors\'
	// InFlight) count the jobs still holding a slot or charges.
	gatesInFlight, agentsInFlight func() int
	unattended                    func(base *spec.Spec, c *Config) bool
	rootPaths                     func(c *Config) []string
	homeConflict                  func(c *Config) error // engine homes (withHomes) overlapping protected paths
	beforeClaim                   func()                // tests: between the lease snapshot and the claim
	// beforeRelease runs before a sweep's release (tests).
	beforeRelease func()
	jailVersion   string // versions["agent-jail"] of the jail in force (reloadMu)
	reloads       reloadCounters
	Backends      *agentbackend.Registry
	logf          func(format string, a ...any)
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

// resolveRustupHome picks the single RUSTUP_HOME the node's toolchain sync
// and the gate executor must share. Precedence: the explicit
// rustup_home config, then RUSTUP_HOME from the daemon environment, then
// $HOME/.rustup; an empty result means none is known. Every non-empty
// value is filepath.Clean'ed so trailing slashes and ".." do not produce
// divergent keys or stamp comparisons.
func resolveRustupHome(configured, envRustupHome, home string) string {
	if configured != "" {
		return filepath.Clean(configured)
	}
	if envRustupHome != "" {
		return filepath.Clean(envRustupHome)
	}
	if home != "" {
		return filepath.Clean(filepath.Join(home, ".rustup"))
	}
	return ""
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
	// Fail closed before a boot is spent: a budget no beat could carry
	// (also one inherited from spec.json) never starts the node.
	if err := CheckTmpfsBudget(base.TmpfsBudgetMB); err != nil {
		return fmt.Errorf("enrolled spec or config: %w", err)
	}
	keepSocket, keepRoutes, zeroKeep := EffectiveKeep(o.KeepAgentSocket, os.Getenv("SPAWN_KEEP_AGENT_SOCKET"), c, base)
	if err := spec.ValidateKeepConfig(keepSocket, keepRoutes); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := agentexec.ValidateGuardianConfigForNode(c.Guardian, zeroKeep); err != nil {
		return fmt.Errorf("config: guardian: %w", err)
	}
	sandboxSupportedFn := o.SandboxSupported
	if sandboxSupportedFn == nil {
		sandboxSupportedFn = sandbox.Supported
	}
	nsSupported := sandboxSupportedFn()
	disks := o.Disks
	if disks == nil {
		disks = hostdisk.Local{}
	}
	// The engine homes in force are the directories they resolve to now,
	// once (canonicalHomes): every check below, the jail, the masks and
	// the agent executor use those (and the configured paths are checked
	// too), never an alias resolved again later.
	// Each is pinned too (pinHomes): its directory's inode, held open for
	// as long as it is in force, checked again before every admission and
	// launch.
	//
	// Engine homes never overlap node data, the spawn-hc sockets, a
	// forbid_readable_paths entry or each other, nor contain a masked
	// credential (boot and every reload).
	var n *Node
	homeConflict := func(c *Config) error {
		wr, awr := c.WorkRoots(o.Root)
		var retained []string
		if n != nil && n.Tiers != nil {
			retained = n.Tiers.L1Roots() // held and retained former roots
		}
		node := nodeProtectedPaths(o.Root, st.Dir, o.ConfigPath, keepSocket, c, wr, awr, retained, os.Environ())
		userHome, _ := os.UserHomeDir()
		creds := agentexec.MaskSet{NodeRoot: o.Root, Home: userHome, XDGConfigHome: os.Getenv("XDG_CONFIG_HOME"), XDGRuntimeDir: os.Getenv("XDG_RUNTIME_DIR"), GatewayKeyFile: strings.TrimSpace(os.Getenv("SPAWN_NODE_GATEWAY_KEY_FILE"))}.Masks()
		node = append(node, n.guardianWorkdirsSeen()...)
		return engineHomeConflict(c.AgentEngineHomes, node, c.ForbidReadablePaths, creds, o.Root)
	}
	if c.AutoDiscoverLocalProfiles {
		if userHome, herr := os.UserHomeDir(); herr == nil && userHome != "" {
			if disc := DiscoverLocalAgyHomes(ctx, userHome, DefaultAgyLoginProbe(c.AgentEngines["agy"])); len(disc) > 0 {
				unattended := unattendedOffered(base, c, nsSupported, o.Launcher == nil)
				checkRoot := func(paths []string) error { return checkRootWrites(disks, paths) }
				if filtered := filterSafeDiscoveredHomes(c, disc, homeConflict, unattended, checkRoot, logf); len(filtered) > 0 {
					c = withHomes(c, MergeDiscoveredHomes(c.AgentEngineHomes, filtered))
				}
			}
		}
	}
	canon, bootPins := pinHomes(canonicalHomes(c.AgentEngineHomes))
	defer func() {
		if n == nil {
			closePins(bootPins)
			return
		}
		n.homesMu.Lock()
		pins := n.homePins
		n.homePins = nil
		n.homesMu.Unlock()
		closePins(pins)
	}()
	// Zero writes to "/" (§1.5), before a boot or a store is written: a
	// node that would offer unattended capacity (gates in the namespace
	// sandbox, or agents in the jail) refuses to start with node data on
	// the root device.
	if unattendedOffered(base, c, nsSupported, o.Launcher == nil) {
		if err := checkRootWrites(disks, append(rootWritePaths(st.Dir, o.Root, c), rootWritePaths(st.Dir, o.Root, withHomes(c, canon))...)); err != nil {
			return err
		}
	}
	var seedTCStatus *gatetoolchain.Status
	seedTCSpec := c.GateToolchainSpec()
	if seedTCSpec != nil {
		ensureFn := o.EnsureGateToolchain
		if ensureFn == nil {
			ensureFn = gatetoolchain.Ensure
		}
		tcStatus, err := ensureFn(ctx, *seedTCSpec, gatetoolchain.Options{Root: o.Root, HTTP: o.HTTPS, Probe: o.ProbeGateToolchain, Logf: logf})
		if err != nil {
			return fmt.Errorf("gate_toolchain: %w", err)
		}
		seedTCStatus = &tcStatus
		logf("gate_toolchain: ready version=%s dir=%s downloaded=%v adopted=%v",
			tcStatus.Version, tcStatus.Dir, tcStatus.Downloaded, tcStatus.Adopted)
	}
	gatePath, gatePGBin, cfgRustupHome, gitBin := c.EffectiveGatePaths(o.Root)
	if err := homeConflict(c); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := homeConflict(withHomes(c, canon)); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	bootID, counter, err := st.NextBoot()
	if err != nil {
		return err
	}
	store, err := cas.Open(filepath.Join(o.Root, "cas"))
	if err != nil {
		return err
	}

	n = &Node{Store: store, base: base, results: filepath.Join(o.Root, "results"), stateDir: st.Dir,
		cfg: c, enrolled: enrolled, tier: tierOf(base, c), zeroKeep: zeroKeep, logf: logf, homePins: bootPins}
	n.nodeID = identity.NodeID(key)
	n.bootID = bootID
	// The L1 roots known last, read (strictly) before anything touches an
	// L1 root or the leases open; each configured root checked to be its
	// own disk (its persisted id there) before anything is made on it.
	persistedRoots, err := loadL1Roots(st.Dir)
	if err != nil {
		return fmt.Errorf("startup: %w", err)
	}
	if err := n.checkConfiguredRoots(c.L1Roots, persistedRoots); err != nil {
		return fmt.Errorf("startup: %w", err)
	}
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
		// Resolved once in the workers' PATH (gate_path): the probe and
		// every launch run the same binary.
		workerPath := agentexec.WorkerPath(gatePath)
		probeEngineFn = func(ctx context.Context, engine, bin string) agentexec.EngineProbeResult {
			return agentexec.ProbeEngineIn(ctx, engine, bin, workerPath)
		}
	}
	workRoot, agentWorkRoot := c.WorkRoots(o.Root)
	// Absolute once, for every mask, plan and job directory below.
	if agentWorkRoot, err = filepath.Abs(agentWorkRoot); err != nil {
		return fmt.Errorf("agent_work_root: %w", err)
	}
	home, _ := os.UserHomeDir()
	scratch := o.Root
	if len(c.L1Roots) > 0 {
		scratch = c.L1Roots[0]
	}
	baseMasks := agentexec.MaskSet{
		NodeRoot: o.Root, StateDir: st.Dir, CAS: store.Root, D6CAS: filepath.Join(o.Root, "d6-cas"), Results: n.results, AgentRoot: agentWorkRoot, ReposDir: filepath.Join(o.Root, "repos"),
		GateJobs: filepath.Join(workRoot, "w"), ConfigFile: o.ConfigPath, ForbidReadable: c.ForbidReadablePaths,
		Home: home, XDGConfigHome: os.Getenv("XDG_CONFIG_HOME"), XDGRuntimeDir: os.Getenv("XDG_RUNTIME_DIR"),
		GatewayKeyFile: strings.TrimSpace(os.Getenv("SPAWN_NODE_GATEWAY_KEY_FILE")),
		HerdrSocket:    c.HerdrSocket, KeepAgentSocket: keepSocket, Environ: os.Environ(),
	}
	n.noteGuardianWorkdir(c)
	n.noteEngineHomes(c.AgentEngineHomes, canon)
	n.activeHomes = engineHomeForms(canon)
	n.canonHomes = canon
	// jailMasks is what the jail hides for a configuration whose engine
	// homes are canonical (resolved once: never resolved again here): the
	// parents of its engine homes (each job's own home bound back), and
	// every engine home a reload retired since boot (never readable again,
	// even under a parent no longer masked).
	n.jailMasks = func(c *Config) (agentexec.MaskSet, error) { return n.jailMaskSet(baseMasks, c) }
	// buildJail builds and probes the jail for a configuration's engine
	// homes (boot, a restored job on a removed L1 root, and a reload that
	// changes them).
	n.buildJail = func(ctx context.Context, c *Config) (*agentexec.Jail, string) {
		return n.jailFor(c, func(m agentexec.MaskSet) (*agentexec.Jail, string) {
			return jailSetup(ctx, c, nsSupported, o.Launcher == nil, st.Dir, scratch, m, o.ProbeJail, logf)
		}, logf)
	}
	n.unattended = func(base *spec.Spec, c *Config) bool {
		return unattendedOffered(base, c, nsSupported, o.Launcher == nil)
	}
	n.rootPaths = func(c *Config) []string { return rootWritePaths(st.Dir, o.Root, c) }
	// A reload's engine homes (c's as resolved when staged, withHomes:
	// checked as configured and as resolved) also never overlap a home
	// retired since boot (an active home over or under it would bind it
	// back writable); a retired home configured again is in force, not
	// retired.
	n.homeConflict = func(c *Config) error {
		retired := n.retiredEngineHomes(c)
		for _, homes := range []map[string]string{c.configuredHomes, c.AgentEngineHomes} {
			if err := homeConflict(withHomes(c, homes)); err != nil {
				return err
			}
			if len(retired) > 0 {
				if err := retiredHomeConflict(homes, retired); err != nil {
					return err
				}
			}
		}
		return nil
	}
	// Built before the tiers: over c's L1 roots alone (rejailHeldRoots
	// adds the roots restored jobs still hold).
	jailRoots := n.l1RootsFor(c)
	jail, jailVersion := n.buildJail(ctx, withHomes(c, canon))
	n.jailVersion = jailVersion

	var agentPoll bool
	n.baseMu.Lock()
	// The configured spec, never probed: every later probe starts from it
	// (as a reload's does), never from a probe's result.
	configuredBase := n.base
	effSpec, engines := prepareEffectiveSpec(ctx, configuredBase, withHomes(c, specHomes(c.AgentEngineHomes, canon)), nsSupported, o.Launcher == nil, jailVersion, probeHerdrFn, probeEngineFn,
		func(what, detail string) { logf("agent probe: %s: %s", what, detail) })
	n.base = effSpec
	agentCaps := agentCapacitiesFromSpec(effSpec)
	agentPoll = len(agentCaps) > 0 || len(c.AgentEngines) > 0 || o.HerdrClient != nil
	n.baseMu.Unlock()
	n.reprobe = func(ctx context.Context, base *spec.Spec, c *Config, jailVersion string) (*spec.Spec, map[string]string) {
		// A reload logs what the probe decided, never its detail (paths
		// from the file, an engine's own output).
		return prepareEffectiveSpec(ctx, base, c, nsSupported, o.Launcher == nil, jailVersion, probeHerdrFn, probeEngineFn,
			func(what, _ string) { logf("config reload: agent probe: %s", what) })
	}
	n.Budget = watchdog.NewBudget(base.TmpfsBudgetMB)
	n.disks, n.memory = disks, o.Memory
	if n.memory == nil {
		n.memory = hostmem.Read
	}
	// The storage tiers (§1.2): L0 is the tmpfs budget's ledger, bounded
	// by the cgroup-aware ephemeral RAM budget; L1 the data mounts, above
	// the readiness floor of node data (F_L1).
	n.Tiers = tiers.New(tiers.Config{
		L0: n.Budget, L1CapMB: c.L1CapMB, L1Roots: c.L1Roots, Memory: n.memory, Statfs: n.disks.Statfs,
		NoRAMBound: !launcher.Isolated(),
		FloorL1: func() uint64 {
			if n.Readiness == nil {
				return readiness.DefaultWorkFloor
			}
			return n.Readiness.Floors().Work
		},
	})
	n.Watchdog = watchdog.New(watchdog.HostProbe{})
	n.Watchdog.Logf = logf
	n.Watchdog.Tiers = tiers.Watch(n.Tiers)
	if watchdog.Supported() {
		if err := n.Watchdog.Baseline(); err != nil {
			logf("watchdog: %v", err)
		}
	}
	n.telemetryNotify = make(chan struct{}, 1)
	pushGW := o.Gateway.CloneTransport()
	if pushGW != nil && pushGW.Client != nil {
		defer pushGW.Client.CloseIdleConnections()
	}
	n.Submitter = &result.Submitter{
		Gateway:     pushGW,
		Primary:     primary,
		Logf:        logf,
		OnTelemetry: n.MarkTelemetryDirty,
	}
	// Each launch's job directory as the launches file recorded it (a
	// lease from before Entry.JobDir, or one recorded before its Add):
	// read, as the L1 roots known last were, before the leases open
	// (their recovery drops what it cannot recover), an unreadable one
	// stopping startup with nothing changed.
	launchDirs, err := agentexec.LaunchJobDirs(filepath.Join(st.Dir, agentexec.LaunchesFile))
	if err != nil {
		return fmt.Errorf("startup: %w", err)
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
		// H5: an agent job running when the node stopped whose wrapper
		// had handed its work back keeps it: its result is rebuilt from the
		// hand-back before anything sweeps its job directory.
		Recover: func(e leases.Entry, resultDir string) (int, bool) {
			hostName, _ := os.Hostname()
			env := result.Env{Host: strings.SplitN(hostName, ".", 2)[0], Node: base.Name, Tier: tierOf(base, c)}
			return recoverAgentResult(e, resultDir, primary, identity.NodeID(key), jobDirCandidates(c, agentWorkRoot, e, launchDirs[proto.JobEpoch{JobID: e.JobID, LeaseEpoch: e.LeaseEpoch}]), env, logf)
		},
	})
	if err != nil {
		return err
	}
	defer n.Leases.Close()
	// Former L1 roots still holding job directories (a lease's, a
	// launch's, or left unswept) stay masked: by every gate and every
	// agent jail (the jail is rebuilt over them after reconcile).
	jobDirs := n.Leases.JobDirs()
	for _, d := range launchDirs {
		jobDirs = append(jobDirs, d)
	}
	if err := n.retainFormerRoots(c.L1Roots, persistedRoots, jobDirs, logf); err != nil {
		return fmt.Errorf("startup: %w", err)
	}
	// Before the leases close (defers run last-first): agents still
	// settling stop waiting at once (their charges withheld), so a lease
	// kill waiting on a settling job's Done never holds up shutdown.
	defer func() {
		if n.Executor != nil {
			n.Executor.Close()
		}
		if n.AgentExecutor != nil {
			n.AgentExecutor.Close()
		}
	}()
	n.Submitter.Leases = n.Leases

	fetchGW := o.Gateway.CloneTransport()
	if fetchGW != nil && fetchGW.Client != nil {
		defer fetchGW.Client.CloseIdleConnections()
	}
	fetcher := &artifacts.Fetcher{
		Store:       store,
		Gateway:     fetchGW,
		Primary:     primary,
		HTTPS:       o.HTTPS,
		Logf:        logf,
		Sleep:       o.FetchSleep,
		OnTelemetry: n.MarkTelemetryDirty,
	}
	fetcher.SetPeerMirrors(c.PeerMirrors)
	n.Fetcher = fetcher
	// One effective RUSTUP_HOME for both the toolchain sync and the gate
	// executor, so the channel nodesync installs is the home the jobs use.
	rustupHome := resolveRustupHome(cfgRustupHome, os.Getenv("RUSTUP_HOME"), home)
	n.Syncer, err = nodesync.New(nodesync.Config{
		Root: o.Root, Store: store, Fetcher: fetcher, Static: base.HoldsMap(),
		// Platform holds derived from the enrolled spec's labels satisfy
		// os/arch gate requirements without being written into spec.holds.
		Derived:    base.DerivedPlatformHolds(),
		WebInstall: c.WebInstall, PnpmWebInstall: c.PnpmWebInstall, ToolchainInstall: c.ToolchainInstall,
		RustupHome: rustupHome, Logf: logf,
	})
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	holds := n.Syncer.Holds()
	agentTargetCache := filepath.Join(o.Root, "target-cache", "agent")
	gateTargetCache := filepath.Join(o.Root, "target-cache", "gate")
	gateTimesDir := filepath.Join(o.Root, "gate-times")
	for _, d := range []string{agentTargetCache, gateTargetCache, gateTimesDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	toolchainID := holds["toolchain"]
	if toolchainID == "" && c.GateToolchain != nil {
		toolchainID = c.GateToolchain.Version
	}
	execCfg := executor.Config{
		Root: o.Root, WorkRoot: workRoot, AgentWorkRoot: agentWorkRoot, Store: store, Fetcher: fetcher, Syncer: n.Syncer,
		Launcher: launcher, Budget: n.Budget, Tiers: n.Tiers, EnsureL1JobDirs: n.ensureConfiguredJobDirs, Watchdog: n.Watchdog, Git: gitBin,
		ForbidReadable: c.ForbidReadablePaths, StateDir: st.Dir, ExtraMasks: n.engineHomesSeen, HerdrSocket: c.HerdrSocket,
		KeepAgentSocket: keepSocket,
		Path:            gatePath, Home: home, RustupHome: rustupHome, GatePGBin: gatePGBin,
		GateCapMB: c.GateCapMB, TmpfsBudgetMB: base.TmpfsBudgetMB, MinFreeGB: c.MinFreeGB,
		GateTargetCache:        gateTargetCache,
		GateTimesDir:           gateTimesDir,
		Env:                    result.Env{Host: strings.SplitN(host, ".", 2)[0], Toolchain: toolchainID, Node: base.Name, Tier: tierOf(base, c)},
		Logf:                   logf,
		IncludeTelemetryInMeta: true,
		OnFinished: func(proto.JobEpoch) {
			n.MarkTelemetryDirty()
			n.Submitter.Notify()
		},
		OnGateFault: func(reason string) {
			if n.gateToolchain != nil {
				n.gateToolchain.TriggerDeepProbe(reason)
			}
		},
	}
	if c.Guardian != nil {
		execCfg.GuardianWorkdir = c.Guardian.Workdir
	}
	if jail != nil {
		execCfg.FormerRoots = jail.FormerRoots
	}
	n.Executor, err = executor.New(execCfg)
	if err != nil {
		return err
	}
	// Former/retained L1 roots are masked by prewarm too (retainFormerRoots
	// ran above, after the boot jail was first built).
	n.syncExecutorFormerRoots(c)
	tcKeep := 0
	if seedTCSpec != nil {
		tcKeep = seedTCSpec.Keep
	}
	if o.ProbeEngine == nil {
		n.localQuota = newLocalQuotaProber(
			func() (string, map[string]string) {
				n.reloadMu.Lock()
				defer n.reloadMu.Unlock()
				homes := maps.Clone(n.canonHomes)
				return n.cfg.AgentEngines["agy"], homes
			},
			defaultAgyUsageProbe,
			func() {
				if n.Loop != nil {
					n.Loop.Notify(proto.EdgeSync)
				}
			},
		)
	}
	n.gateToolchain = newGateToolchainController(gateToolchainCtrlOptions{
		Root: o.Root, InstallDir: c.ResolveGateToolchainDir(o.Root), Keep: tcKeep,
		SeedSpec: seedTCSpec, SeedStatus: seedTCStatus, HTTP: o.HTTPS,
		Ensure: o.EnsureGateToolchain, Probe: o.ProbeGateToolchain, ProbeInterval: o.GateToolchainProbeInterval,
		IsBusy:      func() bool { return n.Executor.InFlight() > 0 },
		GateOffered: func() bool { return n.gateOffered.Load() },
		OnHotSwap: func(sp gatetoolchain.Spec, p gatetoolchain.Paths) {
			gp, pg, rh, git := n.Config().ApplyGateToolchainPaths(p)
			n.Executor.SetGatePaths(gp, pg, resolveRustupHome(rh, os.Getenv("RUSTUP_HOME"), home), git)
			n.Executor.SetToolchainVersion(sp.Version)
		},
		Notify: func(edge string) {
			if n.Loop != nil {
				n.Loop.Notify(edge)
			}
		},
		Logf: logf,
	})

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

	loadProbe := o.Load1
	if loadProbe == nil {
		loadProbe = hostload.ReadMilli
	}
	cpuProbe := o.CPUPctTenths
	if cpuProbe == nil {
		cpuProbe = hostcpu.NewSampler(bg).ReadTenths
	}
	gateCap, _ := effSpec.CapacitiesTotal.Get("gate_sandbox")
	n.gateOffered.Store(gateCap > 0)
	n.customQuotas = o.Quotas
	n.gcPol = gcPolicy{quotas: c.Quotas(n.effectiveBaseQuotas(gateCap > 0)), floors: c.Floors()}
	n.agentWork, n.tmpDir = agentWorkRoot, filepath.Clean(os.TempDir())
	n.keep = []string{o.Root, workRoot, agentWorkRoot}
	if c.Guardian != nil && c.Guardian.Workdir != "" {
		n.keep = append(n.keep, c.Guardian.Workdir)
	}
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
	n.probeGate = o.ProbeGate
	if n.probeGate == nil {
		n.probeGate = n.Executor.MissingPrograms
	}
	n.Executor.SetGateSlots(gateCap)
	workDirs = append(workDirs, c.L1Roots...)
	n.dataDirs = slices.Clone(workDirs)
	n.gcPol.workDirs = slices.Clone(workDirs)
	n.gcKick = make(chan struct{}, 1)
	n.Readiness = readiness.New(readiness.Config{
		Floors:   c.Floors(),
		WorkDirs: workDirs,
		Statfs:   n.disks.Statfs,
		Memory:   n.memory,
		Missing: func() []string {
			if !n.gateOffered.Load() {
				return nil
			}
			return n.probeGate()
		},
		GateToolchainUnhealthy: n.gateToolchain.CheckFast,
		OnPressure:             n.kickGC,
		Logf:                   logf,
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

	n.Guardian = agentexec.NewGuardianManager(agentexec.GuardianOptions{
		NodeName: effSpec.Name, Root: o.Root, Config: c.Guardian, HerdrSocket: c.HerdrSocket, Herdr: o.HerdrClient,
		AgentEngines: mergeEngineMaps(c.AgentEngines, engines), AgentEngineModels: c.AgentEngineModels, AgentEngineHomes: canon,
		ZeroKeep: n.zeroKeep, LocalQuotas: n.localQuota.Beat, GatePath: gatePath, PollInterval: o.GuardianPollInterval, Logf: logf,
		OnChange: func() {
			n.TerminalBridge.RefreshInventory()
			if n.Loop != nil {
				n.Loop.Notify(proto.EdgeSync)
			}
		},
	})

	n.Loop, err = heartbeat.New(heartbeat.Config{
		Gateway: o.Gateway, Key: key, BootID: bootID, Primary: primary, CellID: initCell, Spec: enrolled,
		Pools: initPools, TmpfsTotalMB: initTmpfs, TmpfsUsed: n.Budget.Used, Tiers: n.Tiers.Free, Leases: n.Leases, Runner: runner,
		OnNeedSync: func(need map[string]string) {
			if n.Loop != nil && n.Loop.State() != heartbeat.WorkerRunning {
				return
			}
			n.needSync(bg, need, logf)
		},
		WarmBases: n.Executor.WarmBases,
		OnAck: func() {
			// The gateway's capability map gates every extension the node
			// sends: a gateway that stops advertising one never receives it.
			if n.AgentPusher != nil {
				n.AgentPusher.SetUsageReportEnabled(
					n.Loop.Feature(proto.UsageReportCapability) >= 1)
			}
			n.Submitter.Notify()
			n.AgentPusher.Notify()
			if n.TerminalBridge != nil {
				n.TerminalBridge.Notify()
			}
			if o.Upgrade != nil {
				o.Upgrade.OnSignedBeat()
			}
		},
		OnRelease: func(r *proto.Release) {
			// Only a running (not already draining) loop follows a new offer;
			// the upgrade manager itself is single-flight and fail-closed.
			if o.Upgrade == nil || n.Loop == nil || n.Loop.State() != heartbeat.WorkerRunning {
				return
			}
			o.Upgrade.OnOffer(r)
		},
		UpgradeReport: func() *proto.Upgrade {
			if o.Upgrade == nil {
				return nil
			}
			return o.Upgrade.Report()
		},
		OnTelemetry: n.MarkTelemetryDirty,
		Power:       powerProbe, PowerPollInterval: o.PowerPollInterval,
		Logf: logf, MinNextBeat: o.MinNextBeat, EdgeSpacing: o.EdgeSpacing,
		DrainTimeout: drainTimeout, Drain: o.Drain,
		BuildSHA: buildinfo.SHA(), NodeVersion: buildinfo.Version,
		Readiness: n.Readiness.Check, Storage: n.storageTelemetry, Load1: loadProbe, CPUPctTenths: cpuProbe,
		Withheld: func(running []leases.Held) map[string]int64 {
			if n.AgentExecutor == nil {
				return nil
			}
			return n.AgentExecutor.Withheld(running)
		},
		HotReloadReport: func() *proto.HotReloadState {
			if n.AgentExecutor == nil {
				return nil
			}
			return n.AgentExecutor.HotReloadState()
		},
		GuardianReport: n.Guardian.Beat,
		OnGateToolchainOffer: func(offer proto.GateToolchainOffer) {
			n.gateToolchain.OnOffer(bg, offer)
		},
		OnRawArchivePubKey: func(pubkey string) {
			if n.RawArchiver != nil {
				n.RawArchiver.SetGatewayPublicKey(pubkey)
			}
		},
		GateToolchainReport: n.gateToolchain.Beat,
		LocalQuotasReport:   n.localQuota.Beat,
	})
	if err != nil {
		return err
	}
	fetcher.Signer = n.Loop
	n.Submitter.Signer = n.Loop
	n.Submitter.Edge = n.Loop.Notify
	if o.Upgrade != nil {
		// The release asset is a content-addressed blob on the same signed
		// artifact route every job input uses; the Fetcher verifies SHA-256.
		o.Upgrade.SetFetcher(func(ctx context.Context, digest string) (string, error) {
			return fetcher.Fetch(ctx, "node-upgrade", proto.ArtifactURL{
				Digest: digest,
				URL:    "/node/v1/artifacts/" + digest,
			})
		})
		wg.Add(1)
		go func() { defer wg.Done(); o.Upgrade.Run(bg) }()
	}
	// Rebind Pusher Signer safely before starting AgentPusher goroutine.
	n.AgentPusher, err = agentobs.NewPusher(agentobs.PusherConfig{
		Gateway:     pushGW,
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
	obsBackend := o.ObserveBackend
	if obsBackend == nil {
		obsOpts := agentexec.ObserveOptions{HerdrSocket: c.HerdrSocket, DisableHostScan: o.HerdrClient != nil, EnsureGuardian: n.Guardian.EnsureNow}
		if o.HerdrClient != nil {
			obsOpts.DiscoverHerdr = func() []string { return nil }
		}
		obsBackend = agentexec.NewObserveBackendWithOptions(obsOpts)
	}
	n.TerminalBridge, err = agentobs.NewTerminalBridge(agentobs.BridgeConfig{
		Gateway: o.Gateway,
		Signer:  n.Loop,
		Primary: primary,
		Backend: obsBackend,
		OnBeatFirst: func() {
			if n.Loop != nil {
				n.Loop.Notify(proto.EdgeSync)
			}
		},
		Logf: logf,
	})
	if err != nil {
		return err
	}
	if obs, ok := obsBackend.(*agentexec.ObserveBackend); ok && obs != nil {
		obs.SetOnInventoryChange(n.TerminalBridge.RefreshInventory)
	}
	n.initBackends(obsBackend)
	if err := n.initRawArchiver(o, c, st.Dir, initCell, canon, primary, logf); err != nil {
		return err
	}
	if o.ProbeEngine == nil && o.Gateway != nil {
		n.usageCollector = newUsageCollector(
			st.Dir,
			o.Gateway,
			n.Loop,
			func() string { return initCell },
			func() []string {
				n.reloadMu.Lock()
				defer n.reloadMu.Unlock()
				return slices.Clone(n.cfg.UsageScanHomes)
			},
			func() []string {
				n.reloadMu.Lock()
				defer n.reloadMu.Unlock()
				roots := []string{workRoot, agentWorkRoot, st.Dir}
				for _, dir := range n.canonHomes {
					roots = append(roots, dir)
				}
				for _, dir := range n.cfg.AgentEngineHomes {
					roots = append(roots, dir)
				}
				return roots
			},
			logf,
		)
		n.usageCollector.primary = primary
	}
	snapMaterializer, checkpointPusher := newHotReloadAdapters(o, n, primary, logf)
	// A node with no spawn-hc configured that never recorded a launch
	// owns no detached pane: it must not discover the host's spawn-hc
	// and settle (kill) another spawn-node's panes as its own.
	launchesPath := filepath.Join(st.Dir, agentexec.LaunchesFile)
	_, lerr := os.Stat(launchesPath)
	detached := len(c.AgentEngines) > 0 || c.HerdrSocket != "" || o.HerdrClient != nil || !os.IsNotExist(lerr)
	n.AgentExecutor, err = agentexec.New(agentexec.Config{
		WorkRoot:                   agentWorkRoot,
		ForbiddenRoots:             []string{st.Dir, filepath.Join(o.Root, "cas")},
		Host:                       strings.SplitN(host, ".", 2)[0],
		Node:                       effSpec.Name,
		Tier:                       tierOf(effSpec, c),
		BootID:                     bootID,
		NodeID:                     n.nodeID,
		Capacities:                 agentCaps,
		Engines:                    engines,
		Path:                       gatePath,
		Home:                       home,
		PollInterval:               o.AgentEventPollInterval,
		HerdrSocket:                c.HerdrSocket,
		Herdr:                      o.HerdrClient,
		KeepAgentSocket:            keepSocket,
		KeepRoutes:                 keepRoutes,
		KeepRouteSkipModelPrefixes: c.KeepRouteSkipModelPrefixes,
		ProtectedRoots:             agentexec.NodeRootPrivatePaths(o.Root),
		ForbidReadablePaths:        c.ForbidReadablePaths,
		KeepProtected:              n.agentKeepProtected(workRoot),
		Pusher:                     n.AgentPusher,
		Bridge:                     n.TerminalBridge,
		Cursors:                    n.AgentCursors,
		Jail:                       jail,
		EngineHomes:                canon,
		HomePins:                   bootPins,
		Tiers:                      n.Tiers,
		TargetCache:                agentTargetCache,
		ToolchainID: func() string {
			if tc := n.Syncer.Holds()["toolchain"]; tc != "" {
				return tc
			}
			if n.gateToolchain != nil {
				if v := n.gateToolchain.ActiveVersion(); v != "" {
					return v
				}
			}
			if c.GateToolchain != nil {
				return c.GateToolchain.Version
			}
			return ""
		},
		Mirrors:              n.Executor,
		Artifacts:            n.Executor,
		Watchdog:             n.Watchdog,
		Logf:                 logf,
		OnFault:              n.MarkTelemetryDirty,
		LaunchesPath:         launchesPath,
		NativeSessionDir:     filepath.Join(st.Dir, "native-sessions"),
		RawArchiver:          n.RawArchiver,
		HandoverPath:         filepath.Join(st.Dir, hotreload.ManifestFile),
		HandoverGrants:       n.Leases.SignedGrants,
		SnapshotMaterializer: snapMaterializer,
		CheckpointPusher:     checkpointPusher,
		WrapUpGrace:          c.WrapUpGrace(),
		LocalQuotas:          n.localQuota.Beat,
		OnFinished: func(proto.JobEpoch) {
			n.MarkTelemetryDirty()
			n.Submitter.Notify()
		},
	})
	if err != nil {
		return err
	}
	// The PR-C2 handover manifest (written by the previous boot's
	// SIGUSR2 path) names sessions whose leases the lease table's Open
	// dropped as "running in a previous process" (it only auto-recovers
	// completed hand-backs). Those epochs are still live in detached
	// spawn-hc panes and must survive this startup: the reconciliation
	// predicate treats the manifest's epochs as held so ReconcileDetached
	// never kills them before Adopt re-attaches their observation.
	handoverEpochs := map[proto.JobEpoch]bool{}
	handoverPath := filepath.Join(st.Dir, hotreload.ManifestFile)
	if hm, herr := hotreload.ReadManifest(handoverPath); herr == nil {
		for _, s := range hm.Sessions {
			handoverEpochs[s.Key()] = true
		}
	} else if !errors.Is(herr, os.ErrNotExist) {
		return fmt.Errorf("startup: read hot-reload handover manifest: %w", herr)
	}
	// Agents a previous run left behind are settled (or held, tainted)
	// before the first sweep and the first beat: their directories and
	// capacity are never handed out while they may run.
	if detached {
		if err := n.AgentExecutor.ReconcileDetached(ctx, func(je proto.JobEpoch) bool {
			if handoverEpochs[je] {
				return true // PR-C2 handover session: Adopt re-attaches it
			}
			running, _ := n.Leases.Snapshot()
			return slices.ContainsFunc(running, func(h leases.Held) bool { return h.JobEpoch == je })
		}); err != nil {
			// The launches file unreadable: which agents may still run, and
			// whose directories they use, is unknown. Nothing is swept and no
			// job admitted.
			return fmt.Errorf("startup: reconcile agents left by the last run: %w", err)
		}
	}
	// PR-C2 Executor.Adopt: reconnect the live detached spawn-hc sessions
	// whose leases the persisted lease table still holds, plus the
	// manifest handover epochs, restoring cursor continuity and starting
	// the real observation/checkpoint loops, and reporting Adopted on the
	// next beat. This never kills or respawns a turn.
	runningLeases, _ := n.Leases.Snapshot()
	heldLeases := make(map[proto.JobEpoch]bool, len(runningLeases)+len(handoverEpochs))
	for _, h := range runningLeases {
		heldLeases[h.JobEpoch] = true
	}
	for je := range handoverEpochs {
		heldLeases[je] = true
	}
	var adoptRep *hotreload.Report
	if detached {
		if adoptRep, err = n.AgentExecutor.Adopt(ctx, heldLeases); err != nil {
			return fmt.Errorf("startup: adopt detached agents: %w", err)
		}
	}
	// Re-register the handover leases in this boot's lease table from the
	// signed grants persisted in the manifest, so the re-attached Jobs'
	// completion publishes through the normal submitter and the first
	// beat keeps the same lease epochs (transparent hot reload).
	n.reregisterAdoptedLeases(adoptRep)
	// The engine homes never inside a retained former L1 root's job
	// directories either (homeConflict reads the tiers' L1 roots now).
	if err := homeConflict(c); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := homeConflict(withHomes(c, canon)); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	// A job restored on an L1 root no longer configured still sits there:
	// every jail from the first beat masks that root too.
	if eff, ok := n.rejailAfterReconcile(ctx, withHomes(c, canon), canon, bootPins, jailRoots, configuredBase,
		func(ctx context.Context, base *spec.Spec, version string) (*spec.Spec, map[string]string) {
			return prepareEffectiveSpec(ctx, base, withHomes(c, specHomes(c.AgentEngineHomes, canon)), nsSupported, o.Launcher == nil, version, probeHerdrFn, probeEngineFn,
				func(what, detail string) { logf("agent probe: %s: %s", what, detail) })
		}); ok {
		effSpec = eff
		agentCaps = agentCapacitiesFromSpec(effSpec)
		agentPoll = len(agentCaps) > 0 || len(c.AgentEngines) > 0 || o.HerdrClient != nil
	}
	if err := n.persistL1Roots(); err != nil {
		return fmt.Errorf("startup: save %s: %w", L1RootsFile, err)
	}
	if rm := n.sweepJobDirs(); len(rm) > 0 {
		logf("startup: removed %d job directories no lease holds", len(rm))
	}
	if agentPoll {
		n.Router.Agent = n.AgentExecutor
		n.agentRouted = true
		if o.HerdrClient == nil {
			logf("herdr cgroup: %s", agentexec.HerdrCgroup(c.HerdrSocket))
		}
	}
	if err := n.refreshSpec(); err != nil {
		return err
	}
	_ = n.PersistTelemetry()
	logf("node %s boot %d (%s), primary %s, sandbox isolated=%v", identity.NodeID(key), counter, bootID, proto.KeyID(primary), launcher.Isolated())

	wg.Add(13)
	go func() { defer wg.Done(); n.reloadLoop(bg, o.Reload, o.ConfigPath) }()
	go func() { defer wg.Done(); n.handoverLoop(bg, o.Handover, o.OnHandover) }()
	go func() { defer wg.Done(); n.Submitter.Run(bg) }()
	go func() { defer wg.Done(); n.AgentPusher.Run(bg) }()
	go func() { defer wg.Done(); n.TerminalBridge.Run(bg) }()
	go func() { defer wg.Done(); n.RawArchiver.Run(bg) }()
	go func() { defer wg.Done(); n.Guardian.Run(bg) }()
	go func() { defer wg.Done(); n.Watchdog.Run(bg) }()
	go func() { defer wg.Done(); n.gcLoop(bg, logf) }()
	go func() { defer wg.Done(); n.telemetryLoop(bg, o.TelemetryFlushInterval) }()
	go func() { defer wg.Done(); n.gateToolchain.Run(bg) }()
	go func() { defer wg.Done(); n.localQuota.Run(bg) }()
	go func() { defer wg.Done(); n.usageCollector.Run(bg) }()
	if o.Ready != nil {
		o.Ready(n)
	}
	return n.Loop.Run(ctx)
}

// refreshSpec builds the spec from the base and what the node holds now,
// and hands it to the loop (posted before the next beat when it changed).
func (n *Node) refreshSpec() error {
	// Held through publication so a sync refresh and a config reload
	// racing here never publish an older base last.
	n.baseMu.Lock()
	defer n.baseMu.Unlock()
	sp := n.base.WithHolds(n.Syncer.Holds())
	b, err := sp.Marshal()
	if err != nil {
		return err
	}
	n.Loop.SetSpecPools(b, sp.Pools())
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

// validEngineHome: an absolute path to a directory that exists.
func validEngineHome(home string) bool {
	if home == "" || !filepath.IsAbs(home) {
		return false
	}
	fi, err := os.Stat(home)
	return err == nil && fi.IsDir()
}

func prepareEffectiveSpec(
	ctx context.Context,
	base *spec.Spec,
	c *Config,
	nsSupported bool,
	defaultLauncher bool,
	jailVersion string, // versions["agent-jail"]: "" off Linux, always
	probeHerdrFn func(context.Context, string) agentexec.HerdrProbeResult,
	probeEngineFn func(context.Context, string, string) agentexec.EngineProbeResult,
	note func(what, detail string), // what is fixed text and engine names; detail may quote config values
) (*spec.Spec, map[string]string) {
	resolved := map[string]string{} // engine -> the binary its probe resolved (what every launch runs)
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
			if kv.K == "structured-driver" || kv.K == agentexec.AgentJailVersion || kv.K == agentexec.NativeResumeClaudeCapability {
				continue // only the probe says it (never off Linux)
			}
			setVer(kv.K, kv.V)
		}
		// AR-5C: this node runs agent runtime 2 (workspace grants), jailed
		// where the probe passed, once an engine has a home that exists.
		// With agent_engine_homes set, an engine without one is no pool
		// (runtime 2 would refuse its every grant). The same homed
		// condition is what makes the r2 context-pack path available, so
		// context-pack "1" is advertised with agent-runtime "2".
		if len(c.AgentEngineHomes) > 0 || len(c.KeepRoutes) > 0 || len(base.KeepRoutes) > 0 {
			homed := false
			for _, eng := range slices.Sorted(maps.Keys(engineSet)) {
				if hasEngineHome(c.AgentEngineHomes, eng) || c.KeepRoutes[eng] != "" || base.KeepRoutes[eng] != "" {
					homed = true
					continue
				}
				name := eng
				if !proto.ValidEngine(name) {
					name = "?"
				}
				note("engine "+name+" has no engine home; zeroing agent_"+name, "")
				setCap("agent_"+eng, 0)
			}
			for _, pl := range ProfileLabels(c.AgentEngineHomes) {
				if !slices.Contains(out.Labels, pl) {
					out.Labels = append(out.Labels, pl)
				}
			}
			if homed {
				setVer(agentexec.AgentRuntime, agentexec.AgentRuntimeVersion)
				setVer(agentexec.ContextPackCapability, agentexec.ContextPackVersion)
				setVer(agentexec.AgentJailVersion, jailVersion)
				// This node can report an execution's usage source and fault
				// once the gateway advertises the extension (feed #731). Old
				// gateways ignore the unknown versions key.
				setVer(proto.UsageReportCapability, proto.UsageReportVersion)
			}
		}

		hp := probeHerdrFn(ctx, c.HerdrSocket)
		if hp.OK {
			setVer("spawn-hc", hp.Version)
		} else {
			note("spawn-hc unavailable; only jailed structured engines keep capacity", hp.Error)
			if _, ok := capMap["agent_session"]; ok {
				capMap["agent_session"] = 0
			}
		}
		engines := slices.Sorted(maps.Keys(engineSet))
		retainedStructured := map[string]bool{}
		for _, eng := range engines {
			ep := probeEngineFn(ctx, eng, engineSet[eng])
			poolKey := "agent_" + eng
			name := eng
			if !proto.ValidEngine(name) {
				name = "?"
			}
			if !ep.OK {
				note("engine "+name+" unavailable; zeroing agent_"+name, ep.Error)
				setCap(poolKey, 0)
				continue
			}
			canStructured := verMap[agentexec.AgentJailVersion] != "" && capMap[poolKey] > 0 && proto.StructuredDriverKind(eng) != ""
			if !hp.OK && !canStructured {
				note("spawn-hc unavailable; zeroing non-structured agent_"+name, hp.Error)
				setCap(poolKey, 0)
				continue
			}
			if canStructured {
				retainedStructured[eng] = true
				setVer("structured-driver", "1")
			}
			if eng == "claude" && jailVersion != "" && capMap[poolKey] > 0 && (c.KeepRoutes[eng] != "" || base.KeepRoutes[eng] != "") {
				setVer(agentexec.NativeResumeClaudeCapability, agentexec.NativeResumeVersion)
			}
			setVer(eng, ep.Version)
			resolved[eng] = ep.Binary
			if ep.Binary == "" {
				resolved[eng] = engineSet[eng]
			}
		}
		if !hp.OK {
			for _, k := range order {
				if isAgentCapacityKey(k) && k != "agent_session" && !retainedStructured[strings.TrimPrefix(k, "agent_")] {
					capMap[k] = 0
				}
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
	return out.WithCapacities(newCaps), resolved
}

func (n *Node) effectiveBaseQuotas(gateOffered bool) map[string]int64 {
	if n.customQuotas != nil {
		return n.customQuotas
	}
	if !gateOffered {
		return cas.NonGateDefaultQuotas
	}
	return cas.DefaultQuotas
}

// needSync runs one sync at a time in the background; need_sync repeats on
// every answer until the node holds it.
func (n *Node) needSync(ctx context.Context, need map[string]string, logf func(string, ...any)) {
	if ctx.Err() != nil || !n.gateOffered.Load() {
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
			// Between beats, like a reload: a cycle posts and names one spec.
			n.Loop.Between(func() {
				if err := n.refreshSpec(); err != nil {
					logf("spec: %v", err)
				}
			})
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

// sweepJobDirs removes the L1 job directories neither the lease ledger
// (running, or finished and not yet acknowledged) nor the tier ledger (a
// job reserved or admitted, its directory being made, not yet in the lease
// ledger) holds. The lease snapshot and the claim run inside
// Tiers.Exclusive: no admission interleaves between what is seen held and
// what is taken. The removal runs after, outside it.
func (n *Node) sweepJobDirs() []string {
	if n.Leases == nil || n.Tiers == nil {
		return nil
	}
	// Every L1 root a job directory may be on: the configured ones, those
	// of leases held and the retained former ones (swept once their
	// leases are acknowledged, then released), each only as its own disk
	// (openRoot: its id), held open from the claim through the removal
	// and the release (never opened again by path).
	handles := map[string]*l1Handle{}
	for _, r := range n.Tiers.L1Roots() {
		if h, err := n.openRoot(r); err == nil {
			handles[r] = h
		} else if !errors.Is(err, os.ErrNotExist) && n.logf != nil {
			n.logf("l1 roots: %s not swept: %v", r, err)
		}
	}
	defer func() {
		for _, h := range handles {
			h.close()
		}
	}()
	var claimed []string
	n.Tiers.Exclusive(func(reserved func(string) bool) {
		leased := map[string]bool{}
		running, pending := n.Leases.Snapshot()
		for _, h := range running {
			leased[fmt.Sprintf("%s.%d", h.JobID, h.LeaseEpoch)] = true
		}
		for _, je := range pending {
			leased[fmt.Sprintf("%s.%d", je.JobID, je.LeaseEpoch)] = true
		}
		if n.beforeClaim != nil {
			n.beforeClaim()
		}
		var agents map[string]bool // launches the agent executor still holds (tainted ones too)
		if n.AgentExecutor != nil {
			agents = n.AgentExecutor.HeldJobDirs()
		}
		for _, r := range slices.Sorted(maps.Keys(handles)) {
			claimed = append(claimed, handles[r].claim(func(name string) bool { return leased[name] || reserved(name) || agents[name] })...)
		}
	})
	for _, h := range handles {
		h.removeClaimed()
	}
	released := n.releaseDrainedRoots(handles)
	if released || n.l1Unsaved() {
		if err := n.persistL1Roots(); err != nil && n.logf != nil {
			// Unsaved (l1Unsaved): saved again at the next sweep; a
			// released root left in the file is masked again after a
			// restart until swept again (fail closed).
			n.logf("l1 roots: save %s: %v", L1RootsFile, err)
		}
	}
	if released {
		// The roots a jail masks changed: one that could not be built
		// over a root then missing may be now.
		n.rejailAfterRelease(context.Background())
	}
	return claimed
}

// GCOnce is one GC pass: the L1 job directories no lease holds, the
// sweep of abandoned scratch, TMPDIR leftovers
// and Tier-0 tmpfs directories (nodegc), then the store's LRU, results, R
// and W versions. Under pressure (p) the tier under pressure is swept
// first and harder (PressureTTL), the sweep stops once that pressure is
// relieved, and a disk still under pressure after it leaves the store a
// quarter of its quotas.
func (n *Node) GCOnce(p readiness.Pressure, logf func(string, ...any)) {
	n.gcMu.Lock()
	running, pending := n.Leases.Snapshot()
	held := map[string]bool{}
	for _, h := range running {
		held[fmt.Sprintf("%s.%d", h.JobID, h.LeaseEpoch)] = true
	}
	for _, je := range pending {
		held[fmt.Sprintf("%s.%d", je.JobID, je.LeaseEpoch)] = true
	}
	cfg := nodegc.Config{Targets: n.gcTargets(p), Keep: n.gcKeep(), UID: os.Getuid()}
	for name := range held {
		cfg.Leases = append(cfg.Leases, name)
	}
	pol := n.gcPolicy() // one policy for the whole pass (a copy)
	if f := n.afterGCPolicy.Load(); f != nil {
		(*f)()
	}
	isRelieved := func(p readiness.Pressure) bool { return n.Readiness.RelievedAt(pol.floors, pol.workDirs, p) }
	if p.Any() {
		cfg.Enough = func() bool { return isRelieved(p) }
	}
	// A job directory on an L1 root outlives its job until the result is
	// acknowledged (the lease leaves the ledger): only then does it go.
	if rm := n.sweepJobDirs(); len(rm) > 0 {
		logf("gc: removed %d job directories no lease holds", len(rm))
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
	quotas := pol.quotas
	if p.Disk && !isRelieved(readiness.Pressure{Disk: true}) {
		full := quotas
		quotas = make(map[string]int64, len(full))
		for ns, q := range full {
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
	gate := n.gateOffered.Load()
	keep := 1
	if !gate {
		keep = 0
	}
	rmVersions := n.Syncer.GCWithKeep(n.Executor.InUse(), keep)
	if len(rmVersions) > 0 {
		logf("gc: removed versions %v", rmVersions)
	}
	n.gcMu.Unlock()
	if !gate && len(rmVersions) > 0 && n.Loop != nil {
		n.Loop.Between(func() {
			if err := n.refreshSpec(); err != nil {
				logf("spec: %v", err)
			}
		})
	}
}

// gcPolicy is what one GC pass measures against: the store's full quotas
// (gc_quotas over effective base quotas), the readiness floors and the node data
// directories, taken together.
type gcPolicy struct {
	quotas   map[string]int64
	floors   readiness.Floors
	workDirs []string
}

// gcPolicy is the policy in force, copied: a pass holds it unchanged.
func (n *Node) gcPolicy() gcPolicy {
	n.policyMu.Lock()
	defer n.policyMu.Unlock()
	p := n.gcPol
	p.quotas = maps.Clone(p.quotas)
	p.workDirs = slices.Clone(p.workDirs)
	return p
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
	const initialGCDelay = 30 * time.Second
	initT := time.NewTimer(initialGCDelay)
	defer initT.Stop()
	t := time.NewTicker(gcEvery)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-initT.C:
			if running, _ := n.Leases.Snapshot(); len(running) == 0 {
				n.GCOnce(readiness.Pressure{}, logf)
			}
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

// canonicalHomes is each engine home as the directory it resolves to
// now; one that does not resolve to a directory is left out (its engine
// has no home: runtime 2 refuses its grants).
func canonicalHomes(homes map[string]string) map[string]string {
	out := map[string]string{}
	for eng, h := range homes {
		if h == "" {
			continue
		}
		r, err := filepath.EvalSymlinks(h)
		if err != nil {
			continue
		}
		if fi, err := os.Stat(r); err == nil && fi.IsDir() {
			out[eng] = r
		}
	}
	return out
}

// pinHomes pins each canonical engine home (agentexec.PinHome); one that
// cannot be pinned (a symlink in its path since it resolved, gone) is
// left out with its home: its engine has no home.
func pinHomes(canon map[string]string) (map[string]string, map[string]agentexec.HomePin) {
	homes, pins := map[string]string{}, map[string]agentexec.HomePin{}
	for eng, h := range canon {
		p, err := agentexec.PinHome(h)
		if err != nil {
			continue
		}
		homes[eng], pins[eng] = h, p
	}
	return homes, pins
}

// closePins lets go of pins' handles.
func closePins(pins map[string]agentexec.HomePin) {
	for _, p := range pins {
		p.Close()
	}
}

// specHomes is homes (configured) mapped to their canonical directories,
// "" for one that does not resolve: the spec zeroes that engine's pool.
func specHomes(homes, canon map[string]string) map[string]string {
	if len(homes) == 0 {
		return homes
	}
	out := make(map[string]string, len(homes))
	for eng := range homes {
		out[eng] = canon[eng]
	}
	return out
}

// withHomes is a copy of c with homes (c's, as resolved) as its engine
// homes; the configured ones are kept beside them (configuredHomes).
func withHomes(c *Config, homes map[string]string) *Config {
	cc := *c
	if cc.configuredHomes == nil {
		cc.configuredHomes = c.AgentEngineHomes
	}
	cc.AgentEngineHomes = homes
	return &cc
}

// engineHomeForms is homes (canonical: resolved at boot or when staged,
// never again here) as "engine=home", sorted: two sets differ when a home
// moved or a symlinked one resolved elsewhere when staged.
func engineHomeForms(homes map[string]string) []string {
	var out []string
	for eng, h := range homes {
		if h != "" {
			out = append(out, eng+"="+filepath.Clean(h))
		}
	}
	slices.Sort(out)
	return out
}

// jobsActive reports any job that may still run with the engine homes'
// old masks: a running lease of any kind, a gate holding its slot (its
// plan masks the homes seen when it started), an agent holding charges
// (running, settling after its lease, or tainted: its jail).
func (n *Node) jobsActive() bool {
	if n.Leases != nil {
		if running, _ := n.Leases.Snapshot(); len(running) > 0 {
			return true
		}
	}
	gates, agents := n.gatesInFlight, n.agentsInFlight
	if gates == nil && n.Executor != nil {
		gates = n.Executor.InFlight
	}
	if agents == nil && n.AgentExecutor != nil {
		agents = n.AgentExecutor.InFlight
	}
	return (gates != nil && gates() > 0) || (agents != nil && agents() > 0)
}

// engineHomesSeen is every engine home seen since boot, active or retired,
// in every form (a gate masks them all), sorted.
func (n *Node) engineHomesSeen() []string {
	n.homesMu.Lock()
	defer n.homesMu.Unlock()
	return slices.Sorted(maps.Keys(n.homesSeen))
}

// noteEngineHomes adds the engine homes as configured and canon (each
// resolved at boot or when staged: nothing is resolved here) to the homes
// seen since boot, a configured one with the directory it resolved to.
func (n *Node) noteEngineHomes(configured, canon map[string]string) {
	n.homesMu.Lock()
	defer n.homesMu.Unlock()
	if n.homesSeen == nil {
		n.homesSeen = map[string][]string{}
	}
	note := func(f, twin string) {
		twins, ok := n.homesSeen[f]
		if !ok {
			n.homesSeen[f] = nil
		}
		if twin != "" && twin != f && !slices.Contains(twins, twin) {
			n.homesSeen[f] = append(twins, twin)
		}
	}
	for eng, h := range configured {
		if h == "" {
			continue
		}
		c, r := filepath.Clean(h), ""
		if canon[eng] != "" {
			r = filepath.Clean(canon[eng])
			note(r, "")
		}
		note(c, r)
	}
	for eng, r := range canon {
		if _, ok := configured[eng]; !ok && r != "" {
			note(filepath.Clean(r), "")
		}
	}
}

// retiredEngineHomes are the engine homes seen since boot of which
// neither the home nor a directory it resolved to is one of c's engine
// homes (as given, and as configured when given resolved: never resolved
// here), sorted: an alias of a home in force is never masked over it.
func (n *Node) retiredEngineHomes(c *Config) []string {
	inUse := map[string]bool{}
	for _, homes := range []map[string]string{c.AgentEngineHomes, c.configuredHomes} {
		for _, a := range homes {
			if a != "" {
				inUse[filepath.Clean(a)] = true
			}
		}
	}
	n.homesMu.Lock()
	defer n.homesMu.Unlock()
	var out []string
	for h, twins := range n.homesSeen {
		if !inUse[h] && !slices.ContainsFunc(twins, func(f string) bool { return inUse[f] }) {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return out
}
