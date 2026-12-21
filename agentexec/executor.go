package agentexec

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/tiers"
)

const (
	// DefaultTurnTimeout bounds one agent lease Turn execution unless Grant.TimeoutS overrides it.
	DefaultTurnTimeout = time.Hour
	// DefaultDrainCutoffReserve leaves time before DrainTimeout to flush events and upload meta/log.
	DefaultDrainCutoffReserve = 15 * time.Second
	// DefaultExitProbeTimeout bounds asking spawn-hc how a gone pane ended.
	DefaultExitProbeTimeout = time.Second
	// DefaultUsageAckTimeout bounds the wait for a job's usage acknowledgement.
	DefaultUsageAckTimeout = 2 * time.Minute
	// DefaultPollInterval sets how often running terminals are sampled.
	DefaultPollInterval = 250 * time.Millisecond
	// MaxConsecutiveHerdrErrors aborts a supervised agent job fail-closed if spawn-hc is unreachable.
	MaxConsecutiveHerdrErrors = 5
)

// LocalTerminalName deterministically maps a grant job ID onto a valid single-segment
// node-local Herdr terminal identifier matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
func LocalTerminalName(jobID string) string {
	var b strings.Builder
	b.WriteString("a-")
	for i := 0; i < len(jobID) && b.Len() < 64; i++ {
		c := jobID[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	name := b.String()
	if name == "a-" || !proto.ValidNodeLocalTerminal(name) {
		sum := proto.SHA256Hex([]byte(jobID))
		return "a-" + sum[:16]
	}
	return name
}

// Config configures an agent lease Executor.
type Config struct {
	WorkRoot       string
	ForbiddenRoots []string
	Host           string
	Node           string
	Tier           string
	BootID         string
	NodeID         string // stamped as spawn_node_id: ReconcileDetached never kills another node's panes
	Capacities     map[string]int64
	Engines        map[string]string // optional explicit binary per engine
	Path           string
	Home           string
	PollInterval   time.Duration
	MaxLogBytes    int
	MaxHerdrErrors int

	HerdrSocket string
	Herdr       HerdrAPI // optional injected client (tests)

	// Optional local keep-agent credential leasing. When KeepRoutes names an
	// engine, runtime-2 acquires a per-job Keep lease instead of requiring a
	// static EngineHomes entry for that engine.
	KeepAgentSocket string
	KeepRoutes      map[string]string
	// KeepRouteSkipModelPrefixes lists, per engine, the model prefixes that
	// bypass its Keep route: such a job runs on the engine's pinned
	// EngineHomes entry instead (executor_missing when there is none).
	KeepRouteSkipModelPrefixes map[string][]string
	KeepLeaseTTL               time.Duration // optional lease TTL override (0: DefaultKeepLeaseTTL)

	// Agent runtime 2 (grants with a workspace, AR-5C §4.3).
	//
	// Jail starts engines under bwrap; nil on a node without one, which
	// then runs attended runtime-2 grants only, unjailed.
	Jail *Jail
	// Self is the spawn-node binary agent-wrap runs from ("": this one).
	Self string
	// EngineHomes is one engine home per engine: a login made on this
	// machine, never copied. A runtime-2 grant for an engine without one
	// is refused (executor_missing). Reloadable (UpdateEngineHomes).
	EngineHomes map[string]string
	// HomePins pins each engine home's directory as staged (PinHome): a
	// grant is admitted, and its engine launched, only while the home is
	// still that directory. One missing pins nothing (no check).
	HomePins map[string]HomePin
	// Tiers reserves a job's tmpfs_mb (L0) or scratch_mb (L1) and places
	// its directory under <L1>/spawn-node/agent.
	Tiers *tiers.Tiers
	// Mirrors holds a workspace's base in the node's mirror.
	Mirrors Mirrors
	// Artifacts fetches a grant's context pack (nil: a grant with one
	// fails inputs_missing).
	Artifacts Artifacts
	// Watchdog kills a tier's newest job under W3 or D2.
	Watchdog TierWatchdog
	// TargetCache is the agent-only warm Rust target/ cache directory.
	TargetCache string
	// ToolchainID reports the live synced toolchain channel.
	ToolchainID func() string

	Bridge  *agentobs.TerminalBridge
	Pusher  *agentobs.Pusher
	Cursors *agentobs.CursorStore

	// BlindWindow bounds how long spawn-hc may be unreachable while the
	// agent's own process (pid + start_id) is verifiably alive before a
	// failed terminal.get counts as a strike (0 or above MaxBlindWindow:
	// MaxBlindWindow).
	BlindWindow time.Duration

	ProcessStartID   func(pid int) (string, bool)
	ProcessAlive     func(pid int) bool // kill(pid, 0); nil: this host's
	KillProcessGroup func(pid int, expectedStartID string, sig syscall.Signal) error
	// ReapJobProcesses SIGKILLs every live process of this user whose
	// environment holds all of q.Markers (the launch identity:
	// SPAWN_JOB_ID, SPAWN_JOB_EPOCH, SPAWN_LAUNCH) and reports how many it
	// found; an error when the scan is incomplete, ErrNoProcessScan where
	// the host has no process table to scan. nil: this host's.
	ReapJobProcesses func(q ReapQuery) (int, error)
	// SettleTimeout bounds how long a finished or killed job waits for its
	// agent's confirmed exit before its charges are withheld for good
	// (0: DefaultSettleTimeout).
	SettleTimeout time.Duration
	// PendingLaunchWindow is how long after its record was written a
	// launch whose pane was never seen may still start one (terminal.run
	// in flight): a restart within it never takes an empty listing for
	// its absence (0: RunTerminalTimeout).
	PendingLaunchWindow time.Duration
	// ExitProbeTimeout bounds asking spawn-hc how a pane ended once its
	// process is known gone (0: DefaultExitProbeTimeout).
	ExitProbeTimeout time.Duration
	// UsageAckTimeout bounds the wait for the gateway to acknowledge a
	// job's usage (0: DefaultUsageAckTimeout): a usage endpoint that keeps
	// failing never holds the slot; the usage is then not delivered.
	UsageAckTimeout time.Duration
	// fsOf replaces the filesystem and mount read of directories the
	// executor removes (safedir; tests).
	fsOf safedir.FSIDFunc

	finalizeHook func(j *Job, committed bool) // tests: around the completion commit point
	// LaunchesPath, when set, is where the executor records the launches
	// whose exit is not confirmed (<state>/LaunchesFile), for a restart to
	// reconcile them (ReconcileDetached).
	LaunchesPath string
	// NativeSessionDir, when set, is the private node directory (inside
	// StateDir, masked from the jail) caching verified unattended native
	// session transcripts by content sha256.
	NativeSessionDir string
	// HandoverPath is the PR-C2 hot-reload manifest
	// (<state>/hot-reload-handover.json) written before a SIGUSR2/graceful
	// handover and read by Adopt at the next startup.
	HandoverPath string
	// HandoverGrants returns the signed grants the lease table currently
	// holds, keyed by lease epoch, so PrepareHandover can persist them in
	// the manifest and the restarted process can re-register the leases
	// after Adopt (transparent hot reload). Nil: manifests omit grants.
	HandoverGrants func() map[proto.JobEpoch]proto.SignedGrant
	// SnapshotMaterializer pulls and materializes a grant's
	// snapshot_digest workspace checkpoint before the engine starts
	// (spawn-node#32; wired to cassync by the daemon). Nil: a grant naming
	// a snapshot is refused.
	SnapshotMaterializer SnapshotMaterializer
	// CheckpointPusher captures and pushes a workspace delta at a job /
	// turn boundary (cassync.CaptureAndPushDelta). Nil: no checkpoint push.
	CheckpointPusher CheckpointPusher
	// OnFault is told when a job's exit could not be confirmed and its
	// charges are withheld until restart (Faults lists them).
	OnFault    func()
	Logf       func(format string, a ...any)
	Now        func() time.Time
	OnFinished func(proto.JobEpoch)
}

// Executor launches and supervises `JobKind::Agent` leases via `spawn-hc`.
type Executor struct {
	cfg    Config
	native *nativeStore

	mu         sync.Mutex
	capacities map[string]int64
	used       map[string]int64
	engines    map[string]string
	homes      map[string]string
	pins       map[string]HomePin // the homes' pins (the daemon owns the handles)
	jail       *Jail              // the agent jail in force (nil: none); a reload swaps it with the homes
	keep       *KeepClient        // default UDS keep-agent client when KeepAgentSocket is set

	// live holds every job whose charges are not released: running,
	// settling after its lease ended, or tainted (exit never confirmed:
	// held until restart). Withheld reports those no lease lists.
	live   map[proto.JobEpoch]*Job
	faults []string
	stop   chan struct{} // closed by Close: settling gives up (and taints)
	once   sync.Once

	launchMu sync.Mutex                      // serializes LaunchesFile writes
	launches map[proto.JobEpoch]launchRecord // what LaunchesFile holds (launchMu)

	// PR-C2 hot-reload adoption state (adoptMu): the report and sessions
	// AdoptDetached produced at this boot, the monotonic handover sequence
	// and the handing-over phase the heartbeat reports.
	adoptMu     sync.Mutex
	adoption    *hotreload.Report
	adopted     map[proto.JobEpoch]hotreload.AdoptedSession
	handoverSeq int64
	handingOver bool
}

// New constructs a new Agent Executor.
func New(cfg Config) (*Executor, error) {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.OnFinished == nil {
		cfg.OnFinished = func(proto.JobEpoch) {}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.MaxLogBytes <= 0 {
		cfg.MaxLogBytes = proto.MaxResultLog
	}
	if cfg.MaxHerdrErrors <= 0 {
		cfg.MaxHerdrErrors = MaxConsecutiveHerdrErrors
	}
	if cfg.ProcessStartID == nil {
		cfg.ProcessStartID = processStartID
	}
	if cfg.ProcessAlive == nil {
		cfg.ProcessAlive = processAlive
	}
	if cfg.KillProcessGroup == nil {
		cfg.KillProcessGroup = defaultKillProcessGroup
	}
	if cfg.ReapJobProcesses == nil {
		cfg.ReapJobProcesses = reapJobProcesses
	}
	if cfg.SettleTimeout <= 0 {
		cfg.SettleTimeout = DefaultSettleTimeout
	}
	if cfg.PendingLaunchWindow <= 0 {
		cfg.PendingLaunchWindow = RunTerminalTimeout
	}
	if cfg.ExitProbeTimeout <= 0 {
		cfg.ExitProbeTimeout = DefaultExitProbeTimeout
	}
	if cfg.UsageAckTimeout <= 0 {
		cfg.UsageAckTimeout = DefaultUsageAckTimeout
	}
	if cfg.OnFault == nil {
		cfg.OnFault = func() {}
	}
	if cfg.BlindWindow <= 0 || cfg.BlindWindow > MaxBlindWindow {
		cfg.BlindWindow = MaxBlindWindow
	}
	caps := make(map[string]int64, len(cfg.Capacities))
	for k, v := range cfg.Capacities {
		caps[k] = v
	}
	cfg.KeepRoutes = maps.Clone(cfg.KeepRoutes)
	if cfg.KeepRouteSkipModelPrefixes != nil {
		skips := make(map[string][]string, len(cfg.KeepRouteSkipModelPrefixes))
		for eng, prefixes := range cfg.KeepRouteSkipModelPrefixes {
			skips[eng] = slices.Clone(prefixes)
		}
		cfg.KeepRouteSkipModelPrefixes = skips
	}
	var keepClient *KeepClient
	if cfg.KeepAgentSocket != "" {
		keepClient = NewKeepClient(cfg.KeepAgentSocket)
	}
	e := &Executor{
		cfg:        cfg,
		native:     newNativeStore(cfg.NativeSessionDir, cfg.Now),
		capacities: caps,
		used:       map[string]int64{},
		jail:       cfg.Jail,
		keep:       keepClient,
		live:       map[proto.JobEpoch]*Job{},
		launches:   map[proto.JobEpoch]launchRecord{},
		stop:       make(chan struct{}),
	}
	e.UpdateEngines(cfg.Engines)
	e.UpdateEngineHomes(cfg.EngineHomes, cfg.HomePins)
	return e, nil
}

// UpdateRuntime replaces the engine homes and the jail built and probed
// for them together (config reload): a new grant sees both or neither; a
// running job keeps the home and the jail it started with.
func (e *Executor) UpdateRuntime(homes map[string]string, pins map[string]HomePin, jail *Jail) {
	e.mu.Lock()
	e.homes, e.pins, e.jail = maps.Clone(homes), maps.Clone(pins), jail
	e.mu.Unlock()
}

// EngineHomes is a copy of the engine homes in force.
func (e *Executor) EngineHomes() map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return maps.Clone(e.homes)
}

// Jail is the agent jail in force (nil: none).
func (e *Executor) Jail() *Jail {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.jail
}

// UpdateEngineHomes replaces the engine homes and their pins (config
// reload); a running job keeps the home it started with.
func (e *Executor) UpdateEngineHomes(homes map[string]string, pins map[string]HomePin) {
	e.mu.Lock()
	e.homes, e.pins = maps.Clone(homes), maps.Clone(pins)
	e.mu.Unlock()
}

// UpdateEngines replaces the explicit binary per engine (config reload);
// it applies to the next engine launch, never to a running one.
func (e *Executor) UpdateEngines(engines map[string]string) {
	m := make(map[string]string, len(engines))
	for k, v := range engines {
		m[k] = v
	}
	e.mu.Lock()
	e.engines = m
	e.mu.Unlock()
}

// UpdateCapacities updates runtime slot limits (e.g. after engine readiness probes).
func (e *Executor) UpdateCapacities(caps map[string]int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.capacities = make(map[string]int64, len(caps))
	for k, v := range caps {
		e.capacities[k] = v
	}
}

func (e *Executor) herdrClient() (HerdrAPI, error) {
	c, _, err := e.herdrEndpoint()
	return c, err
}

// herdrEndpoint is the spawn-hc client and the socket it speaks over (""
// for an injected client).
func (e *Executor) herdrEndpoint() (HerdrAPI, string, error) {
	if e.cfg.Herdr != nil {
		return e.cfg.Herdr, "", nil
	}
	sock := e.cfg.HerdrSocket
	if sock == "" {
		cands := DiscoverHerdrSockets(os.Environ())
		if len(cands) == 0 {
			return nil, "", errors.New("no spawn-hc socket available")
		}
		sock = cands[0]
	} else if err := verifySocketOwnerAndMode(sock, false); err != nil {
		return nil, "", err
	}
	return NewHerdrClient(sock), sock, nil
}

// reserve takes the grant's slots and, in the same critical section, the
// engine's configured binary: admission and the binary it launches come
// from one configuration generation, whatever a reload swaps in later.
func (e *Executor) reserve(cost map[string]int64, engine string) (map[string]int64, string, error) {
	charges := make(map[string]int64)
	for k, v := range cost {
		if v > 0 {
			charges[k] = v
		}
	}
	eKey := "agent_" + engine

	e.mu.Lock()
	defer e.mu.Unlock()
	// Always enforce the engine pool quota if configured, even if grant overrides Cost with agent_session.
	if engineTotal, hasEnginePool := e.capacities[eKey]; hasEnginePool {
		if engineTotal <= 0 {
			return nil, "", fmt.Errorf("%w: engine pool %s unavailable", heartbeat.ErrRefused, eKey)
		}
		if charges[eKey] == 0 {
			charges[eKey] = 1
		}
	} else if len(charges) == 0 {
		charges["agent_session"] = 1
	}

	for k, need := range charges {
		total, ok := e.capacities[k]
		if !ok || total <= 0 || e.used[k]+need > total {
			return nil, "", fmt.Errorf("%w: no free slot in %s", heartbeat.ErrRefused, k)
		}
	}
	for k, need := range charges {
		e.used[k] += need
	}
	return charges, e.engines[engine], nil
}

func (e *Executor) release(charges map[string]int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, n := range charges {
		e.used[k] -= n
		if e.used[k] <= 0 {
			delete(e.used, k)
		}
	}
}

// Start validates an agent grant, confines its workdir, reserves its pool slot, and starts supervision.
func (e *Executor) Start(g *proto.Grant, resultDir string) (leases.Job, error) {
	if g == nil || g.Kind != proto.JobKindAgent {
		return nil, fmt.Errorf("%w: unsupported kind %q", heartbeat.ErrRefused, g.Kind)
	}
	in, err := proto.ParseAgentGrantInputs(g.Inputs)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	if err := proto.CheckGrantEnvForKind(proto.JobKindAgent, g.Env); err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	// An unattended (oneshot) grant runs only in a workspace, jailed:
	// never in runtime 1, whatever the jail's state (a failed rebuild
	// leaves none). A snapshot_digest grant restores its workspace via
	// cassync and is runtime 2 even without a git workspace spec.
	if in.StructuredDriver && in.Workspace == nil && in.SnapshotDigest == "" {
		return nil, refuse("structured agents require a workspace or snapshot")
	}
	if in.PromptMode == "oneshot" &&
		((in.Workspace == nil && in.SnapshotDigest == "") || e.Jail() == nil) {
		return nil, refuse("%s: an unattended (oneshot) grant needs a workspace/snapshot and the agent jail", proto.UnreadyExecutorMissing)
	}
	if in.Workspace != nil || in.SnapshotDigest != "" {
		j, err := e.startRuntime2(g, in, resultDir)
		if err != nil {
			return nil, err
		}
		if !in.StructuredDriver {
			// Human-interactive runtime-2 jobs keep the herdr PTY path.
			// Structured jobs are supervised over direct pipes with no
			// spawn-hc dependency (j.client stays nil).
			client, sock, err := e.herdrEndpoint()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
			}
			j.client = client
			j.r2.herdrSock = sock
		}
		go j.run()
		return j, nil
	}
	if e.Jail() != nil {
		// Runtime 1 runs the engine in place, unjailed: never on a node
		// that jails its engines.
		return nil, fmt.Errorf("%w: a jailed node runs agent grants with a workspace only", heartbeat.ErrRefused)
	}
	workDir, err := e.resolveWorkDir(g, in)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	client, err := e.herdrClient()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	charges, bin, err := e.reserve(g.Cost, in.Engine)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(resultDir, 0o700); err != nil {
		e.release(charges)
		return nil, err
	}
	j := e.newJob(g, in, resultDir, workDir, charges, bin)
	j.client = client
	go j.run()
	return j, nil
}

func (e *Executor) newJob(g *proto.Grant, in proto.AgentGrantInputs, resultDir, workDir string, charges map[string]int64, bin string) *Job {
	localTerm := in.Terminal
	if localTerm == "" {
		localTerm = LocalTerminalName(g.JobID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var lost0 uint64
	if e.cfg.Pusher != nil {
		lost0 = e.cfg.Pusher.UsageLost(localTerm)
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:]) // crypto/rand never fails (Go 1.24+)
	j := &Job{
		launch:     hex.EncodeToString(nonce[:]),
		usageLost0: lost0,
		e:          e,
		g:          g,
		in:         in,
		dir:        resultDir,
		workDir:    workDir,
		localTerm:  localTerm,
		charges:    charges,
		engineBin:  bin,
		ctx:        ctx,
		cancel:     cancel,
		drainCh:    make(chan struct{}),
		done:       make(chan struct{}),
		started:    e.cfg.Now(),
		code:       -1,
		phase:      proto.PhaseFetching,
		logBuf:     boundedTailBuffer{max: e.cfg.MaxLogBytes},
	}
	e.mu.Lock()
	e.live[proto.JobEpoch{JobID: g.JobID, LeaseEpoch: g.LeaseEpoch}] = j
	e.mu.Unlock()
	return j
}

// Job is one active supervised `JobKind::Agent` lease implementing leases.Job,
// leases.Canceler, leases.PhaseProvider, and leases.Drainer.
type Job struct {
	e         *Executor
	g         *proto.Grant
	in        proto.AgentGrantInputs
	client    HerdrAPI
	dir       string
	workDir   string
	localTerm string
	charges   map[string]int64
	engineBin string // agent_engines[engine] when the slot was reserved ("": PATH)
	r2        *r2    // runtime 2 (a workspace grant); nil: runtime 1

	launch string // the launch identity's nonce (SPAWN_LAUNCH, label spawn_launch)
	// launchedMs is when the launch was first recorded (UTC unix ms; mu).
	launchedMs int64
	parked     bool // engine charge returned while its lease remains live (e.mu)
	tainted    bool // exit unconfirmed: charges withheld until restart (e.mu)

	// terminal.run runs on its own (runCtx, not j.ctx): spawn-hc goes on
	// with a request whose client left, so its outcome orders the
	// reconciliation. runDone is nil until it is sent, closed once it
	// returned (runAddr, runErr under mu).
	runDone      chan struct{}
	runCancel    context.CancelFunc
	settleOnce   sync.Once
	settled      bool // the agent's exit was confirmed (settleOnce)
	runAddr      string
	runErr       error
	minStartTick uint64 // /proc ticks just before terminal.run, less slack (0: none)
	usageLost0   uint64 // Pusher.UsageLost of the terminal at start
	usageFailed  bool   // usage evicted, refused or unacknowledged: no completed result
	// agentReturnReady: the exit confirmed, the usage drained,
	// acknowledged and usage.acked written. Only then may the result
	// carry the hand-back (agent_return), whatever is on disk.
	agentReturnReady bool
	// finalized (mu): the run committed to its completed result (usage.acked
	// written next); a Cancel after it changes nothing.
	finalized bool

	ctx       context.Context
	cancel    context.CancelFunc
	drainOnce sync.Once
	drainCh   chan struct{}
	done      chan struct{}
	started   time.Time

	mu            sync.Mutex
	reason        string
	phase         proto.LeasePhase
	code          int
	drainDeadline time.Time
	herdrAddr     string
	herdrPID      int
	herdrStartID  string
	herdrExited   bool
	exitSignal    *int      // the signal that ended the pane (spawn-hc), nil when none
	settledExit   *int      // the exit code spawn-hc reported to the settle, nil when none
	herdrStruck   bool      // supervision ended on spawn-hc failing (mu): no probe of the end
	lostReason    string    // spawn-hc's reason for the pane's end ("" when none given)
	blindUntil    time.Time // blind deadline while spawn-hc is unreachable and the local process verified alive (zero: not blind)
	seq           uint64
	lastScreenDig string
	lastScreenTxt string
	latestKey     string
	nativeSessID  string
	// lastSnapshotDigest is the D6 workspace snapshot the boundary
	// checkpoint last pushed for this job (PR-C2 resume).
	lastSnapshotDigest string
	// adopted marks a Job re-attached by Executor.Adopt at startup (the
	// surviving detached pane is supervised by runAdopted, never re-launched).
	adopted bool

	// Turn-boundary checkpoint state (PR-C2 finding #4): cpSeq is the
	// monotonic per-job TurnSeq assigned to the next real turn boundary
	// (seeded from the handover manifest on adoption); the serial worker
	// pushes each queued boundary in order through CheckpointPusher.
	cpMu          sync.Mutex
	cpSeq         uint64
	cpLastEventID string
	cpAtMs        int64
	cpOnce        sync.Once
	cpCh          chan cpBoundary
	cpWG          sync.WaitGroup

	logBuf boundedTailBuffer
}

// Done closes once the job finishes, flushes events, and writes its result metadata.
func (j *Job) Done() <-chan struct{} { return j.done }

// JobDir is a runtime-2 job's directory ("" for another job): the lease
// records it, so a restart finds its usage acknowledgement on a root
// since removed from l1_roots.
func (j *Job) JobDir() string {
	if j.r2 == nil {
		return ""
	}
	return j.r2.dir
}

// Pgid returns 0 because agent subprocesses are owned inside detached spawn-hc PTYs;
// Cancel implements direct kill retries plus OS PID/process-group SIGTERM/SIGKILL fallback.
func (j *Job) Pgid() int { return 0 }

// ExitCode returns the final process exit status (-1 before finish or on abort).
func (j *Job) ExitCode() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.code
}

// Phase reports the current agent execution stage mapped to the closed wire enum.
func (j *Job) Phase() proto.LeasePhase {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.phase
}

func (j *Job) setPhase(p proto.LeasePhase) {
	j.mu.Lock()
	j.phase = p
	j.mu.Unlock()
}

func (j *Job) getReason() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.reason
}

// Cancel terminates the job for reason (fenced, self_fenced, revoked, drain_timeout).
func (j *Job) Cancel(reason string) {
	j.mu.Lock()
	if j.finalized {
		j.mu.Unlock()
		return // the run already committed to its completed result
	}
	if j.reason == "" {
		j.reason = reason
	}
	j.mu.Unlock()
	j.cancel()
	j.forceTerminate()
}

func (j *Job) forceTerminate() { j.forceTerminateCtx(context.Background()) }

// forceTerminateCtx is forceTerminate with its spawn-hc calls bounded by
// ctx too (a settle's deadline or shutdown).
func (j *Job) forceTerminateCtx(ctx context.Context) {
	j.mu.Lock()
	addr := j.herdrAddr
	pid := j.herdrPID
	startID := j.herdrStartID
	exited := j.herdrExited
	j.mu.Unlock()

	if exited {
		return
	}
	if addr != "" && j.client != nil {
		for attempt := 0; attempt < 3; attempt++ {
			kCtx, kCancel := context.WithTimeout(ctx, 400*time.Millisecond)
			err := j.client.KillTerminal(kCtx, addr)
			kCancel()
			if err == nil {
				return
			}
			if attempt < 2 && !sleepCtx(ctx, 100*time.Millisecond) {
				return
			}
		}
	}
	j.mu.Lock()
	exitedNow := j.herdrExited
	if j.herdrPID > 1 {
		pid = j.herdrPID
		startID = j.herdrStartID
	}
	j.mu.Unlock()
	if !exitedNow && pid > 1 && startID != "" {
		_ = j.e.cfg.KillProcessGroup(pid, startID, syscall.SIGTERM)
		sleepCtx(ctx, 300*time.Millisecond) // the SIGKILL follows either way
		_ = j.e.cfg.KillProcessGroup(pid, startID, syscall.SIGKILL)
	}
}

// RequestDrain initiates cooperative Epoch Drain so the agent winds down
// cleanly at a Turn boundary before deadline instead of aborting mid-Turn.
func (j *Job) RequestDrain(deadline time.Time) {
	j.drainOnce.Do(func() {
		j.mu.Lock()
		j.drainDeadline = deadline
		j.mu.Unlock()
		close(j.drainCh)
	})
}

func (j *Job) logf(format string, a ...any) {
	j.e.cfg.Logf("agent %s@%d: "+format, append([]any{j.g.JobID, j.g.LeaseEpoch}, a...)...)
}

func (j *Job) appendLog(line string) {
	if line == "" {
		return
	}
	j.mu.Lock()
	j.logBuf.Append(line)
	j.mu.Unlock()
}

func (j *Job) buildWorkerEnv(tmpDir string) ([]string, map[string]string, error) {
	envMap := map[string]string{
		"LANG":                 "C.UTF-8",
		"TERM":                 "xterm-256color",
		"SPAWN_AGENT_TERMINAL": j.localTerm,
		"SPAWN_AGENT_ENGINE":   j.in.Engine,
		"SPAWN_JOB_ID":         j.g.JobID,
		"SPAWN_JOB_EPOCH":      strconv.FormatUint(j.g.LeaseEpoch, 10),
		"TMPDIR":               tmpDir,
	}
	if j.e.cfg.Path != "" {
		envMap["PATH"] = j.e.cfg.Path
	} else if p := os.Getenv("PATH"); p != "" {
		envMap["PATH"] = p
	}
	if j.e.cfg.Home != "" {
		envMap["HOME"] = j.e.cfg.Home
	} else if h := os.Getenv("HOME"); h != "" {
		envMap["HOME"] = h
	}
	if j.r2 != nil {
		j.r2Env(envMap)
	}
	for k, v := range j.g.Env {
		envMap[k] = v
	}
	applyClaudeEnvDefaults(envMap, j.in.Engine, j.engineBin)
	if err := j.applyKeepEnv(envMap); err != nil {
		return nil, nil, err
	}
	// The launch identity the reaper matches: set last, so no grant env
	// can borrow another job's.
	for _, kv := range j.markers() {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}

	envList := make([]string, 0, len(envMap))
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if envMap[k] != "" {
			envList = append(envList, k+"="+envMap[k])
		}
	}
	if err := CheckZeroDatabaseEnv(envList); err != nil {
		return nil, nil, err
	}
	return envList, envMap, nil
}

func (j *Job) engineArgv() []string {
	args := []string{EngineBinary(j.in.Engine, j.engineBin)}
	if j.in.Model != "" {
		args = append(args, "--model", j.in.Model)
	}
	if j.in.ResumeNativeSessionID != "" {
		j.mu.Lock()
		j.nativeSessID = j.in.ResumeNativeSessionID
		j.mu.Unlock()
		args = append(args, "--resume", j.in.ResumeNativeSessionID)
	}
	return args
}

func (j *Job) emitObservation(fidelity, eventKind, summary string, origins []string, meta map[string]any) {
	if j.e.cfg.Pusher == nil {
		return
	}
	ev, ok := j.observation(fidelity, eventKind, summary, origins, meta)
	if !ok {
		return
	}
	kept, err := j.e.cfg.Pusher.EnqueueKept(j.localTerm, fidelity, ev.SourceEventID, ev)
	if err != nil {
		j.logf("enqueue event: %v", err)
		return
	}
	if !kept {
		return // evicted at once (a queue full of protected events): never the job's latest
	}
	j.mu.Lock()
	j.latestKey = ev.SourceEventID
	j.mu.Unlock()
}

// observation builds the job's next observed event.
func (j *Job) observation(fidelity, eventKind, summary string, origins []string, meta map[string]any) (proto.AgentEventEntry, bool) {
	j.mu.Lock()
	j.seq++
	seq := j.seq
	ns := j.nativeSessID
	j.mu.Unlock()

	var metaRaw json.RawMessage
	if len(meta) > 0 {
		if b, err := json.Marshal(meta); err == nil {
			metaRaw = b
		}
	}
	ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
		BootID:          j.e.cfg.BootID,
		Terminal:        j.localTerm,
		Engine:          j.in.Engine,
		NativeSessionID: ns,
		Fidelity:        fidelity,
		Origins:         origins,
		EventKind:       eventKind,
		Summary:         summary,
		ObservedAtMs:    j.e.cfg.Now().UnixMilli(),
		Metadata:        metaRaw,
		Seq:             seq,
	})
	if err != nil {
		j.logf("build event: %v", err)
		return proto.AgentEventEntry{}, false
	}
	return ev, true
}

// emitDrainHandoff queues the drain_handoff event as a tracked, protected
// one (never evicted; a queue full of protected events is flushed for a
// slot first, within handoffRoomWait and j.ctx). It returns the event's
// key, id and ack ("": not queued).
func (j *Job) emitDrainHandoff() (key string, id uint64, ack <-chan bool) {
	p := j.e.cfg.Pusher
	ev, ok := j.observation("control_only", "drain_handoff", "graceful epoch drain handoff", []string{"spawn_control"},
		map[string]any{"handoff_reason": "drain"})
	if !ok {
		return "", 0, nil
	}
	for attempt := 0; ; attempt++ {
		id, ack, ok, err := p.TryEnqueueProtected(j.localTerm, "control_only", ev.SourceEventID, ev)
		if err != nil {
			j.logf("enqueue drain_handoff: %v", err)
			return "", 0, nil
		}
		if ok {
			return ev.SourceEventID, id, ack
		}
		if attempt > 0 {
			j.logf("drain_handoff: no room on the terminal's queue")
			return "", 0, nil
		}
		ctx, cancel := context.WithTimeout(j.ctx, min(j.e.cfg.UsageAckTimeout, handoffRoomWait))
		err = p.FlushForProtectedRoom(ctx, j.localTerm, p.QueueCap())
		cancel()
		if err != nil {
			j.logf("drain_handoff: no room on the terminal's queue: %v", err)
			return "", 0, nil
		}
	}
}

// handoffRoomWait bounds the wait for a slot for drain_handoff.
const handoffRoomWait = 3 * time.Second

func (j *Job) run() {
	defer func() {
		// The slot, scratch and watchdog registration outlive the pane:
		// released on a confirmed exit, withheld for good otherwise.
		if j.r2 != nil && j.r2.tailer != nil {
			j.r2.tailer.Close() // no poll after the run's last
		}
		settled := j.ensureSettled()
		if j.r2 != nil {
			j.e.commitTargetSeed(OutDir(j.r2.dir))
		}
		if settled {
			j.e.forget(j)
			j.r2Done()
		} else {
			j.e.taint(j)
		}
		j.finishKeepLease()
		close(j.done)
		r := j.getReason()
		if r != leases.KillFenced && r != leases.KillRevoked && r != leases.KillDrainTimeout {
			j.e.cfg.OnFinished(proto.JobEpoch{JobID: j.g.JobID, LeaseEpoch: j.g.LeaseEpoch})
		}
	}()
	j.startKeepRenew()

	tmpDir := filepath.Join(j.workDir, ".tmp")
	if j.r2 == nil {
		_ = os.MkdirAll(tmpDir, 0o700)
	}
	var (
		exitCode *int
		wrapErr  string
		handoff  *result.AgentHandoff
	)
	// A Keep route with no entry to serve the job ends it here, no engine (and
	// no bwrap) launched; a refused one-shot run fails over once.
	exhausted := func() bool {
		if j.r2 == nil || j.r2.quotaS == "" {
			return false
		}
		route := j.e.keepRouteFor(j.in.Engine, j.in.Model)
		msg := "keep route " + route + ": no entry left; no engine launched"
		if j.r2.keepRetried {
			msg = "keep route " + route + ": no usable entry left after failover"
		}
		j.appendLog(msg)
		j.finishResult(nil, result.WrapQuotaExhausted, nil)
		return true
	}
	for {
		if exhausted() {
			return
		}
		start := j.e.cfg.Now()
		var done bool
		if exitCode, wrapErr, handoff, done = j.runAttempt(tmpDir); done {
			return
		}
		if !j.keepFailover(exitCode, wrapErr, j.e.cfg.Now().Sub(start)) {
			break
		}
	}
	if exhausted() {
		return // the failover found no other entry: the job ends as quota exhausted
	}

	j.setPhase(proto.PhaseCollecting)
	// The agent's exit is confirmed first (a timeout, drain or cancel only
	// asked for it): until then the engine may still write its transcript.
	// Unconfirmed, nothing claims its usage delivered or its work returned.
	usageComplete := true
	if !j.ensureSettled() {
		j.appendLog("the agent's exit was not confirmed: no usage delivered, no work returned")
		j.usageFailed = true
		usageComplete = false
		handoff = nil // no drain hand-off of an agent that may still run
		if j.getReason() == "" {
			wrapErr = result.WrapSandboxFailed
		}
	} else if j.r2 != nil {
		// The run is over: its last message too, the whole transcript read
		// and acknowledged before anything claims it delivered.
		usageComplete = j.drainUsage()
	}
	// What spawn-hc told the settle of the pane's end (it may have ended
	// only after the last poll): its exit code stands for a run that ended
	// on its own or was lost (a kill's or a drain's result carries none).
	lost := abnormalEnd(j.lost())
	if exitCode == nil && (lost || (wrapErr == "" && j.getReason() == "")) {
		exitCode = j.endExit()
	}
	if lost {
		// The pane was lost (seen at the last poll or only while settling):
		// never a drain hand-off nor a completed run.
		handoff = nil
		if j.getReason() == "" {
			wrapErr = result.WrapSandboxFailed
		}
	}
	// The result's wire (upstream ResultMeta::validate): an exit status
	// 0..255 or a signal 1..128, never both. Checked before the commit
	// point: a run with an outcome the wire cannot carry is no completed
	// run (no usage.acked, no agent_return); a kill reason stands.
	if exitCode != nil && j.signal() != nil {
		exitCode = nil
	}
	badExit := exitCode != nil && !validExit(*exitCode)
	if s := j.signal(); badExit || (s != nil && !validSignal(*s)) {
		j.appendLog(fmt.Sprintf("the pane's outcome is out of range (exit %v, signal %v): no outcome", fmtOutcome(exitCode), fmtOutcome(s)))
		if badExit {
			exitCode = nil
		} else {
			j.clearSignal()
		}
		if j.getReason() == "" {
			wrapErr, handoff = result.WrapSandboxFailed, nil
		}
	}
	if wrapErr == "" && j.getReason() == "" && exitCode == nil && j.signal() == nil {
		// spawn-hc reported the pane finished with neither an exit code
		// nor a signal: no outcome to publish, none is made up. A pane an
		// external terminal.kill ended is no sandbox fault.
		j.appendLog("the pane ended without an exit code or a signal: no outcome")
		wrapErr, handoff = result.WrapSandboxFailed, nil
		if j.paneKilled() {
			wrapErr = result.WrapPaneKilled
		}
	}
	if j.e.cfg.Pusher != nil {
		usedUsage := j.r2 != nil && j.r2.usageSent && !j.usageFailed
		if usedUsage {
			// The result is published only once the gateway acknowledged
			// every usage entry, so the cost fold has seen each message
			// before the job is consumed. A fence, revocation or drain
			// timeout ends the wait (cancelling j.ctx): the lease is then
			// killed and its result dropped. Usage evicted or refused is
			// never claimed delivered: the result is a sandbox failure
			// without agent_return.
			if err := j.awaitUsageAck(); err != nil {
				j.appendLog("usage not delivered: " + err.Error())
				j.usageFailed = true
			} else if j.r2.agyTailer != nil && j.e.cfg.Pusher.LastQueuedID(j.localTerm) > j.r2.lastUsageID {
				flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
				if err := j.e.cfg.Pusher.FlushTerminal(flushCtx, j.localTerm); err != nil && j.getReason() == "" {
					j.logf("flush trailing agy events on finish: %v", err)
				}
				flushCancel()
			}
		}
		// drain_handoff is the handoff's latest key only once the gateway
		// acknowledged it (its ack true): never one evicted, refused or not
		// delivered in time. Its wait is bounded independently of billing
		// usage so repeated control-event refusals never discard a graceful
		// handoff after billing has settled.
		if handoff != nil && handoff.HandoffReason == "drain" && !j.usageFailed {
			handoffKey, handoffID, handoffAck := j.emitDrainHandoff()
			if handoffID != 0 {
				handoffTimeout := handoffRoomWait
				if j.e.cfg.UsageAckTimeout > 0 && j.e.cfg.UsageAckTimeout < handoffTimeout {
					handoffTimeout = j.e.cfg.UsageAckTimeout
				}
				hCtx, hCancel := context.WithTimeout(j.ctx, handoffTimeout)
				if err := j.e.cfg.Pusher.FlushThrough(hCtx, j.localTerm, handoffID); err != nil && j.getReason() == "" {
					j.logf("flush drain_handoff: %v", err)
				}
				hCancel()
			}
			if handoffAck != nil {
				select {
				case ok := <-handoffAck:
					if ok {
						j.mu.Lock()
						j.latestKey = handoffKey
						j.mu.Unlock()
					} else {
						j.logf("drain_handoff not delivered: the handoff names the job's last event before it")
					}
				default:
					j.logf("drain_handoff not acknowledged in time: the handoff names the job's last event before it")
				}
			}
		} else if !usedUsage {
			flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
			if err := j.e.cfg.Pusher.FlushTerminal(flushCtx, j.localTerm); err != nil && j.getReason() == "" {
				j.logf("flush events on finish: %v", err)
			}
			flushCancel()
		}
		if handoff != nil {
			j.mu.Lock()
			handoff.LatestKey = j.latestKey
			j.mu.Unlock()
		}
	}
	if j.r2 != nil && usageComplete && !j.usageFailed && wrapErr == "" && !abnormalEnd(j.lost()) && j.finalize() {
		// Durably, before the result: a restart recovers a hand-back only
		// once its usage was read to the end and delivered, and only of a
		// run nothing (a kill reason, a loss, a drain, a sandbox failure)
		// ended: a crash before meta.json never turns one into a completed
		// result.
		if err := markUsageAcked(j.r2.dir); err != nil {
			j.appendLog("usage acknowledgement not recorded: " + err.Error())
			j.usageFailed = true
		} else {
			j.agentReturnReady = true // settled (usageComplete), drained, acknowledged
		}
	}
	j.finishResult(exitCode, wrapErr, handoff)
}

// runAttempt builds a run's environment and launch, starts it and
// supervises its pane to its end. done reports the attempt wrote the job's
// result itself (its exit was never confirmed, or the launch failed).
func (j *Job) runAttempt(tmpDir string) (exitCode *int, wrapErr string, handoff *result.AgentHandoff, done bool) {
	_, envMap, err := j.buildWorkerEnv(tmpDir)
	if err != nil {
		j.appendLog("env error: " + err.Error())
		j.finishResult(nil, result.WrapSandboxFailed, nil)
		return nil, "", nil, true
	}
	if j.in.StructuredDriver {
		return j.runStructuredAttempt(tmpDir, envMap)
	}
	var argv []string
	if j.r2 != nil {
		if argv, err = j.r2Argv(envMap); err != nil {
			j.appendLog("workspace: " + err.Error())
			j.finishResult(nil, r2ArgvWrapError(err), nil)
			return nil, "", nil, true
		}
	} else {
		argv = j.engineArgv()
	}
	req := RunTerminalReq{
		Argv: argv,
		Cwd:  j.workDir,
		Cols: 200,
		Rows: 120,
		Labels: map[string]string{
			herdrJobIDLabel:    j.g.JobID,
			"spawn_job_epoch":  strconv.FormatUint(j.g.LeaseEpoch, 10),
			"spawn_launch":     j.launch,
			herdrOwnerLabel:    "spawn",
			herdrTerminalLabel: j.localTerm,
			"spawn_engine":     j.in.Engine,
		},
		Env: envMap,
	}
	if j.e.cfg.NodeID != "" {
		req.Labels["spawn_node_id"] = j.e.cfg.NodeID
	}
	if t := procTicksNow(); t > launchSlackTicks {
		j.minStartTick = t - launchSlackTicks
	}
	// Recorded durably before anything can start: a crash from here on
	// leaves a launch the next start reconciles.
	j.mu.Lock()
	j.launchedMs = j.e.cfg.Now().UTC().UnixMilli()
	j.mu.Unlock()
	if err := j.persistLaunch(); err != nil {
		j.appendLog("record the launch: " + err.Error())
		j.finishResult(nil, result.WrapSandboxFailed, nil)
		return nil, "", nil, true
	}
	runCtx, runCancel := context.WithTimeout(context.Background(), RunTerminalTimeout)
	j.runCancel = runCancel
	j.runDone = make(chan struct{})
	go func() {
		addr, err := j.client.RunTerminal(runCtx, req)
		runCancel()
		j.mu.Lock()
		j.runAddr, j.runErr = addr, err
		j.mu.Unlock()
		close(j.runDone)
	}()
	var addr string
	select {
	case <-j.runDone:
		j.mu.Lock()
		addr, err = j.runAddr, j.runErr
		j.mu.Unlock()
	case <-j.ctx.Done():
		// The request goes on in spawn-hc: settle reconciles its outcome
		// (and kills what it started) before any result is written.
		j.appendLog("lease ended while terminal.run was in flight")
		j.finishEarly("")
		return nil, "", nil, true
	}
	if err != nil {
		j.appendLog("spawn-hc terminal.run failed: " + err.Error())
		j.finishEarly(result.WrapSandboxFailed)
		return nil, "", nil, true
	}
	j.mu.Lock()
	j.herdrAddr = addr
	j.mu.Unlock()
	j.notePersist()
	if j.ctx.Err() != nil {
		j.forceTerminate()
		j.finishEarly("")
		return nil, "", nil, true
	}
	j.setPhase(proto.PhaseRunning)
	j.appendLog("started terminal " + addr + " (" + j.in.Engine + ")")
	j.emitObservation("control_only", "turn_started", "started "+j.in.Engine+" on "+j.localTerm, []string{"spawn_control"}, map[string]any{
		"job_id":      j.g.JobID,
		"lease_epoch": j.g.LeaseEpoch,
	})

	if !j.in.StructuredDriver && j.in.InitialPrompt != "" && (j.r2 == nil || !j.r2.unattended) {
		if err := j.client.SendText(j.ctx, addr, j.in.InitialPrompt); err != nil {
			j.appendLog("initial prompt send failed: " + err.Error())
		}
	}

	turnTimeout := DefaultTurnTimeout
	if j.g.TimeoutS > 0 {
		turnTimeout = time.Duration(j.g.TimeoutS) * time.Second
	} else if j.in.TurnTimeoutS > 0 {
		turnTimeout = time.Duration(j.in.TurnTimeoutS) * time.Second
	}
	turnTimer := time.NewTimer(turnTimeout)
	defer turnTimer.Stop()

	ticker := time.NewTicker(j.e.cfg.PollInterval)
	defer ticker.Stop()

	var (
		drainTimer           *time.Timer
		drainTimerC          <-chan time.Time
		consecutiveGetErrors int
		outage               = blindGuard{window: j.e.cfg.BlindWindow}
		blindWake            blindTimer
	)

	sampleTerminal := func() (done bool, code *int, aborted bool) {
		callCtx, cancelCall := j.blindCall(&outage)
		callStart := j.e.cfg.Now()
		info, err := j.client.GetTerminal(callCtx, addr)
		cancelCall()
		if err == nil && info.Alive && info.Exit == nil && info.PID <= 0 {
			err = errNoPID // definite: never clears strikes or an outage
		}
		if err != nil {
			if !j.herdrOutage(&outage, callStart, err) {
				return false, nil, false // blind: tolerated, no strike
			}
			consecutiveGetErrors++
			j.logf("terminal.get failed (%d/%d): %v", consecutiveGetErrors, j.e.cfg.MaxHerdrErrors, err)
			if consecutiveGetErrors >= j.e.cfg.MaxHerdrErrors {
				j.appendLog(fmt.Sprintf("spawn-hc unreachable after %d terminal.get failures: %v", consecutiveGetErrors, err))
				return true, nil, true
			}
			return false, nil, false
		}
		consecutiveGetErrors = 0
		j.herdrAnswered(&outage)
		if info.Alive && info.Exit == nil && info.PID > 1 {
			j.mu.Lock()
			needProbe := j.herdrPID != info.PID || j.herdrStartID == ""
			j.mu.Unlock()
			if needProbe {
				sid, ok := j.e.cfg.ProcessStartID(info.PID)
				j.mu.Lock()
				j.herdrPID = info.PID
				if ok {
					j.herdrStartID = sid
				} else {
					j.herdrStartID = ""
				}
				j.mu.Unlock()
				j.notePersist()
			}
		}
		if txt, rerr := j.readScreen(addr); rerr == nil && txt != "" {
			dig := agentobs.DigestScreen(txt)
			j.mu.Lock()
			changed := dig != j.lastScreenDig
			var delta string
			if changed {
				delta = screenDelta(j.lastScreenTxt, txt)
				j.lastScreenDig = dig
				j.lastScreenTxt = txt
			}
			j.mu.Unlock()
			if changed {
				if delta != "" {
					j.appendLog(delta)
				}
				tailSummary := agentobs.TailUTF8(agentobs.RedactString(txt), agentobs.MaxSummaryBytes)
				j.emitObservation("screen_only", "output_delta", tailSummary, []string{"herdr_pty"}, map[string]any{
					"screen_digest": dig,
				})
			}
		}
		if !info.Alive || info.Exit != nil {
			j.mu.Lock()
			j.herdrExited = true
			j.mu.Unlock()
			// spawn-hc's reason stands with an exit code too (server_stop,
			// host_shutdown, killed come with one).
			j.mu.Lock()
			j.lostReason = info.Reason
			j.mu.Unlock()
			if info.Reason != "" {
				j.appendLog("spawn-hc: the pane ended: " + info.Reason)
			}
			if info.Exit != nil && info.Signal != nil {
				j.noteConflict(info)
				return true, nil, false
			}
			if info.Exit != nil {
				c := *info.Exit
				return true, &c, false
			}
			// Ended without an exit code (a signal, spawn-hc lost the
			// holder, or a bare "not alive"): none is made up; with no
			// signal either, the run has no outcome.
			if info.Signal != nil {
				sig := *info.Signal
				j.mu.Lock()
				j.exitSignal = &sig
				j.mu.Unlock()
			}
			return true, nil, false
		}
		return false, nil, false
	}

	// poll samples the terminal once; it reports whether supervision ends.
	poll := func() bool {
		finished, c, aborted := sampleTerminal()
		j.pollTailUsage()
		blindWake.arm(&outage, j.e.cfg.Now())
		if !finished {
			return false
		}
		if aborted {
			j.mu.Lock()
			j.herdrStruck = true
			j.mu.Unlock()
			exitCode = nil
			wrapErr = result.WrapSandboxFailed
			j.forceTerminate()
			return true
		}
		exitCode = c
		if abnormalEnd(j.lost()) {
			// The pane was lost, not finished (draining or not): no
			// drain_completed hand-off claims it.
			if drainTimer != nil {
				drainTimer.Stop()
				drainTimer, drainTimerC = nil, nil
			}
			if j.getReason() == "" {
				wrapErr = result.WrapSandboxFailed
			}
		}
		if drainTimer != nil {
			drainTimer.Stop()
			handoff = j.drainHandoff("drain_completed")
		}
		return true
	}

loop:
	for {
		select {
		case <-j.ctx.Done():
			break loop

		case <-turnTimer.C:
			j.mu.Lock()
			if j.reason == "" {
				j.reason = "timed_out"
			}
			j.mu.Unlock()
			j.forceTerminate()
			break loop

		case <-j.drainCh:
			if drainTimer == nil {
				drainTimer = time.NewTimer(j.drainWait())
				drainTimerC = drainTimer.C
			}

		case <-drainTimerC:
			// A pane already ended (lost, maybe) is no drain hand-off.
			if poll() {
				break loop
			}
			exitCode = nil
			wrapErr = result.WrapAgentDrained
			// drain_handoff is observed once the settle stands it (no loss).
			handoff = j.drainHandoff("drain")
			j.forceTerminate()
			break loop

		case <-ticker.C:
			if poll() {
				break loop
			}
		case <-blindWake.C: // the blind deadline: Blind ends, no strike; the next poll decides
			j.blindExpired(&outage)
			blindWake.stop()
		}
	}
	blindWake.stop()
	j.setBlind(time.Time{}) // supervision stopped: no longer riding anything out

	if drainTimer != nil {
		drainTimer.Stop()
	}

	return exitCode, wrapErr, handoff, false
}

func r2ArgvWrapError(err error) string {
	var ae *artifacts.Error
	switch {
	case errors.Is(err, ErrMaskHides):
		return result.WrapSandboxFailed
	case errors.As(err, &ae) && ae.Code == artifacts.CodeDigestMismatch:
		return result.WrapDigestMismatch
	case errors.As(err, &ae):
		return result.WrapFetchFailed
	default:
		return result.WrapInputsMissing
	}
}

func (j *Job) turnTimeout() time.Duration {
	if j.g.TimeoutS > 0 {
		return time.Duration(j.g.TimeoutS) * time.Second
	}
	if j.in.TurnTimeoutS > 0 {
		return time.Duration(j.in.TurnTimeoutS) * time.Second
	}
	return DefaultTurnTimeout
}

func (j *Job) drainWait() time.Duration {
	j.mu.Lock()
	dl := j.drainDeadline
	j.mu.Unlock()
	rem := dl.Sub(j.e.cfg.Now())
	if rem > DefaultDrainCutoffReserve*2 {
		return rem - DefaultDrainCutoffReserve
	}
	if rem > 200*time.Millisecond {
		return rem / 2
	}
	return 0
}

func (j *Job) drainHandoff(reason string) *result.AgentHandoff {
	j.mu.Lock()
	ns, lk := j.nativeSessID, j.latestKey
	j.mu.Unlock()
	return &result.AgentHandoff{
		HandoffReason:   reason,
		Terminal:        j.localTerm,
		Engine:          j.in.Engine,
		NativeSessionID: ns,
		LatestKey:       lk,
	}
}

func (j *Job) pollTailUsage() {
	if _, err := j.tailUsage(false); err != nil {
		msg := err.Error()
		if j.r2 == nil || j.r2.lastTailErr != msg {
			if j.r2 != nil {
				j.r2.lastTailErr = msg
			}
			j.logf("tail usage: %v", err) // the final drain decides
		}
	} else if j.r2 != nil {
		j.r2.lastTailErr = ""
	}
}

// directWait is cmd.Wait's outcome.
type directWait struct {
	code   *int
	signal *int
	err    error
}

// structuredDrainGrace is how long the session gets to process the engine's
// final turn item after a normal child exit before cancellation.
const structuredDrainGrace = 5 * time.Second

// runStructuredAttempt supervises a structured engine over direct OS pipes
// with no spawn-hc/PTY dependency.
func (j *Job) runStructuredAttempt(tmpDir string, envMap map[string]string) (exitCode *int, wrapErr string, handoff *result.AgentHandoff, done bool) {
	argv, err := j.r2Argv(envMap)
	if err != nil {
		j.appendLog("workspace: " + err.Error())
		if rt := j.r2.runtime; rt != nil {
			rt.close()
			j.r2.runtime = nil
		}
		j.finishResult(nil, r2ArgvWrapError(err), nil)
		return nil, "", nil, true
	}
	r := j.r2.runtime
	defer func() {
		if r != nil {
			r.close()
			if r.failed && exitCode != nil && *exitCode == 0 {
				*exitCode = 1 // a refused/failed turn flips the engine's 0
			}
			j.r2.runtime = nil
		}
	}()

	if t := procTicksNow(); t > launchSlackTicks {
		j.minStartTick = t - launchSlackTicks
	}
	j.mu.Lock()
	j.launchedMs = j.e.cfg.Now().UTC().UnixMilli()
	j.mu.Unlock()
	if err := j.persistLaunch(); err != nil {
		j.appendLog("record the launch: " + err.Error())
		j.finishResult(nil, result.WrapSandboxFailed, nil)
		return nil, "", nil, true
	}

	inR, inW, err := os.Pipe()
	if err != nil {
		j.appendLog("stdin pipe: " + err.Error())
		j.finishEarly(result.WrapSandboxFailed)
		return nil, "", nil, true
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		j.appendLog("stdout pipe: " + err.Error())
		j.finishEarly(result.WrapSandboxFailed)
		return nil, "", nil, true
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		j.appendLog("stderr pipe: " + err.Error())
		j.finishEarly(result.WrapSandboxFailed)
		return nil, "", nil, true
	}

	envSlice := make([]string, 0, len(envMap))
	for k, v := range envMap {
		envSlice = append(envSlice, k+"="+v)
	}
	sort.Strings(envSlice)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = j.workDir
	cmd.Env = envSlice
	cmd.Stdin = inR
	cmd.Stdout = outW
	cmd.Stderr = errW
	setDirectProcAttr(cmd)

	if err := cmd.Start(); err != nil {
		for _, f := range []*os.File{inR, inW, outR, outW, errR, errW} {
			_ = f.Close()
		}
		j.appendLog("start structured engine: " + err.Error())
		j.finishEarly(result.WrapSandboxFailed)
		return nil, "", nil, true
	}
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()

	pid := cmd.Process.Pid
	startID, ok := j.e.cfg.ProcessStartID(pid)
	j.mu.Lock()
	j.herdrPID = pid
	if ok {
		j.herdrStartID = startID
	} else {
		j.herdrStartID = ""
	}
	j.mu.Unlock()
	j.notePersist()
	j.setPhase(proto.PhaseRunning)
	j.appendLog("started direct structured " + j.in.Engine + " (" + j.in.DriverKind + ")")
	j.emitObservation("control_only", "turn_started", "started "+j.in.Engine+" directly", []string{"spawn_control"}, map[string]any{
		"job_id":      j.g.JobID,
		"lease_epoch": j.g.LeaseEpoch,
	})

	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		br := bufio.NewReaderSize(errR, 4<<10)
		for {
			line, isPrefix, rerr := br.ReadLine()
			if len(line) > 4<<10 {
				line = line[:4<<10]
			}
			if trimmed := strings.TrimRight(string(line), "\r"); strings.TrimSpace(trimmed) != "" {
				j.appendLog(trimmed)
			}
			for isPrefix {
				_, isPrefix, rerr = br.ReadLine()
				if rerr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	sessDone := j.startStructuredSession(&pipeStream{r: outR, w: inW}, pid, r)

	waitCh := make(chan directWait, 1)
	go func() {
		err := cmd.Wait()
		j.mu.Lock()
		j.herdrExited = true
		j.mu.Unlock()
		w := directWait{err: err}
		if err == nil {
			c := 0
			w.code = &c
		} else {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
					s := int(ws.Signal())
					w.signal = &s
				} else {
					c := ee.ExitCode()
					w.code = &c
				}
			}
		}
		waitCh <- w
	}()

	turnTimer := time.NewTimer(j.turnTimeout())
	defer turnTimer.Stop()
	ticker := time.NewTicker(j.e.cfg.PollInterval)
	defer ticker.Stop()

	var drainTimer *time.Timer
	var drainTimerC <-chan time.Time
	var waited directWait
	gotWait, normalExit := false, false

loop:
	for {
		select {
		case w := <-waitCh:
			waited, gotWait, normalExit = w, true, true
			if drainTimer != nil {
				drainTimer.Stop()
				handoff = j.drainHandoff("drain_completed")
			}
			break loop

		case <-j.ctx.Done():
			j.appendLog("lease ended while structured run active")
			r.cancel()
			j.forceTerminate()
			break loop

		case <-turnTimer.C:
			j.mu.Lock()
			if j.reason == "" {
				j.reason = "timed_out"
			}
			j.mu.Unlock()
			r.cancel()
			j.forceTerminate()
			break loop

		case <-j.drainCh:
			if drainTimer == nil {
				drainTimer = time.NewTimer(j.drainWait())
				drainTimerC = drainTimer.C
			}

		case <-drainTimerC:
			exitCode = nil
			wrapErr = result.WrapAgentDrained
			handoff = j.drainHandoff("drain")
			r.cancel()
			j.forceTerminate()
			break loop

		case <-ticker.C:
			j.pollTailUsage()
		}
	}
	if drainTimer != nil {
		drainTimer.Stop()
	}

	if !gotWait {
		select {
		case waited = <-waitCh:
			gotWait = true
		case <-time.After(j.e.cfg.SettleTimeout):
		}
	}

	if normalExit {
		select {
		case <-sessDone:
		case <-time.After(structuredDrainGrace):
			r.cancel()
			select {
			case <-sessDone:
			case <-time.After(2 * time.Second):
			}
		}
	} else {
		r.cancel()
		select {
		case <-sessDone:
		case <-time.After(2 * time.Second):
		}
	}

	select {
	case <-stderrDone:
	case <-time.After(2 * time.Second):
	}
	_ = errR.Close()

	if gotWait && wrapErr == "" {
		if waited.signal != nil {
			sig := *waited.signal
			j.mu.Lock()
			j.exitSignal = &sig
			j.mu.Unlock()
		} else if waited.code != nil {
			c := *waited.code
			exitCode = &c
		} else if waited.err != nil {
			j.appendLog("structured wait: " + waited.err.Error())
		}
	}
	return exitCode, wrapErr, handoff, false
}

// finalize is the one commit point between a completed run and Cancel:
// with no kill reason yet, the run is finalized (a later Cancel changes
// nothing); with one, it is not (no usage.acked, no agent_return).
func (j *Job) finalize() bool {
	if h := j.e.cfg.finalizeHook; h != nil {
		h(j, false)
	}
	j.mu.Lock()
	if j.reason == "" {
		j.finalized = true
	}
	ok := j.finalized
	j.mu.Unlock()
	if h := j.e.cfg.finalizeHook; ok && h != nil {
		h(j, true)
	}
	return ok
}

// finishEarly ends a job that never reached supervision (the lease ended,
// or terminal.run failed, around the launch): its exit is settled first,
// so no result is written while what it launched may run. It never
// carries the hand-back: an exit not confirmed is a sandbox failure.
func (j *Job) finishEarly(wrapErr string) {
	if !j.ensureSettled() {
		j.appendLog("the agent's exit was not confirmed: no usage delivered, no work returned")
		j.usageFailed = true
	}
	j.finishResult(nil, wrapErr, nil)
}

// errUsageUnacked: the lease ended before the gateway acknowledged the
// job's usage.
var errUsageUnacked = errors.New("usage never acknowledged before the lease ended")

// awaitUsageAck waits (UsageAckTimeout at most, j.ctx) until the gateway
// settled every usage entry queued on the job's terminal (never later
// control events on the terminal). It then checks none of the terminal's
// usage was evicted or refused since the job started: delivered, or an
// error.
func (j *Job) awaitUsageAck() error {
	p := j.e.cfg.Pusher
	var last uint64
	if j.r2 != nil && j.r2.lastUsageID != 0 {
		last = j.r2.lastUsageID
	} else {
		last = p.LastQueuedID(j.localTerm)
	}
	return j.awaitUsage(func(ctx context.Context) error { return p.FlushThrough(ctx, j.localTerm, last) })
}

// awaitUsageRoom waits, as awaitUsageAck does, until the terminal's queue
// holds fewer than its cap of usage events (one more can be queued).
func (j *Job) awaitUsageRoom() error {
	p := j.e.cfg.Pusher
	return j.awaitUsage(func(ctx context.Context) error { return p.FlushForUsageRoom(ctx, j.localTerm, p.QueueCap()) })
}

func (j *Job) awaitUsage(flush func(context.Context) error) error {
	ackCtx, cancel := context.WithTimeout(j.ctx, j.e.cfg.UsageAckTimeout)
	defer cancel()
	if err := flush(ackCtx); err != nil {
		j.logf("usage never acknowledged (the lease ended, or UsageAckTimeout passed): not delivered")
		return errUsageUnacked
	}
	if lost := j.e.cfg.Pusher.UsageLost(j.localTerm) - j.usageLost0; lost > 0 {
		return fmt.Errorf("%d usage entries were evicted or refused, never acknowledged", lost)
	}
	return nil
}

func (j *Job) finishResult(exitCode *int, wrapErr string, handoff *result.AgentHandoff) {
	j.mu.Lock()
	truncated := j.logBuf.truncated
	rawLog := string(j.logBuf.buf)
	j.mu.Unlock()

	logText := agentobs.RedactString(rawLog)
	if len(logText) > j.e.cfg.MaxLogBytes {
		logText = agentobs.TailUTF8(logText, j.e.cfg.MaxLogBytes)
		truncated = true
	}

	var logBytes int64
	var logHash string
	if logText == "" {
		info, err := result.WriteEmptyLog(j.dir)
		if err != nil {
			j.logf("empty log: %v", err)
			return
		}
		logBytes = info.Bytes
		logHash = info.SHA256
	} else {
		// Write <dir>/log matching result.Submitter contract and hash identically.
		logBytes = int64(len(logText))
		logHash = proto.SHA256Hex([]byte(logText))
		if err := os.WriteFile(filepath.Join(j.dir, "log"), []byte(logText), 0o600); err != nil {
			j.logf("write log: %v", err)
			return
		}
	}

	reason := j.getReason()
	sig := j.signal()
	// fault is what a run ending with no outcome of its own and no work
	// returned publishes: pane_killed for a pane an external terminal.kill
	// ended (spawn-hc's "killed" reason), sandbox_failed otherwise. Never the
	// other way round: a killed pane is no sandbox fault.
	fault := result.WrapSandboxFailed
	if wrapErr == "" && j.paneKilled() {
		fault = result.WrapPaneKilled
	}
	var ret *result.AgentReturn
	switch w := killedFor(reason); {
	case w != "":
		// A watchdog kill says why the run ended, whatever came before
		// (a drain, usage not delivered): nothing returned.
		wrapErr, handoff = w, nil
	case j.usageFailed && (reason == "timed_out" || reason == leases.KillSelfFenced):
		// Usage never claimed delivered, no work returned; timed_out and
		// self_fenced say why the run ended (no wrapper error over them).
		wrapErr, handoff = "", nil
	case j.usageFailed:
		wrapErr, handoff = result.WrapSandboxFailed, nil
	case j.r2 != nil && !(j.agentReturnReady && reason == "" && wrapErr == ""):
		// Not settled, drained, acknowledged and committed: a hand-back on
		// disk is not returned.
		if wrapErr == "" && reason == "" {
			wrapErr = fault
		}
	case j.r2 != nil:
		r, engineSig, err := j.agentReturn()
		switch {
		case err == nil:
			ret = r
			if engineSig != nil { // the engine ended on a signal: no exit code is made of it
				exitCode, sig = nil, engineSig
			}
		case wrapErr == "" && reason == "" && !errors.Is(err, os.ErrNotExist):
			j.logf("agent return: %v", err)
			wrapErr = fault
		case wrapErr == "" && reason == "":
			wrapErr = fault // the wrapper handed nothing back
		}
	}
	// The result's wire, checked again on what is published (the
	// hand-back's signal included): one of an exit status 0..255 and a
	// signal 1..128. An outcome out of range is dropped, nothing returned;
	// the check below then makes the run sandbox_failed unless a wrapper
	// error, timed_out or self_fenced already says how it ended.
	if exitCode != nil && sig != nil {
		exitCode = nil
	}
	if (exitCode != nil && !validExit(*exitCode)) || (sig != nil && !validSignal(*sig)) {
		j.logf("the run's outcome is out of range (exit %s, signal %s): no outcome", fmtOutcome(exitCode), fmtOutcome(sig))
		exitCode, sig, ret = nil, nil, nil
	}
	if exitCode == nil && sig == nil && reason != "timed_out" && reason != leases.KillSelfFenced && wrapErr == "" {
		// No outcome at all (the gateway refuses such a result).
		wrapErr, ret = result.WrapSandboxFailed, nil
	}
	j.noteKeepOutcome(exitCode, reason != "" || wrapErr != "" || sig != nil, logText)
	// The execution's usage-source report, beside the six-field usage
	// events and only when the gateway advertised the extension. The Keep
	// outcome above is what lets it name quota exhaustion or a credential
	// refusal; a missing report is never a fault of the result.
	j.emitUsageReport(exitCode, wrapErr)
	// env: where the job ran, and the wait a route with no entry left asks.
	env := &result.Env{Host: j.e.cfg.Host, Node: j.e.cfg.Node, Tier: j.e.cfg.Tier}
	if j.r2 != nil {
		env.QuotaRetryAfterS = j.r2.quotaS
	}
	elapsed := j.e.cfg.Now().Sub(j.started)
	if elapsed < 0 {
		elapsed = 0
	}
	// N1: upstream ResultMeta::validate enforces stdout_bytes <= log_bytes and slices log at stdout_bytes.
	meta := result.Meta{
		V:            1,
		JobID:        j.g.JobID,
		LeaseEpoch:   j.g.LeaseEpoch,
		ExitCode:     exitCode,
		Signal:       sig,
		TimedOut:     reason == "timed_out",
		SelfFenced:   reason == leases.KillSelfFenced,
		Seconds:      int64(elapsed / time.Second),
		StdoutBytes:  logBytes,
		LogBytes:     logBytes,
		LogSHA256:    logHash,
		Truncated:    truncated,
		Env:          env,
		WrapperError: wrapErr,
		AgentHandoff: handoff,
		AgentReturn:  ret,
	}
	if ret != nil && exitCode != nil && *exitCode == 0 && reason == "" && wrapErr == "" {
		meta.NativeSession = j.saveNative()
	}
	line, err := meta.Marshal()
	if err != nil {
		j.logf("marshal meta: %v", err)
		return
	}
	if err := result.WriteMeta(j.dir, line); err != nil {
		j.logf("write meta: %v", err)
		return
	}
	j.mu.Lock()
	if exitCode != nil {
		j.code = *exitCode
	}
	j.mu.Unlock()
}

// resetAttempt clears what the last attempt left before the next one runs in
// the same job directory: its pane's place, and the workspace and hand-back
// of a run that handed nothing back.
func (j *Job) resetAttempt() {
	st, out := j.r2, OutDir(j.r2.dir)
	if st.release != nil {
		st.release() // the next attempt holds its own
		st.release = nil
	}
	removeTargetSeed(out)
	for _, p := range []string{filepath.Join(ScratchDir(st.dir, st.ask.Tier), "ws"), ContextDir(st.dir),
		filepath.Join(out, HandoffFile), filepath.Join(out, ReportFile), filepath.Join(out, BundleFile)} {
		if err := safedir.RemovePath(p, j.e.cfg.fsOf); err != nil {
			j.logf("keep failover: remove %s: %v", p, err)
		}
	}
	j.mu.Lock()
	j.herdrAddr, j.herdrPID, j.herdrStartID = "", 0, ""
	j.herdrExited, j.herdrStruck = false, false
	j.lostReason, j.exitSignal, j.settledExit = "", nil, nil
	j.lastScreenDig, j.lastScreenTxt = "", ""
	j.mu.Unlock()
	j.setBlind(time.Time{})
}

// DefaultSettleTimeout bounds the wait for a job's confirmed exit.
const DefaultSettleTimeout = 2 * time.Minute

// settleRetryMax caps the backoff between kill retries while settling.
const settleRetryMax = 2 * time.Second

// ReapQuery is one scan for a launch's processes: its identity, and the
// process-start watermark below which an unreadable process predates it.
// A jailed launch (bwrap --unshare-pid --die-with-parent) has no process
// of its own in the host's PID namespace but bwrap itself (JailComm, its
// command name; "" is "bwrap"): an unreadable one there under another
// name is not the launch's (reapJobProcessesAt).
type ReapQuery struct {
	Markers      []string
	MinStartTick uint64
	Jailed       bool
	JailComm     string
}

// jailComm is the kernel's command name for the bwrap binary: its base
// name, cut to the 15 bytes the kernel keeps (TASK_COMM_LEN).
func jailComm(bwrap string) string {
	c := filepath.Base(bwrap)
	if len(c) > 15 {
		c = c[:15]
	}
	return c
}

// reapQuery is the scan for this job's launch.
func (j *Job) reapQuery() ReapQuery {
	q := ReapQuery{Markers: j.markers(), MinStartTick: j.minStartTick}
	if st := j.r2; st != nil && st.jail != nil {
		q.Jailed, q.JailComm = true, jailComm(st.jail.Bwrap)
	}
	return q
}

// ErrNoProcessScan: the host has no process table to scan for a launch.
var ErrNoProcessScan = errors.New("no process table scan on this host")

// markers is the job's launch identity in its environment: the job, its
// epoch and a nonce no other launch shares.
func (j *Job) markers() []string {
	return []string{
		"SPAWN_JOB_ID=" + j.g.JobID,
		"SPAWN_JOB_EPOCH=" + strconv.FormatUint(j.g.LeaseEpoch, 10),
		"SPAWN_LAUNCH=" + j.launch,
	}
}

// RunTerminalTimeout bounds one terminal.run (spawn-hc's own spawn
// timeout is 10 s).
const RunTerminalTimeout = 30 * time.Second

// launchSlackTicks is how far before terminal.run the process-start
// watermark sits (5 s in /proc ticks).
const launchSlackTicks = 5 * 100

// abnormalEnd reports a spawn-hc reason for a pane lost rather than
// finished by its engine.
func abnormalEnd(reason string) bool {
	switch reason {
	case "holder_lost", "server_stop", "stopped_by_restart", "host_shutdown":
		return true
	}
	return false
}

// paneKilled reports a runtime-2 run an external terminal.kill ended: the
// pane is gone with spawn-hc's "killed" reason, no kill reason of the
// node's own (a drain, a timeout, a watchdog kill) ended it, and its usage
// was not failed. Such a run returns no work, but it is no sandbox fault:
// the result says pane_killed, never sandbox_failed.
func (j *Job) paneKilled() bool {
	return j.r2 != nil && !j.usageFailed && j.getReason() == "" && j.lost() == "killed"
}

// lost is spawn-hc's reason for the pane's end ("" when none).
func (j *Job) lost() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.lostReason
}

// probePaneExit asks spawn-hc, best-effort and bounded, how the pane at
// addr ended once the process is known gone: a finished record's reason,
// exit code or signal is kept (noteEnd); a failure or a live answer is
// nothing (the exit stands, proven by the process scan).
func (j *Job) probePaneExit(ctx context.Context, addr string) {
	j.mu.Lock()
	struck := j.herdrStruck
	j.mu.Unlock()
	if struck {
		return // spawn-hc stopped answering: supervision already struck it out
	}
	// spawn-hc may answer "alive" for a moment after the process died
	// (its holder's exit not processed yet): asked again, within
	// ExitProbeTimeout, until it says how the pane ended or fails.
	pctx, cancel := context.WithTimeout(ctx, j.e.cfg.ExitProbeTimeout)
	defer cancel()
	for {
		info, err := j.client.GetTerminal(pctx, addr)
		switch {
		case err != nil:
			return
		case !info.Alive:
			j.noteEnd(info)
			return
		}
		if !sleepCtx(pctx, 25*time.Millisecond) {
			return
		}
	}
}

// noteEnd keeps what spawn-hc reports of a pane that ended: its reason
// (a loss counts though seen only while settling), its exit code, else
// its signal (no exit code is made of a signal).
func (j *Job) noteEnd(info agentobs.HerdrTerminalInfo) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.herdrExited = true
	if info.Reason != "" {
		j.lostReason = info.Reason
	}
	switch {
	case info.Exit != nil && info.Signal != nil:
		// Both: neither is believed; the run has no outcome.
		j.settledExit, j.exitSignal = nil, nil
	case info.Exit != nil:
		c := *info.Exit
		j.settledExit = &c
	case info.Signal != nil && j.exitSignal == nil:
		s := *info.Signal
		j.exitSignal = &s
	}
}

// endExit is the exit code spawn-hc reported to the settle, nil when none.
func (j *Job) endExit() *int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.settledExit
}

// noteConflict drops what was kept of a pane spawn-hc reported ended with
// both an exit code and a signal: neither is believed, so the run has no
// outcome (sandbox_failed before the commit point, a kill reason aside).
func (j *Job) noteConflict(info agentobs.HerdrTerminalInfo) {
	j.appendLog(fmt.Sprintf("spawn-hc reported the pane ended with exit %d and signal %d: no outcome", *info.Exit, *info.Signal))
	j.mu.Lock()
	j.settledExit, j.exitSignal = nil, nil
	j.mu.Unlock()
}

// clearSignal drops the signal kept for the pane (one out of range).
func (j *Job) clearSignal() {
	j.mu.Lock()
	j.exitSignal = nil
	j.mu.Unlock()
}

// validExit and validSignal are the result's ranges (upstream
// ResultMeta::validate): an exit status 0..255, a signal 1..128.
func validExit(c int) bool   { return c >= 0 && c <= 255 }
func validSignal(s int) bool { return s >= 1 && s <= 128 }

// fmtOutcome prints an optional exit status or signal.
func fmtOutcome(v *int) string {
	if v == nil {
		return "none"
	}
	return strconv.Itoa(*v)
}

// signal is the signal that ended the pane, nil when none.
func (j *Job) signal() *int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.exitSignal
}

// ensureSettled settles the job once and keeps the answer: the run calls
// it before its final drain, the cleanup after.
func (j *Job) ensureSettled() bool {
	j.settleOnce.Do(func() { j.settled = j.settle() })
	return j.settled
}

// settle reports once nothing of the job's pane runs any more, retrying the
// kill until then, so the tier reservation, scratch and Shmem watchdog
// registration are released only after a confirmed exit: never on the
// Cancel wake while kills are still in flight, and never while a
// terminal.run that may still start a pane is unresolved. It gives up
// (false) at SettleTimeout or on Close, at once, and cancels a terminal.run
// still in flight; the caller then withholds the charges.
func (j *Job) settle() bool {
	if !j.adopted && j.runDone == nil {
		return true // terminal.run never sent: no pane
	}
	ctx, cancel := context.WithTimeout(context.Background(), j.e.cfg.SettleTimeout)
	defer cancel()
	go func() {
		select {
		case <-j.e.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	if !j.settleIn(ctx) {
		if j.runCancel != nil {
			j.runCancel()
		}
		return false
	}
	j.removePane(ctx)
	return true
}

func (j *Job) settleIn(ctx context.Context) bool {
	wait := 50 * time.Millisecond
	for n := 1; ; n++ {
		if ctx.Err() != nil {
			return false
		}
		if j.gone(ctx) {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if n%30 == 0 {
			j.logf("still waiting for the agent to exit (%d checks)", n)
		}
		j.forceTerminateCtx(ctx)
		if n > 1 { // spawn-hc acknowledged a kill yet the agent lives on
			j.mu.Lock()
			pid, sid := j.herdrPID, j.herdrStartID
			j.mu.Unlock()
			if pid > 1 && sid != "" {
				_ = j.e.cfg.KillProcessGroup(pid, sid, syscall.SIGKILL)
			}
		}
		var runDone <-chan struct{}
		if st, _ := j.runOutcome(); st == runPending {
			runDone = j.runDone // wake as soon as terminal.run answers
		}
		select {
		case <-ctx.Done():
			return false
		case <-runDone:
		case <-time.After(wait):
		}
		wait = min(wait*2, settleRetryMax)
	}
}

// runState is what terminal.run's outcome says about the pane.
type runState int

const (
	runPending   runState = iota // still in flight: a pane may yet appear
	runStarted                   // answered with the pane's address
	runNotSent                   // failed before reaching spawn-hc: no pane
	runOrdered                   // refused by spawn-hc after it finished: no pane started
	runAmbiguous                 // failed after it was sent: spawn-hc may still start one
)

// runOutcome classifies terminal.run's outcome.
func (j *Job) runOutcome() (runState, string) {
	if j.adopted {
		j.mu.Lock()
		addr := j.herdrAddr
		j.mu.Unlock()
		return runStarted, addr
	}
	select {
	case <-j.runDone:
	default:
		return runPending, ""
	}
	j.mu.Lock()
	addr, err := j.runAddr, j.runErr
	j.mu.Unlock()
	if err == nil {
		return runStarted, addr
	}
	if errors.Is(err, ErrRequestNotSent) {
		return runNotSent, ""
	}
	var r *HerdrRefusedError
	if errors.As(err, &r) && preSpawnRefusal(r) {
		return runOrdered, ""
	}
	// A transport failure after the write, a holder that did not answer
	// (spawn-hc dropped the record while the holder may still spawn), a
	// failure after the pane started (internal, io, a persistence error),
	// or an answer without an address.
	return runAmbiguous, ""
}

// preSpawnRefusal reports a terminal.run refusal spawn-hc can only give
// before it starts anything: no pane can exist after it. Every other kind
// may come after a spawn: unavailable (flush_saved failing or timing out
// once the pane started), spawn_failed (the holder exited, removed while
// starting), internal, io.
func preSpawnRefusal(r *HerdrRefusedError) bool {
	switch r.Kind {
	case "invalid_params", "name_taken", "invalid_template", "not_found", "machine_unknown", "config", "denied":
		return true
	}
	return false
}

// gone reports a confirmed exit, SIGKILLing what of the launch it finds.
// First, always: no live process of the user carries the launch identity
// and the recorded pid is not alive, where the host can scan (a scan that
// fails confirms nothing). Then:
//   - terminal.run still in flight: never; a pane it registered is
//     adopted and killed meanwhile;
//   - terminal.run never reached spawn-hc: confirmed;
//   - a known pane: spawn-hc reported it finished, or the process evidence
//     is whole (address and recorded pid, scanned), or spawn-hc no longer
//     knows it and lists no pane of this launch;
//   - no address after an ordered refusal: a listing without this launch's
//     pane (one found is adopted and killed);
//   - no address after an ambiguous failure: never (taint at the bound),
//     unless the pane shows up in a listing and is adopted.
func (j *Job) gone(ctx context.Context) bool {
	found, err := j.e.cfg.ReapJobProcesses(j.reapQuery())
	scanned := err == nil
	if err != nil && !errors.Is(err, ErrNoProcessScan) {
		j.logf("scan for the agent's processes: %v", err)
		return false
	}
	j.mu.Lock()
	exited, addr, pid, sid := j.herdrExited, j.herdrAddr, j.herdrPID, j.herdrStartID
	j.mu.Unlock()
	if pid > 1 && sid != "" {
		if cur, ok := j.e.cfg.ProcessStartID(pid); ok && cur == sid && j.e.cfg.ProcessAlive(pid) {
			return false
		}
	}
	if found > 0 {
		return false
	}
	if j.client == nil {
		// Direct structured job: no spawn-hc pane, runOutcome or label
		// adoption exists. The attempt has already waited cmd.Wait; once
		// the recorded pid is dead and the launch scan found nothing, the
		// exit is confirmed.
		alive := j.e.cfg.ProcessAlive
		if alive == nil {
			alive = processAlive
		}
		if exited && found == 0 && (pid <= 1 || !alive(pid)) {
			return true
		}
		return false
	}
	st, runAddr := j.runOutcome()
	switch st {
	case runPending:
		if addr == "" {
			j.adoptByLabel(ctx)
		}
		return false
	case runNotSent:
		return true
	case runStarted:
		if addr == "" {
			j.adopt(ctx, runAddr)
			return false
		}
	}
	if exited {
		return true
	}
	if addr != "" {
		if scanned && pid > 1 && sid != "" {
			j.probePaneExit(ctx, addr) // the process is gone: only what spawn-hc says of its end
			return true
		}
		return j.paneGone(ctx, addr, st)
	}
	clean := j.adoptByLabel(ctx)
	return clean && st == runOrdered
}

// paneGone asks spawn-hc whether the pane at addr is gone: it reports it
// finished, or it no longer knows it and lists no pane of this launch. After
// an ambiguous terminal.run a record spawn-hc dropped proves nothing (its
// holder may still spawn): the address is let go, a late pane looked for,
// and the launch stays unconfirmed.
func (j *Job) paneGone(ctx context.Context, addr string, st runState) bool {
	gctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	info, err := j.client.GetTerminal(gctx, addr)
	cancel()
	switch {
	case err == nil && !info.Alive:
		j.noteEnd(info) // seen only now: a loss, an exit code still count
		return true
	case err == nil:
		j.recordPID(info.PID)
		return false
	case IsNotFound(err) && st == runAmbiguous:
		j.mu.Lock()
		if j.herdrAddr == addr {
			j.herdrAddr = ""
		}
		j.mu.Unlock()
		j.adoptByLabel(ctx)
		return false
	case IsNotFound(err):
		return j.adoptByLabel(ctx)
	}
	return false
}

// ownsLabels reports a pane labelled with this very launch: its job, its
// epoch and its nonce.
func (j *Job) ownsLabels(l map[string]string) bool {
	return l["spawn_job_id"] == j.g.JobID &&
		l["spawn_job_epoch"] == strconv.FormatUint(j.g.LeaseEpoch, 10) &&
		l["spawn_launch"] == j.launch
}

// adoptByLabel lists spawn-hc's panes and adopts this launch's (to be
// killed and confirmed), wherever it sits in the listing. It reports a
// clean listing: it succeeded, every pane's labels are known, and none is
// this launch's (a pane of unknown labels only forbids claiming absence).
func (j *Job) adoptByLabel(ctx context.Context) bool {
	lister, ok := j.client.(LabeledLister)
	if !ok {
		return false
	}
	lctx, cancel := context.WithTimeout(ctx, HerdrListTimeout)
	defer cancel()
	panes, err := lister.ListTerminalLabels(lctx)
	if err != nil {
		return false
	}
	unknown := false
	for _, p := range panes {
		if !isLocalTerminalAddr(p.Address) {
			continue // another machine's pane: never this launch's
		}
		if p.Labels == nil { // labels unknown ({} is known: none)
			unknown = true
			continue
		}
		if j.ownsLabels(p.Labels) {
			j.logf("terminal.run had no answer, yet its pane %s exists: killing it", p.Address)
			j.adopt(lctx, p.Address)
			return false
		}
	}
	return !unknown
}

// adopt makes addr the job's pane, recording its pid when spawn-hc
// reports one.
func (j *Job) adopt(ctx context.Context, addr string) {
	j.mu.Lock()
	j.herdrAddr = addr
	j.mu.Unlock()
	j.notePersist()
	gctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if info, err := j.client.GetTerminal(gctx, addr); err == nil && info.Alive {
		j.recordPID(info.PID)
	}
}

// recordPID records the pane's pid and its start identity once known.
func (j *Job) recordPID(pid int) {
	if pid <= 1 {
		return
	}
	j.mu.Lock()
	known := j.herdrPID == pid && j.herdrStartID != ""
	j.mu.Unlock()
	if known {
		return
	}
	sid, ok := j.e.cfg.ProcessStartID(pid)
	j.mu.Lock()
	j.herdrPID = pid
	j.herdrStartID = ""
	if ok {
		j.herdrStartID = sid
	}
	j.mu.Unlock()
	j.notePersist()
}

// sleepCtx waits d, or less when ctx ends first; it reports whether the
// whole wait passed.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// removePane drops the pane's spawn-hc record once its exit is confirmed
// (best effort, bounded by ctx too).
func (j *Job) removePane(ctx context.Context) {
	j.mu.Lock()
	addr := j.herdrAddr
	j.mu.Unlock()
	r, ok := j.client.(TerminalRemover)
	if addr == "" || !ok {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := r.RemoveTerminal(rctx, addr); err != nil && !IsNotFound(err) {
		j.logf("terminal.rm %s: %v", addr, err)
	}
}

// forget releases a settled job's charges and drops it from the registry.
func (e *Executor) forget(j *Job) {
	je := proto.JobEpoch{JobID: j.g.JobID, LeaseEpoch: j.g.LeaseEpoch}
	e.dropLaunch(je) // its exit is confirmed: nothing to reconcile
	e.release(j.charges)
	e.mu.Lock()
	delete(e.live, je)
	e.mu.Unlock()
}

// taint withholds a job's charges until restart: its exit could not be
// confirmed, so its slot, scratch, tier reservation and watchdog
// registration may still be in use.
func (e *Executor) taint(j *Job) {
	f := fmt.Sprintf("agent %s@%d: exit not confirmed; its charges are withheld until restart", j.g.JobID, j.g.LeaseEpoch)
	e.mu.Lock()
	j.tainted = true
	e.faults = append(e.faults, f)
	e.mu.Unlock()
	if j.runDone != nil {
		j.notePersist() // kept, tainted: a restart reconciles it
	}
	e.cfg.Logf("%s", f)
	e.cfg.OnFault()
}

// InFlight is how many agent jobs hold charges: running, settling after
// their lease ended, or tainted (each keeps the jail it started in).
func (e *Executor) InFlight() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.live)
}

// Withheld is what jobs hold that no lease in running lists: a killed
// lease still settling, or a tainted one. A heartbeat counts it as held,
// so the slot is never advertised free while its agent may still run.
func (e *Executor) Withheld(running []leases.Held) map[string]int64 {
	listed := make(map[proto.JobEpoch]map[string]int64, len(running))
	for _, h := range running {
		listed[h.JobEpoch] = h.Cost
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]int64{}
	for je, j := range e.live {
		cost, listedJob := listed[je]
		for k, v := range j.charges {
			// Heartbeat and fits both add this adjustment to the live lease cost.
			if j.parked && k == "agent_"+j.in.Engine {
				v = 0
			}
			if listedJob && !j.tainted {
				if !j.in.StructuredDriver || k != "agent_"+j.in.Engine {
					continue
				}
				v -= max(0, min(cost[k], j.charges[k]))
			}
			if v != 0 {
				out[k] += v
			}
		}
	}
	return out
}

// Faults lists the jobs whose charges are withheld until restart.
func (e *Executor) Faults() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.faults)
}

// Close stops waiting for agents' exits: a job still settling withholds
// its charges (shutdown never waits on an unkillable agent).
func (e *Executor) Close() {
	e.once.Do(func() { close(e.stop) })
}
