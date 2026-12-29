// Package heartbeat is the node's beat loop (sections 2.3, 2.4, 3.1, 3.2):
// strictly serial (one beat in flight), paced by the signed answer's
// next_beat_ms with U(0.8, 1.2) jitter, cut short by coalesced edges, and
// backed off with bounded Equal-Jitter on failure.
//
// Zero trust: an answer whose signature does not verify under the pinned
// primary key, bound to this request's node, boot and seq, is a transport
// failure. Nothing in it is believed: no lease, grant or clock change.
package heartbeat

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/power"
	"github.com/thinkseek/spawn-node/proto"
)

// Exit codes of Run.
const (
	ExitRevoked   = 78 // 401 revoked: stop every job, do not restart-loop
	ExitStaleBoot = 76 // 409 stale_boot: another process owns the identity
)

// Pacing constants (section 3.2).
const (
	DefaultNextBeat = 30 * time.Second
	MinEdgeSpacing  = 500 * time.Millisecond
	RequestTimeout  = 10 * time.Second
)

// Runner starts the job of an accepted grant. A nil Runner accepts no
// grant (the ledger fences it as grant_lost and refunds the attempt).
type Runner interface {
	Start(g *proto.Grant, resultDir string) (leases.Job, error)
}

// ContextRunner is an optional Runner extension whose StartContext receives
// the current cycle context so slow provisioning stays bounded/cancellable.
type ContextRunner interface {
	StartContext(ctx context.Context, g *proto.Grant, resultDir string) (leases.Job, error)
}

// ErrRefused, wrapped in a Runner's error, refuses a grant locally (the
// second lock: a cost that does not fit, a kind this node does not run).
// The lease is not recorded; the next beat does not list it and the ledger
// fences it as grant_lost, with the attempt refunded. Any other Start error
// is a job that was accepted and failed at once.
var ErrRefused = errors.New("grant refused locally")

// Config is one node's loop.
type Config struct {
	Gateway *transport.Gateway
	Key     ed25519.PrivateKey
	BootID  string
	Primary ed25519.PublicKey
	CellID  string
	Spec    []byte // the registered spec's exact bytes

	Pools        proto.Pools // totals; Free is computed from the lease table
	TmpfsTotalMB int64       // the initial total; SetSpecPoolsTmpfs replaces it
	Draining     bool        // the node's own wish to take no work
	// TmpfsUsed, when set, is what the local tmpfs budget actually holds
	// (watchdog.Budget.Used): a job charged without cost.tmpfs_mb, or one
	// fenced whose reservation is not released yet, counts in a beat's
	// free tmpfs and in what a grant must fit, not only the declared costs
	// of the running leases.
	TmpfsUsed func() int64
	// Tiers, when set, is the node's storage tiers (tiers.Tiers.Free,
	// AR-5C §1.2): the beat's tmpfs_budget_mb.free and scratch_budget_mb
	// come from it, already net of every lease's tmpfs_mb and scratch_mb
	// and bounded by the ephemeral RAM budget, and a grant's tmpfs_mb or
	// scratch_mb must fit what it says is free. L1 is advertised only when
	// its total is above 0. It must not block.
	Tiers func() (l0, l1 proto.FreeTotal)
	// DrainTimeout bounds graceful epoch drain (default DefaultDrainTimeout = 5m;
	// negative values fail closed in New).
	DrainTimeout time.Duration
	// Drain, when closed, transitions the loop into WorkerDraining with DrainTimeout.
	Drain <-chan struct{}

	Leases *leases.Manager
	// Withheld, when set, is what executors still hold for work no lease
	// in running lists (a killed lease whose agent's exit is not yet
	// confirmed, or one never confirmed: held until restart). Beats and
	// the pre-claim check count it as held, so such a slot is never
	// advertised or taken as free. Called from the loop; it must not block.
	Withheld func(running []leases.Held) map[string]int64
	Runner   Runner

	// OnNeedSync receives a signed answer's non-empty need_sync (called
	// from the loop; it must not block).
	OnNeedSync func(need map[string]string)
	// OnRelease receives a signed 200 answer's optional `release` offer
	// (nil when the answer carries none), after applyAck and before OnAck.
	// It must not block; the node upgrade manager enqueues the offer.
	OnRelease func(release *proto.Release)
	// UpgradeReport fills the beat's optional `upgrade` progress block
	// (nil omits it). Called while building every beat; must not block.
	UpgradeReport func() *proto.Upgrade
	// HotReloadReport fills the beat's optional `hot_reload` block with
	// PR-C2 handover/adoption state (nil omits it). Called while building
	// every beat; must not block.
	HotReloadReport func() *proto.HotReloadState
	// GuardianReport fills the beat's optional `guardian` block with the
	// per-node Guardian agent status (nil omits it). Must not block.
	GuardianReport func() *proto.GuardianBeat
	// OnGateToolchainOffer receives a signed 200 answer's optional
	// `gate_toolchain` push offer. It is called even while the node is
	// self-draining for unready_reasons (only suppressed on graceful shutdown
	// drain), so a broken toolchain can always receive its repair push.
	OnGateToolchainOffer func(offer proto.GateToolchainOffer)
	// OnRawArchivePubKey receives a signed 200 answer's optional non-secret
	// SRW1 recipient public key (`raw_archive_pubkey`) for source-encrypted
	// verbatim raw session archival.
	OnRawArchivePubKey func(pubkey string)
	// GateToolchainReport fills the beat's optional `gate_toolchain` block
	// (nil omits it). Preserved across beat trimming; must not block.
	GateToolchainReport func() *proto.GateToolchainBeat
	// LocalQuotasReport fills the beat's optional `local_quotas` block
	// (nil/empty omits it). Dropped when a beat nears 4 KiB; must not block.
	LocalQuotasReport func() []proto.LocalQuotaBeat
	// WarmBases fills the beat's warm_bases (at most four).
	WarmBases func() []string
	// OnAck is called after every signed 200 to a beat (it must not
	// block): results waiting for upload are retried then.
	OnAck func()

	// Power optionally samples AC/battery telemetry included on each beat.
	// When PowerPollInterval > 0 (or defaults to 5 s when Power != nil),
	// significant transitions (power.MovedFrom) trigger an early beat
	// respecting EdgeSpacing.
	Power             func() *proto.PowerTelemetry
	PowerPollInterval time.Duration

	// BuildSHA and NodeVersion fill the beat's optional build_sha and
	// node_version (empty: omitted). New refuses values ValidateHeartbeat
	// would refuse.
	BuildSHA    string
	NodeVersion string

	// Readiness is asked before every beat and before an answer's grants
	// are accepted. Reasons make the beat's state "draining" with
	// unready_reasons, so the ledger grants nothing and routes the work to
	// sibling nodes, and refuse the grants already in an answer (the lease
	// is not recorded: the ledger fences it as grant_lost and refunds the
	// attempt). With no reasons the node beats idle or active again.
	// Called from the loop; it must not block.
	Readiness func() []proto.UnreadyReason
	// Storage fills the beat's optional memory, disks and root_disk_misuse
	// (called from the loop for every beat; it must not block).
	Storage func() Storage
	// Load1 optionally samples the host's 1-minute load average in milli-load
	// (called from the loop for every beat; nil omits load1_milli).
	Load1 func() (int64, error)
	// CPUPctTenths optionally samples true host CPU busy utilization in tenths
	// of a percent (0..=1000; called from the loop for every beat; must not block;
	// nil or error omits cpu_pct_tenths).
	CPUPctTenths func() (int64, error)

	// Clocks and randomness (tests replace them).
	WallNow func() time.Time // wall clock for ts_ms; default time.Now
	Rand    *rand.Rand

	// MinNextBeat bounds a signed next_beat_ms from below (default 1 s).
	MinNextBeat time.Duration
	// EdgeSpacing is the least time between two beats an edge triggers
	// (default 500 ms).
	EdgeSpacing time.Duration
	Timeout     time.Duration // per request (default 10 s)
	// TransientBackoff configures bounded Equal-Jitter exponential backoff for
	// refusals and failures. Zero selects transport.DefaultBackoffPolicy().
	TransientBackoff transport.BackoffPolicy
	// OnTelemetry is called after refusal or backoff counters change (must not block).
	OnTelemetry func()
	Logf        func(format string, a ...any)
}

// Storage is a beat's optional host storage telemetry.
type Storage struct {
	Memory         *proto.Memory
	Disks          []proto.Disk
	RootDiskMisuse *proto.RootDiskMisuse
}

// Snapshot is the loop's observable state.
type Snapshot struct {
	Seq          uint64
	OffsetMs     int64
	Failures     int
	NextBeat     time.Duration
	LeaseTTL     time.Duration
	BeatsSent    int
	SignedAnswer int
	GrantsPaused bool
	Drain        bool
	LastEdge     string
	Refusals     transport.Counters
	Unready      []proto.UnreadyReason // the last readiness answer
}

// Loop is the beat loop of one process (one boot).
type Loop struct {
	cfg       Config
	nodeID    string
	lifecycle *Lifecycle
	exitCh    chan struct{}
	exitOnce  sync.Once
	// cycleMu is held through each cycle (spec, beat, answer, grants):
	// Between runs its function only when no cycle is in flight.
	cycleMu sync.Mutex

	mu                sync.Mutex
	seq               uint64
	offsetMs          int64
	failures          int
	transientFailures int
	nextBeat          time.Duration
	leaseTTL          time.Duration
	beatsSent         int
	signed            int
	grantsPaused      bool
	drain             bool
	drainBeatSent     bool
	specPending       bool
	lastEdge          string
	lastSent          time.Time
	pendingEdge       string
	edgeCh            chan struct{}
	pools             proto.Pools
	tmpfsTotal        int64 // tmpfs_budget_mb total advertised and checked by fits
	spec              []byte
	specChanged       bool
	lastPower         *proto.PowerTelemetry
	hasLastPower      bool
	pendingPower      *proto.PowerTelemetry
	hasPendingPower   bool
	refusals          transport.Counters
	unready           []proto.UnreadyReason
	storageDropped    bool // logged once: telemetry that failed validation left the beat
	// features is the last signed answer's capability map: an extension a
	// node offers only once the gateway advertises it (mu).
	features map[string]int64
}

// New builds a loop; Run starts it.
func New(cfg Config) (*Loop, error) {
	if cfg.Gateway == nil || cfg.Leases == nil || len(cfg.Key) != ed25519.PrivateKeySize || len(cfg.Primary) != ed25519.PublicKeySize {
		return nil, errors.New("heartbeat: gateway, leases, key and primary key are required")
	}
	if cfg.DrainTimeout < 0 {
		return nil, errors.New("heartbeat: drain timeout must be non-negative")
	}
	if cfg.DrainTimeout == 0 {
		cfg.DrainTimeout = DefaultDrainTimeout
	}
	if cfg.CellID == "" {
		cfg.CellID = "c0"
	}
	if cfg.BuildSHA != "" && !proto.ValidBuildSHA(cfg.BuildSHA) {
		return nil, errors.New("heartbeat: build sha must be 7-64 lowercase hex digits")
	}
	if !proto.ValidNodeVersion(cfg.NodeVersion) {
		return nil, errors.New("heartbeat: node version must be printable ASCII of at most 64 bytes")
	}
	if cfg.WallNow == nil {
		cfg.WallNow = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	}
	if cfg.MinNextBeat == 0 {
		cfg.MinNextBeat = time.Second
	}
	if cfg.EdgeSpacing == 0 {
		cfg.EdgeSpacing = MinEdgeSpacing
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = RequestTimeout
	}
	if cfg.TransientBackoff == (transport.BackoffPolicy{}) {
		cfg.TransientBackoff = transport.DefaultBackoffPolicy()
	} else if err := cfg.TransientBackoff.Validate(); err != nil {
		return nil, fmt.Errorf("heartbeat: transient backoff: %w", err)
	}
	if cfg.Power != nil && cfg.PowerPollInterval <= 0 {
		cfg.PowerPollInterval = 5 * time.Second
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	lifecycle := NewLifecycle()
	if cfg.Draining {
		lifecycle.BeginDrain("config")
	}
	return &Loop{
		cfg: cfg, nodeID: proto.KeyID(cfg.Key.Public().(ed25519.PublicKey)),
		lifecycle: lifecycle, exitCh: make(chan struct{}),
		nextBeat: DefaultNextBeat, leaseTTL: 90 * time.Second, edgeCh: make(chan struct{}, 1),
		pools:      append(proto.Pools(nil), cfg.Pools...),
		tmpfsTotal: cfg.TmpfsTotalMB,
		spec:       append([]byte(nil), cfg.Spec...),
	}, nil
}

// Between runs f between two cycles: never while a spec post, beat, its
// answer or the grants it carried are in flight, so everything f changes
// (spec, pools, grant policy) is seen whole by the next cycle and not at
// all by the one before. f must not call Between.
func (l *Loop) Between(f func()) {
	l.cycleMu.Lock()
	defer l.cycleMu.Unlock()
	f()
}

// SetSpecPools replaces the registered spec and the pools together: a
// beat names either both old or both new (see SetSpec).
func (l *Loop) SetSpecPools(b []byte, pools proto.Pools) {
	l.setSpecPools(b, pools, nil)
}

// SetSpecPoolsTmpfs is SetSpecPools that also replaces the tmpfs budget
// total (tmpfs_budget_mb) beats advertise and grants are checked against,
// all under one lock: a beat names the old three or the new three.
func (l *Loop) SetSpecPoolsTmpfs(b []byte, pools proto.Pools, tmpfsTotalMB int64) {
	l.setSpecPools(b, pools, &tmpfsTotalMB)
}

func (l *Loop) setSpecPools(b []byte, pools proto.Pools, tmpfsTotalMB *int64) {
	l.mu.Lock()
	l.pools = append(proto.Pools(nil), pools...)
	if tmpfsTotalMB != nil {
		l.tmpfsTotal = *tmpfsTotalMB
	}
	changed := proto.SHA256Hex(b) != proto.SHA256Hex(l.spec)
	if changed {
		l.spec = append([]byte(nil), b...)
		l.specChanged = true
	}
	l.mu.Unlock()
	if changed {
		l.Notify(proto.EdgeSync)
	}
}

// SpecPools reads the registered spec and pools under one lock (copies).
func (l *Loop) SpecPools() ([]byte, proto.Pools) {
	b, pools, _ := l.specPoolsTmpfs()
	return b, pools
}

// tmpfsUsed is the local tmpfs budget's reservations (0 without TmpfsUsed).
func (l *Loop) tmpfsUsed() int64 {
	if l.cfg.TmpfsUsed == nil {
		return 0
	}
	return max(l.cfg.TmpfsUsed(), 0)
}

// TmpfsTotalMB is the tmpfs budget total in force.
func (l *Loop) TmpfsTotalMB() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tmpfsTotal
}

func (l *Loop) specPoolsTmpfs() ([]byte, proto.Pools, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.spec...), append(proto.Pools(nil), l.pools...), l.tmpfsTotal
}

func (l *Loop) getPools() proto.Pools {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(proto.Pools, len(l.pools))
	copy(out, l.pools)
	return out
}

// State returns the loop's closed lifecycle state (Running, Draining, or Stopped).
func (l *Loop) State() WorkerState { return l.lifecycle.State() }

// Drain transitions the worker from Running to Draining (idempotent) and wakes
// Run so it stops accepting grants, sends a draining beat, waits for active jobs
// and pending results until DrainTimeout, and then exits.
func (l *Loop) Drain(reason string) bool {
	changed := l.lifecycle.BeginDrain(reason)
	l.exitOnce.Do(func() {
		close(l.exitCh)
	})
	return changed
}

func (l *Loop) isDraining() bool {
	return l.lifecycle.State() != WorkerRunning
}

func (l *Loop) markDrainBeatSent() {
	l.mu.Lock()
	l.drainBeatSent = true
	l.mu.Unlock()
}

func (l *Loop) hasSentDrainBeat() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.drainBeatSent
}

// Spec is the spec the beats currently name.
func (l *Loop) Spec() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.spec
}

// SetSpec replaces the registered spec (a sync finished, holds changed).
// When its SHA-256 differs, the spec is posted before the next beat and a
// `sync` edge asks for that beat now.
func (l *Loop) SetSpec(b []byte) {
	l.mu.Lock()
	changed := proto.SHA256Hex(b) != proto.SHA256Hex(l.spec)
	if changed {
		l.spec = append([]byte(nil), b...)
		l.specChanged = true
	}
	l.mu.Unlock()
	if changed {
		l.Notify(proto.EdgeSync)
	}
}

// NewRequest signs a request with this boot's key, boot id, next seq and
// learned clock offset. Every request of a boot draws from the one seq.
func (l *Loop) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	return proto.NewSignedRequest(l.cfg.Key, method, target, l.nodeID, l.cfg.BootID, l.nextSeq(), l.tsMs(), body)
}

// Feature reports the version the gateway's last signed answer advertised
// for capability key (0: absent or the gateway advertises no capability).
func (l *Loop) Feature(key string) int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.features[key]
}

// Snapshot returns the loop's state.
func (l *Loop) Snapshot() Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Snapshot{
		Seq:          l.seq,
		OffsetMs:     l.offsetMs,
		Failures:     l.failures,
		NextBeat:     l.nextBeat,
		LeaseTTL:     l.leaseTTL,
		BeatsSent:    l.beatsSent,
		SignedAnswer: l.signed,
		GrantsPaused: l.grantsPaused,
		Drain:        l.drain,
		LastEdge:     l.lastEdge,
		Refusals:     l.refusals,
		Unready:      append([]proto.UnreadyReason(nil), l.unready...),
	}
}

// checkReadiness asks Readiness and keeps the answer, sorted and
// distinct, for Snapshot.
func (l *Loop) checkReadiness() []proto.UnreadyReason {
	if l.cfg.Readiness == nil {
		return nil
	}
	rs := slices.Clone(l.cfg.Readiness())
	slices.Sort(rs)
	rs = slices.Compact(rs)
	l.mu.Lock()
	l.unready = rs
	l.mu.Unlock()
	return rs
}

// storage is the beat's storage telemetry; a part that fails validation
// is left out (logged once), since telemetry never costs the beat itself.
func (l *Loop) storage() Storage {
	if l.cfg.Storage == nil {
		return Storage{}
	}
	st := l.cfg.Storage()
	var errs []error
	if err := proto.ValidateMemory(st.Memory); err != nil {
		st.Memory, errs = nil, append(errs, err)
	}
	if err := proto.ValidateDisks(st.Disks); err != nil {
		st.Disks, errs = nil, append(errs, err)
	}
	if err := proto.ValidateRootDiskMisuse(st.RootDiskMisuse); err != nil {
		st.RootDiskMisuse, errs = nil, append(errs, err)
	}
	if len(errs) > 0 {
		l.mu.Lock()
		first := !l.storageDropped
		l.storageDropped = true
		l.mu.Unlock()
		if first {
			l.cfg.Logf("heartbeat: storage telemetry left out of the beat: %v", errors.Join(errs...))
		}
	}
	return st
}

func (l *Loop) recordRefusal(class RefusalClass) {
	if class == RefusalNone {
		return
	}
	l.mu.Lock()
	switch class {
	case RefusalGatewayBadGateway:
		l.refusals.Gateway502++
		l.refusals.TransientRefusals++
	case RefusalGatewayUnavailable:
		l.refusals.Gateway503++
		l.refusals.TransientRefusals++
	case RefusalTransport:
		l.refusals.TransportErrors++
	case RefusalUnsignedAnswer:
		l.refusals.UnsignedAnswers++
	case RefusalSignedBackoff:
		l.refusals.SignedBackoffs++
	case RefusalLocalSkip:
		l.refusals.LocalSkips++
	case RefusalBuildError:
		l.refusals.BuildErrors++
	}
	l.mu.Unlock()
	if l.cfg.OnTelemetry != nil {
		l.cfg.OnTelemetry()
	}
}

func (l *Loop) recordBackoff(d time.Duration) {
	l.mu.Lock()
	l.refusals.RecordBackoff(d)
	l.mu.Unlock()
	if l.cfg.OnTelemetry != nil {
		l.cfg.OnTelemetry()
	}
}

// Notify asks for a beat soon (an edge). Edges coalesce: many notifications
// before the next beat make one beat, at least EdgeSpacing after the last.
func (l *Loop) Notify(edge string) {
	if !proto.ValidEdge(edge) {
		return
	}
	l.mu.Lock()
	if l.pendingEdge == "" {
		l.pendingEdge = edge
	}
	l.mu.Unlock()
	select {
	case l.edgeCh <- struct{}{}:
	default:
	}
}

// Jitter is next × U(0.8, 1.2).
func Jitter(next time.Duration, r *rand.Rand) time.Duration {
	return time.Duration(float64(next) * (0.8 + 0.4*r.Float64()))
}

type outcomeKind int

const (
	beatOK    outcomeKind = iota // signed 200
	retryNow                     // signed refusal asking for an immediate retry
	failure                      // transport failure, unsigned answer, or a refusal that backs off
	localSkip                    // the beat was refused locally (over 4 KiB)
	exitNow                      // revoked or stale_boot
)

type outcome struct {
	kind   outcomeKind
	code   int // exit code for exitNow
	class  RefusalClass
	status int
	err    error
}

// ExitError is Run's error for an exit the protocol demands.
type ExitError struct {
	Code   int
	Reason string
}

func (e *ExitError) Error() string { return fmt.Sprintf("exit %d: %s", e.Code, e.Reason) }

type exitPolicy uint8

const (
	exitOnContextOnly exitPolicy = iota
	exitWhenDrained
)

// Run beats until ctx ends, graceful drain finishes cleanly (nil) or times out
// (*ExitError{Code: ExitDrainTimeout}), or the protocol demands an exit (*ExitError).
func (l *Loop) Run(ctx context.Context) error {
	defer l.lifecycle.MarkStopped()

	var watchWG sync.WaitGroup
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer func() {
		stopWatch()
		watchWG.Wait()
	}()
	if l.cfg.Drain != nil {
		select {
		case <-l.cfg.Drain:
			l.Drain("signal")
		default:
			watchWG.Add(1)
			go func() {
				defer watchWG.Done()
				select {
				case <-l.cfg.Drain:
					l.Drain("signal")
				case <-watchCtx.Done():
				}
			}()
		}
	}

	mode := exitOnContextOnly
	stepCtx := ctx
	var drainCancel context.CancelFunc = func() {}
	defer func() { drainCancel() }()
	var wakeOnDrain <-chan struct{} = l.exitCh

	maybeEnterDrain := func() bool {
		if mode == exitWhenDrained {
			return false
		}
		select {
		case <-l.exitCh:
			mode = exitWhenDrained
			wakeOnDrain = nil
			drainDeadline := time.Now().Add(l.cfg.DrainTimeout)
			var dctx context.Context
			dctx, drainCancel = context.WithTimeout(ctx, l.cfg.DrainTimeout)
			stepCtx = dctx
			l.cfg.Leases.RequestDrain(drainDeadline)
			l.cfg.Logf("heartbeat: entering graceful drain (%s), timeout %s", l.lifecycle.DrainReason(), l.cfg.DrainTimeout)
			return true
		default:
			return false
		}
	}

	handleStepDone := func() error {
		if ctx.Err() != nil {
			if l.isDraining() {
				if running, _ := l.cfg.Leases.Snapshot(); len(running) > 0 {
					l.cfg.Logf("heartbeat: hard cancel during drain; aborting %d running job(s)", len(running))
					l.cfg.Leases.StopAllWithReason(leases.KillDrainTimeout)
				}
			}
			return ctx.Err()
		}
		if mode == exitWhenDrained && stepCtx.Err() != nil {
			running, pending := l.cfg.Leases.Snapshot()
			if len(running) == 0 && len(pending) == 0 {
				return nil
			}
			l.cfg.Logf("heartbeat: drain timeout (%s) exceeded with %d running and %d pending lease(s); aborting", l.cfg.DrainTimeout, len(running), len(pending))
			l.cfg.Leases.StopAllWithReason(leases.KillDrainTimeout)
			return &ExitError{
				Code:   ExitDrainTimeout,
				Reason: fmt.Sprintf("drain timeout (%s) exceeded with %d running and %d pending lease(s)", l.cfg.DrainTimeout, len(running), len(pending)),
			}
		}
		return stepCtx.Err()
	}

	finishIfDrained := func(edge string) (bool, error) {
		if mode != exitWhenDrained {
			return false, nil
		}
		running, pending := l.cfg.Leases.Snapshot()
		if len(running) == 0 && len(pending) == 0 {
			if !l.hasSentDrainBeat() && stepCtx.Err() == nil {
				// Retry the final draining beat on transient failures until the
				// drain deadline: a revoked/stale answer must still exit with
				// its code, and a failed beat is not a clean deregistration.
				for attempt := 0; stepCtx.Err() == nil; attempt++ {
					bestCtx, cancelBeat := context.WithTimeout(stepCtx, min(2*time.Second, l.cfg.Timeout))
					out := l.cycle(bestCtx, edge)
					cancelBeat()
					switch out.kind {
					case beatOK:
						return true, nil
					case exitNow:
						if out.code == ExitRevoked {
							l.cfg.Leases.StopAll()
						}
						return true, &ExitError{out.code, out.err.Error()}
					case localSkip:
						// A locally refused (over 4 KiB) beat is deterministic:
						// retrying it until DrainTimeout can never succeed.
						if out.err != nil {
							l.cfg.Logf("heartbeat: %v", out.err)
						}
						return true, nil
					}
					delay := min(l.cfg.TransientBackoff.Delay(attempt, l.cfg.Rand), 2*time.Second)
					if woke, _ := sleep(stepCtx, delay, nil, nil); !woke {
						break
					}
				}
			}
			if stepCtx.Err() != nil {
				return true, handleStepDone()
			}
			return true, nil
		}
		if stepCtx.Err() != nil {
			return true, handleStepDone()
		}
		return false, nil
	}

	edge := proto.EdgeBoot
	for {
		maybeEnterDrain()
		if done, err := finishIfDrained(edge); done {
			return err
		}
		if ctx.Err() != nil {
			return handleStepDone()
		}

		out := l.cycle(stepCtx, edge)
		if out.kind == exitNow {
			if out.code == ExitRevoked {
				l.cfg.Leases.StopAll()
			}
			return &ExitError{out.code, out.err.Error()}
		}

		maybeEnterDrain()
		if done, err := finishIfDrained(proto.EdgeTimer); done {
			return err
		}

		if out.kind == failure || out.kind == localSkip {
			l.mu.Lock()
			l.failures++
			n := l.failures - 1
			tN := n
			if out.class.IsGatewayTransientHTTP() {
				tN = l.transientFailures
				l.transientFailures++
				l.refusals.Consecutive502503++
			} else {
				l.refusals.Consecutive502503 = 0
			}
			l.mu.Unlock()
			if out.err != nil {
				l.cfg.Logf("heartbeat: %v", out.err)
			}
			if ctx.Err() != nil || stepCtx.Err() != nil {
				return handleStepDone()
			}
			attempt := n
			if out.class.IsGatewayTransientHTTP() {
				attempt = tN
			}
			backoff := l.cfg.TransientBackoff.Delay(attempt, l.cfg.Rand)
			if mode == exitWhenDrained {
				backoff = min(backoff, 2*time.Second)
			}
			l.recordBackoff(backoff)
			// Edges do not cut a backoff short: a failing gateway is not
			// stampeded by a burst of local events. A drain trigger wakes
			// immediately so idle workers exit or busy drains start the clock.
			if woke, dw := sleep(stepCtx, backoff, nil, wakeOnDrain); !woke {
				if dw {
					maybeEnterDrain()
					edge = proto.EdgeTimer
					continue
				}
				return handleStepDone()
			}
			edge = proto.EdgeTimer
			continue
		}

		l.mu.Lock()
		next := l.nextBeat
		l.mu.Unlock()
		var woke, drainWoke bool
		edge, woke, drainWoke = l.waitNext(stepCtx, Jitter(next, l.cfg.Rand), wakeOnDrain)
		if !woke {
			if drainWoke || maybeEnterDrain() {
				edge = proto.EdgeTimer
				continue
			}
			return handleStepDone()
		}
		if drainWoke {
			maybeEnterDrain()
			edge = proto.EdgeTimer
		}
	}
}

// cycle is one beat: an immediate retry, once, when a signed refusal asks
// for it (clock_skew, replay, beat_first), then the spec if the answer
// asked for it.
func (l *Loop) cycle(ctx context.Context, edge string) outcome {
	l.cycleMu.Lock()
	defer l.cycleMu.Unlock()
	if l.takeSpecChanged() {
		// Register a changed spec first, so the beat names a spec the
		// ledger knows; on beat_first (or any failure) it goes after.
		if so := l.sendSpec(ctx); so.kind != beatOK {
			l.setSpecPending()
		}
	}
	out := l.beat(ctx, edge)
	if out.kind == retryNow {
		out = l.beat(ctx, edge)
		if out.kind == retryNow {
			out = outcome{kind: failure, err: fmt.Errorf("refused again after an immediate retry: %v", out.err)}
		}
	}
	if out.kind == beatOK && l.takeSpecPending() {
		so := l.sendSpec(ctx)
		if so.kind == retryNow { // beat_first: beat now, then retry the spec
			if bo := l.beat(ctx, proto.EdgeSync); bo.kind == beatOK {
				so = l.sendSpec(ctx)
			}
		}
		if so.kind != beatOK {
			l.setSpecPending()
			if so.err != nil {
				l.cfg.Logf("heartbeat: spec: %v", so.err)
			}
		}
	}
	return out
}

// waitNext sleeps until the timer or an edge (no sooner than EdgeSpacing
// after the last beat) and returns the edge to send. If wakeOnDrain closes,
// it wakes immediately so the loop begins draining without waiting for next_beat.
func (l *Loop) waitNext(ctx context.Context, d time.Duration, wakeOnDrain <-chan struct{}) (string, bool, bool) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	var powerTick <-chan time.Time
	if l.cfg.Power != nil && l.cfg.PowerPollInterval > 0 {
		pt := time.NewTicker(l.cfg.PowerPollInterval)
		defer pt.Stop()
		powerTick = pt.C
	}
	waitEdgeSpacing := func() (string, bool, bool) {
		l.mu.Lock()
		wait := time.Until(l.lastSent.Add(l.cfg.EdgeSpacing))
		l.mu.Unlock()
		if wait > 0 {
			if woke, dw := sleep(ctx, wait, timer.C, wakeOnDrain); !woke {
				return "", false, dw
			}
		}
		l.mu.Lock()
		e := l.pendingEdge
		l.pendingEdge = ""
		l.mu.Unlock()
		if e == "" {
			e = proto.EdgeTimer
		}
		return e, true, false
	}
	for {
		select {
		case <-ctx.Done():
			return "", false, false
		case <-wakeOnDrain:
			return proto.EdgeTimer, true, true
		case <-timer.C:
			l.mu.Lock()
			l.pendingEdge = ""
			l.mu.Unlock()
			return proto.EdgeTimer, true, false
		case <-l.edgeCh:
			return waitEdgeSpacing()
		case <-powerTick:
			cur := power.Clone(l.cfg.Power())
			l.mu.Lock()
			moved := l.hasLastPower && power.MovedFrom(cur, l.lastPower)
			if moved {
				l.pendingPower = cur
				l.hasPendingPower = true
			}
			l.mu.Unlock()
			if moved {
				return waitEdgeSpacing()
			}
		}
	}
}

// sleep waits d (or until early fires); returns (false, false) when ctx ended,
// or (false, true) when wakeOnDrain closed.
func sleep(ctx context.Context, d time.Duration, early <-chan time.Time, wakeOnDrain <-chan struct{}) (bool, bool) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false, false
	case <-wakeOnDrain:
		return false, true
	case <-t.C:
	case <-early:
	}
	return true, false
}

func (l *Loop) takeSpecChanged() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.specChanged
	l.specChanged = false
	return c
}

func (l *Loop) takeSpecPending() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.specPending
	l.specPending = false
	return p
}

func (l *Loop) setSpecPending() {
	l.mu.Lock()
	l.specPending = true
	l.mu.Unlock()
}

func (l *Loop) nextSeq() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	return l.seq
}

func (l *Loop) tsMs() uint64 {
	l.mu.Lock()
	off := l.offsetMs
	l.mu.Unlock()
	return uint64(l.cfg.WallNow().UnixMilli() + off)
}

// send sends one request and returns the answer only if its
// signature verifies; otherwise a failure outcome.
func (l *Loop) send(ctx context.Context, method, target string, body []byte) (*proto.SignedRequest, *transport.Result, *proto.Ack, *outcome) {
	req, err := l.NewRequest(method, target, body)
	if err != nil {
		l.recordRefusal(RefusalTransport)
		return nil, nil, nil, &outcome{kind: failure, class: RefusalTransport, err: fmt.Errorf("build %s: %w", target, err)}
	}
	res, err := l.cfg.Gateway.Do(ctx, req, l.cfg.Timeout, proto.MaxResponseBody)
	if err != nil {
		l.recordRefusal(RefusalTransport)
		return nil, nil, nil, &outcome{kind: failure, class: RefusalTransport, err: fmt.Errorf("%s: %w", target, err)}
	}
	if res.Truncated {
		l.recordRefusal(RefusalUnsignedAnswer)
		return nil, nil, nil, &outcome{kind: failure, class: RefusalUnsignedAnswer, status: res.Status, err: fmt.Errorf("%s: answer over cap; believed nothing", target)}
	}
	st, err := proto.VerifyResponse(l.cfg.Primary, req.Envelope, res.Status, res.Header, res.Body)
	if err != nil {
		// Fail-closed: nothing in an unsigned response changes lease/grant/clock/seq state.
		// HTTP 502/503 status only classifies transient gateway backoff and telemetry.
		class := classifyUnsignedHTTPStatus(res.Status)
		l.recordRefusal(class)
		return nil, nil, nil, &outcome{kind: failure, class: class, status: res.Status, err: fmt.Errorf("%s: status %d, %v; believed nothing", target, res.Status, err)}
	}
	var ack proto.Ack
	if err := json.Unmarshal(res.Body, &ack); err != nil {
		l.recordRefusal(RefusalUnsignedAnswer)
		return nil, nil, nil, &outcome{kind: failure, class: RefusalUnsignedAnswer, status: res.Status, err: fmt.Errorf("%s: signed answer does not parse: %v", target, err)}
	}
	ack.ServerTimeMs = st
	l.mu.Lock()
	l.signed++
	l.mu.Unlock()
	return req, res, &ack, nil
}

// refusal maps a signed non-200 answer to the reaction of section 2.4.
func (l *Loop) refusal(target string, status int, ack *proto.Ack, rawBody []byte) outcome {
	switch {
	case status == 401 && ack.Error == "revoked":
		return outcome{kind: exitNow, code: ExitRevoked, err: errors.New("revoked: stopping every job")}
	case status == 409 && ack.Error == "stale_boot":
		return outcome{kind: exitNow, code: ExitStaleBoot, err: errors.New("stale_boot: another process owns this identity")}
	case status == 409 && ack.Error == "clock_skew":
		local := l.cfg.WallNow().UnixMilli()
		l.mu.Lock()
		l.offsetMs = int64(ack.ServerTimeMs) - local
		l.mu.Unlock()
		return outcome{kind: retryNow, err: errors.New("clock_skew")}
	case status == 409 && ack.Error == "replay":
		var r struct {
			Seq uint64 `json:"seq"`
		}
		_ = json.Unmarshal(rawBody, &r)
		l.mu.Lock()
		if r.Seq >= l.seq {
			l.seq = r.Seq // the next request uses max(stored, local) + 1
		}
		l.mu.Unlock()
		return outcome{kind: retryNow, err: errors.New("replay")}
	case status == 409 && ack.Error == "beat_first":
		return outcome{kind: retryNow, err: errors.New("beat_first")}
	}
	class := classifySignedFailureHTTPStatus(status)
	l.recordRefusal(class)
	return outcome{kind: failure, class: class, status: status, err: fmt.Errorf("%s: signed refusal %d %s", target, status, ack.Error)}
}

// beat sends one heartbeat and applies a signed answer.
func (l *Loop) beat(ctx context.Context, edge string) outcome {
	wasDraining := l.isDraining()
	body, fits, err := l.BuildBeat(edge)
	if err != nil {
		l.recordRefusal(RefusalBuildError)
		return outcome{kind: failure, class: RefusalBuildError, err: err}
	}
	l.mu.Lock()
	l.grantsPaused = !fits
	l.mu.Unlock()
	if !fits {
		l.recordRefusal(RefusalLocalSkip)
		return outcome{kind: localSkip, class: RefusalLocalSkip, err: errors.New("beat over 4 KiB even without phase and elapsed_s: refused locally, grants paused")}
	}
	sent := time.Now() // monotonic: the self-fence deadline counts from here
	l.mu.Lock()
	l.lastSent, l.beatsSent, l.lastEdge = sent, l.beatsSent+1, edge
	l.mu.Unlock()
	_, res, ack, bad := l.send(ctx, "POST", "/node/v1/heartbeat", body)
	if bad != nil {
		return *bad
	}
	if res.Status != 200 {
		return l.refusal("/node/v1/heartbeat", res.Status, ack, res.Body)
	}
	l.applyAck(ctx, ack, sent)
	if wasDraining {
		l.markDrainBeatSent()
	}
	l.mu.Lock()
	l.failures = 0
	l.transientFailures = 0
	l.refusals.Consecutive502503 = 0
	l.mu.Unlock()
	if len(ack.NeedSync) > 0 && l.cfg.OnNeedSync != nil && !l.isDraining() {
		l.cfg.OnNeedSync(ack.NeedSync)
	}
	// The release offer is handed to the daemon's upgrade manager after
	// the answer is applied, exactly like need_sync; the manager decides
	// whether to act and never blocks the loop.
	if l.cfg.OnRelease != nil {
		l.cfg.OnRelease(ack.Release)
	}
	if ack.GateToolchain != nil && l.cfg.OnGateToolchainOffer != nil && !l.isDraining() {
		l.cfg.OnGateToolchainOffer(*ack.GateToolchain)
	}
	if ack.RawArchivePubKey != "" && l.cfg.OnRawArchivePubKey != nil {
		l.cfg.OnRawArchivePubKey(ack.RawArchivePubKey)
	}
	if l.cfg.OnAck != nil {
		l.cfg.OnAck()
	}
	return outcome{kind: beatOK}
}

func (l *Loop) applyAck(ctx context.Context, ack *proto.Ack, sent time.Time) {
	l.mu.Lock()
	if ack.NextBeatMs > 0 {
		nb := time.Duration(ack.NextBeatMs) * time.Millisecond
		nb = max(nb, l.cfg.MinNextBeat)
		l.nextBeat = min(nb, 5*time.Minute)
	}
	if ack.LeaseTTLS > 0 {
		l.leaseTTL = time.Duration(ack.LeaseTTLS) * time.Second
	}
	ttl := l.leaseTTL
	l.drain = ack.Drain
	if ack.NeedSpec {
		l.specPending = true
	}
	if len(ack.Features) > 0 {
		l.features = make(map[string]int64, len(ack.Features))
		for k, v := range ack.Features {
			l.features[k] = v
		}
	} else {
		l.features = nil
	}
	paused := l.grantsPaused
	l.mu.Unlock()

	for _, r := range ack.Renewed {
		l.cfg.Leases.Renew(r, sent, ttl)
	}
	for _, f := range ack.Fenced {
		l.cfg.Leases.Fence(proto.JobEpoch{JobID: f.JobID, LeaseEpoch: f.LeaseEpoch}, f.Reason)
	}
	for _, a := range ack.AckedResults {
		l.cfg.Leases.AckResult(a)
	}
	if ack.Drain {
		l.cfg.Leases.RequestDrain(sent.Add(l.cfg.DrainTimeout))
	}
	// Grant admission may provision slowly (Keep lease RPC, etc.): release
	// cycleMu while starting jobs so reloads/GC/Between never block behind
	// Runner.Start. The cycle reacquires it before returning.
	if len(ack.Grants) > 0 {
		l.cycleMu.Unlock()
		defer l.cycleMu.Lock()
	}
	// The pre-claim check: readiness again, now, since room or memory may
	// have gone between the beat and its answer.
	var unready []proto.UnreadyReason
	if len(ack.Grants) > 0 {
		unready = l.checkReadiness()
	}
	accepted := 0
	for i, sg := range ack.Grants {
		if i >= 2 {
			l.cfg.Logf("heartbeat: answer carried %d grants; at most 2 are read", len(ack.Grants))
			break
		}
		if paused || ack.Drain || l.isDraining() || l.cfg.Runner == nil {
			l.cfg.Logf("heartbeat: grant not accepted (paused, draining or no executor)")
			continue
		}
		if len(unready) > 0 {
			l.cfg.Logf("heartbeat: grant not accepted: unready (%s)", joinReasons(unready))
			continue
		}
		if l.acceptGrant(ctx, sg, sent, ttl) {
			accepted++
		}
	}
	if accepted > 0 {
		l.Notify(proto.EdgeGrant)
	}
}

func joinReasons(rs []proto.UnreadyReason) string {
	s := make([]string, len(rs))
	for i, r := range rs {
		s[i] = string(r)
	}
	return strings.Join(s, ", ")
}

func (l *Loop) acceptGrant(ctx context.Context, sg proto.SignedGrant, sent time.Time, ttl time.Duration) bool {
	g, _, err := proto.VerifyGrant(l.cfg.Primary, sg, l.nodeID, l.tsMs())
	if err != nil {
		l.cfg.Logf("heartbeat: grant refused: %v", err)
		return false
	}
	je := proto.JobEpoch{JobID: g.JobID, LeaseEpoch: g.LeaseEpoch}
	if l.cfg.Leases.Holds(je) {
		return false
	}
	if !l.fits(g.Cost) {
		l.cfg.Logf("heartbeat: grant %s@%d does not fit what is free", g.JobID, g.LeaseEpoch)
		return false
	}
	dir := l.cfg.Leases.ResultDir(g.JobID, g.LeaseEpoch)
	var job leases.Job
	if cr, ok := l.cfg.Runner.(ContextRunner); ok {
		job, err = cr.StartContext(ctx, g, dir)
	} else {
		job, err = l.cfg.Runner.Start(g, dir)
	}
	if errors.Is(err, ErrRefused) {
		l.cfg.Logf("heartbeat: grant %s@%d: %v", g.JobID, g.LeaseEpoch, err)
		return false
	}
	if err != nil {
		l.cfg.Logf("heartbeat: grant %s@%d: start: %v", g.JobID, g.LeaseEpoch, err)
		if l.cfg.Leases.Add(g, sg, l.cfg.BootID, nil, sent, ttl) == nil {
			l.cfg.Leases.MarkFinished(je, -1)
		}
		return true
	}
	if err := l.cfg.Leases.Add(g, sg, l.cfg.BootID, job, sent, ttl); err != nil {
		leases.KillGroup(job, time.Second)
		return false
	}
	return true
}

func (l *Loop) fits(cost map[string]int64) bool {
	running, _ := l.cfg.Leases.Snapshot()
	used := map[string]*big.Int{}
	addUsed := func(k string, v int64) {
		if cur := used[k]; cur != nil {
			cur.Add(cur, big.NewInt(v))
		} else {
			used[k] = big.NewInt(v)
		}
	}
	for _, h := range running {
		for k, v := range h.Cost {
			addUsed(k, v)
		}
	}
	for k, v := range l.withheld(running) {
		addUsed(k, v)
	}
	tmpfsUsed := l.tmpfsUsed()
	if cur := used["tmpfs_mb"]; cur == nil || cur.Cmp(big.NewInt(tmpfsUsed)) < 0 {
		used["tmpfs_mb"] = big.NewInt(tmpfsUsed)
	}
	pools, tmpfsTotal := l.getPools(), l.TmpfsTotalMB()
	var l0, l1 proto.FreeTotal
	if l.cfg.Tiers != nil {
		l0, l1 = l.cfg.Tiers()
	}
	for k, v := range cost {
		if l.cfg.Tiers != nil && (k == "tmpfs_mb" || k == "scratch_mb") {
			// Match encodeBeat clamping so advertised free and fits() never diverge.
			var free int64
			if k == "tmpfs_mb" {
				free = min(max(l0.Free, 0), max(tmpfsTotal-tmpfsUsed, 0))
			} else if l1.Total > 0 {
				free = min(max(l1.Free, 0), l1.Total)
			}
			if v > free {
				return false
			}
			continue
		}
		var total int64 = -1
		if k == "tmpfs_mb" {
			total = tmpfsTotal
		}
		for _, p := range pools {
			if p.Name == k {
				total = p.Total
			}
		}
		if total < 0 {
			return false
		}
		req := big.NewInt(v)
		if cur := used[k]; cur != nil {
			req.Add(req, cur)
		}
		if req.Cmp(big.NewInt(total)) > 0 {
			return false
		}
	}
	return true
}

// sendSpec posts the spec (need_spec).
func (l *Loop) sendSpec(ctx context.Context) outcome {
	_, res, ack, bad := l.send(ctx, "POST", "/node/v1/spec", l.Spec())
	if bad != nil {
		return *bad
	}
	if res.Status == 200 {
		return outcome{kind: beatOK}
	}
	return l.refusal("/node/v1/spec", res.Status, ack, res.Body)
}

// withheld is Config.Withheld for running (nil without one).
func (l *Loop) withheld(running []leases.Held) map[string]int64 {
	if l.cfg.Withheld == nil {
		return nil
	}
	return l.cfg.Withheld(running)
}
