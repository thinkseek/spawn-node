package daemon

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/internal/gatetoolchain"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	defaultGateToolchainProbeInterval = 30 * time.Minute
	gateToolchainDeepProbeTimeout     = 60 * time.Second
)

type gateToolchainCtrlOptions struct {
	Root, InstallDir string
	Keep             int
	SeedSpec         *gatetoolchain.Spec
	SeedStatus       *gatetoolchain.Status
	HTTP             *http.Client
	Ensure           func(context.Context, gatetoolchain.Spec, gatetoolchain.Options) (gatetoolchain.Status, error)
	Probe            func(context.Context, string) (gatetoolchain.ProbeResult, error)
	QuickInspect     func(gatetoolchain.Spec, string) *gatetoolchain.InspectReport
	ProbeInterval    time.Duration
	Now              func() time.Time
	IsBusy           func() bool
	GateOffered      func() bool
	OnHotSwap        func(gatetoolchain.Spec, gatetoolchain.Paths)
	Notify           func(edge string)
	Logf             func(format string, a ...any)
}

// gateToolchainController owns the active Gate Toolchain spec, two-tier health
// detection (fast inspection + deep bwrap/PG16 probe), single-flight auto-push
// receiver, and zero-restart hot-swap wiring.
type gateToolchainController struct {
	opt        gateToolchainCtrlOptions
	probeKick  chan struct{}
	retryKick  chan struct{}
	retryPolls atomic.Int64
	wg         sync.WaitGroup

	mu                sync.Mutex
	closed            bool
	pendingOffer      *proto.GateToolchainOffer
	hasSpec, hasBeat  bool
	activeSpec        gatetoolchain.Spec
	activeSeq         uint64
	beat              proto.GateToolchainBeat
	unhealthy         bool
	syncing, probing  bool
	lastProbe         time.Time
	faultCause        string
	unsupportedLogged bool
}

func newGateToolchainController(opt gateToolchainCtrlOptions) *gateToolchainController {
	if opt.Ensure == nil {
		opt.Ensure = gatetoolchain.Ensure
	}
	if opt.Probe == nil {
		opt.Probe = gatetoolchain.Probe
	}
	if opt.QuickInspect == nil {
		opt.QuickInspect = gatetoolchain.QuickInspect
	}
	if opt.ProbeInterval <= 0 {
		opt.ProbeInterval = defaultGateToolchainProbeInterval
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.IsBusy == nil {
		opt.IsBusy = func() bool { return false }
	}
	if opt.GateOffered == nil {
		opt.GateOffered = func() bool { return true }
	}
	if opt.OnHotSwap == nil {
		opt.OnHotSwap = func(gatetoolchain.Spec, gatetoolchain.Paths) {}
	}
	if opt.Notify == nil {
		opt.Notify = func(string) {}
	}
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	c := &gateToolchainController{
		opt:       opt,
		probeKick: make(chan struct{}, 1),
		retryKick: make(chan struct{}, 1),
	}
	if opt.SeedSpec != nil {
		sp := *opt.SeedSpec
		if sp.Dir == "" {
			sp.Dir = opt.InstallDir
		}
		probeSHA := ""
		if opt.SeedStatus != nil {
			probeSHA = opt.SeedStatus.ProbeSHA256
		}
		c.hasSpec, c.activeSpec, c.hasBeat, c.lastProbe = true, sp, true, opt.Now()
		c.beat = proto.GateToolchainBeat{Version: sp.Version, SHA256: sp.SHA256, State: proto.GateToolchainStateReady, ProbeSHA256: probeSHA}
	}
	return c
}

// Beat returns a snapshot of the current GateToolchainBeat (nil when unmanaged).
func (c *gateToolchainController) Beat() *proto.GateToolchainBeat {
	if !c.opt.GateOffered() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasBeat {
		return nil
	}
	b := c.beat
	return &b
}

// ActiveVersion returns the currently active managed toolchain version ("" if none).
func (c *gateToolchainController) ActiveVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasSpec {
		return ""
	}
	return c.activeSpec.Version
}

// markActiveUnhealthyLocked marks the active serving toolchain unhealthy so the
// node drains immediately. When c.beat already reports a Failed backoff state
// for a newer offer (c.beat.Seq > c.activeSeq), preserve that offer's failure
// fields so control-plane backoff is neither distorted nor misattributed.
func (c *gateToolchainController) markActiveUnhealthyLocked(reason string) {
	c.unhealthy, c.hasBeat = true, true
	if c.beat.State != proto.GateToolchainStateFailed || c.beat.Seq == c.activeSeq {
		c.beat.State, c.beat.Reason = proto.GateToolchainStateFailed, reason
		c.beat.Attempts++
	}
}

// CheckFast performs Tier-1 fast inspection (<5ms) on every readiness check.
// Returns true when UnreadyGateToolchainUnhealthy should be reported.
func (c *gateToolchainController) CheckFast() bool {
	if !c.opt.GateOffered() {
		return false
	}
	c.mu.Lock()
	if !c.hasSpec || c.syncing || (c.unhealthy && c.beat.State == proto.GateToolchainStateFailed) {
		u := c.unhealthy
		c.mu.Unlock()
		return u
	}
	spec := c.activeSpec
	activeSeq := c.activeSeq
	c.mu.Unlock()

	rep := c.opt.QuickInspect(spec, c.opt.Root)
	if rep != nil && rep.Ready {
		return false
	}
	c.mu.Lock()
	if c.syncing || !c.hasSpec || c.activeSpec != spec || c.activeSeq != activeSeq {
		u := c.unhealthy
		c.mu.Unlock()
		return u
	}
	if c.unhealthy {
		c.mu.Unlock()
		return true
	}
	c.markActiveUnhealthyLocked(proto.GateToolchainReasonDriftDetected)
	c.mu.Unlock()

	_ = gatetoolchain.InvalidateVerifiedMarker(spec, c.opt.Root)
	issues := ""
	if rep != nil {
		issues = strings.Join(rep.Issues, "; ")
	}
	c.opt.Logf("gate_toolchain: drift detected version=%s issues=%q; draining node", spec.Version, issues)
	c.opt.Notify(proto.EdgeSync)
	return true
}

// TriggerDeepProbe requests an immediate background Tier-2 live bwrap+PG16 probe
// (e.g. after a gate host_fault, wrapper_error, or exit 126/127). Non-blocking.
func (c *gateToolchainController) TriggerDeepProbe(cause string) {
	if !c.opt.GateOffered() {
		return
	}
	c.mu.Lock()
	if !c.hasSpec || c.syncing || c.unhealthy {
		c.mu.Unlock()
		return
	}
	if c.faultCause == "" {
		c.faultCause = cause
	}
	c.mu.Unlock()
	select {
	case c.probeKick <- struct{}{}:
	default:
	}
}

// Run drives periodic idle and fault-triggered Tier-2 probes until ctx ends,
// then waits for any in-flight sync goroutine to exit cleanly.
func (c *gateToolchainController) Run(ctx context.Context) {
	defer func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.wg.Wait()
	}()
	ticker := time.NewTicker(c.opt.ProbeInterval)
	defer ticker.Stop()
	var retryTimer *time.Timer
	var retryC <-chan time.Time
	stopRetry := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer = nil
			retryC = nil
		}
	}
	defer stopRetry()
	armRetry := func() {
		if retryTimer == nil {
			retryTimer = time.NewTimer(50 * time.Millisecond)
			retryC = retryTimer.C
		}
	}
	if c.hasPendingOffer() {
		armRetry()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.retryKick:
			if c.retryPendingOffer(ctx) {
				armRetry()
			} else {
				stopRetry()
			}
		case <-retryC:
			retryTimer = nil
			retryC = nil
			c.retryPolls.Add(1)
			if c.retryPendingOffer(ctx) {
				armRetry()
			}
		case <-ticker.C:
			if !c.opt.GateOffered() || c.opt.IsBusy() {
				continue
			}
			c.mu.Lock()
			due := c.hasSpec && !c.syncing && !c.unhealthy &&
				c.opt.Now().Sub(c.lastProbe) >= c.opt.ProbeInterval
			c.mu.Unlock()
			if due {
				c.runDeepProbe(ctx, "periodic")
			}
		case <-c.probeKick:
			c.mu.Lock()
			cause := c.faultCause
			c.faultCause = ""
			c.mu.Unlock()
			if cause == "" {
				cause = "fault"
			}
			c.runDeepProbe(ctx, cause)
		}
	}
}

func (c *gateToolchainController) runDeepProbe(ctx context.Context, cause string) {
	c.mu.Lock()
	if !c.hasSpec || c.syncing || c.unhealthy || c.probing {
		c.mu.Unlock()
		return
	}
	c.probing = true
	spec := c.activeSpec
	activeSeq := c.activeSeq
	c.mu.Unlock()

	pctx, cancel := context.WithTimeout(ctx, gateToolchainDeepProbeTimeout)
	pr, err := c.opt.Probe(pctx, spec.ActiveDir(c.opt.Root))
	cancel()

	c.mu.Lock()
	c.probing = false
	if ctx.Err() != nil || c.syncing || !c.hasSpec || c.activeSpec != spec ||
		c.activeSeq != activeSeq || c.unhealthy {
		c.mu.Unlock()
		return
	}
	if errors.Is(err, gatetoolchain.ErrUnsupportedPlatform) {
		c.lastProbe = c.opt.Now()
		first := !c.unsupportedLogged
		c.unsupportedLogged = true
		c.mu.Unlock()
		if first {
			c.opt.Logf("gate_toolchain: live bwrap probe unsupported on this platform; skipping deep probe")
		}
		return
	}
	if err == nil {
		c.lastProbe = c.opt.Now()
		if pr.ProbeSHA256 != "" {
			c.beat.ProbeSHA256 = pr.ProbeSHA256
		}
		c.mu.Unlock()
		return
	}
	c.markActiveUnhealthyLocked(proto.GateToolchainReasonProbeFailed)
	c.mu.Unlock()

	_ = gatetoolchain.InvalidateVerifiedMarker(spec, c.opt.Root)
	c.opt.Logf("gate_toolchain: deep probe failed (%s) version=%s: %v; draining node", cause, spec.Version, err)
	c.opt.Notify(proto.EdgeSync)
}

// OnOffer handles an Ack.GateToolchain control-plane push offer (non-blocking,
// single-flight). Called even while self-draining for gate_toolchain_unhealthy.
func (c *gateToolchainController) OnOffer(ctx context.Context, offer proto.GateToolchainOffer) {
	if ctx.Err() != nil || !c.opt.GateOffered() {
		return
	}
	if err := proto.ValidateGateToolchainOffer(&offer); err != nil {
		c.opt.Logf("gate_toolchain: ignoring invalid offer seq=%d: %v", offer.Seq, err)
		return
	}
	spec := gatetoolchain.Spec{
		Version: offer.Version, URL: offer.URL, SHA256: offer.SHA256, Size: offer.Size,
		Dir: c.opt.InstallDir, Keep: c.opt.Keep,
	}

	c.mu.Lock()
	if c.closed || c.syncing || (c.hasBeat && offer.Seq < c.beat.Seq) {
		c.mu.Unlock()
		return
	}
	sameSpec := c.hasSpec && c.activeSpec.Version == offer.Version && c.activeSpec.SHA256 == offer.SHA256
	sameReady := sameSpec && !c.unhealthy && c.beat.State == proto.GateToolchainStateReady
	if sameReady && c.beat.Seq == offer.Seq {
		c.mu.Unlock()
		return
	}
	if sameReady && offer.Seq > c.beat.Seq {
		c.mu.Unlock()
		if rep := c.opt.QuickInspect(spec, c.opt.Root); rep != nil && rep.Ready &&
			gatetoolchain.VerifyFastPath(spec, c.opt.Root, offer.Seq) {
			c.mu.Lock()
			if !c.closed && !c.syncing && !c.unhealthy && c.beat.State == proto.GateToolchainStateReady &&
				c.activeSpec.Version == offer.Version && c.activeSpec.SHA256 == offer.SHA256 && offer.Seq > c.beat.Seq {
				c.activeSpec, c.activeSeq, c.beat.Seq = spec, offer.Seq, offer.Seq
				c.mu.Unlock()
				c.opt.Notify(proto.EdgeSync)
				return
			}
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		if c.closed || c.syncing || (c.hasBeat && offer.Seq < c.beat.Seq) {
			c.mu.Unlock()
			return
		}
		sameSpec = c.hasSpec && c.activeSpec.Version == offer.Version && c.activeSpec.SHA256 == offer.SHA256
		if sameSpec && !c.unhealthy && c.beat.State == proto.GateToolchainStateReady && c.beat.Seq == offer.Seq {
			c.mu.Unlock()
			return
		}
	}
	forceRedownload := c.unhealthy ||
		(sameSpec && offer.Seq > c.beat.Seq) ||
		(c.hasBeat && c.beat.State == proto.GateToolchainStateFailed && sameSpec)
	if c.hasSpec && c.activeSpec.Version == offer.Version && c.opt.IsBusy() {
		// Never displace the release directory an in-flight gate job is
		// executing from: defer same-version repair until the node is idle.
		cp := offer
		if c.pendingOffer == nil || offer.Seq >= c.pendingOffer.Seq {
			c.pendingOffer = &cp
		}
		c.mu.Unlock()
		c.kickRetry()
		return
	}
	if c.pendingOffer != nil && c.pendingOffer.Seq <= offer.Seq {
		c.pendingOffer = nil
	}
	c.syncing, c.hasBeat = true, true
	c.beat.State, c.beat.Seq, c.beat.Reason = proto.GateToolchainStateSyncing, offer.Seq, ""
	c.wg.Add(1)
	c.mu.Unlock()

	c.opt.Notify(proto.EdgeSync)
	go func() {
		defer c.wg.Done()
		c.runSync(ctx, offer, spec, forceRedownload)
	}()
}

func (c *gateToolchainController) kickRetry() {
	select {
	case c.retryKick <- struct{}{}:
	default:
	}
}

func (c *gateToolchainController) hasPendingOffer() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && c.pendingOffer != nil
}

func (c *gateToolchainController) retryPendingOffer(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	c.mu.Lock()
	if c.closed || c.pendingOffer == nil {
		c.mu.Unlock()
		return false
	}
	if c.syncing || c.opt.IsBusy() {
		c.mu.Unlock()
		return true
	}
	offer := *c.pendingOffer
	c.pendingOffer = nil
	c.mu.Unlock()
	c.OnOffer(ctx, offer)
	return c.hasPendingOffer()
}

func (c *gateToolchainController) runSync(ctx context.Context, offer proto.GateToolchainOffer, spec gatetoolchain.Spec, forceRedownload bool) {
	if forceRedownload {
		_ = gatetoolchain.InvalidateVerifiedMarker(spec, c.opt.Root)
	}
	st, err := c.opt.Ensure(ctx, spec, gatetoolchain.Options{
		Root: c.opt.Root, HTTP: c.opt.HTTP, Probe: c.opt.Probe, Logf: c.opt.Logf,
		ForceRedownload: forceRedownload, Seq: offer.Seq, IsBusy: c.opt.IsBusy,
	})
	if err == nil {
		c.opt.OnHotSwap(spec, spec.EffectivePaths(c.opt.Root))
		c.mu.Lock()
		c.syncing, c.hasSpec, c.activeSpec, c.activeSeq, c.hasBeat, c.unhealthy, c.lastProbe = false, true, spec, offer.Seq, true, false, c.opt.Now()
		c.beat = proto.GateToolchainBeat{
			Version: offer.Version, SHA256: offer.SHA256, State: proto.GateToolchainStateReady,
			Seq: offer.Seq, ProbeSHA256: st.ProbeSHA256,
		}
		hasPending := c.pendingOffer != nil
		c.mu.Unlock()
		if hasPending {
			c.kickRetry()
		}
		c.opt.Logf("gate_toolchain: synced version=%s seq=%d downloaded=%v adopted=%v",
			offer.Version, offer.Seq, st.Downloaded, st.Adopted)
		c.opt.Notify(proto.EdgeSync)
		return
	}
	if ctx.Err() != nil {
		c.mu.Lock()
		c.syncing = false
		c.mu.Unlock()
		return
	}
	reason := gatetoolchain.ReasonOf(err)
	c.mu.Lock()
	curHasSpec, curSpec := c.hasSpec, c.activeSpec
	c.mu.Unlock()
	rep := c.opt.QuickInspect(curSpec, c.opt.Root)
	usable := curHasSpec && rep != nil && rep.Ready
	c.mu.Lock()
	c.syncing, c.hasBeat, c.unhealthy = false, true, !usable
	c.beat.State, c.beat.Seq, c.beat.Reason = proto.GateToolchainStateFailed, offer.Seq, reason
	c.beat.Attempts++
	hasPending := c.pendingOffer != nil
	c.mu.Unlock()
	if hasPending {
		c.kickRetry()
	}
	c.opt.Logf("gate_toolchain: sync failed version=%s seq=%d reason=%s: %v",
		offer.Version, offer.Seq, reason, err)
	c.opt.Notify(proto.EdgeSync)
}
