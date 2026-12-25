package agentexec

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// WrapUpMinTimeoutS is the minimum effective hard timeout (seconds)
	// for which the wrap-up grace is armed.
	WrapUpMinTimeoutS int64 = 600
	// DefaultWrapUpGraceS is the lead before the hard deadline at which the
	// single wrap-up prompt is injected when config omits the key.
	DefaultWrapUpGraceS int64 = 120
	// MaxWrapUpGraceS bounds the configured lead (0 disables the feature).
	MaxWrapUpGraceS int64 = 600
	// wrapUpSendTimeout bounds one prompt injection RPC. The hard deadline
	// stays in force: the turn timer still cancels and kills at it.
	wrapUpSendTimeout = 10 * time.Second
)

// WrapUpPrompt is injected exactly once shortly before a long job's hard
// timeout. It asks the agent to preserve finished work; the deadline itself
// is not extended. herdr's terminal.send appends the submit key itself, so
// the text carries no trailing newline.
const WrapUpPrompt = `[wrap-up] Hard timeout approaching. Stop starting new work and preserve what is finished:
1. Commit completed code now (git add -A && git commit, or the workspace equivalent).
2. Write .spawn/report.md as the checkpoint/handoff: completed work, current state, and how to resume.
3. List residual gaps and next steps in that report.
Write these before the deadline; the hard timeout still applies.`

// wrapUpState is the closed lifecycle of the one-shot prompt for a job.
type wrapUpState uint8

const (
	wrapUpNotArmed wrapUpState = iota // ineligible, disabled, or not scheduled yet
	wrapUpArmed                       // eligible and its timer is pending
	wrapUpSent                        // the prompt was claimed and injected once
)

// wrapUpGate owns the per-job prompt state. It is safe for concurrent use;
// the supervision loop is the only scheduler, but claim guards every send.
type wrapUpGate struct {
	mu     sync.Mutex
	state  wrapUpState
	fireAt time.Time
}

func newWrapUpGate() *wrapUpGate { return &wrapUpGate{} }

func (g *wrapUpGate) snapshot() wrapUpState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state
}

// arm records the schedule for one supervision attempt. A job that was
// already sent the prompt (also across a keep failover attempt) is never
// re-armed.
func (g *wrapUpGate) arm(fireAt time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state == wrapUpSent {
		return false
	}
	g.state = wrapUpArmed
	g.fireAt = fireAt
	return true
}

func (g *wrapUpGate) disarm() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state == wrapUpArmed {
		g.state = wrapUpNotArmed
	}
	g.fireAt = time.Time{}
}

// claim performs the armed -> sent transition. Exactly one caller wins.
func (g *wrapUpGate) claim() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state != wrapUpArmed {
		return false
	}
	g.state = wrapUpSent
	return true
}

// wrapUpLead is the bounded lead before the deadline at which the prompt is
// due. 0 means the job is ineligible (effective timeout below the minimum,
// grace disabled) or the lead would consume the run.
func wrapUpLead(timeout, grace time.Duration) time.Duration {
	if timeout < time.Duration(WrapUpMinTimeoutS)*time.Second || grace <= 0 {
		return 0
	}
	if half := timeout / 2; grace > half {
		grace = half // never prompt during the first half of the budget
	}
	return grace
}

// wrapTimer is the stoppable timer the wrap-up schedule waits on.
type wrapTimer struct {
	C    <-chan time.Time
	stop func() bool
}

func (t *wrapTimer) Stop() bool {
	if t == nil || t.stop == nil {
		return false
	}
	return t.stop()
}

// wrapUpGrace returns the currently configured lead (SIGHUP-reloadable).
func (e *Executor) wrapUpGrace() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.WrapUpGrace
}

// UpdateWrapUpGrace applies a configuration reload. It affects attempts
// started after the reload, like the other per-launch executor settings;
// an attempt already running keeps the schedule it armed with.
func (e *Executor) UpdateWrapUpGrace(grace time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.WrapUpGrace = grace
}

// WrapUpGrace exposes the in-force lead for tests and diagnostics.
func (e *Executor) WrapUpGrace() time.Duration { return e.wrapUpGrace() }

// armWrapUp schedules the single prompt for an attempt whose hard timeout
// is timeout. It returns the timer channel (nil when not armed) and a stop
// function for the caller's defer.
func (j *Job) armWrapUp(timeout time.Duration) (<-chan time.Time, func()) {
	noop := func() {}
	lead := wrapUpLead(timeout, j.e.wrapUpGrace())
	if lead <= 0 {
		j.wrap.disarm()
		return nil, noop
	}
	now := j.e.cfg.Now()
	delay := timeout - lead
	if delay <= 0 {
		j.wrap.disarm()
		return nil, noop
	}
	if !j.wrap.arm(now.Add(delay)) {
		return nil, noop
	}
	var t *wrapTimer
	if j.e.cfg.newWrapTimer != nil {
		t = j.e.cfg.newWrapTimer(delay)
	} else {
		rt := time.NewTimer(delay)
		t = &wrapTimer{C: rt.C, stop: rt.Stop}
	}
	if t == nil || t.C == nil {
		j.wrap.disarm()
		return nil, noop
	}
	return t.C, func() { t.Stop() }
}

// wrapUpReady reports whether the job is still running and has not begun
// finishing (lease cancellation, a timeout/drain, or a dead pane) when the
// timer fires.
func (j *Job) wrapUpReady() bool {
	if j.ctx.Err() != nil || j.getReason() != "" {
		return false
	}
	select {
	case <-j.drainCh:
		return false
	default:
	}
	j.mu.Lock()
	exited := j.herdrExited
	j.mu.Unlock()
	return !exited
}

// sendWrapUpPTY injects the prompt over the herdr terminal.send path.
func (j *Job) sendWrapUpPTY(addr string) {
	if !j.wrapUpReady() || j.client == nil {
		return
	}
	if !j.wrap.claim() {
		return
	}
	j.appendLog("wrap-up grace: injecting final commit/checkpoint prompt before the hard timeout")
	ctx, cancel := context.WithTimeout(j.ctx, wrapUpSendTimeout)
	defer cancel()
	if err := j.client.SendText(ctx, addr, WrapUpPrompt); err != nil {
		// The claim is spent: a failed send may still have reached spawn-hc,
		// and the prompt must never be injected twice.
		j.appendLog("wrap-up prompt send failed: " + err.Error())
		return
	}
	j.logf("wrap-up prompt injected for %s/%d", j.g.JobID, j.g.LeaseEpoch)
}

// wrapUpSteerer is the structured-driver subset used for injection.
type wrapUpSteerer interface {
	Steer(ctx context.Context, msgID, text string) (TurnAck, error)
	FollowUp(ctx context.Context, msgID, text string) (TurnAck, error)
}

// sendWrapUpStructured steers the live structured turn; when no turn is
// active the driver rejects the steer, so it is delivered once as a queued
// follow-up that begins the next turn.
func (j *Job) sendWrapUpStructured(d wrapUpSteerer) {
	if !j.wrapUpReady() || d == nil {
		return
	}
	if !j.wrap.claim() {
		return
	}
	ctx, cancel := context.WithTimeout(j.ctx, wrapUpSendTimeout)
	defer cancel()
	id := "wrap-up-" + strconv.FormatUint(j.g.LeaseEpoch, 10)
	ack, err := d.Steer(ctx, id, WrapUpPrompt)
	if err == nil && ack.Disposition == "rejected" && strings.Contains(wrapUpReason(ack), "turn is not active") {
		// A distinct id: the driver caches the rejected steer receipt.
		ack, err = d.FollowUp(ctx, id+"-followup", WrapUpPrompt)
	}
	if err != nil {
		j.appendLog("wrap-up steer failed: " + err.Error())
		return
	}
	if ack.Disposition == "rejected" {
		j.appendLog("wrap-up prompt rejected by driver: " + wrapUpReason(ack))
		return
	}
	j.appendLog("wrap-up prompt injected through structured driver (" + ack.Disposition + ")")
}

func wrapUpReason(ack TurnAck) string {
	if ack.Reason != nil {
		return *ack.Reason
	}
	return ""
}
