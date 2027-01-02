package agentexec

import (
	"context"
	"errors"
	"time"
)

// MaxBlindWindow is the longest spawn-hc may stay unreachable while a
// supervised agent's own process is verifiably alive: herdr-core's start
// wait (15 s) plus its holder's restart grace (3 s), with margin. Within
// it a terminal.get that got no answer (ErrHerdrUnavailable) is a Blind
// phase, not a strike; past it, on any definite answer, or as soon as the
// local process is gone, a zombie or its PID was reused, the normal strike
// path resumes, so a truly orphaned run is still cleaned up.
const MaxBlindWindow = 30 * time.Second

// blindGuard tracks one outage of spawn-hc as seen by one job's poller.
// It is owned by that poller goroutine (no locking). An outage starts when
// the first failed call started, and is tolerated strictly before
// since+window: one monotonic deadline that the poll timer, the RPC
// timeouts (blindCall) and Blind() all respect. Reaching it ends Blind
// with no strike and spends the outage: from then on only a real, failed
// sample strikes, and only a real answer resets the outage. A first failed
// call that itself took the whole window was never tolerated: it is a
// real, unclamped sample and strikes.
type blindState uint8

const (
	blindIdle   blindState = iota // answering or no outage yet
	blindActive                   // outage currently tolerated within window
	blindSpent                    // outage past tolerance: every failure strikes
)

type blindGuard struct {
	window time.Duration
	since  time.Time // start of the outage's first failed call (zero: answering)
	state  blindState
}

// failure is what one failed sample does to the outage.
type failure int

const (
	tolerated failure = iota // Blind: no strike
	expired                  // the deadline arrived while blind: Blind ends, no strike
	struck                   // a strike
)

// fail records a failed call that started at start and ended at now.
// tolerable says whether the failure got no answer and the agent's process
// (pid + start_id) still verifiably runs.
func (b *blindGuard) fail(start, now time.Time, tolerable bool) failure {
	if b.since.IsZero() {
		b.since = start
	}
	switch {
	case b.state == blindSpent:
		return struck
	case !tolerable:
		b.state = blindSpent
		return struck
	case !now.Before(b.since.Add(b.window)):
		wasBlind := b.state == blindActive
		b.state = blindSpent
		if !wasBlind {
			return struck // never blind: this failure is the whole outage
		}
		return expired
	}
	b.state = blindActive
	return tolerated
}

// expire ends a tolerated outage at its deadline (no strike); it reports
// whether one was in progress.
func (b *blindGuard) expire() bool {
	if b.state != blindActive {
		return false
	}
	b.state = blindSpent
	return true
}

// due reports a tolerated outage whose deadline has arrived at now.
func (b *blindGuard) due(now time.Time) bool {
	dl, ok := b.deadline()
	return ok && !now.Before(dl)
}

// deadline is the end of the tolerated outage in progress (ok false: none).
func (b *blindGuard) deadline() (time.Time, bool) {
	if b.state != blindActive {
		return time.Time{}, false
	}
	return b.since.Add(b.window), true
}

// ok records a successful terminal.get; it reports whether the job was
// blind and how long the outage lasted.
func (b *blindGuard) ok(now time.Time) (wasBlind bool, outage time.Duration) {
	wasBlind = b.state == blindActive
	if !b.since.IsZero() {
		outage = now.Sub(b.since)
	}
	*b = blindGuard{window: b.window}
	return wasBlind, outage
}

// blindCall is the context for the next terminal.get: while blind it ends
// at the blind deadline, so a hanging RPC cannot carry Blind past it. A
// deadline already reached is expired first (no strike), so the call is
// a real, unclamped sample.
func (j *Job) blindCall(b *blindGuard) (ctx context.Context, cancel context.CancelFunc) {
	if b.due(j.e.cfg.Now()) {
		j.blindExpired(b)
	}
	dl, ok := b.deadline()
	if !ok {
		return j.ctx, func() {}
	}
	return context.WithTimeout(j.ctx, dl.Sub(j.e.cfg.Now()))
}

// blindExpired ends a tolerated outage at its deadline: Blind is over, no
// strike is taken, and the next real sample decides.
func (j *Job) blindExpired(b *blindGuard) {
	if b.expire() {
		j.noteExpired(b)
	}
	j.setBlind(time.Time{})
}

// noteExpired logs the end of Blind at its deadline (daemon and job log).
func (j *Job) noteExpired(b *blindGuard) {
	j.note("blind tolerance ended after " + j.e.cfg.Now().Sub(b.since).Round(time.Millisecond).String() +
		": blind window " + b.window.String() + " exceeded; no strike, strikes resume from the next sample")
}

// localProcess reports whether the agent process herdr last reported is
// still the same live process: kill(pid, 0) succeeds, it is no zombie, and
// its start_id (Linux /proc/<pid>/stat starttime) still matches, which
// guards against PID reuse. why names what failed.
func (j *Job) localProcess() (alive bool, why string) {
	j.mu.Lock()
	pid, startID := j.herdrPID, j.herdrStartID
	j.mu.Unlock()
	switch {
	case pid <= 1 || startID == "":
		return false, "no verified local pid"
	case !j.e.cfg.ProcessAlive(pid):
		return false, "local pid gone"
	}
	if cur, ok := j.e.cfg.ProcessStartID(pid); !ok || cur != startID {
		return false, "local pid reused (start_id mismatch)"
	}
	return true, ""
}

// herdrOutage handles a terminal.get that started at start and failed
// with err: it reports whether the failure is a strike. Only
// ErrHerdrUnavailable may be tolerated; a tolerated outage reaching its
// deadline ends with no strike (blindExpired).
func (j *Job) herdrOutage(b *blindGuard, start time.Time, err error) (strike bool) {
	wasBlind := b.state == blindActive
	alive, why := false, "spawn-hc answered with a definite error"
	if errors.Is(err, ErrHerdrUnavailable) {
		alive, why = j.localProcess()
	}
	switch b.fail(start, j.e.cfg.Now(), alive) {
	case tolerated:
		if !wasBlind {
			j.note("spawn-hc unreachable; local process intact: blind for up to " + b.window.String() + ", no strike")
		}
		j.setBlind(b.since.Add(b.window))
		return false
	case expired: // fail spent the outage
		j.noteExpired(b)
		j.setBlind(time.Time{})
		return false
	}
	if wasBlind {
		j.note("blind tolerance ended after " + j.e.cfg.Now().Sub(b.since).Round(time.Millisecond).String() + ": " + why + "; strikes resume")
	}
	j.setBlind(time.Time{})
	return true
}

// herdrAnswered handles a successful terminal.get.
func (j *Job) herdrAnswered(b *blindGuard) {
	if wasBlind, outage := b.ok(j.e.cfg.Now()); wasBlind {
		j.note("spawn-hc reachable again after " + outage.Round(time.Millisecond).String() + " blind; no strike taken")
	}
	j.setBlind(time.Time{})
}

// note writes a Blind transition to the daemon log and the job's log.
func (j *Job) note(msg string) {
	j.logf("%s", msg)
	j.appendLog(msg)
}

// setBlind records the blind deadline (zero: not blind).
func (j *Job) setBlind(until time.Time) {
	j.mu.Lock()
	j.blindUntil = until
	j.mu.Unlock()
}

// Blind reports whether the job is riding out a spawn-hc outage on the
// strength of its own verified-alive process: never at or past the blind
// deadline, whether or not the poller has woken since, and never once
// supervision has stopped.
func (j *Job) Blind() bool {
	j.mu.Lock()
	until := j.blindUntil
	j.mu.Unlock()
	return !until.IsZero() && j.e.cfg.Now().Before(until)
}

// blindTimer wakes the poller at the blind deadline, so tolerance ends
// there even when the poll interval is longer than what is left.
type blindTimer struct {
	t *time.Timer
	C <-chan time.Time
}

// arm (re)sets the timer to the deadline of b's tolerated outage, or
// stops it when there is none.
func (bt *blindTimer) arm(b *blindGuard, now time.Time) {
	bt.stop()
	if dl, ok := b.deadline(); ok {
		bt.t = time.NewTimer(max(0, dl.Sub(now)))
		bt.C = bt.t.C
	}
}

func (bt *blindTimer) stop() {
	if bt.t != nil {
		bt.t.Stop()
	}
	bt.t, bt.C = nil, nil
}
