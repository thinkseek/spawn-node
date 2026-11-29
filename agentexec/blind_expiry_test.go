package agentexec_test

import (
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/result"
)

// expiryRig is a job blind under a 120 ms window, polled every 350 ms and
// struck out by a single failure, so the deadline falls between two polls.
// meanwhile runs right after Blind begins. It returns once Blind has
// ended at its deadline, having checked that ending made no RPC and took
// no strike.
func expiryRig(t *testing.T, meanwhile func(*blindRig)) (r *blindRig, getsAtEntry int) {
	t.Helper()
	const window, poll = 120 * time.Millisecond, 350 * time.Millisecond
	r = newBlindRigStrikes(t, window, poll, 1)
	r.mode.Store("down")
	waitFor(t, 2*poll, "blind", r.blind)
	entered := time.Now()
	getsAtEntry = r.gets()
	if meanwhile != nil {
		meanwhile(r)
	}
	waitFor(t, poll, "Blind expired", func() bool { return r.logged("exceeded; no strike") })
	if r.blind() {
		t.Fatal("Blind() true after its deadline")
	}
	if el := time.Since(entered); el >= poll-80*time.Millisecond {
		t.Fatalf("Blind ended %s after entry: at the next poll, not at the 120ms deadline", el)
	}
	if r.gets() != getsAtEntry || r.logged("terminal.get failed") {
		t.Fatalf("the deadline made an RPC or took a strike: %d calls, logs %s", r.gets()-getsAtEntry, r.logs.String())
	}
	return r, getsAtEntry
}

// (a) spawn-hc recovers before the deadline (no poll runs until after it):
// Blind ends there with no strike, the next poll is a real terminal.get
// that succeeds, and the healthy terminal keeps running, even with
// MaxHerdrErrors=1.
func TestBlindExpiryNoStrikeCoreRecovered(t *testing.T) {
	r, getsAtEntry := expiryRig(t, func(r *blindRig) {
		time.Sleep(40 * time.Millisecond)
		r.mode.Store("up")
	})
	waitFor(t, time.Second, "the next real poll", func() bool { return r.gets() > getsAtEntry })
	time.Sleep(50 * time.Millisecond)
	select {
	case <-r.job.Done():
		t.Fatalf("a healthy terminal was terminated after the core recovered: %s", r.logs.String())
	default:
	}
	if r.logged("terminal.get failed") {
		t.Fatalf("a strike was counted: %s", r.logs.String())
	}
	r.mode.Store("exit")
	if m := r.meta(t); m.WrapperError != "" || m.ExitCode == nil || *m.ExitCode != 0 {
		t.Fatalf("meta = %+v, want a clean exit 0", m)
	}
}

// (b) spawn-hc stays down: Blind ends at the deadline with no strike; the
// next real terminal.get fails and that real sample strikes.
func TestBlindExpiryThenRealFailureStrikes(t *testing.T) {
	r, getsAtEntry := expiryRig(t, nil)
	m := r.meta(t)
	if m.WrapperError != result.WrapSandboxFailed {
		t.Fatalf("meta = %+v", m)
	}
	if got := r.gets() - getsAtEntry; got != 1 {
		t.Fatalf("%d terminal.get calls after the deadline, want exactly the 1 real sample that struck", got)
	}
	logs := r.logs.String()
	exp, strike := strings.Index(logs, "exceeded; no strike"), strings.Index(logs, "terminal.get failed (1/1)")
	if exp < 0 || strike < exp {
		t.Fatalf("want the expiry, then the real strike: %s", logs)
	}
}

// (c) A terminal.get that hangs while blind is cut at the deadline and
// ends Blind there with no strike; strikes come only from the real samples
// after it.
func TestBlindClampedRPCExpiresWithoutStrike(t *testing.T) {
	const window = 300 * time.Millisecond
	r := newBlindRig(t, window)
	start := time.Now()
	r.mode.Store("hang")
	m := r.meta(t)
	if m.WrapperError != result.WrapSandboxFailed {
		t.Fatalf("meta = %+v", m)
	}
	r.hangMu.Lock()
	hangs := append([]hangCall(nil), r.hangs...)
	r.hangMu.Unlock()
	if len(hangs) != 1 {
		t.Fatalf("%d deadline-carrying hung calls, want exactly 1 (the one blind poll)", len(hangs))
	}
	h := hangs[0]
	if lim := start.Add(window + 50*time.Millisecond); h.deadline.After(lim) {
		t.Fatalf("hung call's deadline %s after the outage began, past the %s window", h.deadline.Sub(start), window)
	}
	if late := h.returned.Sub(h.deadline); late > 200*time.Millisecond {
		t.Fatalf("hung call returned %s after its deadline", late)
	}
	logs := r.logs.String()
	exp := strings.Index(logs, "exceeded; no strike")
	first := strings.Index(logs, "terminal.get failed (1/3)")
	if exp < 0 || first < exp || !strings.Contains(logs, "terminal.get failed (3/3)") || strings.Contains(logs, "terminal.get failed (4/3)") {
		t.Fatalf("want the clamped call to end Blind with no strike, then exactly 3 real strikes: %s", logs)
	}
	// The first failure (blind), the clamped call (no strike), then the 3
	// real samples that struck.
	if n := r.hangN.Load(); n != 5 {
		t.Fatalf("%d terminal.get calls while down, want 5 (1 entering Blind, 1 clamped, 3 strikes)", n)
	}
}

// (d) The job was never blind and its first failed terminal.get took past
// the whole window (an unclamped 80 ms call, 40 ms window): that failure is
// the outage, so it strikes at once (1/1) and ends the job; it is not
// passed off as a Blind expiry.
func TestSlowFirstFailureStrikes(t *testing.T) {
	r := newBlindRigStrikes(t, 40*time.Millisecond, 10*time.Millisecond, 1)
	r.mode.Store("slow")
	m := r.meta(t)
	if m.WrapperError != result.WrapSandboxFailed {
		t.Fatalf("meta = %+v, want the job ended by the strike", m)
	}
	if n := r.slows.Load(); n != 1 {
		t.Fatalf("%d slow terminal.get calls, want exactly the 1 that struck", n)
	}
	logs := r.logs.String()
	if !strings.Contains(logs, "terminal.get failed (1/1)") || strings.Contains(logs, "exceeded; no strike") ||
		strings.Contains(logs, "blind for up to") {
		t.Fatalf("want one immediate strike, no Blind and no expiry: %s", logs)
	}
	if r.blind() {
		t.Fatal("Blind() true after the strike")
	}
}
