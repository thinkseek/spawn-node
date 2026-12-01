package agentexec

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func TestBlindGuardWindowBoundary(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	b := blindGuard{window: MaxBlindWindow}
	if _, ok := b.deadline(); ok {
		t.Fatal("deadline before any failure")
	}
	// The outage starts when its first failed call started, not when that
	// call (perhaps a 5 s RPC timeout) returned.
	if got := b.fail(t0, t0.Add(5*time.Second), true); got != tolerated {
		t.Fatalf("first failure: %v, want tolerated", got)
	}
	if dl, ok := b.deadline(); !ok || !dl.Equal(t0.Add(MaxBlindWindow)) {
		t.Fatalf("deadline = %v %v, want start+30s", dl, ok)
	}
	for _, d := range []time.Duration{time.Second, 29*time.Second + 999*time.Millisecond} {
		if got := b.fail(t0.Add(d), t0.Add(d), true); got != tolerated {
			t.Fatalf("live process at +%s: %v, want tolerated", d, got)
		}
	}
	if b.due(t0.Add(29*time.Second)) || !b.due(t0.Add(30*time.Second)) {
		t.Fatal("due must turn at exactly the 30s deadline")
	}
	// A failure at the deadline ends Blind with no strike and spends the
	// outage: the next real failure strikes.
	if got := b.fail(t0.Add(29*time.Second), t0.Add(30*time.Second), true); got != expired {
		t.Fatalf("failure at the deadline: %v, want expired (no strike)", got)
	}
	if _, ok := b.deadline(); ok || b.expire() {
		t.Fatal("a spent outage still has a deadline or expires again")
	}
	if got := b.fail(t0.Add(31*time.Second), t0.Add(31*time.Second), true); got != struck {
		t.Fatalf("a spent outage: %v, want struck", got)
	}
	if was, out := b.ok(t0.Add(32 * time.Second)); was || out != 32*time.Second {
		t.Fatalf("ok() = %v, %s", was, out)
	}
	// The deadline timer's expiry: no strike, outage spent until an answer.
	t1 := t0.Add(time.Minute)
	b.fail(t1, t1, true)
	if !b.expire() || b.fail(t1.Add(time.Second), t1.Add(time.Second), true) != struck {
		t.Fatal("expire must end Blind and leave later failures striking")
	}
	b.ok(t1.Add(2 * time.Second))
	// A fresh outage gets a fresh window; a gone process (or a definite
	// answer) strikes at once and stays struck for the rest of that outage.
	t2 := t0.Add(2 * time.Minute)
	if b.fail(t2, t2, true) != tolerated {
		t.Fatal("fresh outage not tolerated")
	}
	if b.fail(t2.Add(time.Second), t2.Add(time.Second), false) != struck {
		t.Fatal("gone process tolerated")
	}
	if b.fail(t2.Add(2*time.Second), t2.Add(2*time.Second), true) != struck {
		t.Fatal("tolerance resumed inside an outage already struck")
	}
	if was, _ := b.ok(t2.Add(3 * time.Second)); was {
		t.Fatal("ok() reported blind after strikes")
	}
}

// While blind, the next terminal.get's context ends at the blind deadline;
// at the deadline Blind ends first (no strike) and the call is a real,
// unclamped sample.
func TestBlindCallClampedToDeadline(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	e, err := New(Config{Confinement: Unconfined{}, BlindWindow: 10 * time.Second, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	j := &Job{e: e, ctx: context.Background(), g: &proto.Grant{JobID: "agent-x"}}
	b := blindGuard{window: e.cfg.BlindWindow}
	ctx, cancel := j.blindCall(&b)
	if _, has := ctx.Deadline(); has {
		t.Fatal("answering job got a clamped call")
	}
	cancel()
	b.fail(now.Add(-4*time.Second), now, true) // blind since 4 s ago
	j.setBlind(now.Add(6 * time.Second))
	before := time.Now()
	ctx, cancel = j.blindCall(&b)
	dl, has := ctx.Deadline()
	if !has || dl.Sub(before) > 6*time.Second+time.Second || dl.Sub(before) < 5*time.Second {
		t.Fatalf("clamped deadline in %s (has=%v), want ~6s", dl.Sub(before), has)
	}
	cancel()
	now = now.Add(6 * time.Second) // the deadline itself
	ctx, cancel = j.blindCall(&b)
	defer cancel()
	if _, has := ctx.Deadline(); has || b.blind || !b.spent || j.Blind() {
		t.Fatal("at the deadline: Blind must end (spent, no deadline) before a real, unclamped call")
	}
}

func TestBlindWindowClamped(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		0: MaxBlindWindow, -time.Second: MaxBlindWindow, time.Hour: MaxBlindWindow,
		5 * time.Second: 5 * time.Second, MaxBlindWindow: MaxBlindWindow,
	} {
		e, err := New(Config{Confinement: Unconfined{}, BlindWindow: in})
		if err != nil {
			t.Fatal(err)
		}
		if e.cfg.BlindWindow != want {
			t.Errorf("BlindWindow %s -> %s, want %s", in, e.cfg.BlindWindow, want)
		}
	}
}

func TestProcessAliveSelfAndInvalid(t *testing.T) {
	if !processAlive(os.Getpid()) {
		t.Fatal("own pid reported dead")
	}
	for _, pid := range []int{-1, 0, 1} {
		if processAlive(pid) {
			t.Fatalf("pid %d reported alive", pid)
		}
	}
}

// Blind() is false at and past the recorded deadline even if the poller
// has not woken to clear it.
func TestBlindAccessorEnforcesDeadline(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	e, err := New(Config{Confinement: Unconfined{}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	j := &Job{e: e}
	if j.Blind() {
		t.Fatal("blind with no deadline")
	}
	j.setBlind(now.Add(time.Second))
	if !j.Blind() {
		t.Fatal("not blind before the deadline")
	}
	now = now.Add(time.Second)
	if j.Blind() {
		t.Fatal("blind at the deadline")
	}
}

// A first failed call that ends at or past start+window was never
// tolerated: it strikes and spends the outage; one ending just before the
// deadline is tolerated. Only an outage already blind expires.
func TestBlindGuardSlowFirstFailureStrikes(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	const w = 40 * time.Millisecond
	for _, end := range []time.Duration{w, 2 * w} {
		b := blindGuard{window: w}
		if got := b.fail(t0, t0.Add(end), true); got != struck {
			t.Fatalf("first failure ending at +%s: %v, want struck", end, got)
		}
		if _, ok := b.deadline(); ok || b.blind || !b.spent || b.expire() {
			t.Fatalf("after a slow first failure: blind %v spent %v", b.blind, b.spent)
		}
		if got := b.fail(t0.Add(end), t0.Add(end), true); got != struck {
			t.Fatalf("the next failure: %v, want struck", got)
		}
	}
	b := blindGuard{window: w}
	if got := b.fail(t0, t0.Add(w-time.Nanosecond), true); got != tolerated {
		t.Fatalf("first failure ending before the deadline: %v, want tolerated", got)
	}
	if got := b.fail(t0.Add(w/2), t0.Add(w), true); got != expired {
		t.Fatalf("a blind outage reaching its deadline: %v, want expired", got)
	}
}
