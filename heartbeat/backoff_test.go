package heartbeat

import (
	"context"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func TestBackoffPolicyBoundsAndDeterminism(t *testing.T) {
	if _, err := New(Config{
		TransientBackoff: BackoffPolicy{Mode: BackoffMode("invalid"), Base: time.Second, Cap: time.Second},
	}); err == nil {
		t.Fatal("expected New to fail before key check or on invalid policy")
	}

	valid := DefaultTransientBackoffPolicy()
	if err := valid.Validate(); err != nil {
		t.Fatalf("DefaultTransientBackoffPolicy invalid: %v", err)
	}
	for _, bad := range []BackoffPolicy{
		{Mode: "bogus", Base: time.Second, Cap: time.Second},
		{Mode: BackoffEqualJitter, Base: 0, Cap: time.Second},
		{Mode: BackoffEqualJitter, Base: 2 * time.Second, Cap: time.Second},
		{Mode: BackoffEqualJitter, Base: time.Second, Cap: 10 * time.Second, MaxShift: 31},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected invalid policy error for %+v", bad)
		}
	}

	r1 := rand.New(rand.NewPCG(42, 99))
	r2 := rand.New(rand.NewPCG(42, 99))
	pol := BackoffPolicy{
		Mode:     BackoffEqualJitter,
		Base:     100 * time.Millisecond,
		Cap:      800 * time.Millisecond,
		MaxShift: 5,
	}
	for attempt := 0; attempt < 12; attempt++ {
		d1 := pol.Delay(attempt, r1)
		d2 := pol.Delay(attempt, r2)
		if d1 != d2 {
			t.Fatalf("attempt %d not deterministic with seeded PRNG: %v != %v", attempt, d1, d2)
		}
		ceil := pol.Ceiling(attempt)
		half := ceil / 2
		if d1 < half || d1 > ceil {
			t.Fatalf("attempt %d delay %v outside Equal-Jitter bounds [%v, %v]", attempt, d1, half, ceil)
		}
		if d1 <= 0 {
			t.Fatalf("attempt %d delay %v must be > 0", attempt, d1)
		}
	}
	if got := pol.Ceiling(10); got != 800*time.Millisecond {
		t.Fatalf("ceiling(10) = %v, want 800ms cap", got)
	}
}

func TestLoopRejectsInvalidTransientBackoffPolicy(t *testing.T) {
	base := newHarness(t, opts{})
	cfg := base.loop.cfg
	cfg.TransientBackoff = BackoffPolicy{Mode: BackoffMode("unknown"), Base: time.Second, Cap: time.Second}
	if _, err := New(cfg); err == nil {
		t.Fatal("expected New to reject invalid TransientBackoff mode")
	}
	cfg.TransientBackoff = BackoffPolicy{Mode: BackoffEqualJitter, Base: 5 * time.Second, Cap: time.Second}
	if _, err := New(cfg); err == nil {
		t.Fatal("expected New to reject Cap < Base")
	}
}

func TestUnsigned502And503BelievedNothingWithBoundedEqualJitterRecovery(t *testing.T) {
	var telCallbacks atomic.Int64
	h := newHarness(t, opts{
		script: "exit 0",
		cfg: func(c *Config) {
			c.MinNextBeat = 50 * time.Millisecond
			c.EdgeSpacing = 10 * time.Millisecond
			c.Rand = rand.New(rand.NewPCG(7, 11))
			c.TransientBackoff = BackoffPolicy{
				Mode:     BackoffEqualJitter,
				Base:     20 * time.Millisecond,
				Cap:      80 * time.Millisecond,
				MaxShift: 4,
			}
			c.OnTelemetry = func() {
				telCallbacks.Add(1)
			}
		},
	})

	var calls atomic.Int64
	recoveredCh := make(chan struct{})
	var closeOnce sync.Once
	badGrant := h.grant("spoof-grant-502", 1, "")

	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n := calls.Add(1)
		// First 502 (unsigned with spoofed grant/lease_ttl_s), then 503 (unsigned), then signed 200.
		if n == 1 {
			spoof := h.gw.Ack(proto.Ack{
				NextBeatMs: 123456,
				LeaseTTLS:  999,
				Grants:     []proto.SignedGrant{badGrant},
			})
			spoof.Status = 502
			spoof.Unsigned = true
			return spoof
		}
		if n == 2 {
			return fakegw.Reply{Status: 503, Body: []byte(`{"error":"overloaded"}`), Unsigned: true}
		}
		closeOnce.Do(func() { close(recoveredCh) })
		return h.gw.Ack(proto.Ack{NextBeatMs: 200, LeaseTTLS: 90})
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.loop.Run(ctx) }()

	select {
	case <-recoveredCh:
	case <-time.After(3 * time.Second):
		t.Fatal("did not recover after transient 502/503")
	}

	// Wait for signed answer accounting.
	eventually(t, 2*time.Second, "signed beat recorded", func() bool {
		return h.loop.Snapshot().SignedAnswer >= 1
	})
	cancel()
	<-done

	snap := h.loop.Snapshot()
	if snap.Refusals.Gateway502 != 1 {
		t.Fatalf("Gateway502 = %d, want 1", snap.Refusals.Gateway502)
	}
	if snap.Refusals.Gateway503 != 1 {
		t.Fatalf("Gateway503 = %d, want 1", snap.Refusals.Gateway503)
	}
	if snap.Refusals.Transient5xx != 2 {
		t.Fatalf("Transient5xx = %d, want 2", snap.Refusals.Transient5xx)
	}
	if snap.Refusals.Consecutive502503 != 0 {
		t.Fatalf("Consecutive502503 after recovery = %d, want 0", snap.Refusals.Consecutive502503)
	}
	if snap.Refusals.BackoffEvents != 2 {
		t.Fatalf("BackoffEvents = %d, want 2", snap.Refusals.BackoffEvents)
	}
	// Equal-Jitter bounds for Base=20ms attempt 0 [10..20ms] + attempt 1 [20..40ms] => [30..60ms].
	if snap.Refusals.TotalBackoffMs < 30 || snap.Refusals.TotalBackoffMs > 60 {
		t.Fatalf("TotalBackoffMs = %d, want in [30, 60]", snap.Refusals.TotalBackoffMs)
	}
	if telCallbacks.Load() < 4 {
		t.Fatalf("OnTelemetry callbacks = %d, want >= 4", telCallbacks.Load())
	}
	// Fail-closed: unsigned 502 spoofed grant & lease_ttl_s must NOT have been believed.
	if h.runner.job("spoof-grant-502") != nil || h.mgr.Holds(proto.JobEpoch{JobID: "spoof-grant-502", LeaseEpoch: 1}) {
		t.Fatal("spoofed grant inside unsigned 502 was believed!")
	}
	if snap.LeaseTTL != 90*time.Second {
		t.Fatalf("LeaseTTL = %v, want 90s from signed recovery", snap.LeaseTTL)
	}
}

func TestSigned503RefusalClassifiesAndBacksOff(t *testing.T) {
	h := newHarness(t, opts{
		cfg: func(c *Config) {
			c.MinNextBeat = 50 * time.Millisecond
			c.Rand = rand.New(rand.NewPCG(19, 23))
			c.TransientBackoff = BackoffPolicy{
				Mode:     BackoffEqualJitter,
				Base:     20 * time.Millisecond,
				Cap:      80 * time.Millisecond,
				MaxShift: 4,
			}
		},
	})
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		r := h.gw.Ack(proto.Ack{Error: "gateway_overloaded"})
		r.Status = 503
		return r
	}
	ctx := context.Background()
	out := h.loop.cycle(ctx, proto.EdgeTimer)
	if out.kind != failure || out.class != RefusalGatewayUnavailable {
		t.Fatalf("got kind=%v class=%q, want failure/%q", out.kind, out.class, RefusalGatewayUnavailable)
	}
	if out.err == nil || !strings.Contains(out.err.Error(), "signed refusal 503") {
		t.Fatalf("unexpected err: %v", out.err)
	}
	snap := h.loop.Snapshot()
	if snap.Refusals.Gateway503 != 1 || snap.Refusals.Transient5xx != 1 {
		t.Fatalf("Refusals = %+v", snap.Refusals)
	}
	_ = leases.KillSelfFenced
}
