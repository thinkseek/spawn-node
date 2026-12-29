package heartbeat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func TestLifecycleStateTransitions(t *testing.T) {
	if got := WorkerRunning.String(); got != "running" {
		t.Fatalf("WorkerRunning.String() = %q", got)
	}
	if got := WorkerDraining.String(); got != "draining" {
		t.Fatalf("WorkerDraining.String() = %q", got)
	}
	if got := WorkerStopped.String(); got != "stopped" {
		t.Fatalf("WorkerStopped.String() = %q", got)
	}

	lc := NewLifecycle()
	if lc.State() != WorkerRunning {
		t.Fatalf("initial state = %v, want Running", lc.State())
	}

	if !lc.BeginDrain("SIGUSR1") {
		t.Fatal("BeginDrain from Running returned false")
	}
	if lc.BeginDrain("SIGTERM") {
		t.Fatal("second BeginDrain returned true")
	}
	if lc.State() != WorkerDraining || lc.DrainReason() != "SIGUSR1" {
		t.Fatalf("state=%v reason=%q", lc.State(), lc.DrainReason())
	}

	if !lc.MarkStopped() {
		t.Fatal("MarkStopped from Draining returned false")
	}
	if lc.MarkStopped() {
		t.Fatal("second MarkStopped returned true")
	}
	if lc.BeginDrain("late") {
		t.Fatal("BeginDrain from Stopped returned true")
	}
	if lc.State() != WorkerStopped {
		t.Fatalf("state=%v, want Stopped", lc.State())
	}

	// MarkStopped directly from Running transitions straight to Stopped.
	lc2 := NewLifecycle()
	if !lc2.MarkStopped() {
		t.Fatal("MarkStopped from Running returned false")
	}
	if lc2.State() != WorkerStopped || lc2.BeginDrain("after-stop") {
		t.Fatalf("state=%v after direct stop", lc2.State())
	}
}

func TestNewRejectsNegativeDrainTimeout(t *testing.T) {
	h := newHarness(t, opts{})
	bad := h.loop.cfg
	bad.DrainTimeout = -time.Millisecond
	if _, err := New(bad); err == nil {
		t.Fatal("New accepted negative DrainTimeout")
	}
	def := h.loop.cfg
	def.DrainTimeout = 0
	lp, err := New(def)
	if err != nil {
		t.Fatal(err)
	}
	if lp.cfg.DrainTimeout != DefaultDrainTimeout {
		t.Fatalf("default DrainTimeout = %v, want %v", lp.cfg.DrainTimeout, DefaultDrainTimeout)
	}
}

func TestDrainRefusesNewGrantsAndFinishesInFlightJob(t *testing.T) {
	gateDir := t.TempDir()
	startedFile := filepath.Join(gateDir, "started")
	releaseFile := filepath.Join(gateDir, "release")
	script := fmt.Sprintf(": > %q\nwhile [ ! -f %q ]; do sleep 0.02; done\necho ok > \"$RESULT_DIR/out\"\n", startedFile, releaseFile)

	drainCh := make(chan struct{})
	h := newHarness(t, opts{
		script: script,
		cfg: func(c *Config) {
			c.MinNextBeat = 20 * time.Millisecond
			c.EdgeSpacing = 20 * time.Millisecond
			c.Drain = drainCh
			c.DrainTimeout = 10 * time.Second
		},
	})
	defer h.mgr.StopAll()

	j1 := proto.JobEpoch{JobID: "gate-inflight-0001", LeaseEpoch: 1}
	j2 := proto.JobEpoch{JobID: "gate-rejected-0002", LeaseEpoch: 1}
	sg1 := h.grant(j1.JobID, j1.LeaseEpoch, "")
	sg2 := h.grant(j2.JobID, j2.LeaseEpoch, "")

	var sentJ1 atomic.Bool
	var drainingFlag atomic.Bool
	var drainingBeatsWithOffer atomic.Int64
	var runningCountWhileDraining atomic.Int64

	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		a := proto.Ack{NextBeatMs: 30, LeaseTTLS: 90}
		if !sentJ1.Swap(true) {
			a.Grants = []proto.SignedGrant{sg1}
		} else if drainingFlag.Load() {
			if hb.State == "draining" {
				drainingBeatsWithOffer.Add(1)
			}
			for _, l := range hb.Leases {
				if l.JobID == j1.JobID {
					runningCountWhileDraining.Add(1)
				}
			}
			// Continuously offer new work while draining; worker must refuse every grant.
			a.Grants = []proto.SignedGrant{sg2}
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		for _, p := range hb.LeaseResultsPending {
			a.AckedResults = append(a.AckedResults, p)
		}
		return h.gw.Ack(a)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- h.loop.Run(ctx) }()

	eventually(t, 5*time.Second, "in-flight job started", func() bool {
		_, err := os.Stat(startedFile)
		return err == nil && h.mgr.Holds(j1)
	})

	drainingFlag.Store(true)
	close(drainCh)

	eventually(t, 5*time.Second, "worker entered Draining and received rejected offer", func() bool {
		return h.loop.State() == WorkerDraining &&
			drainingBeatsWithOffer.Load() >= 1 &&
			runningCountWhileDraining.Load() >= 1
	})

	if h.mgr.Holds(j2) || h.runner.job(j2.JobID) != nil {
		t.Fatal("worker accepted new grant while Draining")
	}

	if err := os.WriteFile(releaseFile, []byte("go\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run during clean drain returned err=%v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("worker did not exit cleanly after in-flight job completed and acked")
	}

	if h.loop.State() != WorkerStopped {
		t.Fatalf("State after exit = %v, want Stopped", h.loop.State())
	}
	if h.mgr.Holds(j2) || h.runner.job(j2.JobID) != nil {
		t.Fatal("rejected grant started unexpectedly")
	}
	running, pending := h.mgr.Snapshot()
	if len(running) != 0 || len(pending) != 0 {
		t.Fatalf("leases remaining after drain: running=%v pending=%v", running, pending)
	}
}

func TestDrainIdleExitsCleanly(t *testing.T) {
	t.Run("idle worker rejects last-beat offer and exits 0", func(t *testing.T) {
		drainCh := make(chan struct{})
		h := newHarness(t, opts{
			script: `sleep 300`,
			cfg: func(c *Config) {
				c.MinNextBeat = 25 * time.Second
				c.Drain = drainCh
				c.DrainTimeout = 5 * time.Second
			},
		})
		defer h.mgr.StopAll()
		jLate := h.grant("gate-idle-offer-0001", 1, "")
		var sawBoot, sawDraining atomic.Bool
		h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
			if hb.Edge == proto.EdgeBoot {
				sawBoot.Store(true)
			}
			if hb.State == "draining" {
				sawDraining.Store(true)
				return h.gw.Ack(proto.Ack{NextBeatMs: 30000, Grants: []proto.SignedGrant{jLate}})
			}
			return h.gw.Ack(proto.Ack{NextBeatMs: 30000})
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runDone := make(chan error, 1)
		go func() { runDone <- h.loop.Run(ctx) }()

		eventually(t, 3*time.Second, "boot beat", sawBoot.Load)
		close(drainCh)

		select {
		case err := <-runDone:
			if err != nil {
				t.Fatalf("idle drain returned err=%v, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("idle drain stalled waiting for NextBeat")
		}
		if !sawDraining.Load() {
			t.Fatal("idle worker did not send final draining beat")
		}
		if h.loop.State() != WorkerStopped {
			t.Fatalf("State = %v, want Stopped", h.loop.State())
		}
		if r, p := h.mgr.Snapshot(); len(r) != 0 || len(p) != 0 {
			t.Fatalf("unexpected leases: r=%v p=%v", r, p)
		}
	})

	t.Run("idle worker in backoff exits cleanly when gateway unreachable", func(t *testing.T) {
		_, nodeKey, _ := ed25519.GenerateKey(nil)
		_, primary, _ := ed25519.GenerateKey(nil)
		gw := fakegw.New(primary)
		gw.AddNode(nodeKey.Public().(ed25519.PublicKey))
		srv := httptest.NewServer(gw)
		g, err := transport.ParseGateway(srv.URL, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		srv.Close() // Force immediate transport failures / backoff loop.

		dir := t.TempDir()
		mgr, err := leases.Open(dir, filepath.Join(dir, "results"), leases.Options{Logf: t.Logf})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		drainCh := make(chan struct{})
		lp, err := New(Config{
			Gateway: g, Key: nodeKey, BootID: "00000000000000010123456789abcdef", Primary: primary.Public().(ed25519.PublicKey),
			Leases: mgr, Drain: drainCh, DrainTimeout: 300 * time.Millisecond, MinNextBeat: 10 * time.Millisecond, Timeout: time.Second,
			Logf: t.Logf,
		})
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runDone := make(chan error, 1)
		go func() { runDone <- lp.Run(ctx) }()

		eventually(t, 3*time.Second, "backoff recorded failure", func() bool {
			return lp.Snapshot().Failures >= 1
		})
		close(drainCh)

		select {
		case err := <-runDone:
			if err != nil {
				t.Fatalf("idle drain during backoff returned err=%v, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("idle drain stalled in backoff")
		}
		if lp.State() != WorkerStopped {
			t.Fatalf("State = %v, want Stopped", lp.State())
		}
	})
}

// Audit 84 P2-13: the final draining beat's outcome is honored: revoked or
// stale_boot exits with that ExitError, and a failed draining beat is
// retried until DrainTimeout instead of exiting 0 immediately.
func TestDrainFinalBeatOutcomeAndRetry(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		miss string
	}{
		{"revoked", ExitRevoked, "revoked"},
		{"stale_boot", ExitStaleBoot, "stale_boot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drainCh := make(chan struct{})
			h := newHarness(t, opts{
				script: `sleep 300`,
				cfg: func(c *Config) {
					c.MinNextBeat = 25 * time.Second
					c.Drain = drainCh
					c.DrainTimeout = 5 * time.Second
				},
			})
			defer h.mgr.StopAll()
			var sawBoot, sawDrain atomic.Bool
			h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
				if hb.Edge == proto.EdgeBoot {
					sawBoot.Store(true)
					return h.gw.Ack(proto.Ack{NextBeatMs: 30000})
				}
				if hb.State == "draining" {
					sawDrain.Store(true)
					status := 401
					if tc.code == ExitStaleBoot {
						status = 409
					}
					return h.gw.Refusal(status, tc.miss)
				}
				return h.gw.Ack(proto.Ack{NextBeatMs: 30000})
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			runDone := make(chan error, 1)
			go func() { runDone <- h.loop.Run(ctx) }()
			eventually(t, 3*time.Second, "boot beat", sawBoot.Load)
			close(drainCh)
			var runErr error
			select {
			case runErr = <-runDone:
			case <-time.After(3 * time.Second):
				t.Fatal("drain did not exit on final beat refusal")
			}
			var ee *ExitError
			if !errors.As(runErr, &ee) || ee.Code != tc.code {
				t.Fatalf("Run err = %v, want *ExitError{Code:%d}", runErr, tc.code)
			}
			if !sawDrain.Load() {
				t.Fatal("final draining beat was not sent")
			}
		})
	}

	t.Run("transient failure retried until success", func(t *testing.T) {
		drainCh := make(chan struct{})
		h := newHarness(t, opts{
			script: `sleep 300`,
			cfg: func(c *Config) {
				c.MinNextBeat = 25 * time.Second
				c.Drain = drainCh
				c.DrainTimeout = 3 * time.Second
				c.TransientBackoff = transport.BackoffPolicy{Base: 20 * time.Millisecond, Cap: 100 * time.Millisecond, MaxShift: 4}
			},
		})
		defer h.mgr.StopAll()
		var sawBoot atomic.Bool
		var drainBeats atomic.Int64
		h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
			if hb.Edge == proto.EdgeBoot {
				sawBoot.Store(true)
				return h.gw.Ack(proto.Ack{NextBeatMs: 30000})
			}
			if hb.State == "draining" {
				if drainBeats.Add(1) == 1 {
					return fakegw.Reply{Status: 503, Body: []byte("unavailable"), Unsigned: true}
				}
				return h.gw.Ack(proto.Ack{NextBeatMs: 30000})
			}
			return h.gw.Ack(proto.Ack{NextBeatMs: 30000})
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runDone := make(chan error, 1)
		go func() { runDone <- h.loop.Run(ctx) }()
		eventually(t, 3*time.Second, "boot beat", sawBoot.Load)
		start := time.Now()
		close(drainCh)
		select {
		case err := <-runDone:
			if err != nil {
				t.Fatalf("drain after retried final beat returned %v, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("drain did not retry final beat to success")
		}
		if drainBeats.Load() < 2 {
			t.Fatalf("draining beats = %d, want >= 2 retries", drainBeats.Load())
		}
		if time.Since(start) < 10*time.Millisecond {
			t.Fatal("drain exited without waiting to retry the failed final beat")
		}
	})
}

func TestDrainTimeoutAbortsInFlightJobsAndNoGoroutineLeak(t *testing.T) {
	drainCh := make(chan struct{})
	h := newHarness(t, opts{
		script: `trap "" TERM; sleep 300 & sleep 300 & wait`,
		grace:  100 * time.Millisecond,
		cfg: func(c *Config) {
			c.MinNextBeat = 20 * time.Millisecond
			c.EdgeSpacing = 20 * time.Millisecond
			c.Drain = drainCh
			c.DrainTimeout = 250 * time.Millisecond
		},
	})
	defer h.mgr.StopAll()

	je := proto.JobEpoch{JobID: "gate-draintimeout-01", LeaseEpoch: 1}
	sg := h.grant(je.JobID, je.LeaseEpoch, "")
	var sent atomic.Bool
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		a := proto.Ack{NextBeatMs: 30, LeaseTTLS: 90}
		if !sent.Swap(true) {
			a.Grants = []proto.SignedGrant{sg}
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		return h.gw.Ack(a)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- h.loop.Run(ctx) }()

	eventually(t, 5*time.Second, "job running", func() bool {
		return h.runner.job(je.JobID) != nil && h.mgr.Holds(je)
	})
	pgid := h.runner.job(je.JobID).Pgid()
	if pgid <= 1 || groupGone(pgid) {
		t.Fatalf("expected live job pgid, got %d", pgid)
	}

	close(drainCh)

	var runErr error
	select {
	case runErr = <-runDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not exit on drain timeout")
	}

	var ee *ExitError
	if !errors.As(runErr, &ee) || ee.Code != ExitDrainTimeout {
		t.Fatalf("Run err = %v, want *ExitError{Code:%d}", runErr, ExitDrainTimeout)
	}
	if h.loop.State() != WorkerStopped {
		t.Fatalf("State after timeout = %v, want Stopped", h.loop.State())
	}
	eventually(t, 3*time.Second, "aborted process group gone", func() bool {
		return groupGone(pgid)
	})
	if r, p := h.mgr.Snapshot(); len(r) != 0 || len(p) != 0 {
		t.Fatalf("leases left after drain abort: r=%v p=%v", r, p)
	}
	if _, err := os.Stat(h.mgr.ResultDir(je.JobID, je.LeaseEpoch)); !os.IsNotExist(err) {
		t.Fatalf("incomplete result directory remained: %v", err)
	}
	h.mgr.Close()
	leaked := func() string {
		var stacks bytes.Buffer
		_ = pprof.Lookup("goroutine").WriteTo(&stacks, 2)
		s := stacks.String()
		for _, sym := range []string{"(*Loop).", "(*Manager).", "(*shRunner).", "os/exec."} {
			if strings.Contains(s, sym) {
				return s
			}
		}
		return ""
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		runtime.Gosched()
		if leaked() == "" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("worker goroutine leak remained after drain timeout:\n%s", leaked())
}
