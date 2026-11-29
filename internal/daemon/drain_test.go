package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

func (n *node) startWithOptions(t *testing.T, drain <-chan struct{}, drainTimeout time.Duration) <-chan error {
	t.Helper()
	st, err := identity.Open(filepath.Join(n.root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	ready := make(chan *Node, 1)
	n.running, n.done, n.ready = cancel, errCh, ready
	o := Options{
		Gateway: n.g, Root: n.root, State: st, Config: n.cfg,
		MinNextBeat: 20 * time.Millisecond, EdgeSpacing: 20 * time.Millisecond,
		Drain: drain, DrainTimeout: drainTimeout,
		FetchSleep: func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil },
		Logf: func(f string, a ...any) {
			n.logsMu.Lock()
			fmt.Fprintf(&n.logs, f+"\n", a...)
			n.logsMu.Unlock()
		},
		Ready: func(d *Node) { ready <- d },
	}
	n.hermetic(&o)
	go func() {
		defer st.Close()
		errCh <- Run(ctx, o)
	}()
	select {
	case <-ready:
	case err := <-errCh:
		t.Fatalf("daemon exited before ready: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("daemon not ready")
	}
	return errCh
}

func TestDaemonEpochDrainEndToEnd(t *testing.T) {
	n := newNode(t)
	workRoot := t.TempDir()
	n.cfg.WorkRoot = workRoot

	gateDir := t.TempDir()
	startedFile := filepath.Join(gateDir, "started")
	releaseFile := filepath.Join(gateDir, "release")
	gateSh := fmt.Sprintf(`#!/bin/sh
: > %q
while [ ! -f %q ]; do sleep 0.02; done
echo '| drain ok'
printf '{"v":1,"verdict":"accepted"}\n' > "$SPAWN_GATE_VERDICT"
exit 0
`, startedFile, releaseFile)

	job1 := "gate-daemon-drain-0001"
	job2 := "gate-daemon-reject-002"
	sg1 := n.grantFor(job1, 1, gateSh)
	sg2 := n.grantFor(job2, 1, okGate)

	var drainingFlag atomic.Bool
	var sentFirst atomic.Bool
	var rejectedWhileDraining atomic.Int64
	var sawDrainingBeat atomic.Bool

	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		a := proto.Ack{NextBeatMs: 40, LeaseTTLS: 90}
		if !sentFirst.Swap(true) {
			a.Grants = []proto.SignedGrant{sg1}
		} else if drainingFlag.Load() {
			if hb.State == "draining" {
				sawDrainingBeat.Store(true)
			}
			// Always try to sneak a second grant while draining; worker must refuse it.
			a.Grants = []proto.SignedGrant{sg2}
			rejectedWhileDraining.Add(1)
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		if len(n.gw.Results()) > 0 {
			for _, p := range hb.LeaseResultsPending {
				a.AckedResults = append(a.AckedResults, p)
			}
		}
		return n.gw.Ack(a)
	}

	drainCh := make(chan struct{})
	errCh := n.startWithOptions(t, drainCh, 15*time.Second)

	eventually(t, 15*time.Second, "in-flight gate started", func() bool {
		_, err := os.Stat(startedFile)
		return err == nil
	})

	drainingFlag.Store(true)
	close(drainCh)

	eventually(t, 5*time.Second, "draining beat with piggybacked grant attempted", func() bool {
		return sawDrainingBeat.Load() && rejectedWhileDraining.Load() >= 1
	})

	if err := os.WriteFile(releaseFile, []byte("go\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-errCh:
		n.running = nil
		if err != nil {
			t.Fatalf("expected clean exit 0 on epoch drain, got %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("daemon did not exit cleanly after in-flight job completed")
	}

	results := n.gw.Results()
	if len(results) != 1 || !strings.Contains(string(results[0].Meta), job1) {
		t.Fatalf("results = %+v, want exactly 1 upload for %s", results, job1)
	}
	if _, err := os.Stat(filepath.Join(workRoot, "w", "g00", "r.git")); !os.IsNotExist(err) {
		t.Fatalf("slot workdir not cleaned after completion: %v", err)
	}
}

func TestDaemonDrainTimeoutKillsOrphansAndReturnsExit124(t *testing.T) {
	n := newNode(t)
	workRoot := t.TempDir()
	n.cfg.WorkRoot = workRoot

	gateDir := t.TempDir()
	startedFile := filepath.Join(gateDir, "started")
	gateSh := fmt.Sprintf(`#!/bin/sh
trap "" TERM
: > %q
sleep 300 &
wait
`, startedFile)

	job1 := "gate-daemon-timeout-01"
	sg1 := n.grantFor(job1, 1, gateSh)

	var granted atomic.Bool
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		a := proto.Ack{NextBeatMs: 30, LeaseTTLS: 90}
		if !granted.Swap(true) {
			a.Grants = []proto.SignedGrant{sg1}
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		return n.gw.Ack(a)
	}

	drainCh := make(chan struct{})
	errCh := n.startWithOptions(t, drainCh, 300*time.Millisecond)

	eventually(t, 15*time.Second, "long gate started", func() bool {
		_, err := os.Stat(startedFile)
		return err == nil
	})
	close(drainCh)

	select {
	case err := <-errCh:
		n.running = nil
		var ee *heartbeat.ExitError
		if !errors.As(err, &ee) || ee.Code != heartbeat.ExitDrainTimeout {
			t.Fatalf("got err=%v, want *heartbeat.ExitError{Code:%d}", err, heartbeat.ExitDrainTimeout)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("daemon did not abort after drain timeout")
	}

	if got := len(n.gw.Results()); got != 0 {
		t.Fatalf("drain-aborted job uploaded %d result(s), want 0", got)
	}
	if _, err := os.Stat(filepath.Join(workRoot, "w", "g00", "r.git")); !os.IsNotExist(err) {
		t.Fatalf("slot workdir not cleaned after drain abort: %v", err)
	}
}

func TestDaemonRejectsInvalidConfigDrainTimeout(t *testing.T) {
	for _, bad := range []string{"0s", "-1s", "not-a-duration"} {
		path := filepath.Join(t.TempDir(), "node.json")
		if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"drain_timeout":%q}`, bad)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Fatalf("LoadConfig unexpectedly accepted invalid drain_timeout %q", bad)
		}
	}
	n := newNode(t)
	n.cfg.DrainTimeout = "bogus"
	st, err := identity.Open(filepath.Join(n.root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := Run(context.Background(), Options{Gateway: n.g, Root: n.root, State: st, Config: n.cfg}); err == nil {
		t.Fatal("Run unexpectedly accepted invalid Config.DrainTimeout")
	}
}
