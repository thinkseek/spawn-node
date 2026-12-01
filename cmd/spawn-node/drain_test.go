package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/spec"
)

func TestRunDrainTimeoutFlagAndEnvFailClosed(t *testing.T) {
	badCases := []struct {
		name   string
		args   []string
		envVal string
	}{
		{"invalid flag", []string{"run", "--gateway", "https://gw.example", "--drain-timeout", "abc"}, ""},
		{"zero flag", []string{"run", "--gateway", "https://gw.example", "--drain-timeout", "0s"}, ""},
		{"negative flag", []string{"run", "--gateway", "https://gw.example", "--drain-timeout", "-5s"}, ""},
		{"empty explicit flag", []string{"run", "--gateway", "https://gw.example", "--drain-timeout="}, ""},
		{"invalid env", []string{"run", "--gateway", "https://gw.example"}, "not-a-duration"},
		{"zero env", []string{"run", "--gateway", "https://gw.example"}, "0s"},
		{"negative env", []string{"run", "--gateway", "https://gw.example"}, "-10s"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SPAWN_NODE_DRAIN_TIMEOUT", tc.envVal)
			var out, errb bytes.Buffer
			if code := run(tc.args, nil, &out, &errb); code != exitUsage {
				t.Fatalf("code = %d, want %d (stderr=%q)", code, exitUsage, errb.String())
			}
		})
	}
}

func TestRunConfigFileInvalidDrainTimeoutExits2(t *testing.T) {
	for _, raw := range []string{"0s", "-5s", "not-a-duration"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("SPAWN_NODE_DRAIN_TIMEOUT", "")
			cfgPath := filepath.Join(t.TempDir(), "node.json")
			cfgBytes, _ := json.Marshal(map[string]string{"drain_timeout": raw})
			if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			var out, errb bytes.Buffer
			if code := run([]string{"run", "--gateway", "https://gw.example", "--config", cfgPath}, nil, &out, &errb); code != exitUsage {
				t.Fatalf("config drain_timeout=%q: exit code = %d, want %d (stderr=%q)", raw, code, exitUsage, errb.String())
			}
		})
	}
}

func TestFrontAndCoordShutdownTimeoutFlagAndEnvFailClosed(t *testing.T) {
	badVals := []string{"abc", "0s", "-1s"}
	for _, bad := range badVals {
		t.Setenv("SPAWN_NODE_SHUTDOWN_TIMEOUT", "")
		var out, errb bytes.Buffer
		if code := run([]string{"front", "--serve", "edge", "--shutdown-timeout", bad}, nil, &out, &errb); code != exitUsage {
			t.Fatalf("front --shutdown-timeout %q exit=%d, want %d", bad, code, exitUsage)
		}
		errb.Reset()
		if code := run([]string{"coord", "--shutdown-timeout", bad}, nil, &out, &errb); code != exitUsage {
			t.Fatalf("coord --shutdown-timeout %q exit=%d, want %d", bad, code, exitUsage)
		}

		t.Setenv("SPAWN_NODE_SHUTDOWN_TIMEOUT", bad)
		errb.Reset()
		if code := run([]string{"front", "--serve", "edge"}, nil, &out, &errb); code != exitUsage {
			t.Fatalf("front env %q exit=%d, want %d", bad, code, exitUsage)
		}
		errb.Reset()
		if code := run([]string{"coord"}, nil, &out, &errb); code != exitUsage {
			t.Fatalf("coord env %q exit=%d, want %d", bad, code, exitUsage)
		}
	}
}

func cleanupWritable(t *testing.T, dir string) {
	t.Helper()
	t.Cleanup(func() {
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
}

func enrollForRunTest(t *testing.T, gwURL string) string {
	t.Helper()
	root := t.TempDir()
	cleanupWritable(t, root)
	token := "sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg"
	var out, errb bytes.Buffer
	if code := run([]string{"enroll", "--gateway", gwURL, "--token-file", "-", "--name", "n252", "--root", root},
		strings.NewReader(token), &out, &errb); code != exitOK {
		t.Fatalf("enroll: %d %s", code, errb.String())
	}
	return root
}

func setupCLIRunBundle(t *testing.T, gw *fakegw.Gateway, gateSh string) (string, string, []byte, []byte, []byte) {
	t.Helper()
	r, err := testrepo.Make(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	bb, _ := r.Baseline(filepath.Join(tmp, "b"))
	db, _ := r.Delta(filepath.Join(tmp, "d"))
	tree, err := testrepo.FixtureTree("../../testdata/node-protocol-v1", "rsi/scenarios")
	if err != nil {
		t.Fatal(err)
	}
	tree["scripts/rsi/gate.sh"] = testrepo.File{Body: gateSh, Exec: true}
	ctl := testrepo.Pack(tree)
	return r.Base, r.Candidate, bb, db, ctl
}

func signCLIGrant(gw *fakegw.Gateway, nodeID, jobID, base, cand string, bb, db, ctl []byte) proto.SignedGrant {
	pubArt := func(role string, b []byte) proto.ArtifactURL {
		d := cas.SHA256Of(b).String()
		gw.PutArtifact(d, b)
		return proto.ArtifactURL{Role: role, Digest: d, Size: int64(len(b)), URL: "/node/v1/artifacts/" + d}
	}
	g, _ := json.Marshal(map[string]any{
		"v": 1, "job_id": jobID, "lease_epoch": 1, "node_id": nodeID, "kind": "gate",
		"expires_ms": gw.Now() + 60_000, "attempt": 1,
		"cost":      map[string]int64{"gate_sandbox": 1, "tmpfs_mb": 20480},
		"timeout_s": 60,
		"inputs": map[string]any{"repo": "spawn", "base": base, "candidate": cand, "controller": strings.Repeat("c", 40),
			"scenarios_sha256": "191e8f57890fd35474a61e33b8876130b98c63388e00d05e7b4a36f4eb4e4707", "scenario": nil},
		"env":           map[string]string{"SPAWN_GATE_JOBS": "8"},
		"requires":      map[string]string{"pg": "16"},
		"artifact_urls": []proto.ArtifactURL{pubArt("delta_bundle", db), pubArt("baseline_bundle", bb), pubArt("controller_pack", ctl)},
	})
	return gw.SignGrant(g)
}

func TestRunSignalsSIGUSR1DrainCompletesCleanly(t *testing.T) {
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	gw := fakegw.New(ed25519.NewKeyFromSeed(seed))
	token := "sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg"
	gw.AddToken(token, "n252")
	srv := httptest.NewServer(gw)
	defer srv.Close()

	root := enrollForRunTest(t, srv.URL)
	gateDir := t.TempDir()
	startedFile := filepath.Join(gateDir, "started")
	releaseFile := filepath.Join(gateDir, "release")
	gateSh := "#!/bin/sh\n: > " + startedFile + "\nwhile [ ! -f " + releaseFile + " ]; do sleep 0.02; done\nprintf '{\"v\":1,\"verdict\":\"accepted\"}\\n' > \"$SPAWN_GATE_VERDICT\"\nexit 0\n"
	base, cand, bb, db, ctl := setupCLIRunBundle(t, gw, gateSh)

	var granted atomic.Bool
	var sawDrain beatFlag
	gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if hb.State == "draining" {
			sawDrain.set()
		}
		a := proto.Ack{NextBeatMs: 30, LeaseTTLS: 90}
		if !granted.Swap(true) {
			a.Grants = []proto.SignedGrant{signCLIGrant(gw, env.NodeID, "gate-cli-sigusr1-00001", base, cand, bb, db, ctl)}
		} else if sawDrain.get() {
			// Try sending a new grant during SIGUSR1 drain; worker must refuse it.
			a.Grants = []proto.SignedGrant{signCLIGrant(gw, env.NodeID, "gate-cli-rejected-0002", base, cand, bb, db, ctl)}
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		if len(gw.Results()) > 0 {
			for _, p := range hb.LeaseResultsPending {
				a.AckedResults = append(a.AckedResults, p)
			}
		}
		return gw.Ack(a)
	}

	sigCh := make(chan os.Signal, 4)
	prevSig := runSignalSource
	prevHook := runHook
	t.Cleanup(func() {
		runSignalSource = prevSig
		runHook = prevHook
	})
	runSignalSource = func() (<-chan os.Signal, func()) {
		return sigCh, func() {}
	}
	workRoot := t.TempDir()
	cleanupWritable(t, workRoot)
	runHook = func(o *daemon.Options) {
		o.Config.Sandbox = "direct-unsafe"
		o.Config.WorkRoot = workRoot
		o.Config.Capacities = spec.Ordered[int64]{{K: "gate_sandbox", V: 2}}
		o.Config.TmpfsBudgetMB = new(int64(65536))
		o.Config.Holds = map[string]string{"pg": "16"}
		o.MinNextBeat = 20 * time.Millisecond
		o.EdgeSpacing = 20 * time.Millisecond
		o.FetchSleep = func(_ context.Context, _ time.Duration) bool { return true }
		hermeticProbes(o)
	}

	exitCh := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		exitCh <- run([]string{"run", "--gateway", srv.URL, "--root", root, "--drain-timeout", "10s"}, nil, &out, &errb)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case code := <-exitCh:
			t.Fatalf("run exited prematurely with code %d before starting job (stderr=%q)", code, errb.String())
		default:
		}
		if _, err := os.Stat(startedFile); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := os.Stat(startedFile); err != nil {
		t.Fatalf("in-flight job never started (stderr=%q)", errb.String())
	}

	// Send SIGUSR1 twice: second SIGUSR1 must be a safe idempotent no-op, not hard-cancel!
	sigCh <- syscall.SIGUSR1
	for i := 0; i < 100 && !sawDrain.get(); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if !sawDrain.get() {
		t.Fatal("daemon never entered draining beat after SIGUSR1")
	}
	sigCh <- syscall.SIGUSR1
	select {
	case code := <-exitCh:
		t.Fatalf("daemon exited prematurely on second SIGUSR1 with code %d", code)
	case <-time.After(50 * time.Millisecond):
	}

	if err := os.WriteFile(releaseFile, []byte("go\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exitCh:
		if code != exitOK {
			t.Fatalf("run exited %d, want 0 (stderr=%q)", code, errb.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("cmdRun did not finish draining cleanly")
	}
	if len(gw.Results()) != 1 {
		t.Fatalf("expected 1 uploaded result, got %d", len(gw.Results()))
	}
}

func TestRunSignalsSecondSIGTERMForcesAbort(t *testing.T) {
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	gw := fakegw.New(ed25519.NewKeyFromSeed(seed))
	token := "sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg"
	gw.AddToken(token, "n252")
	srv := httptest.NewServer(gw)
	defer srv.Close()

	root := enrollForRunTest(t, srv.URL)
	gateDir := t.TempDir()
	startedFile := filepath.Join(gateDir, "started")
	gateSh := "#!/bin/sh\n: > " + startedFile + "\nsleep 300\n"
	base, cand, bb, db, ctl := setupCLIRunBundle(t, gw, gateSh)

	var granted atomic.Bool
	gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		a := proto.Ack{NextBeatMs: 30, LeaseTTLS: 90}
		if !granted.Swap(true) {
			a.Grants = []proto.SignedGrant{signCLIGrant(gw, env.NodeID, "gate-cli-sigterm2-0001", base, cand, bb, db, ctl)}
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		return gw.Ack(a)
	}

	sigCh := make(chan os.Signal, 4)
	prevSig := runSignalSource
	prevHook := runHook
	t.Cleanup(func() {
		runSignalSource = prevSig
		runHook = prevHook
	})
	runSignalSource = func() (<-chan os.Signal, func()) {
		return sigCh, func() {}
	}
	workRoot := t.TempDir()
	cleanupWritable(t, workRoot)
	runHook = func(o *daemon.Options) {
		o.Config.Sandbox = "direct-unsafe"
		o.Config.WorkRoot = workRoot
		o.Config.Capacities = spec.Ordered[int64]{{K: "gate_sandbox", V: 2}}
		o.Config.TmpfsBudgetMB = new(int64(65536))
		o.Config.Holds = map[string]string{"pg": "16"}
		o.MinNextBeat = 20 * time.Millisecond
		o.EdgeSpacing = 20 * time.Millisecond
		o.FetchSleep = func(_ context.Context, _ time.Duration) bool { return true }
		hermeticProbes(o)
	}

	exitCh := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		exitCh <- run([]string{"run", "--gateway", srv.URL, "--root", root, "--drain-timeout", "30s"}, nil, &out, &errb)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case code := <-exitCh:
			t.Fatalf("run exited prematurely with code %d before starting job (stderr=%q)", code, errb.String())
		default:
		}
		if _, err := os.Stat(startedFile); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := os.Stat(startedFile); err != nil {
		t.Fatalf("in-flight job never started (stderr=%q)", errb.String())
	}
	// First SIGTERM enters drain, second SIGTERM forces abort with non-zero exit.
	sigCh <- syscall.SIGTERM
	time.Sleep(30 * time.Millisecond)
	sigCh <- syscall.SIGTERM

	select {
	case code := <-exitCh:
		if code == exitOK {
			t.Fatalf("expected non-zero exit after forced second SIGTERM, got 0")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("cmdRun did not abort on second SIGTERM")
	}
}

type beatFlag struct {
	v atomic.Bool
}

func (f *beatFlag) set()      { f.v.Store(true) }
func (f *beatFlag) get() bool { return f.v.Load() }
