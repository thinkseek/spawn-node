//go:build unix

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
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// syncBuffer is a bytes.Buffer safe to read while the daemon logs into it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitUntil(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The real signal source delivers SIGHUP repeatedly as a reload signal,
// never as a drain one, and without killing the process.
func TestDefaultRunSignalSourceDeliversSIGHUP(t *testing.T) {
	ch, stop := defaultRunSignalSource()
	defer stop()
	for i := 0; i < 5; i++ {
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		select {
		case sig := <-ch:
			if !isReloadSignal(sig) || isDrainOnlySignal(sig) {
				t.Fatalf("SIGHUP classified reload=%v drainOnly=%v", isReloadSignal(sig), isDrainOnlySignal(sig))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("SIGHUP %d not delivered", i)
		}
	}
	for _, sig := range []os.Signal{syscall.SIGTERM, syscall.SIGUSR1, os.Interrupt} {
		if isReloadSignal(sig) {
			t.Fatalf("%v classified as reload", sig)
		}
	}
}

// `spawn-node run` end to end with real signals: SIGHUP applies a valid
// --config change (spec re-posted), refuses an immutable change, fails a
// malformed file, survives a burst, and SIGTERM still drains to exit 0.
func TestRunSIGHUPReloadsConfigEndToEnd(t *testing.T) {
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	gw := fakegw.New(ed25519.NewKeyFromSeed(seed))
	gw.AddToken("sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg", "n252")
	srv := httptest.NewServer(gw)
	defer srv.Close()
	root := enrollForRunTest(t, srv.URL)

	var beats atomic.Int64
	gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		beats.Add(1)
		return gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90})
	}
	var specMu sync.Mutex
	var lastSpec []byte
	gw.OnSpec = func(env proto.Envelope, body []byte) fakegw.Reply {
		specMu.Lock()
		lastSpec = append([]byte(nil), body...)
		specMu.Unlock()
		return gw.Ack(proto.Ack{})
	}
	gateSandbox := func() int64 {
		specMu.Lock()
		defer specMu.Unlock()
		var sp struct {
			Caps map[string]int64 `json:"capacities_total"`
		}
		_ = json.Unmarshal(lastSpec, &sp)
		return sp.Caps["gate_sandbox"]
	}

	workRoot := t.TempDir()
	cleanupWritable(t, workRoot)
	cfgPath := filepath.Join(t.TempDir(), "node.json")
	writeCfg := func(extra string) {
		t.Helper()
		body := `{"sandbox":"direct-unsafe","work_root":"` + workRoot + `","herdr_socket":"` + filepath.Join(root, "no-herdr", "default.sock") + `","tmpfs_budget_mb":65536,"holds":{"pg":"16"}` + extra + `}`
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCfg(`,"capacities_total":{"gate_sandbox":2}`)

	prevHook := runHook
	t.Cleanup(func() { runHook = prevHook })
	runHook = func(o *daemon.Options) {
		o.MinNextBeat = 20 * time.Millisecond
		o.EdgeSpacing = 20 * time.Millisecond
		o.FetchSleep = func(context.Context, time.Duration) bool { return true }
		hermeticProbes(o)
	}
	var stderr syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		var out bytes.Buffer
		exitCh <- run([]string{"run", "--gateway", srv.URL, "--root", root, "--config", cfgPath, "--drain-timeout", "10s"}, nil, &out, &stderr)
	}()
	// Beats come from daemon.Run, after the signal handlers are installed.
	waitUntil(t, 10*time.Second, "first beat", func() bool { return beats.Load() > 0 })
	waitUntil(t, 5*time.Second, "boot spec", func() bool { return gateSandbox() == 2 })
	hup := func(wantLog string) {
		t.Helper()
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, 5*time.Second, wantLog, func() bool { return strings.Contains(stderr.String(), wantLog) })
	}

	writeCfg(`,"capacities_total":{"gate_sandbox":3},"gate_cap_mb":20480`)
	hup("config.reloaded generation=1 keys=capacities_total,gate_cap_mb")
	waitUntil(t, 5*time.Second, "spec with gate_sandbox 3", func() bool { return gateSandbox() == 3 })

	writeCfg(`,"capacities_total":{"gate_sandbox":5},"name":"rogue","git":"/secret/git"`)
	hup("config.reload_refused generation=1 keys=git,name:")

	if err := os.WriteFile(cfgPath, []byte(`{"capacities_total": {"gate_sandbox": "hunter2"`), 0o600); err != nil {
		t.Fatal(err)
	}
	hup("config.reload_failed generation=1 reason=")

	writeCfg(`,"capacities_total":{"gate_sandbox":4}`)
	for i := 0; i < 20; i++ {
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(t, 5*time.Second, "burst applied", func() bool { return gateSandbox() == 4 })
	select {
	case code := <-exitCh:
		t.Fatalf("run exited %d during SIGHUPs (stderr=%s)", code, stderr.String())
	case <-time.After(100 * time.Millisecond):
	}
	if s := stderr.String(); strings.Contains(s, "hunter2") || strings.Contains(s, "/secret/git") || strings.Contains(s, "rogue") {
		t.Fatalf("a configuration value reached the log:\n%s", s)
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exitCh:
		if code != exitOK {
			t.Fatalf("run exited %d after SIGTERM, want 0 (stderr=%s)", code, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run did not drain after SIGTERM")
	}
}
