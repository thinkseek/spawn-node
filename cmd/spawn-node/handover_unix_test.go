//go:build unix

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/proto"
)

func TestIsHandoverSignal(t *testing.T) {
	if !isHandoverSignal(syscall.SIGUSR2) {
		t.Error("SIGUSR2 must be the handover signal")
	}
	if isHandoverSignal(syscall.SIGUSR1) || isHandoverSignal(syscall.SIGHUP) || isHandoverSignal(syscall.SIGTERM) {
		t.Error("only SIGUSR2 is the handover signal")
	}
}

// TestRunSIGUSR2HandoverEndToEnd enrolls against the fake gateway, starts
// `spawn-node run`, sends SIGUSR2 to the test process (which the run's
// signal source receives), and asserts the daemon persists the C2
// handover manifest under the state dir and the command exits 0 so
// systemd would restart the adopting image.
func TestRunSIGUSR2HandoverEndToEnd(t *testing.T) {
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	gw := fakegw.New(ed25519.NewKeyFromSeed(seed))
	token := "sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg"
	gw.AddToken(token, "n252")
	var beats atomic.Int64
	gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		beats.Add(1)
		return gw.Ack(proto.Ack{NextBeatMs: 20, LeaseTTLS: 90})
	}
	srv := httptest.NewServer(gw)
	defer srv.Close()

	root := t.TempDir()
	var out, errb bytes.Buffer
	if code := run([]string{"enroll", "--gateway", srv.URL, "--token-file", "-", "--name", "n252", "--root", root},
		strings.NewReader(token), &out, &errb); code != exitOK {
		t.Fatalf("enroll code=%d: %s", code, errb.String())
	}

	exitCh := make(chan int, 1)
	go func() {
		var runOut, runErr bytes.Buffer
		exitCh <- run([]string{"run", "--gateway", srv.URL, "--root", root}, nil, &runOut, &runErr)
	}()

	deadline := time.Now().Add(10 * time.Second)
	for beats.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if beats.Load() == 0 {
		t.Fatal("daemon never sent a beat before SIGUSR2")
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exitCh:
		if code != exitOK {
			t.Fatalf("run exited %d after SIGUSR2, want 0", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("run did not exit after SIGUSR2 handover")
	}

	manifestPath := filepath.Join(root, "state", hotreload.ManifestFile)
	m, err := hotreload.ReadManifest(manifestPath)
	if err != nil {
		t.Fatalf("handover manifest not persisted: %v", err)
	}
	if m.Version != hotreload.ManifestVersion || m.Reason != hotreload.ReasonSIGUSR2 {
		t.Fatalf("manifest = %+v", m)
	}
}
