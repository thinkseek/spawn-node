package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/hotreload"
)

type failListHerdr struct {
	err error
}

func (f failListHerdr) ServerStatus(context.Context) (agentexec.ServerStatus, error) {
	return agentexec.ServerStatus{}, nil
}
func (f failListHerdr) ListTerminals(context.Context) ([]string, error) { return nil, f.err }
func (f failListHerdr) GetTerminal(context.Context, string) (agentobs.HerdrTerminalInfo, error) {
	return agentobs.HerdrTerminalInfo{}, f.err
}
func (f failListHerdr) ReadTerminal(context.Context, string, int) (string, error) { return "", f.err }
func (f failListHerdr) SendText(context.Context, string, string) error            { return f.err }
func (f failListHerdr) RunTerminal(context.Context, agentexec.RunTerminalReq) (string, error) {
	return "", f.err
}
func (f failListHerdr) KillTerminal(context.Context, string) error { return f.err }
func (f failListHerdr) ListTerminalLabels(context.Context) ([]agentexec.LabeledTerminal, error) {
	return nil, f.err
}

func TestHandoverLoopAbortsOnPrepareErrorAndRetries(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "manifest-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(blocker, hotreload.ManifestFile)
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:     t.TempDir(),
		HandoverPath: manifestPath,
		Logf:         func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		AgentExecutor: exec,
		nodeID:        "node-x",
		bootID:        "boot-x",
		logf:          func(string, ...any) {},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handoverCh := make(chan struct{}, 1)
	var called atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.handoverLoop(ctx, handoverCh, func() { called.Add(1) })
	}()

	// First SIGUSR2 fails manifest write: onHandover must NOT fire.
	handoverCh <- struct{}{}
	time.Sleep(100 * time.Millisecond)
	if called.Load() != 0 {
		t.Fatalf("onHandover fired %d times despite PrepareHandover error", called.Load())
	}
	if st := exec.HotReloadState(); st != nil {
		t.Fatalf("failed handover must not mark handing_over: %+v", st)
	}

	// Repair parent directory: second SIGUSR2 succeeds and fires onHandover.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	handoverCh <- struct{}{}
	eventually(t, 3*time.Second, "onHandover after retry", func() bool {
		return called.Load() == 1
	})
	cancel()
	<-done
}

func TestStartupFailsClosedOnHandoverListErrorAndKeepsJobDir(t *testing.T) {
	n := newNode(t)
	l1 := t.TempDir()
	n.cfg.L1Roots, n.cfg.L1CapMB = []string{l1}, 1024
	jobDir := filepath.Join(l1, "spawn-node", "agent", "agent-0ld0000001.2")
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(n.root, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(state, hotreload.ManifestFile)
	err := hotreload.WriteManifest(manifestPath, &hotreload.Manifest{
		Version: hotreload.ManifestVersion, Seq: 1, CreatedAtMs: time.Now().UnixMilli(),
		NodeID: "node-x", BootID: "boot-x", Reason: hotreload.ReasonSIGUSR2,
		Sessions: []hotreload.Session{{
			JobID: "agent-0ld0000001", LeaseEpoch: 2, Launch: "nonce-old",
			HerdrAddr: "a-old", CgroupScope: hotreload.ScopeHC, JobDir: jobDir,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	st, err := identity.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	o := Options{
		Gateway: n.g, Root: n.root, State: st, Config: n.cfg,
		HerdrClient: failListHerdr{err: errors.New("herdr offline")},
		MinNextBeat: 20 * time.Millisecond, EdgeSpacing: 20 * time.Millisecond,
		Ready: func(*Node) { t.Error("daemon must not become ready on handover list error") },
	}
	n.hermetic(&o)
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), o) }()
	select {
	case err = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("startup did not stop")
	}
	if err == nil || !strings.Contains(err.Error(), "adopt detached agents") {
		t.Fatalf("Run error = %v, want adopt detached agents failure", err)
	}
	if _, statErr := os.Stat(jobDir); statErr != nil {
		t.Fatalf("live jobDir must not be swept on list error: %v", statErr)
	}
	if _, statErr := os.Stat(manifestPath); statErr != nil {
		t.Fatalf("handover manifest must remain on disk on list error: %v", statErr)
	}
}
