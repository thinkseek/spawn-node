package daemon

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/rawarchive"
	"github.com/thinkseek/spawn-node/spec"
)

// Audit 124 P2-5: GC Keep is built dynamically and includes every Guardian
// workdir and every active/reloaded/retired engine home, not a boot-only
// snapshot.
func TestGCKeepIncludesReloadedHomesAndGuardianWorkdirsAudit124(t *testing.T) {
	boot, guardianA, guardianB := t.TempDir(), t.TempDir(), t.TempDir()
	activeCfg, activeCanon, oldCfg, oldCanon := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	n := &Node{keep: []string{boot}}
	n.cfg = &Config{
		AgentEngineHomes: map[string]string{"claude": activeCfg},
		Guardian:         &agentexec.GuardianConfig{Workdir: guardianB},
	}
	n.canonHomes = map[string]string{"claude": activeCanon}
	n.noteGuardianWorkdir(&Config{Guardian: &agentexec.GuardianConfig{Workdir: guardianA}})
	n.noteEngineHomes(map[string]string{"claude": oldCfg}, map[string]string{"claude": oldCanon})

	keep := n.gcKeep()
	for _, want := range []string{boot, guardianA, guardianB, activeCfg, activeCanon, oldCfg, oldCanon} {
		if !slices.Contains(keep, filepath.Clean(want)) {
			t.Fatalf("gcKeep() = %v, missing %s", keep, want)
		}
	}
}

// Audit 124 P2-5: a daemon reload updates the RawArchiver scan roots, so a
// transcript under a reloaded engine home is scanned after the reload.
func TestReloadUpdatesRawArchiverScanConfigAudit124(t *testing.T) {
	oldHome, newHome := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(newHome, "session.jsonl"), []byte("{\"line\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sk, err := rawarchive.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(home string) string {
		return fmt.Sprintf(`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":%q},"raw_archive":{"public_key":%q,"include_user_homes":false}}`,
			home, sk.PublicKey().Encode())
	}
	n, d, path := reloadNode(t, cfg(oldHome))
	if d.RawArchiver == nil {
		t.Fatal("raw archiver not initialized")
	}
	d.reloadMu.Lock()
	d.buildJail = func(context.Context, *Config) (*agentexec.Jail, string) {
		return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
	}
	d.unattended = func(*spec.Spec, *Config) bool { return false }
	d.rootPaths = func(*Config) []string { return nil }
	d.reloadMu.Unlock()

	writeConfig(t, path, cfg(newHome))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload = %+v", res)
	}
	spoolDir := filepath.Join(d.stateDir, "raw-archive", "spool")
	wantPath := []byte("engine-homes/claude/session.jsonl")
	// The archiver's background Run drains the spool immediately after
	// ScanOnce enqueues a segment, uploading it and removing the transient
	// .meta.json. Treat either the pending spool metadata or the accepted
	// gateway upload (whose signed metadata carries the logical path) as
	// proof that the reloaded engine home was scanned.
	scanned := func() bool {
		entries, _ := os.ReadDir(spoolDir)
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".meta.json") {
				continue
			}
			if b, rerr := os.ReadFile(filepath.Join(spoolDir, e.Name())); rerr == nil && bytes.Contains(b, wantPath) {
				return true
			}
		}
		for _, seen := range n.gw.Seen() {
			if seen.Env.Path == proto.RawSessionSegmentsPath && bytes.Contains(seen.Body, wantPath) {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if scanned() {
			return
		}
		if n := d.RawArchiver.ScanOnce(context.Background()); n > 0 {
			continue
		}
		if time.Now().After(deadline) {
			t.Fatalf("raw archiver did not scan reloaded engine home %s", newHome)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Audit 124 P2-6: Config() stays non-blocking while Reload is staging
// (blocked in a probe); reloadMu is only held around the final commit.
func TestConfigNonBlockingDuringReloadStagingAudit124(t *testing.T) {
	_, d, path := reloadNode(t, baseConfig)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	d.reloadMu.Lock()
	origReprobe := d.reprobe
	d.reprobe = func(ctx context.Context, base *spec.Spec, c *Config, jailVersion string) (*spec.Spec, map[string]string) {
		close(entered)
		<-release
		return origReprobe(ctx, base, c, jailVersion)
	}
	d.reloadMu.Unlock()

	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"labels":["linux","tier:tmpfs-bwrap","staged"]}`)
	done := make(chan ReloadResult, 1)
	go func() { done <- d.Reload(context.Background(), path) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reload never reached reprobe staging")
	}

	cfgCh := make(chan *Config, 1)
	go func() { cfgCh <- d.Config() }()
	select {
	case cfg := <-cfgCh:
		if cfg == nil || slices.Contains(cfg.Labels, "staged") {
			t.Fatalf("Config() during staging returned %+v, want previous generation", cfg)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Config() blocked while reload was staging")
	}

	unblock()
	select {
	case res := <-done:
		if res.Event != EventReloaded {
			t.Fatalf("reload = %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reload did not finish after release")
	}
	if cfg := d.Config(); !slices.Contains(cfg.Labels, "staged") {
		t.Fatalf("Config() after reload = %+v, want staged label", cfg)
	}
}
