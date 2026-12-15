package executor

import (
	"context"
	"github.com/thinkseek/spawn-node/internal/targetcache"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/mirror"
	"github.com/thinkseek/spawn-node/sandbox"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func cargoRepo(t *testing.T) (dir, base, bundle, toml, lock string) {
	dir = t.TempDir()
	toml, lock = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", "version = 3\n"
	for n, b := range map[string]string{"Cargo.toml": toml, "Cargo.lock": lock, "README": "base\n"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", "set -e; git init -q -b main; git add .; git -c user.name=spawn -c user.email=spawn@localhost commit -q -m base; git rev-parse HEAD; git bundle create b.bundle HEAD >/dev/null")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("cargo repo: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return dir, lines[len(lines)-1], filepath.Join(dir, "b.bundle"), toml, lock
}
func TestGateTargetSeedHitInHome(t *testing.T) {
	h := newHarness(t)
	dir, base, bundle, toml, lock := cargoRepo(t)
	h.repo = &testrepo.Repo{Dir: dir, Base: base, Candidate: base}
	bb, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	h.baseline = h.publish("baseline_bundle", bb)
	h.delta = h.publish("delta_bundle", bb)
	cacheRoot := filepath.Join(h.exec.cfg.Home, ".spawn-node", "target-cache", "gate")
	key, ok := targetcache.KeyFromBytes([]byte(lock), []byte(toml), "1.95.0")
	if !ok {
		t.Fatal("no cache key")
	}
	entry := filepath.Join(cacheRoot, key)
	if err := os.MkdirAll(filepath.Join(entry, "target", "debug", "deps"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(entry, ".mode"), []byte(targetcache.Mode3pRO+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.exec.cfg.GateTargetCache = cacheRoot
	spy := &planSpy{}
	h.exec.cfg.Launcher = spy
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: "#!/bin/sh\nexit 0\n", Exec: true}})
	g := h.grant(1, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	spy.mu.Lock()
	plan := spy.plan
	spy.mu.Unlock()
	if plan == nil {
		t.Fatal("no plan launched")
	}
	seedSrc := targetcache.EntryDir(cacheRoot, key)
	for _, c := range []struct {
		ok   bool
		desc string
	}{
		{slices.Contains(plan.Env, "SPAWN_GATE_TARGET_SEED="+filepath.Join(plan.Slot, "target-seed")), "env"},
		{slices.Contains(plan.Binds, sandbox.Bind{Src: seedSrc, Dst: "target-seed"}), "binds"},
		{slices.Contains(plan.Keep, seedSrc), "keep"},
	} {
		if !c.ok {
			t.Errorf("plan lacks target seed %s: %v %+v %v", c.desc, plan.Env, plan.Binds, plan.Keep)
		}
	}
	h.exec.Close()
}
func TestGateTargetSeedMissClose(t *testing.T) {
	h := newHarness(t)
	dir, base, _, _, _ := cargoRepo(t)
	cacheRoot := filepath.Join(h.exec.cfg.Home, ".spawn-node", "target-cache", "gate-miss")
	h.exec.cfg.GateTargetCache = cacheRoot
	bin := t.TempDir()
	_ = os.WriteFile(filepath.Join(bin, "bwrap"), []byte("#!/bin/sh\nexec /bin/sleep 60\n"), 0o755)
	h.exec.cfg.Path = bin
	src, dst := h.exec.gateTargetSeed(context.Background(), &mirror.Mirror{Dir: dir}, base, "", "", t.TempDir())
	if src != "" || dst != "" {
		t.Fatalf("miss returned %q %q", src, dst)
	}
	done := make(chan struct{})
	go func() { h.exec.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung on running prewarm")
	}
}
