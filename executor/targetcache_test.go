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

func must(t *testing.T, err error) {
	if err != nil {
		t.Fatal(err)
	}
}
func check(t *testing.T, ok bool, format string, a ...any) {
	if !ok {
		t.Errorf(format, a...)
	}
}
func cargoRepo(t *testing.T) (dir, base, bundle, toml, lock string) {
	dir = t.TempDir()
	toml, lock = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", "version = 3\n"
	for n, b := range map[string]string{"Cargo.toml": toml, "Cargo.lock": lock, "README": "base\n"} {
		must(t, os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644))
	}
	cmd := exec.Command("sh", "-c", "set -e; git init -q -b main; git add .; git -c user.name=spawn -c user.email=spawn@localhost commit -q -m base; git rev-parse HEAD; git bundle create b.bundle HEAD >/dev/null")
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.Output()
	must(t, err)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return dir, lines[len(lines)-1], filepath.Join(dir, "b.bundle"), toml, lock
}
func TestGateTargetSeedMasks(t *testing.T) {
	for _, tc := range []struct {
		name, cacheRel string
		wantSeed       bool
	}{{"outside-sensitive", "target-cache-gate", true}, {"inside-sensitive", ".spawn-node/target-cache/gate", false}} {
		h := newHarness(t)
		dir, base, bundle, toml, lock := cargoRepo(t)
		h.repo = &testrepo.Repo{Dir: dir, Base: base, Candidate: base}
		bb, err := os.ReadFile(bundle)
		must(t, err)
		h.baseline, h.delta = h.publish("baseline_bundle", bb), h.publish("delta_bundle", bb)
		cacheRoot := filepath.Join(h.exec.cfg.Home, filepath.FromSlash(tc.cacheRel))
		key, ok := targetcache.KeyFromBytes([]byte(lock), []byte(toml), "1.95.0")
		if !ok {
			t.Fatal("no cache key")
		}
		entry := filepath.Join(cacheRoot, key)
		must(t, os.MkdirAll(filepath.Join(entry, "target", "debug", "deps"), 0o755))
		must(t, os.WriteFile(filepath.Join(entry, ".mode"), []byte(targetcache.Mode3pRO+"\n"), 0o644))
		h.exec.cfg.GateTargetCache = cacheRoot
		spy := &planSpy{}
		h.exec.cfg.Launcher = spy
		ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: "#!/bin/sh\nexit 0\n", Exec: true}})
		g := h.grant(1, ctl, 60, nil)
		j, err := h.exec.Start(g, h.dir(g))
		must(t, err)
		h.wait(j.(*Job))
		spy.mu.Lock()
		plan := spy.plan
		spy.mu.Unlock()
		if plan == nil {
			t.Fatal("no plan launched")
		}
		seedSrc := targetcache.EntryDir(cacheRoot, key)
		seedEnv := slices.Contains(plan.Env, "SPAWN_GATE_TARGET_SEED="+filepath.Join(plan.Slot, "target-seed"))
		seedBind := slices.Contains(plan.Binds, sandbox.Bind{Src: seedSrc, Dst: "target-seed"})
		check(t, seedEnv == tc.wantSeed, "seed env=%v want %v: %v", seedEnv, tc.wantSeed, plan.Env)
		check(t, seedBind == tc.wantSeed, "seed bind=%v want %v: %+v", seedBind, tc.wantSeed, plan.Binds)
		if tc.wantSeed {
			check(t, slices.Contains(plan.Keep, seedSrc), "Keep lacks %s: %v", seedSrc, plan.Keep)
		}
		if sens := filepath.Join(h.exec.cfg.Home, ".spawn-node"); !slices.Contains(plan.SensitiveMasks, sens) {
			t.Errorf("SensitiveMasks lost %s: %v", sens, plan.SensitiveMasks)
		}
		h.exec.Close()
	}
}
func TestGateTargetSeedMissClose(t *testing.T) {
	h := newHarness(t)
	dir, base, _, _, _ := cargoRepo(t)
	cacheRoot := filepath.Join(h.exec.cfg.Home, ".spawn-node", "target-cache", "gate-miss")
	h.exec.cfg.GateTargetCache = cacheRoot
	bin := t.TempDir()
	must(t, os.WriteFile(filepath.Join(bin, "bwrap"), []byte("#!/bin/sh\nexec /bin/sleep 60\n"), 0o755))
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
