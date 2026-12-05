package executor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	nodesync "github.com/thinkseek/spawn-node/sync"
)

// effectiveHoldsMeta is the subset of result.Meta the platform-hold tests
// assert on.
type effectiveHoldsMeta struct {
	ExitCode     *int        `json:"exit_code"`
	WrapperError string      `json:"wrapper_error"`
	Env          *result.Env `json:"env"`
}

func readEffectiveHoldsMeta(t *testing.T, h *harness, g *proto.Grant) effectiveHoldsMeta {
	t.Helper()
	metaJSON, _ := h.read(g)
	var m effectiveHoldsMeta
	if err := json.Unmarshal([]byte(metaJSON), &m); err != nil {
		t.Fatalf("decode meta %s: %v", metaJSON, err)
	}
	return m
}

// newDerivedHoldsHarness builds the standard harness and swaps in a syncer
// that carries label-derived os/arch holds plus a toolchain hold installed
// after startup (a stamped toolchains/<channel> the syncer now advertises).
// The executor's boot-time Env.Toolchain is cleared to mirror a daemon that
// snapshotted Env before need_sync installed the toolchain.
func newDerivedHoldsHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	root := h.exec.cfg.Root
	rustupHome := filepath.Join(root, "rustup-home")

	sy, err := nodesync.New(nodesync.Config{
		Root:       root,
		Store:      h.exec.cfg.Store,
		Fetcher:    h.exec.cfg.Fetcher,
		Static:     map[string]string{"pg": "16"},
		Derived:    map[string]string{"os": "linux", "arch": "x86_64"},
		RustupHome: rustupHome,
	})
	if err != nil {
		t.Fatalf("nodesync.New: %v", err)
	}

	// Simulate the toolchain need_sync installs after daemon startup.
	const liveToolchain = "1.97.0"
	chDir := filepath.Join(root, "toolchains", liveToolchain)
	if err := os.MkdirAll(chDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chDir, "rustup-home"), []byte(rustupHome+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cas.PushVersion(filepath.Join(root, "toolchains"), liveToolchain); err != nil {
		t.Fatal(err)
	}
	if got := sy.Holds()["toolchain"]; got != liveToolchain {
		t.Fatalf("setup: syncer toolchain hold = %q, want %q", got, liveToolchain)
	}

	h.exec.cfg.Syncer = sy
	h.syncer = sy
	// Boot snapshot taken before the toolchain sync: empty, as in the bug.
	h.exec.cfg.Env.Toolchain = ""
	return h
}

// TestEffectivePlatformHoldsGate exercises the end-to-end gate admission
// path with label-derived platform holds: a grant requiring os=linux and
// arch=x86_64 is admitted and runs, and meta.Env.Toolchain reports the
// toolchain the syncer holds live; a grant requiring os=macos is rejected
// with requires_not_held before the gate starts.
func TestEffectivePlatformHoldsGate(t *testing.T) {
	h := newDerivedHoldsHarness(t)
	ctl := h.controller(fakeGate{Exit: 0}, nil)

	// Phase 1: the derived os/arch holds satisfy the grant, so the gate runs.
	gOK := h.grant(21, ctl, 60, func(g *proto.Grant) {
		g.Requires["os"] = "linux"
		g.Requires["arch"] = "x86_64"
	})
	jOK, err := h.exec.Start(gOK, h.dir(gOK))
	if err != nil {
		t.Fatalf("Start ok grant: %v", err)
	}
	h.wait(jOK.(*Job))
	mOK := readEffectiveHoldsMeta(t, h, gOK)
	if mOK.WrapperError != "" {
		t.Fatalf("derived platform holds did not admit the gate: wrapper_error=%q", mOK.WrapperError)
	}
	if mOK.ExitCode == nil || *mOK.ExitCode != 0 {
		t.Fatalf("admitted gate exit_code = %v, want 0", mOK.ExitCode)
	}
	if mOK.Env == nil {
		t.Fatal("meta.env missing")
	} else if mOK.Env.Toolchain != "1.97.0" {
		t.Errorf("meta.env.toolchain = %q, want live synced 1.97.0 (env=%+v)", mOK.Env.Toolchain, mOK.Env)
	}

	// Phase 2: a contradictory OS requirement is not held by the derived map.
	gBad := h.grant(22, ctl, 60, func(g *proto.Grant) {
		g.Requires["os"] = "macos"
		g.Requires["arch"] = "x86_64"
	})
	jBad, err := h.exec.Start(gBad, h.dir(gBad))
	if err != nil {
		t.Fatalf("Start bad grant: %v", err)
	}
	h.wait(jBad.(*Job))
	mBad := readEffectiveHoldsMeta(t, h, gBad)
	if mBad.WrapperError != result.WrapRequiresNotHeld {
		t.Fatalf("macos requirement wrapper_error = %q, want %q", mBad.WrapperError, result.WrapRequiresNotHeld)
	}
	if mBad.ExitCode != nil {
		t.Fatalf("requires_not_held job must not run the gate: exit_code=%v", *mBad.ExitCode)
	}
}

// When the syncer has no live toolchain hold, the executor keeps the
// configured boot-time Env.Toolchain instead of overwriting it with empty.
func TestGateMetaEnvKeepsConfiguredToolchainWithoutLiveHold(t *testing.T) {
	h := newHarness(t) // its syncer holds only pg; cfg.Env.Toolchain is "1.95.0"
	if got := h.exec.cfg.Syncer.Holds()["toolchain"]; got != "" {
		t.Fatalf("harness syncer unexpectedly holds toolchain %q", got)
	}
	ctl := h.controller(fakeGate{Exit: 0}, nil)
	g := h.grant(23, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	m := readEffectiveHoldsMeta(t, h, g)
	if m.WrapperError != "" {
		t.Fatalf("default gate failed: wrapper_error=%q", m.WrapperError)
	}
	if m.Env == nil || m.Env.Toolchain != "1.95.0" {
		t.Fatalf("meta.env.toolchain = %+v, want configured 1.95.0", m.Env)
	}
}
