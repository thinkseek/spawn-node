package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/gatetoolchain"
)

const tcTestSHA = "e0076ff19ecf8c98659784ca06346e84dbf2007f4be5e9eba61f8bb04a8085ec"

func TestGateToolchainConfigPathsAndRootWriteGuard(t *testing.T) {
	spec := &gatetoolchain.Spec{
		Version: "v1-20261216",
		URL:     "https://example.test/tc.tar.gz",
		SHA256:  tcTestSHA,
		Dir:     "/data00/spawn-gate-toolchain",
	}
	raw, _ := json.Marshal(map[string]any{"gate_toolchain": spec})
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig valid: %v", err)
	}
	gp, pg, rh, git := cfg.EffectiveGatePaths("/data01/sn")
	if gp != "/data00/spawn-gate-toolchain/current/bin:/usr/local/bin:/usr/bin:/bin" ||
		pg != "/data00/spawn-gate-toolchain/current/pg/bin" ||
		rh != "/data00/spawn-gate-toolchain/current/rustup" ||
		git != "/data00/spawn-gate-toolchain/current/bin/git" {
		t.Fatalf("EffectiveGatePaths derived mismatch: %q %q %q %q", gp, pg, rh, git)
	}
	// Explicit fields take precedence over derived paths.
	cfg.GatePath, cfg.GatePGBin, cfg.RustupHome, cfg.Git = "/custom/bin", "/custom/pg", "/custom/rustup", "/custom/git"
	gp, pg, rh, git = cfg.EffectiveGatePaths("/data01/sn")
	if gp != "/custom/bin" || pg != "/custom/pg" || rh != "/custom/rustup" || git != "/custom/git" {
		t.Fatalf("EffectiveGatePaths override mismatch: %q %q %q %q", gp, pg, rh, git)
	}

	// rootWritePaths includes GateToolchain.ResolveDir(root).
	paths := rootWritePaths("/data01/sn/state", "/data01/sn", cfg)
	if !slices.Contains(paths, "/data00/spawn-gate-toolchain") {
		t.Fatalf("rootWritePaths missing gate_toolchain dir: %v", paths)
	}
	cfg.GateToolchain.Dir = ""
	paths = rootWritePaths("/data01/sn/state", "/data01/sn", cfg)
	if !slices.Contains(paths, "/data01/sn/gate-toolchains") {
		t.Fatalf("rootWritePaths missing default gate_toolchain dir: %v", paths)
	}

	// Invalid gate_toolchain wraps as *FieldError{Key: "gate_toolchain"}.
	badPath := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badPath, []byte(`{"gate_toolchain":{"version":"..","url":"https://x/a","sha256":"`+tcTestSHA+`"}}`), 0o600)
	_, err = LoadConfig(badPath)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Key != "gate_toolchain" {
		t.Fatalf("expected FieldError(gate_toolchain), got %v", err)
	}
}

func TestReloadRefusesGateToolchainChange(t *testing.T) {
	a := &Config{GateToolchain: &gatetoolchain.Spec{Version: "v1", URL: "https://x/1", SHA256: tcTestSHA}}
	b := &Config{GateToolchain: &gatetoolchain.Spec{Version: "v2", URL: "https://x/2", SHA256: tcTestSHA}}
	if reloadableKeys["gate_toolchain"] {
		t.Fatal("gate_toolchain must not be reloadable")
	}
	keys := changedKeys(a, b)
	if !slices.Contains(keys, "gate_toolchain") {
		t.Fatalf("changedKeys = %v, want gate_toolchain", keys)
	}
	// Verify Node.Reload refuses the change end-to-end.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	raw, _ := json.Marshal(map[string]any{"gate_toolchain": b.GateToolchain})
	_ = os.WriteFile(cfgPath, raw, 0o600)
	n := &Node{cfg: a, logf: func(string, ...any) {}}
	res := n.Reload(context.Background(), cfgPath)
	if res.Event != EventReloadRefused || !slices.Contains(res.Keys, "gate_toolchain") {
		t.Fatalf("Reload = %+v, want refused gate_toolchain", res)
	}
}

func TestDaemonRunGateToolchainFailClosed(t *testing.T) {
	nd := newNode(t)
	st, err := identity.Open(filepath.Join(nd.root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	called := false
	err = Run(context.Background(), Options{
		Gateway: nd.g, Root: nd.root, State: st,
		Config: &Config{
			Sandbox:     "direct-unsafe",
			HerdrSocket: noHerdr(nd.root),
			GateToolchain: &gatetoolchain.Spec{
				Version: "v1-test", URL: "https://example.test/tc.tar.gz", SHA256: tcTestSHA,
			},
		},
		Disks: nd.host, Memory: nd.host.Memory,
		EnsureGateToolchain: func(_ context.Context, s gatetoolchain.Spec, opt gatetoolchain.Options) (gatetoolchain.Status, error) {
			called = true
			if s.Version != "v1-test" || opt.Root != nd.root {
				t.Errorf("unexpected Ensure args: spec=%+v root=%q", s, opt.Root)
			}
			return gatetoolchain.Status{}, errors.New("download failed")
		},
	})
	if !called || err == nil || !strings.Contains(err.Error(), "gate_toolchain") {
		t.Fatalf("expected fail-closed gate_toolchain error (called=%v), got %v", called, err)
	}
}
