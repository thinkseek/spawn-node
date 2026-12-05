package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// TestPnpmWebInstallConfigDecodes verifies the new pnpm_web_install JSON
// key is a known Config field (the strict decoder and the reflection-based
// configKeys registry both accept it) while web_install keeps decoding.
func TestPnpmWebInstallConfigDecodes(t *testing.T) {
	body := []byte(`{
		"sandbox": "direct-unsafe",
		"web_install": ["npm", "ci", "--ignore-scripts"],
		"pnpm_web_install": ["pnpm", "install", "--frozen-lockfile", "--config.package-import-method=copy"]
	}`)
	c, unknown, err := decodeConfig(body)
	if err != nil {
		t.Fatalf("decodeConfig: %v", err)
	}
	if len(unknown) != 0 {
		t.Fatalf("unexpected unknown keys: %v", unknown)
	}
	if got := strings.Join(c.WebInstall, " "); got != "npm ci --ignore-scripts" {
		t.Fatalf("web_install = %#v", c.WebInstall)
	}
	wantPnpm := []string{"pnpm", "install", "--frozen-lockfile", "--config.package-import-method=copy"}
	if len(c.PnpmWebInstall) != len(wantPnpm) {
		t.Fatalf("pnpm_web_install = %#v, want %#v", c.PnpmWebInstall, wantPnpm)
	}
	for i := range wantPnpm {
		if c.PnpmWebInstall[i] != wantPnpm[i] {
			t.Fatalf("pnpm_web_install = %#v, want %#v", c.PnpmWebInstall, wantPnpm)
		}
	}

	// LoadConfig from a file runs the same strict decode plus validation.
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(loaded.PnpmWebInstall) != len(wantPnpm) {
		t.Fatalf("loaded pnpm_web_install = %#v", loaded.PnpmWebInstall)
	}
}

// daemonPnpmLock is a minimal valid pnpm v9 lock used to prove the daemon
// wires Config.PnpmWebInstall into the nodesync syncer: the stub argv is
// the only installer that runs, and it creates the pnpm install markers.
const daemonPnpmLock = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}
`

// TestDaemonPnpmWebInstallWiring drives the real daemon heartbeat/sync
// loop with a pnpm-lock.yaml web requirement and a stub pnpm_web_install.
// If the config field were not passed into nodesync.Config, the syncer
// would default to the real pnpm argv and this hermetic test would fail.
func TestDaemonPnpmWebInstallWiring(t *testing.T) {
	n := newNode(t)
	lock := []byte(daemonPnpmLock)
	w := cas.SHA256Of(lock).Hex
	n.gw.PutArtifact("sha256:"+w, lock)

	n.cfg.PnpmWebInstall = []string{"sh", "-c", `set -eu
test -f pnpm-lock.yaml
test -f package.json
test -f pnpm-workspace.yaml
grep -q left-pad package.json
mkdir -p node_modules/.pnpm
cp pnpm-lock.yaml node_modules/.pnpm/lock.yaml
echo wired > pnpm-wiring-marker
`}
	requires := map[string]string{"web_lock": w, "pg": "16"}
	n.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, _ []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		return n.gw.Ack(proto.Ack{NextBeatMs: 50, LeaseTTLS: 90, NeedSync: missing(requires, n.lastSpecHolds())})
	}

	n.start()
	eventually(t, 20*time.Second, "the pnpm web_lock hold to be registered", func() bool {
		return n.lastSpecHolds()["web_lock"] == w
	})

	installed := filepath.Join(n.root, "web-deps", w)
	if _, err := os.Stat(filepath.Join(installed, "pnpm-lock.yaml")); err != nil {
		t.Fatalf("installed pnpm-lock.yaml missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(installed, "package.json")); err != nil {
		t.Fatalf("generated package.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(installed, "pnpm-workspace.yaml")); err != nil {
		t.Fatalf("empty pnpm-workspace.yaml missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(installed, "node_modules", ".pnpm", "lock.yaml")); err != nil {
		t.Fatalf("node_modules/.pnpm/lock.yaml missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(installed, "pnpm-wiring-marker")); err != nil {
		t.Fatalf("the configured pnpm_web_install stub did not run, so the field is not wired: %v", err)
	}
}
