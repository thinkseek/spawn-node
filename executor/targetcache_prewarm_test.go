package executor

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

func TestPrewarmMasksCoverRuntimeAndSpawnNodeSubtrees(t *testing.T) {
	home := t.TempDir()
	xdg := filepath.Join(home, "xdg-runtime")
	for _, d := range []string{
		xdg,
		filepath.Join(home, ".spawn-node", "state"),
		filepath.Join(home, ".spawn-node", "cas"),
		filepath.Join(home, ".spawn-node", "results"),
		filepath.Join(home, ".spawn-node", "raw-archive"),
		filepath.Join(home, ".spawn-node", "mirrors"),
		filepath.Join(home, ".spawn-node", "target-cache", "agent"),
		filepath.Join(home, ".spawn-node", "target-cache", "gate", ".prewarm-x"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	work := filepath.Join(home, ".spawn-node", "target-cache", "gate", ".prewarm-x")
	rustup, cargo := filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo")
	e := &Executor{cfg: Config{Home: home, StateDir: filepath.Join(home, ".spawn-node", "state")}}
	p := &gatePrewarm{e: e}
	masks := p.prewarmMasks(work, rustup, cargo)
	for _, want := range []string{
		filepath.Join("/run/user", strconv.Itoa(os.Getuid())),
		xdg,
		filepath.Join(home, ".spawn-node", "state"),
		filepath.Join(home, ".spawn-node", "cas"),
		filepath.Join(home, ".spawn-node", "results"),
		filepath.Join(home, ".spawn-node", "raw-archive"),
		filepath.Join(home, ".spawn-node", "mirrors"),
		filepath.Join(home, ".spawn-node", "target-cache", "agent"),
	} {
		if !slices.Contains(masks, want) {
			t.Errorf("prewarmMasks missing %s: %v", want, masks)
		}
	}
	if slices.Contains(masks, work) {
		t.Errorf("prewarmMasks masks work %s", work)
	}
	if slices.Contains(masks, filepath.Join(home, ".spawn-node")) {
		t.Errorf("prewarmMasks masks whole .spawn-node, hiding work: %v", masks)
	}
}

func TestPrewarmArgvUnsharesIPCAndMasksShm(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".spawn-node", "target-cache", "gate")
	work := filepath.Join(root, ".prewarm-x")
	for _, d := range []string{
		filepath.Join(work, "tmp"),
		filepath.Join(work, "home"),
		filepath.Join(work, "empty.d"),
		filepath.Join(home, ".spawn-node", "state"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	empty := filepath.Join(work, "empty")
	if err := os.WriteFile(empty, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	e := &Executor{cfg: Config{Home: home, StateDir: filepath.Join(home, ".spawn-node", "state")}}
	p := &gatePrewarm{e: e}
	argv, err := p.prewarmArgv("bwrap", work, empty, filepath.Join(work, "empty.d"), "/usr/bin", filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(argv, "--unshare-ipc") {
		t.Errorf("argv lacks --unshare-ipc: %v", argv)
	}
	foundShm := false
	for i := 0; i+2 < len(argv); i++ {
		if argv[i] == "--ro-bind" && argv[i+1] == filepath.Join(work, "empty.d") && argv[i+2] == "/dev/shm" {
			foundShm = true
		}
	}
	if !foundShm {
		t.Errorf("argv lacks read-only empty /dev/shm mask: %v", argv)
	}
	foundState := false
	for i := 0; i+2 < len(argv); i++ {
		if argv[i] == "--ro-bind" && argv[i+1] == filepath.Join(work, "empty.d") && argv[i+2] == filepath.Join(home, ".spawn-node", "state") {
			foundState = true
		}
	}
	if !foundState {
		t.Errorf("argv lacks .spawn-node/state mask: %v", argv)
	}
}

func TestPrewarmMasksFollowSensitiveSymlink(t *testing.T) {
	home := t.TempDir()
	store := filepath.Join(t.TempDir(), "cas-store")
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "node-key"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".spawn-node", "target-cache", "gate", ".prewarm-x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(store, filepath.Join(home, ".spawn-node", "cas")); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(home, ".spawn-node", "target-cache", "gate", ".prewarm-x")
	e := &Executor{cfg: Config{Home: home}}
	p := &gatePrewarm{e: e}
	masks := p.prewarmMasks(work, filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo"))
	if !slices.Contains(masks, store) {
		t.Fatalf("prewarmMasks did not mask sensitive symlink target %s: %v", store, masks)
	}
}

func TestPrewarmMasksKeepAgentSpawnConfigAndRootSubdirs(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "node-root")
	for _, d := range []string{"state", "cas", "d6-cas", "results", "raw-archive", "target-cache/gate"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "spawn"), 0o700); err != nil {
		t.Fatal(err)
	}
	keepSock := filepath.Join(home, "keep-custom", "keep-agent.sock")
	work := filepath.Join(root, "target-cache", "gate", ".prewarm-x")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SPAWN_NODE_GATEWAY_KEY_FILE", filepath.Join(home, "custom.pk8"))
	e := &Executor{cfg: Config{Root: root, Home: home, StateDir: filepath.Join(root, "state"), KeepAgentSocket: keepSock}}
	p := &gatePrewarm{e: e}
	masks := p.prewarmMasks(work, filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo"))
	for _, want := range []string{
		filepath.Join(home, ".config", "spawn"),
		filepath.Join(home, "custom.pk8"),
		"/run/keep",
		filepath.Join(home, ".keep"),
		filepath.Dir(keepSock),
		filepath.Join(root, "state"),
		filepath.Join(root, "cas"),
		filepath.Join(root, "d6-cas"),
		filepath.Join(root, "results"),
		filepath.Join(root, "raw-archive"),
	} {
		if !slices.Contains(masks, want) {
			t.Errorf("prewarmMasks missing %s: %v", want, masks)
		}
	}
	if slices.Contains(masks, work) {
		t.Errorf("prewarmMasks masks work %s", work)
	}
}

// Audit 51 P1-1: when cargoHome is $HOME/.cargo, prewarm must still mask
// credentials.toml/credentials; only the subpaths bwrap actually needs
// (bin, registry, git, config.toml) are protected.
func TestPrewarmMasksCargoCredentialsWhenCargoHomeIsHomeCargo(t *testing.T) {
	home := t.TempDir()
	cargo := filepath.Join(home, ".cargo")
	work := filepath.Join(home, ".spawn-node", "target-cache", "gate", ".prewarm-x")
	for _, d := range []string{
		filepath.Join(cargo, "bin"),
		filepath.Join(cargo, "registry"),
		filepath.Join(cargo, "git"),
		filepath.Join(work, "home"),
		filepath.Join(work, "tmp"),
		filepath.Join(work, "empty.d"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	canary := filepath.Join(cargo, "credentials.toml")
	plain := filepath.Join(cargo, "credentials")
	config := filepath.Join(cargo, "config.toml")
	for path, body := range map[string]string{
		canary: "token = \"canary\"\n",
		plain:  "canary\n",
		config: "[net]\noffline = true\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	empty := filepath.Join(work, "empty")
	if err := os.WriteFile(empty, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	rustup := filepath.Join(home, ".rustup")
	e := &Executor{cfg: Config{Home: home}}
	p := &gatePrewarm{e: e}
	masks := p.prewarmMasks(work, rustup, cargo)
	for _, want := range []string{canary, plain} {
		if !slices.Contains(masks, want) {
			t.Errorf("prewarmMasks missing cargo credential mask %s: %v", want, masks)
		}
	}
	for _, keep := range []string{
		filepath.Join(cargo, "registry"),
		filepath.Join(cargo, "git"),
		filepath.Join(cargo, "bin"),
		config,
	} {
		if slices.Contains(masks, keep) {
			t.Errorf("prewarmMasks masks needed cargo path %s: %v", keep, masks)
		}
	}
	if slices.Contains(masks, cargo) {
		t.Errorf("prewarmMasks masks cargoHome whole: %v", masks)
	}
	argv, err := p.prewarmArgv("bwrap", work, empty, filepath.Join(work, "empty.d"), "/usr/bin", rustup, cargo)
	if err != nil {
		t.Fatal(err)
	}
	foundCanary, foundRegistry := false, false
	for i := 0; i+2 < len(argv); i++ {
		if argv[i] == "--ro-bind" && argv[i+1] == empty && argv[i+2] == canary {
			foundCanary = true
		}
		if argv[i] == "--ro-bind" && argv[i+1] == filepath.Join(cargo, "registry") && argv[i+2] == "/tmp/cargo-home/registry" {
			foundRegistry = true
		}
	}
	if !foundCanary {
		t.Errorf("prewarmArgv lacks credential mask for %s: %v", canary, argv)
	}
	if !foundRegistry {
		t.Errorf("prewarmArgv lacks registry bind: %v", argv)
	}
}

// Audit 62 P2-3: a custom CARGO_HOME (including one reached through a
// symlinked ~/.cargo) must mask credentials and credentials.toml during
// prewarm even though those paths are outside protectCands.
func TestPrewarmMasksCustomCargoHomeCredentialsAndSymlink(t *testing.T) {
	home := t.TempDir()
	realCargo := filepath.Join(t.TempDir(), "registry-cargo-home")
	cargoLink := filepath.Join(home, ".cargo")
	for _, d := range []string{
		filepath.Join(realCargo, "bin"),
		filepath.Join(realCargo, "registry"),
		filepath.Join(realCargo, "git"),
		filepath.Join(home, ".spawn-node", "target-cache", "gate", ".prewarm-x", "home"),
		filepath.Join(home, ".spawn-node", "target-cache", "gate", ".prewarm-x", "tmp"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(realCargo, cargoLink); err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(realCargo, "credentials")
	credsToml := filepath.Join(realCargo, "credentials.toml")
	config := filepath.Join(realCargo, "config.toml")
	for path, body := range map[string]string{
		creds:     "canary\n",
		credsToml: "token = \"canary\"\n",
		config:    "[net]\noffline = true\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(home, ".spawn-node", "target-cache", "gate", ".prewarm-x")
	rustup := filepath.Join(home, ".rustup")
	e := &Executor{cfg: Config{Home: home}}
	p := &gatePrewarm{e: e}
	masks := p.prewarmMasks(work, rustup, cargoLink)
	for _, want := range []string{
		filepath.Join(cargoLink, "credentials"),
		filepath.Join(cargoLink, "credentials.toml"),
		creds,
		credsToml,
	} {
		if !slices.Contains(masks, want) {
			t.Errorf("prewarmMasks missing custom CARGO_HOME credential mask %s: %v", want, masks)
		}
	}
	for _, keep := range []string{
		filepath.Join(cargoLink, "bin"),
		filepath.Join(cargoLink, "registry"),
		filepath.Join(cargoLink, "git"),
		filepath.Join(cargoLink, "config.toml"),
		filepath.Join(realCargo, "registry"),
		config,
	} {
		if slices.Contains(masks, keep) {
			t.Errorf("prewarmMasks masks needed cargo path %s: %v", keep, masks)
		}
	}
	if slices.Contains(masks, realCargo) || slices.Contains(masks, cargoLink) {
		t.Errorf("prewarmMasks masks cargoHome whole: %v", masks)
	}
}
