package executor

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/sandbox"
)

// P0-1/P0-2/P1-2/P1-3: with the shipped default Root = Home/.spawn-node
// and WorkRoot = Root, a gate plan masks the spawn config dir, the gateway
// key file, the Keep dirs and the node root's sensitive subdirectories
// (keeping the gate's own mirror and slot readable), never the whole
// ~/.spawn-node directory.
func TestGatePlanDefaultRootMasksSpawnConfigKeepAndNodeRoot(t *testing.T) {
	h := newHarness(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cas.RemoveTree(home) })
	root := filepath.Join(home, ".spawn-node")
	customXdg := filepath.Join(t.TempDir(), "other-xdg")
	t.Setenv("XDG_CONFIG_HOME", customXdg)
	if err := os.MkdirAll(filepath.Join(customXdg, "spawn"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{
		"state", "cas", "d6-cas", "results", "raw-archive", "agent-work", "target-cache", "controllers", "repos/other.git",
		".config/spawn",
	} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(root, "state", "node.key"), "CANARY-state")
	writeFile(t, filepath.Join(root, "cas", "secret"), "CANARY-cas")
	writeFile(t, filepath.Join(root, "d6-cas", "snapshot"), "CANARY-d6-cas")
	writeFile(t, filepath.Join(root, "results", "r"), "CANARY-results")
	writeFile(t, filepath.Join(root, "raw-archive", "a"), "CANARY-raw")
	writeFile(t, filepath.Join(root, "controllers", "c"), "CANARY-ctl")
	writeFile(t, filepath.Join(root, "repos", "other.git", "HEAD"), "CANARY-repo")
	writeFile(t, filepath.Join(home, ".config", "spawn", "node-gateway.pk8"), "CANARY-key")
	writeFile(t, filepath.Join(home, ".config", "spawn", "node-edge.env"), "CANARY-edge")
	keyFile := filepath.Join(home, "custom", "node-gateway.pk8")
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, keyFile, "CANARY-custom-key")
	t.Setenv("SPAWN_NODE_GATEWAY_KEY_FILE", keyFile)
	keepSock := filepath.Join(home, "keep-custom", "keep-agent.sock")
	if err := os.MkdirAll(filepath.Dir(keepSock), 0o700); err != nil {
		t.Fatal(err)
	}
	h.exec.cfg.Home = home
	h.exec.cfg.Root = root
	h.exec.cfg.WorkRoot = root
	h.exec.cfg.StateDir = filepath.Join(root, "state")
	h.exec.cfg.KeepAgentSocket = keepSock
	spy := &planSpy{}
	h.exec.cfg.Launcher = spy
	ctl := h.controller(fakeGate{Verdict: ptr(`{"v":1,"verdict":"accepted"}`)}, nil)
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
	for _, want := range []string{
		filepath.Join(home, ".config", "spawn"),
		filepath.Join(customXdg, "spawn"),
		keyFile,
		filepath.Join(root, "state"),
		filepath.Join(root, "cas"),
		filepath.Join(root, "d6-cas"),
		filepath.Join(root, "results"),
		filepath.Join(root, "raw-archive"),
		filepath.Join(root, "agent-work"),
		filepath.Join(root, "target-cache"),
		filepath.Join(root, "controllers"),
		filepath.Join(root, "repos", "other.git"),
		"/run/keep",
		filepath.Join(home, ".keep"),
		filepath.Dir(keepSock),
	} {
		if !slices.Contains(plan.SensitiveMasks, want) {
			t.Errorf("SensitiveMasks lacks %s: %v", want, plan.SensitiveMasks)
		}
	}
	if slices.Contains(plan.SensitiveMasks, root) {
		t.Errorf("whole node root masked: %v", plan.SensitiveMasks)
	}
	if plan.Clone == nil {
		t.Fatal("no mirror")
	}
	if slices.Contains(plan.SensitiveMasks, plan.Clone.Mirror) {
		t.Errorf("own mirror is masked: %v", plan.SensitiveMasks)
	}
	if !slices.Contains(plan.Keep, plan.Clone.Mirror) {
		t.Errorf("own mirror not kept: %v", plan.Keep)
	}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
}

// P1-3: even with Root outside $HOME, gate plans mask the node root's
// sensitive subdirectories (state, cas, results, raw-archive, agent-work,
// target-cache, controllers, and repos except the job's own mirror).
func TestGatePlanRootOutsideHomeMasksNodeRootSubdirs(t *testing.T) {
	h := newHarness(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cas.RemoveTree(home) })
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cas.RemoveTree(root) })
	for _, d := range []string{"state", "cas", "d6-cas", "results", "raw-archive", "agent-work", "target-cache", "controllers", "repos/other.git"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.exec.cfg.Home = home
	h.exec.cfg.Root = root
	h.exec.cfg.WorkRoot = root
	h.exec.cfg.StateDir = filepath.Join(root, "state")
	spy := &planSpy{}
	h.exec.cfg.Launcher = spy
	ctl := h.controller(fakeGate{Verdict: ptr(`{"v":1,"verdict":"accepted"}`)}, nil)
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
	for _, want := range []string{
		filepath.Join(root, "state"), filepath.Join(root, "cas"), filepath.Join(root, "d6-cas"), filepath.Join(root, "results"),
		filepath.Join(root, "raw-archive"), filepath.Join(root, "agent-work"), filepath.Join(root, "target-cache"),
		filepath.Join(root, "controllers"), filepath.Join(root, "repos", "other.git"),
	} {
		if !slices.Contains(plan.SensitiveMasks, want) {
			t.Errorf("SensitiveMasks lacks %s: %v", want, plan.SensitiveMasks)
		}
	}
	if plan.Clone == nil || !slices.Contains(plan.Keep, plan.Clone.Mirror) || slices.Contains(plan.SensitiveMasks, plan.Clone.Mirror) {
		t.Errorf("own mirror not kept/unmasked: keep=%v masks=%v", plan.Keep, plan.SensitiveMasks)
	}
}

// Regression: XDG_CONFIG_HOME may point elsewhere (e.g. GitHub runner's
// /home/runner/.config) while the node's credentials still live in
// ~/.config/spawn; both spawn config dirs are always masked and deduplicated.
func TestGateSensitiveMasksMaskHomeAndCustomXDGSpawnConfig(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	customXdg := filepath.Join(t.TempDir(), "other-xdg")
	t.Setenv("XDG_CONFIG_HOME", customXdg)
	masks := gateSensitiveMasks(home, os.Environ(), "", nil)
	for _, want := range []string{filepath.Join(home, ".config", "spawn"), filepath.Join(customXdg, "spawn")} {
		if n := countString(masks, want); n != 1 {
			t.Errorf("gateSensitiveMasks contains %s %d times, want 1: %v", want, n, masks)
		}
	}
	planMasks := gateSensitiveMasksFor(Config{Home: home}, "", "", "", "", "", "", nil)
	for _, want := range []string{filepath.Join(home, ".config", "spawn"), filepath.Join(customXdg, "spawn")} {
		if n := countString(planMasks, want); n != 1 {
			t.Errorf("gateSensitiveMasksFor contains %s %d times, want 1: %v", want, n, planMasks)
		}
	}
	// Same XDG and home config dir deduplicates.
	same := gateSensitiveMasks(home, []string{"XDG_CONFIG_HOME=" + filepath.Join(home, ".config")}, "", nil)
	if n := countString(same, filepath.Join(home, ".config", "spawn")); n != 1 {
		t.Errorf("duplicate home spawn mask count=%d: %v", n, same)
	}
}

// Audit 76 P2-4: a gate plan for a --root outside $HOME keeps only the
// needed custom CARGO_HOME subpaths and explicitly masks its credentials.
func TestGatePlanOutsideHomeCustomCargoHomeMasksCredentials(t *testing.T) {
	h := newHarness(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := strings.Repeat("a", 64)
	cargo := h.syncer.RegistryDir(r)
	for _, d := range []string{"bin", "registry", "git"} {
		if err := os.MkdirAll(filepath.Join(cargo, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(cargo, "config.toml"), "[net]\noffline = true\n")
	writeFile(t, filepath.Join(cargo, "credentials"), "canary\n")
	writeFile(t, filepath.Join(cargo, "credentials.toml"), "token = \"canary\"\n")
	// The node root (and its cargo-homes) is outside the node's HOME.
	h.exec.cfg.Home = home
	spy := &planSpy{}
	h.exec.cfg.Launcher = spy
	ctl := h.controller(fakeGate{Verdict: ptr(`{"v":1,"verdict":"accepted"}`)}, nil)
	g := h.grant(1, ctl, 60, func(g *proto.Grant) {
		g.Requires["registry"] = r
	})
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
	rCargo := resolved(cargo)
	if rCargo == "" {
		rCargo = cargo
	}
	for _, name := range []string{"credentials", "credentials.toml"} {
		want, wantReal := filepath.Join(cargo, name), filepath.Join(rCargo, name)
		if !slices.Contains(plan.SensitiveMasks, want) && !slices.Contains(plan.SensitiveMasks, wantReal) {
			t.Errorf("SensitiveMasks lacks %s (or %s): %v", want, wantReal, plan.SensitiveMasks)
		}
		if slices.Contains(plan.Keep, want) || slices.Contains(plan.Keep, wantReal) {
			t.Errorf("Keep includes credential %s: %v", want, plan.Keep)
		}
	}
	if slices.Contains(plan.Keep, cargo) || slices.Contains(plan.Keep, rCargo) {
		t.Errorf("Keep includes whole cargoHome %s: %v", cargo, plan.Keep)
	}
	for _, sub := range []string{"bin", "registry", "git", "config.toml"} {
		want, wantReal := filepath.Join(cargo, sub), filepath.Join(rCargo, sub)
		if !slices.Contains(plan.Keep, want) && !slices.Contains(plan.Keep, wantReal) {
			t.Errorf("Keep lacks needed cargoHome subpath %s: %v", want, plan.Keep)
		}
	}
	if !slices.Contains(plan.Guarded, cargo) && !slices.Contains(plan.Guarded, rCargo) {
		t.Errorf("Guarded lacks cargoHome %s: %v", cargo, plan.Guarded)
	}
}

// Audit 76 P2-4: a relative custom CARGO_HOME is normalized with
// filepath.Abs for masking, and an empty HOME gate keeps only the needed
// cargoHome subpaths.
func TestGateSensitiveMasksForRelativeCargoHomeAndEmptyHomeGateKeep(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cargo := filepath.Join(base, "cargo-home")
	for _, d := range []string{"bin", "registry", "git"} {
		if err := os.MkdirAll(filepath.Join(cargo, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(cargo, "config.toml"), "[net]\noffline = true\n")
	writeFile(t, filepath.Join(cargo, "credentials"), "canary\n")
	writeFile(t, filepath.Join(cargo, "credentials.toml"), "token = \"canary\"\n")
	t.Chdir(base)
	masks := gateSensitiveMasksFor(Config{Root: base}, "", "", "", "", "", "cargo-home", nil)
	for _, name := range []string{"credentials", "credentials.toml"} {
		if want := filepath.Join(cargo, name); !slices.Contains(masks, want) {
			t.Errorf("gateSensitiveMasksFor(relative cargoHome) lacks %s: %v", want, masks)
		}
	}
	keep := gateKeep(&sandbox.Plan{}, "", "", cargo, "", "", "", nil)
	for _, sub := range []string{"bin", "registry", "git", "config.toml"} {
		if want := filepath.Join(cargo, sub); !slices.Contains(keep, want) {
			t.Errorf("gateKeep(empty HOME) lacks %s: %v", want, keep)
		}
	}
	for _, bad := range []string{cargo, filepath.Join(cargo, "credentials"), filepath.Join(cargo, "credentials.toml")} {
		if slices.Contains(keep, bad) {
			t.Errorf("gateKeep(empty HOME) kept %s: %v", bad, keep)
		}
	}
}

func countString(xs []string, want string) int {
	n := 0
	for _, x := range xs {
		if x == want {
			n++
		}
	}
	return n
}

// Audit 51: nodeRootMaskSubdirs (gate + prewarm SSOT) and
// gateSensitiveMasksFor cover <root>/guardian and <root>/agy-homes (and
// d6-cas) for a custom root and for the default ~/.spawn-node root, which
// is still masked by its sensitive subdirectories rather than whole.
func TestGateMasksNodeRootGuardianAndAgyHomes(t *testing.T) {
	for _, sub := range []string{"guardian", "d6-cas", "agy-homes"} {
		if !slices.Contains(nodeRootMaskSubdirs, sub) {
			t.Errorf("nodeRootMaskSubdirs lacks %s: %v", sub, nodeRootMaskSubdirs)
		}
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"guardian", "d6-cas", "agy-homes"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	masks := gateSensitiveMasksFor(Config{Home: home, Root: root}, "", "", "", "", "", "", nil)
	for _, sub := range []string{"guardian", "d6-cas", "agy-homes"} {
		if want := filepath.Join(root, sub); !slices.Contains(masks, want) {
			t.Errorf("gateSensitiveMasksFor lacks %s: %v", want, masks)
		}
	}
	defHome := filepath.Join(home, ".spawn-node")
	for _, sub := range []string{"guardian", "d6-cas", "agy-homes"} {
		if err := os.MkdirAll(filepath.Join(defHome, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dm := gateSensitiveMasksFor(Config{Home: home, Root: defHome}, "", "", "", "", "", "", nil)
	if slices.Contains(dm, defHome) {
		t.Errorf("default ~/.spawn-node masked whole: %v", dm)
	}
	for _, sub := range []string{"guardian", "d6-cas", "agy-homes"} {
		if want := filepath.Join(defHome, sub); !slices.Contains(dm, want) {
			t.Errorf("default-root gate masks lack %s: %v", want, dm)
		}
	}
}

// Audit 69: gates share agentexec.CredentialMaskPaths with the agent jail,
// mask the raw transcript and PA archive roots (never whole spawn-rsi), and
// cover the alternate and environment-driven credential stores.
func TestGateSensitiveMasksSharedCredentialsAndTranscriptRoots(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	customXdg := filepath.Join(t.TempDir(), "xdg-config")
	customData := filepath.Join(t.TempDir(), "xdg-data")
	env := []string{
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + customXdg,
		"XDG_DATA_HOME=" + customData,
		"CLOUDSDK_CONFIG=/opt/cloudsdk",
		"GNUPGHOME=/opt/gnupg",
		"DOCKER_CONFIG=/opt/docker",
		"KUBECONFIG=/opt/k1:/opt/k2",
		"AWS_SHARED_CREDENTIALS_FILE=/opt/aws/credentials",
		"AWS_CONFIG_FILE=/opt/aws/config",
		"GIT_CONFIG_GLOBAL=/opt/gitconfig",
	}
	masks := gateSensitiveMasks(home, env, "", nil)
	shared := agentexec.CredentialMaskPaths(home, env)
	for _, w := range append(shared, "/data/spawn-rsi/ws", "/data01/pa-state/archive") {
		if n := countString(masks, w); n != 1 {
			t.Errorf("gateSensitiveMasks lacks %s once (count=%d): %v", w, n, masks)
		}
	}
	for _, want := range []string{
		filepath.Join(home, ".npmrc"), filepath.Join(home, ".pypirc"), filepath.Join(home, ".gitconfig"),
		filepath.Join(home, ".config", "git", "config"), filepath.Join(home, ".config", "gcloud"),
		filepath.Join(home, ".azure"), filepath.Join(home, ".config", "pip"), filepath.Join(home, ".config", "uv"),
		filepath.Join(home, ".config", "1password"), filepath.Join(home, ".local", "share", "keyrings"),
		filepath.Join(home, ".local", "share", "gnupg"), filepath.Join(customXdg, "gh"),
		filepath.Join(home, ".local", "share", "spawn-rsi", "ws"),
		filepath.Join(home, ".local", "share", "pa", "archive"),
		filepath.Join(customData, "spawn-rsi", "ws"),
		filepath.Join(customData, "pa", "archive"),
		"/data/spawn-rsi/ws", "/data01/pa-state/archive",
		"/opt/cloudsdk", "/opt/gnupg", "/opt/docker", "/opt/k1", "/opt/k2",
		"/opt/aws/credentials", "/opt/aws/config", "/opt/gitconfig",
	} {
		if !slices.Contains(masks, want) {
			t.Errorf("gateSensitiveMasks missing %s: %v", want, masks)
		}
	}
	for _, keep := range []string{home, filepath.Join(home, ".local", "share", "spawn-rsi"), "/data/spawn-rsi", filepath.Join(home, ".cargo")} {
		if slices.Contains(masks, keep) {
			t.Errorf("gateSensitiveMasks over-masks %s: %v", keep, masks)
		}
	}
}

// Audit 84 P2-10: a custom Guardian.Workdir outside <root>/guardian is
// masked in gates and prewarm; the default <root>/guardian stays masked.
func TestGateSensitiveMasksCustomGuardianWorkdir(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	custom := filepath.Join(t.TempDir(), "guardian-work")
	masks := gateSensitiveMasksFor(Config{Home: home, Root: root, GuardianWorkdir: custom}, "", "", "", "", "", "", nil)
	if !slices.Contains(masks, custom) {
		t.Fatalf("gateSensitiveMasksFor lacks custom guardian workdir %s: %v", custom, masks)
	}
	inside := filepath.Join(root, "guardian", "sub")
	masks = gateSensitiveMasksFor(Config{Home: home, Root: root, GuardianWorkdir: inside}, "", "", "", "", "", "", nil)
	if !slices.Contains(masks, filepath.Join(root, "guardian")) || slices.Contains(masks, inside) {
		t.Fatalf("guardian workdir inside <root>/guardian not folded into its parent mask: %v", masks)
	}
}
