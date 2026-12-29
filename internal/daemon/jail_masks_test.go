package daemon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/identity"
)

// Audit 51: the daemon wires MaskSet.GatewayKeyFile from the configured
// gateway signing key path (SPAWN_NODE_GATEWAY_KEY_FILE) and NodeRoot from
// --root into its jail masks and its engine-home credential conflict
// check, so a custom-path key file is always masked inside jails and an
// engine home containing it is refused.
func TestDaemonMaskSetWiresGatewayKeyAndNodeRoot(t *testing.T) {
	keyDir := t.TempDir()
	keyFile := filepath.Join(keyDir, "custom-gateway.pk8")
	if err := os.WriteFile(keyFile, []byte("CANARY-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SPAWN_NODE_GATEWAY_KEY_FILE", keyFile)
	n, d, _ := reloadNode(t, baseConfig)
	m := masksOf(d, d.cfg)
	if m.GatewayKeyFile != keyFile {
		t.Errorf("MaskSet.GatewayKeyFile = %q, want %q", m.GatewayKeyFile, keyFile)
	}
	if m.NodeRoot != n.root {
		t.Errorf("MaskSet.NodeRoot = %q, want %q", m.NodeRoot, n.root)
	}
	masks := m.Masks()
	for _, want := range []string{
		keyFile,
		filepath.Join(n.root, "guardian"),
		filepath.Join(n.root, "agy-homes"),
	} {
		if !slices.Contains(masks, want) {
			t.Errorf("daemon jail masks lack %s: %v", want, masks)
		}
	}
	if err := d.homeConflict(&Config{AgentEngineHomes: map[string]string{"claude": keyDir}}); err == nil ||
		!strings.Contains(err.Error(), "contains a masked path") {
		t.Errorf("engine home containing the gateway key was accepted: %v", err)
	}
}

// Audit 69 P2-1: with WorkRoot != Root the engine-home conflict still
// protects every node-root private subtree from the shared SSOT, both at
// boot and on reload, in both overlap directions.
func TestEngineHomeConflictRejectsRootPrivateSubtreeWithSeparateWorkRoot(t *testing.T) {
	work := filepath.Join(t.TempDir(), "work")
	n := newNode(t)
	st, err := identity.Open(filepath.Join(n.root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	bootCfg := &Config{
		Sandbox: "direct-unsafe", Holds: map[string]string{"pg": "16"}, HerdrSocket: noHerdr(n.root),
		WorkRoot: work, AgentEngineHomes: map[string]string{"claude": filepath.Join(n.root, "d6-cas", "objects")},
	}
	err = Run(context.Background(), Options{
		Gateway: n.g, Root: n.root, State: st, Config: bootCfg,
		Disks: n.host, Memory: n.host.Memory, ProbeGate: func() []string { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "overlaps node data") {
		t.Fatalf("boot with engine home under <root>/d6-cas: err=%v", err)
	}

	n2, d, path := reloadNode(t, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"work_root":"`+work+`"}`)
	t.Cleanup(func() { _ = n2 })
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"work_root":"`+work+`","agent_engine_homes":{"claude":"`+filepath.Join(n2.root, "repos", "r.git")+`"}}`)
	if res := d.Reload(context.Background(), path); res.Event != EventReloadFailed || res.Reason != reasonHomesOverlap {
		t.Fatalf("reload with engine home under <root>/repos: %+v", res)
	}
	// Home inside or containing a protected subtree is refused; a separate
	// home is accepted.
	guardianDir := filepath.Join(t.TempDir(), "custom-guardian")
	for _, tc := range []struct {
		name string
		home string
		ok   bool
	}{
		{"d6-cas object", filepath.Join(n2.root, "d6-cas", "objects"), false},
		{"under repos", filepath.Join(n2.root, "repos", "r.git"), false},
		{"contains root", n2.root, false},
		{"guardian workdir", filepath.Join(guardianDir, "home"), false},
		{"separate", filepath.Join(t.TempDir(), "home"), true},
	} {
		cfg := &Config{WorkRoot: work, Guardian: &agentexec.GuardianConfig{Workdir: guardianDir},
			AgentEngineHomes: map[string]string{"claude": tc.home}}
		if err := d.homeConflict(cfg); (err == nil) != tc.ok {
			t.Errorf("%s: homeConflict err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// Audit 84 P2-2: a strict descendant of <root>/agy-homes is a valid engine
// home, while <root>/agy-homes itself, its ancestors, and anything outside
// it remain protected node data.
func TestEngineHomeConflictAllowsStrictAgyHomesDescendant(t *testing.T) {
	root, work := t.TempDir(), t.TempDir()
	node := nodeProtectedPaths(root, filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "node.json"), "", &Config{}, work, work, nil, nil)
	agy := filepath.Join(root, "agy-homes")
	if !slices.Contains(node, agy) {
		t.Fatalf("nodeProtectedPaths lacks %s: %v", agy, node)
	}
	for name, tc := range map[string]struct {
		home string
		ok   bool
	}{
		"strict descendant":  {filepath.Join(agy, "profile-a"), true},
		"equal agy-homes":    {agy, false},
		"contains agy-homes": {root, false},
		"escape to cas":      {agy + "/../cas/x", false},
		"other private":      {filepath.Join(root, "state", "x"), false},
	} {
		err := engineHomeConflict(map[string]string{"agy": tc.home}, node, nil, nil)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", name, err, tc.ok)
		}
	}
}
