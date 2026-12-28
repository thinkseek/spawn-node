package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
