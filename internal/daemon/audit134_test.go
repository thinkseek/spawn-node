package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

// Audit 134 P2-1: <root>/agy-homes symlinked into protected node state
// (<root>/state/secret) must not allow a profile home below it, neither in
// the configured form (<root>/agy-homes/profile-a) nor in the canonical
// form (<root>/state/secret/profile-a).
func TestEngineHomeConflictRejectsAgyHomesSymlinkIntoProtectedStateAudit134(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	secret := filepath.Join(state, "secret")
	if err := os.MkdirAll(filepath.Join(secret, "profile-a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "agy-homes")); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(t.TempDir(), "work")
	node := nodeProtectedPaths(root, state, filepath.Join(t.TempDir(), "node.json"), "", &Config{}, work, work, nil, nil)
	for name, home := range map[string]string{
		"configured": filepath.Join(root, "agy-homes", "profile-a"),
		"canonical":  filepath.Join(secret, "profile-a"),
	} {
		if err := engineHomeConflict(map[string]string{"agy": home}, node, nil, nil, root); err == nil {
			t.Errorf("%s agy home %s under symlinked agy-homes accepted", name, home)
		}
		if err := engineHomeConflict(map[string]string{"agy": home}, node, nil, nil); err == nil {
			t.Errorf("%s agy home %s accepted with inferred root", name, home)
		}
	}
}
