package daemon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
)

// Audit 110 P2-2: an agy profile home below <root>/agy-homes is skipped
// only against the exact <root>/agy-homes protected path (or a pure
// ancestor such as work_root == root), never against another protected
// path that happens to overlap (here a guardian workdir inside agy-homes).
func TestEngineHomeConflictRejectsOtherProtectedPathInsideAgyHomesAudit110(t *testing.T) {
	root, work := t.TempDir(), t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	cfgPath := filepath.Join(t.TempDir(), "node.json")
	workdir := filepath.Join(root, "agy-homes", "profile-a", "guardian")
	home := filepath.Join(workdir, "home")
	cfg := &Config{Guardian: &agentexec.GuardianConfig{Workdir: workdir}}
	node := nodeProtectedPaths(root, state, cfgPath, "", cfg, work, work, nil, nil)
	if err := engineHomeConflict(map[string]string{"agy": home}, node, nil, nil, root); err == nil {
		t.Fatalf("engine home %s under guardian workdir %s inside agy-homes accepted", home, workdir)
	}
	// The exact agy-homes path and an ancestor such as work_root == root
	// still permit a strict descendant profile home.
	node = nodeProtectedPaths(root, state, cfgPath, "", &Config{}, root, root, nil, nil)
	home = filepath.Join(root, "agy-homes", "profile-b")
	if err := engineHomeConflict(map[string]string{"agy": home}, node, nil, nil, root); err != nil {
		t.Fatalf("strict agy-homes descendant rejected: %v", err)
	}
	// A socket directory inside agy-homes overlapping the profile home is
	// refused as well.
	herdrDir := filepath.Join(root, "agy-homes", "profile-c")
	cfg2 := &Config{HerdrSocket: filepath.Join(herdrDir, "hc.sock")}
	node = nodeProtectedPaths(root, state, cfgPath, "", cfg2, work, work, nil, nil)
	if err := engineHomeConflict(map[string]string{"agy": filepath.Join(herdrDir, "home")}, node, nil, nil, root); err == nil {
		t.Fatal("engine home under herdr socket directory inside agy-homes accepted")
	}
}

// Audit 110 P2-7: former/retained L1 roots are wired to the gate
// executor's prewarm masks at boot after retainFormerRoots.
func TestBootWiresRetainedFormerRootsAudit110(t *testing.T) {
	n := newNode(t)
	former := filepath.Join(t.TempDir(), "former-l1")
	body := `[{"path":"` + former + `","id":"` + strings.Repeat("a", 32) + `"}]`
	if err := os.WriteFile(filepath.Join(n.root, "state", L1RootsFile), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	d := n.start()
	got := d.Executor.FormerRoots()
	if !slices.Contains(got, filepath.Clean(former)) {
		t.Fatalf("boot Executor.FormerRoots() = %v, want retained %s", got, former)
	}
}

// Audit 110 P2-7: a reload that swaps the jail refreshes the executor's
// former-root masks from the retained/former roots.
func TestReloadWiresFormerRootsAudit110(t *testing.T) {
	h1, h2 := t.TempDir(), t.TempDir()
	cfg := func(h string) string {
		return `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_homes":{"claude":"` + h + `"}}`
	}
	_, d, path := reloadNode(t, cfg(h1))
	former := filepath.Join(t.TempDir(), "former-root")
	d.Tiers.RetainRoot(former)
	writeConfig(t, path, cfg(h2))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload = %+v, want %s", res, EventReloaded)
	}
	got := d.Executor.FormerRoots()
	if !slices.Contains(got, filepath.Clean(former)) {
		t.Fatalf("reload Executor.FormerRoots() = %v, want retained %s", got, former)
	}
}
