package executor

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Audit 110 P2-7: SetFormerRoots updates the prewarm masks thread-safely
// and clears them again.
func TestSetFormerRootsMasksPrewarmAudit110(t *testing.T) {
	root, home, former := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "former-root")
	workRoot := filepath.Join(t.TempDir(), "work")
	work := filepath.Join(root, "target-cache", "gate", ".prewarm-x")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &Executor{cfg: Config{Root: root, Home: home, WorkRoot: workRoot, StateDir: filepath.Join(root, "state")}}
	p := &gatePrewarm{e: e}
	masks := p.prewarmMasks(work, filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo"))
	if slices.Contains(masks, filepath.Join(former, "spawn-node", "gate")) {
		t.Fatalf("prewarm masks unexpected former root before SetFormerRoots: %v", masks)
	}
	e.SetFormerRoots([]string{former})
	for _, want := range []string{
		filepath.Join(former, "spawn-node", "gate"),
		filepath.Join(former, "spawn-node", "agent"),
	} {
		if masks := p.prewarmMasks(work, filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo")); !slices.Contains(masks, want) {
			t.Errorf("prewarmMasks lacks %s after SetFormerRoots: %v", want, masks)
		}
	}
	if got := e.FormerRoots(); !slices.Equal(got, []string{former}) {
		t.Fatalf("FormerRoots() = %v, want [%s]", got, former)
	}
	e.SetFormerRoots(nil)
	if got := e.FormerRoots(); len(got) != 0 {
		t.Fatalf("FormerRoots() after clear = %v", got)
	}
	masks = p.prewarmMasks(work, filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo"))
	if slices.Contains(masks, filepath.Join(former, "spawn-node", "gate")) {
		t.Fatalf("prewarm masks retained cleared former root: %v", masks)
	}
}
