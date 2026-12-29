package daemon

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
)

// Audit 94 P2-4: only the exact node <root>/agy-homes directory allows a
// strict descendant engine home (also when work_root == root); another
// protected path named agy-homes (a guardian workdir) does not.
func TestEngineHomeConflictAgyExactRootAudit94(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	cfgPath := filepath.Join(t.TempDir(), "node.json")
	node := nodeProtectedPaths(root, state, cfgPath, "", &Config{}, root, root, nil, nil)
	descendant := filepath.Join(root, "agy-homes", "profile-a")
	if err := engineHomeConflict(map[string]string{"agy": descendant}, node, nil, nil, root); err != nil {
		t.Errorf("strict descendant under work_root == root rejected: %v", err)
	}
	// The root can also be inferred from a nodeProtectedPaths list.
	if err := engineHomeConflict(map[string]string{"agy": descendant}, node, nil, nil); err != nil {
		t.Errorf("strict descendant with inferred root rejected: %v", err)
	}
	if err := engineHomeConflict(map[string]string{"agy": filepath.Join(root, "agy-homes")}, node, nil, nil, root); err == nil {
		t.Error("agy-homes itself accepted as an engine home")
	}

	// A guardian workdir whose path ends in agy-homes must not relax the
	// check for its descendants.
	gwBase := t.TempDir()
	for _, workdir := range []string{
		filepath.Join(gwBase, "guardian"),
		filepath.Join(gwBase, "guardian", "agy-homes"),
	} {
		home := filepath.Join(workdir, "agy-homes", "home")
		if workdir == filepath.Join(gwBase, "guardian", "agy-homes") {
			home = filepath.Join(workdir, "home")
		}
		node := nodeProtectedPaths(root, state, cfgPath, "",
			&Config{Guardian: &agentexec.GuardianConfig{Workdir: workdir}}, root, root, nil, nil)
		if err := engineHomeConflict(map[string]string{"agy": home}, node, nil, nil, root); err == nil {
			t.Errorf("engine home %s under guardian workdir %s accepted", home, workdir)
		}
	}
}

// Audit 94 P1-3: reloading guardian.workdir keeps both the retired and
// the new workdir masked in the agent jail masks and the executor.
func TestReloadGuardianWorkdirRetiredMasksAudit94(t *testing.T) {
	old := filepath.Join(t.TempDir(), "gw-old")
	next := filepath.Join(t.TempDir(), "gw-next")
	third := filepath.Join(t.TempDir(), "gw-third")
	body := func(w string) string {
		return fmt.Sprintf(`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"guardian":{"engine":"claude","workdir":%q}}`, w)
	}
	_, d, path := reloadNode(t, body(old))
	if got := d.Executor.GuardianWorkdir(); got != old {
		t.Fatalf("boot GuardianWorkdir = %q, want %q", got, old)
	}
	if masks := masksOf(d, d.Config()).Masks(); !slices.Contains(masks, old) {
		t.Fatalf("boot jail masks lack guardian workdir %s: %v", old, masks)
	}
	for i, w := range []string{next, third} {
		writeConfig(t, path, body(w))
		if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
			t.Fatalf("reload %d = %+v, want %s", i, res, EventReloaded)
		}
		if got := d.Executor.GuardianWorkdir(); got != w {
			t.Fatalf("reload %d GuardianWorkdir = %q, want %q", i, got, w)
		}
	}
	all := []string{old, next, third}
	seen := d.Executor.GuardianWorkdirs()
	m := masksOf(d, d.Config())
	masks := m.Masks()
	for _, w := range all {
		if !slices.Contains(seen, w) {
			t.Errorf("executor retired guardian workdirs lack %s: %v", w, seen)
		}
		if !slices.Contains(m.RetiredGuardianWorkdirs, w) {
			t.Errorf("jail MaskSet retired guardian workdirs lack %s: %v", w, m.RetiredGuardianWorkdirs)
		}
		if !slices.Contains(masks, w) {
			t.Errorf("jail masks lack guardian workdir %s: %v", w, masks)
		}
	}
}
