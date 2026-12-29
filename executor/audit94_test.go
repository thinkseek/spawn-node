package executor

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/thinkseek/spawn-node/tiers"
)

// Audit 94 P2-5: prewarm masks the gate slots and every L1 root's gate and
// agent job trees (including former roots), while protecting the work dir.
func TestPrewarmMasksGateSlotsAndL1TreesAudit94(t *testing.T) {
	home := t.TempDir()
	root := t.TempDir()
	workRoot := filepath.Join(t.TempDir(), "gate-work")
	l1 := filepath.Join(t.TempDir(), "l1")
	former := filepath.Join(t.TempDir(), "former")
	work := filepath.Join(root, "target-cache", "gate", ".prewarm-x")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	tr := tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: []string{l1}})
	e := &Executor{cfg: Config{
		Root: root, Home: home, WorkRoot: workRoot,
		StateDir: filepath.Join(root, "state"), Tiers: tr, FormerRoots: []string{former},
	}}
	p := &gatePrewarm{e: e}
	masks := p.prewarmMasks(work, filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo"))
	for _, want := range []string{
		filepath.Join(workRoot, "w"),
		filepath.Join(l1, "spawn-node", "gate"),
		filepath.Join(l1, "spawn-node", "agent"),
		filepath.Join(former, "spawn-node", "gate"),
		filepath.Join(former, "spawn-node", "agent"),
	} {
		if !slices.Contains(masks, want) {
			t.Errorf("prewarmMasks lacks %s: %v", want, masks)
		}
	}
	if slices.Contains(masks, work) {
		t.Errorf("prewarmMasks masks work %s", work)
	}
}

// When work sits under <work_root>/w, the gate slot parent is expanded
// around the protected work directory: work stays readable, its sibling
// slots are masked.
func TestPrewarmMasksProtectWorkUnderGateSlotsAudit94(t *testing.T) {
	home := t.TempDir()
	workRoot := t.TempDir()
	slots := filepath.Join(workRoot, "w")
	work := filepath.Join(slots, ".prewarm-x")
	sibling := filepath.Join(slots, "sibling-slot")
	for _, d := range []string{work, sibling} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e := &Executor{cfg: Config{Root: t.TempDir(), Home: home, WorkRoot: workRoot}}
	p := &gatePrewarm{e: e}
	masks := p.prewarmMasks(work, filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo"))
	if slices.Contains(masks, work) || slices.Contains(masks, slots) {
		t.Errorf("prewarmMasks masks work %s or its parent: %v", work, masks)
	}
	if !slices.Contains(masks, sibling) {
		t.Errorf("prewarmMasks lacks sibling slot %s: %v", sibling, masks)
	}
}

// Audit 94 P1-3: the executor keeps the active and every retired Guardian
// workdir masked in prewarm and gate sensitive masks across reloads.
func TestExecutorGuardianWorkdirMasksAudit94(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	old := filepath.Join(t.TempDir(), "guardian-old")
	next := filepath.Join(t.TempDir(), "guardian-next")
	third := filepath.Join(t.TempDir(), "guardian-third")
	e := &Executor{cfg: Config{Root: root, Home: home, StateDir: filepath.Join(root, "state"), GuardianWorkdir: old}}
	if got := e.GuardianWorkdir(); got != old {
		t.Fatalf("initial GuardianWorkdir = %q, want %q", got, old)
	}
	e.SetGuardianWorkdir(next)
	if got := e.GuardianWorkdir(); got != next {
		t.Fatalf("updated GuardianWorkdir = %q, want %q", got, next)
	}
	for _, w := range []string{old, next} {
		if !slices.Contains(e.GuardianWorkdirs(), w) || !slices.Contains(e.guardianWorkdirMasks(), w) {
			t.Errorf("GuardianWorkdirs/masks lack %s: %v %v", w, e.GuardianWorkdirs(), e.guardianWorkdirMasks())
		}
	}
	work := filepath.Join(root, "target-cache", "gate", ".prewarm-x")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	p := &gatePrewarm{e: e}
	prewarm := p.prewarmMasks(work, filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo"))
	gateMasks := gateSensitiveMasksFor(e.cfg, "", "", "", "", "", "", append([]string(nil), e.guardianWorkdirMasks()...))
	for _, w := range []string{old, next} {
		if !slices.Contains(prewarm, w) {
			t.Errorf("prewarmMasks lacks guardian workdir %s: %v", w, prewarm)
		}
		if !slices.Contains(gateMasks, w) {
			t.Errorf("gate masks lack guardian workdir %s: %v", w, gateMasks)
		}
	}
	e.SetGuardianWorkdir(third)
	e.SetGuardianWorkdir("")
	if got := e.GuardianWorkdir(); got != "" {
		t.Fatalf("cleared GuardianWorkdir = %q, want empty", got)
	}
	for _, w := range []string{old, next, third} {
		if !slices.Contains(e.guardianWorkdirMasks(), w) {
			t.Errorf("retired guardian workdir %s unmasked after clear: %v", w, e.guardianWorkdirMasks())
		}
	}
}
