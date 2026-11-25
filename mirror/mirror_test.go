package mirror_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/mirror"
)

// A cold node unbundles the baseline then the delta; a warm one needs the
// delta alone; a job's clone holds both commits and shares no file.
func TestColdThenWarm(t *testing.T) {
	ctx := context.Background()
	r, err := testrepo.Make(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if _, err := r.Baseline(filepath.Join(tmp, "base.bundle")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Delta(filepath.Join(tmp, "delta.bundle")); err != nil {
		t.Fatal(err)
	}
	m, err := mirror.Open(ctx, filepath.Join(t.TempDir(), "repos"), "spawn", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Unbundle(ctx, filepath.Join(tmp, "delta.bundle")); err == nil {
		t.Fatal("a delta without its base was accepted")
	}
	if err := m.Unbundle(ctx, filepath.Join(tmp, "base.bundle")); err != nil {
		t.Fatal(err)
	}
	if !m.Has(ctx, r.Base) || m.Has(ctx, r.Candidate) {
		t.Fatal("baseline did not bring exactly the base")
	}
	if err := m.Unbundle(ctx, filepath.Join(tmp, "delta.bundle")); err != nil {
		t.Fatal(err)
	}
	if !m.Has(ctx, r.Candidate) {
		t.Fatal("delta did not bring the candidate")
	}
	if _, err := m.MarkWarm(ctx, r.Base); err != nil {
		t.Fatal(err)
	}
	if wb := m.WarmBases(ctx); len(wb) != 1 || wb[0] != r.Base {
		t.Fatalf("warm %v", wb)
	}
	dst := filepath.Join(t.TempDir(), "r.git")
	if err := m.CloneTo(ctx, dst, map[string]string{"base": r.Base, "candidate": r.Candidate}); err != nil {
		t.Fatal(err)
	}
	clone := &mirror.Mirror{Dir: dst, Git: "git"}
	if !clone.Has(ctx, r.Base) || !clone.Has(ctx, r.Candidate) {
		t.Fatal("clone lacks a commit")
	}
	if _, err := os.Stat(filepath.Join(dst, "objects", "info", "alternates")); err == nil {
		t.Fatal("clone borrows the mirror's objects")
	}
}

func TestWarmBasesAtMostFour(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	r, err := testrepo.Make(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := mirror.Open(ctx, filepath.Join(t.TempDir(), "repos"), "spawn", "")
	if err != nil {
		t.Fatal(err)
	}
	b := filepath.Join(t.TempDir(), "all.bundle")
	if _, err := r.Baseline(b); err != nil {
		t.Fatal(err)
	}
	m.Unbundle(ctx, b)
	// Fake six distinct "bases" by marking the same commit through a
	// list; MarkWarm dedups, so mark base, then check order and dedup.
	for i := 0; i < 3; i++ {
		if _, err := m.MarkWarm(ctx, r.Base); err != nil {
			t.Fatal(err)
		}
	}
	if wb := m.WarmBases(ctx); len(wb) != 1 {
		t.Fatalf("dedup: %v", wb)
	}
	// A list file naming unknown commits keeps only those present, max 4.
	os.WriteFile(filepath.Join(m.Dir, "spawn-warm-bases"), []byte(strings.Repeat(r.Base+"\n", 6)+strings.Repeat("1", 40)+"\n"), 0o600)
	if wb := m.WarmBases(ctx); len(wb) != 4 {
		t.Fatalf("cap: %v", wb)
	}
}

// The controller pack's scenarios directory hashes with tree_sha256_v1:
// the golden tree fixture gives the golden value; a different one is a
// ScenariosMismatchError.
func TestControllerScenariosSHA256(t *testing.T) {
	files, err := testrepo.FixtureTree("../testdata/node-protocol-v1", "rsi/scenarios")
	if err != nil {
		t.Fatal(err)
	}
	files["scripts/rsi/gate.sh"] = testrepo.File{Body: "exit 0\n", Exec: true}
	files["web/package-lock.json"] = testrepo.File{Body: `{"lockfileVersion":3}`}
	pack := testrepo.Pack(files)
	store, _ := cas.Open(t.TempDir())
	d, err := store.PutBytes(cas.NSArtifacts, pack)
	if err != nil {
		t.Fatal(err)
	}
	const golden = "191e8f57890fd35474a61e33b8876130b98c63388e00d05e7b4a36f4eb4e4707"
	cache := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(cache) })
	c, err := mirror.PrepareController(store.Path(d), d, cache, "rsi/scenarios", golden)
	if err != nil {
		t.Fatal(err)
	}
	if c.ScenariosSHA256 != golden || c.LockSHA256 == "" {
		t.Fatalf("%+v", c)
	}
	_, err = mirror.PrepareController(store.Path(d), d, cache, "rsi/scenarios", strings.Repeat("0", 64))
	var mm *mirror.ScenariosMismatchError
	if !errors.As(err, &mm) || mm.Got != golden {
		t.Fatalf("mismatch: %v", err)
	}
	if _, err := mirror.PrepareController(store.Path(d), d, cache, "../x", ""); err == nil {
		t.Fatal("scenarios dir outside the pack accepted")
	}
}
