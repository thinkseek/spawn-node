package mirror_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/mirror"
	"github.com/thinkseek/spawn-node/proto"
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

// TestMarkWarmConcurrentNoLeakedRefs drives concurrent MarkWarm calls with
// distinct commits behind a start barrier and verifies the warm file and
// refs/spawn/warm/* refs stay in lockstep with at most MaxWarm entries.
func TestMarkWarmConcurrentNoLeakedRefs(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	env := append(os.Environ(),
		"GIT_AUTHOR_NAME=spawn", "GIT_AUTHOR_EMAIL=spawn@localhost", "GIT_AUTHOR_DATE=1795600000 +0000",
		"GIT_COMMITTER_NAME=spawn", "GIT_COMMITTER_EMAIL=spawn@localhost", "GIT_COMMITTER_DATE=1795600000 +0000",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME="+repoDir)
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit(repoDir, "init", "-q", "-b", "main")
	runGit(repoDir, "config", "commit.gpgsign", "false")
	const commitCount = 6
	var commits []string
	for i := 0; i < commitCount; i++ {
		if err := os.WriteFile(filepath.Join(repoDir, "README"), []byte(fmt.Sprintf("rev %d\n", i)), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit(repoDir, "add", "README")
		runGit(repoDir, "commit", "-q", "-m", fmt.Sprintf("commit %d", i))
		commits = append(commits, runGit(repoDir, "rev-parse", "HEAD"))
	}
	bundle := filepath.Join(t.TempDir(), "all.bundle")
	runGit(repoDir, "bundle", "create", bundle, "HEAD")
	m, err := mirror.Open(ctx, filepath.Join(t.TempDir(), "repos"), "spawn", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Unbundle(ctx, bundle); err != nil {
		t.Fatal(err)
	}
	warmRefs := func() []string {
		t.Helper()
		out := runGit("", "--git-dir="+m.Dir, "for-each-ref", "--format=%(refname)", "refs/spawn/warm/")
		var refs []string
		for _, line := range strings.Fields(out) {
			refs = append(refs, strings.TrimPrefix(line, "refs/spawn/warm/"))
		}
		sort.Strings(refs)
		return refs
	}
	for round := 0; round < 4; round++ {
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, commitCount)
		for _, c := range commits {
			c := c
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, err := m.MarkWarm(ctx, c); err != nil {
					errs <- err
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("round %d MarkWarm: %v", round, err)
		}
		wb := m.WarmBases(ctx)
		if len(wb) == 0 || len(wb) > mirror.MaxWarm {
			t.Fatalf("round %d WarmBases = %v", round, wb)
		}
		sort.Strings(wb)
		refs := warmRefs()
		if strings.Join(wb, ",") != strings.Join(refs, ",") {
			t.Fatalf("round %d warm list %v != warm refs %v", round, wb, refs)
		}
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

func buildCASTreeFromFiles(t *testing.T, casDir string, files map[string]testrepo.File) d6cas.Digest {
	t.Helper()
	st, err := d6cas.Open(casDir)
	if err != nil {
		t.Fatalf("d6cas.Open: %v", err)
	}
	type node struct {
		dirs  map[string]*node
		files map[string]testrepo.File
	}
	root := &node{dirs: map[string]*node{}, files: map[string]testrepo.File{}}
	for p, f := range files {
		parts := strings.Split(p, "/")
		cur := root
		for _, dir := range parts[:len(parts)-1] {
			if cur.dirs[dir] == nil {
				cur.dirs[dir] = &node{dirs: map[string]*node{}, files: map[string]testrepo.File{}}
			}
			cur = cur.dirs[dir]
		}
		cur.files[parts[len(parts)-1]] = f
	}
	var writeNode func(*node) d6cas.Digest
	writeNode = func(n *node) d6cas.Digest {
		var entries []d6cas.TreeEntry
		for name, sub := range n.dirs {
			entries = append(entries, d6cas.NewDirEntry([]byte(name), writeNode(sub)))
		}
		names := make([]string, 0, len(n.files))
		for name := range n.files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			f := n.files[name]
			b, err := st.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte(f.Body)))
			if err != nil {
				t.Fatalf("PutBlob(%s): %v", name, err)
			}
			if f.Exec {
				entries = append(entries, d6cas.NewExecutableEntry([]byte(name), b.Digest, uint64(len(f.Body))))
			} else {
				entries = append(entries, d6cas.NewFileEntry([]byte(name), b.Digest, uint64(len(f.Body))))
			}
		}
		tree, err := d6cas.NewTree(entries)
		if err != nil {
			t.Fatalf("NewTree: %v", err)
		}
		td, err := st.PutTree(tree)
		if err != nil {
			t.Fatalf("PutTree: %v", err)
		}
		return td
	}
	return writeNode(root)
}

func TestPrepareControllerFromTreeAndPnpmLock(t *testing.T) {
	files, err := testrepo.FixtureTree("../testdata/node-protocol-v1", "rsi/scenarios")
	if err != nil {
		t.Fatal(err)
	}
	files["scripts/rsi/gate.sh"] = testrepo.File{Body: "exit 0\n", Exec: true}
	const pnpmLock = "lockfileVersion: '9.0'\n"
	files["web/pnpm-lock.yaml"] = testrepo.File{Body: pnpmLock}

	casDir := t.TempDir()
	treeDigest := buildCASTreeFromFiles(t, casDir, files)
	const golden = "191e8f57890fd35474a61e33b8876130b98c63388e00d05e7b4a36f4eb4e4707"
	cache := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(cache) })

	c, err := mirror.PrepareControllerFromTree(casDir, treeDigest, cache, "rsi/scenarios", golden)
	if err != nil {
		t.Fatalf("PrepareControllerFromTree: %v", err)
	}
	if c.ScenariosSHA256 != golden || c.LockFile != "pnpm-lock.yaml" || c.LockSHA256 != proto.SHA256Hex([]byte(pnpmLock)) {
		t.Fatalf("unexpected controller: %+v", c)
	}
	_, err = mirror.PrepareControllerFromTree(casDir, treeDigest, cache, "rsi/scenarios", strings.Repeat("0", 64))
	var mm *mirror.ScenariosMismatchError
	if !errors.As(err, &mm) || mm.Got != golden {
		t.Fatalf("expected ScenariosMismatchError, got %v", err)
	}
}

func TestPrepareControllerFromTreeConcurrent(t *testing.T) {
	files, err := testrepo.FixtureTree("../testdata/node-protocol-v1", "rsi/scenarios")
	if err != nil {
		t.Fatal(err)
	}
	files["scripts/rsi/gate.sh"] = testrepo.File{Body: "exit 0\n", Exec: true}
	casDir := t.TempDir()
	treeDigest := buildCASTreeFromFiles(t, casDir, files)
	const golden = "191e8f57890fd35474a61e33b8876130b98c63388e00d05e7b4a36f4eb4e4707"
	cache := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(cache) })

	const workers = 8
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, perr := mirror.PrepareControllerFromTree(casDir, treeDigest, cache, "rsi/scenarios", golden)
			if perr == nil && c.ScenariosSHA256 != golden {
				perr = errors.New("unexpected scenarios hash")
			}
			errs <- perr
		}()
	}
	wg.Wait()
	close(errs)
	for perr := range errs {
		if perr != nil {
			t.Fatalf("concurrent PrepareControllerFromTree failed: %v", perr)
		}
	}
}

func TestGitEnvExcludesDatabaseVars(t *testing.T) {
	const dbCanary = "postgres://user:SECRET_CANARY@127.0.0.1/spawn"
	t.Setenv("SPAWN_DATABASE_URL", dbCanary)
	t.Setenv("DATABASE_URL", dbCanary)
	t.Setenv("PGPASSWORD", "SECRET_PASS")
	t.Setenv("PGPASSFILE", "/tmp/pgpass")

	tmp := t.TempDir()
	fakeGit := filepath.Join(tmp, "git")
	envDump := filepath.Join(tmp, "env.txt")
	script := "#!/bin/sh\nenv > \"" + envDump + "\"\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := &mirror.Mirror{Dir: tmp, Git: fakeGit}
	_ = m.Has(context.Background(), strings.Repeat("a", 40))
	raw, err := os.ReadFile(envDump)
	if err != nil {
		t.Fatalf("expected fake git to dump env: %v", err)
	}
	for _, bad := range []string{"DATABASE_URL", "PGPASSWORD", "PGPASSFILE", "SECRET_CANARY", "SECRET_PASS"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("git subprocess env leaked %q:\n%s", bad, raw)
		}
	}
}

// Audit 84 P2-12: controller promotion rejects a symlinked cache directory
// and re-applies read-only on an existing real one.
func TestPrepareControllerCacheDirSecurity(t *testing.T) {
	files, err := testrepo.FixtureTree("../testdata/node-protocol-v1", "rsi/scenarios")
	if err != nil {
		t.Fatal(err)
	}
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
	if err := os.Symlink(t.TempDir(), filepath.Join(cache, d.Hex)); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.PrepareController(store.Path(d), d, cache, "rsi/scenarios", golden); err == nil || !strings.Contains(err.Error(), "not a plain directory") {
		t.Fatalf("symlinked controller cache dir: %v", err)
	}

	cache2 := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(cache2) })
	c, err := mirror.PrepareController(store.Path(d), d, cache2, "rsi/scenarios", golden)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(c.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.PrepareController(store.Path(d), d, cache2, "rsi/scenarios", golden); err != nil {
		t.Fatalf("reuse existing controller dir: %v", err)
	}
	if fi, err := os.Lstat(c.Dir); err != nil || fi.Mode().Perm() != 0o555 {
		t.Fatalf("existing controller dir left writable: %v %v", fi.Mode().Perm(), err)
	}
}
