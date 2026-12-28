package agentexec

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/internal/targetcache"
)

func TestCommitTargetSeedRejectsOutSymlink(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(root, "victim")
	secret := filepath.Join(victim, "keep", "secret")
	if err := os.MkdirAll(filepath.Dir(secret), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out")
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(out, ".target-seed")); err != nil {
		t.Fatal(err)
	}
	e := &Executor{cfg: Config{TargetCache: filepath.Join(root, "cache")}}
	e.commitTargetSeed(out)
	if _, err := os.Lstat(secret); err != nil {
		t.Fatalf("victim secret removed through out/.target-seed symlink: %v", err)
	}
}

func seedStage(t *testing.T, out, key string) {
	t.Helper()
	stage := filepath.Join(out, ".target-seed", key)
	if err := os.MkdirAll(filepath.Join(stage, "target"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, ".mode"), []byte(targetcache.Mode3pRO+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCommitTargetSeedRejectsUnexpectedKeyPoisoning(t *testing.T) {
	jobDir := t.TempDir()
	out := filepath.Join(jobDir, "out")
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(jobDir, "l1", "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "Cargo.lock"), []byte("version = 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "Cargo.toml"), []byte("[package]\nname = \"app\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const tcID = "tc-test"
	expected, ok := targetcache.Key(ws, tcID)
	if !ok {
		t.Fatal("no expected key")
	}
	foreign := "deadbeefdeadbeefdeadbeefdeadbeef"
	if foreign == expected {
		foreign = "feedfacefeedfacefeedfacefeedface"
	}
	seedStage(t, out, expected)
	seedStage(t, out, foreign)
	cacheRoot := filepath.Join(jobDir, "cache")
	e := &Executor{cfg: Config{TargetCache: cacheRoot, ToolchainID: func() string { return tcID }}}
	e.commitTargetSeed(out)
	if !targetcache.Has(cacheRoot, expected) {
		t.Fatal("expected key was not committed")
	}
	if targetcache.Has(cacheRoot, foreign) {
		t.Fatal("unexpected cache key was poisoned into the cache")
	}
	if _, err := os.Lstat(filepath.Join(out, ".target-seed")); !os.IsNotExist(err) {
		t.Fatalf("target seed directory left behind: %v", err)
	}
}

func TestCommitTargetSeedRejectsSymlinkEntry(t *testing.T) {
	jobDir := t.TempDir()
	out := filepath.Join(jobDir, "out")
	if err := os.MkdirAll(filepath.Join(out, ".target-seed"), 0o700); err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(jobDir, "l1", "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "Cargo.lock"), []byte("version = 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "Cargo.toml"), []byte("[package]\nname = \"app\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expected, ok := targetcache.Key(ws, "tc-test")
	if !ok {
		t.Fatal("no expected key")
	}
	victim := filepath.Join(jobDir, "victim")
	if err := os.MkdirAll(filepath.Join(victim, "target"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victim, ".mode"), []byte(targetcache.Mode3pRO+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(out, ".target-seed", expected)); err != nil {
		t.Fatal(err)
	}
	cacheRoot := filepath.Join(jobDir, "cache")
	e := &Executor{cfg: Config{TargetCache: cacheRoot, ToolchainID: func() string { return "tc-test" }}}
	e.commitTargetSeed(out, expected)
	if targetcache.Has(cacheRoot, expected) {
		t.Fatal("symlinked stage entry was committed")
	}
	if _, err := os.Lstat(filepath.Join(victim, ".mode")); err != nil {
		t.Fatalf("victim damaged: %v", err)
	}
}
