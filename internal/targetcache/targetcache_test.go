package targetcache

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const wsHash, tpHash, memHash = "1111111111111111", "2222222222222222", "3333333333333333"

func fatal(t *testing.T, err error) { check(t, err == nil, "%v", err) }
func check(t *testing.T, cond bool, format string, a ...any) {
	if !cond {
		t.Fatalf(format, a...)
	}
}
func put(t *testing.T, p, body string, mode os.FileMode) {
	fatal(t, os.MkdirAll(filepath.Dir(p), 0o755))
	fatal(t, os.WriteFile(p, []byte(body), 0o600))
	fatal(t, os.Chmod(p, mode))
}
func fixture(t *testing.T) (ws, target string) {
	ws = t.TempDir()
	put(t, filepath.Join(ws, "Cargo.toml"), "[package]\nname = \"app\"\n[workspace]\nmembers = [\"crates/member\"]\n", 0o644)
	put(t, filepath.Join(ws, "Cargo.lock"), "version = 3\n", 0o644)
	target = filepath.Join(ws, "target")
	for _, f := range []struct {
		rel, body string
		mode      os.FileMode
	}{
		{"debug/deps/app-" + wsHash + ".d", "target: " + filepath.Join(ws, "src/main.rs") + "\n", 0o644},
		{"debug/deps/libapp-" + wsHash + ".rlib", "WS", 0o644},
		{"debug/.fingerprint/app-" + wsHash + "/lib-app", "fp", 0o600},
		{"debug/deps/member-" + memHash + ".d", "target: " + filepath.Join(ws, "crates/member/src/lib.rs") + "\n", 0o644},
		{"debug/.fingerprint/member-" + memHash + "/lib-member", "fp", 0o600},
		{"debug/deps/serde-" + tpHash + ".d", "target: /tmp/cargo-home/registry/serde/src/lib.rs\n", 0o644},
		{"debug/deps/libserde-" + tpHash + ".rlib", "THIRD-PARTY", 0o644},
		{"debug/.fingerprint/serde-" + tpHash + "/lib-serde", "fp3p", 0o600},
		{"debug/build/app-" + wsHash + "/x", "ws", 0o755},
		{"debug/build/serde-" + tpHash + "/build-script-build", "#!/bin/sh\n", 0o755},
	} {
		put(t, filepath.Join(target, f.rel), f.body, f.mode)
	}
	return ws, target
}
func TestKey(t *testing.T) {
	ws, _ := fixture(t)
	k1, ok := Key(ws, "rust-1.95.0")
	check(t, ok && len(k1) == 32 && lowerHex(k1), "Key = %q, %v", k1, ok)
	lws := t.TempDir()
	os.Symlink(filepath.Join(ws, "Cargo.lock"), filepath.Join(lws, "Cargo.lock"))
	put(t, filepath.Join(lws, "Cargo.toml"), "[package]\nname=\"a\"\n", 0o644)
	_, ok = Key(lws, "x")
	check(t, !ok, "symlinked manifest accepted")
}
func TestPrepareCommitSeed(t *testing.T) {
	ws, src := fixture(t)
	stage := filepath.Join(t.TempDir(), "stage")
	fatal(t, Prepare3pRO(src, stage, ws))
	staged := filepath.Join(stage, "target")
	for _, p := range []string{"debug/deps/libapp-" + wsHash + ".rlib",
		"debug/.fingerprint/app-" + wsHash, "debug/.fingerprint/member-" + memHash, "debug/build/app-" + wsHash} {
		_, err := os.Stat(filepath.Join(staged, p))
		check(t, os.IsNotExist(err), "workspace/ignored artifact %s kept", p)
	}
	for rel, want := range map[string]os.FileMode{
		"debug/deps/libserde-" + tpHash + ".rlib":           0o444,
		"debug/.fingerprint/serde-" + tpHash + "/lib-serde": 0o600,
	} {
		fi, err := os.Lstat(filepath.Join(staged, rel))
		check(t, err == nil && fi.Mode().Perm() == want, "%s: %v %v, want %o", rel, fi, err, want)
	}
	key, ok := Key(ws, "tool-1")
	check(t, ok, "no key")
	cache := t.TempDir()
	committed, err := CommitStaged(cache, key, stage)
	check(t, err == nil && committed && Has(cache, key) && EntryDir(cache, key) != "", "commit = %v, %v", committed, err)
	dst := filepath.Join(t.TempDir(), "target")
	st, err := Seed(cache, key, dst)
	check(t, err == nil && st.Hit && st.Files > 0 && st.Hardlinked+st.Cloned > 0, "seed %+v %v", st, err)
	fi, err := os.Lstat(filepath.Join(dst, "debug/deps/libserde-"+tpHash+".rlib"))
	check(t, err == nil && fi.Mode().Perm() == 0o444, "seeded rlib: %v %v", fi, err)
	if st.Hardlinked > 0 {
		check(t, fi.Sys().(*syscall.Stat_t).Nlink == 2, "hardlinked nlink = %d", fi.Sys().(*syscall.Stat_t).Nlink)
	}
	fp, err := os.Lstat(filepath.Join(dst, "debug/.fingerprint/serde-"+tpHash+"/lib-serde"))
	check(t, err == nil && fp.Mode().Perm()&0o200 != 0, "seeded fingerprint not writable: %v %v", fp, err)
	check(t, fp.Sys().(*syscall.Stat_t).Nlink == 1, "fingerprint nlink = %d, want 1", fp.Sys().(*syscall.Stat_t).Nlink)
}
func TestCrossFSRejectAndRemove(t *testing.T) {
	ws, src := fixture(t)
	stage := filepath.Join(t.TempDir(), "stage")
	fatal(t, Prepare3pRO(src, stage, ws))
	key, _ := Key(ws, "tool-1")
	cache := t.TempDir()
	ok, err := CommitStaged(cache, key, stage)
	check(t, ok && err == nil, "commit %v %v", ok, err)
	shm, err := os.MkdirTemp("/dev/shm", "spawn-tc-test-")
	if err != nil {
		t.Skipf("no /dev/shm: %v", err)
	}
	defer RemoveTreeForced(shm)
	ci, _ := os.Stat(filepath.Join(cache, key))
	di, _ := os.Stat(shm)
	if ci != nil && di != nil && ci.Sys().(*syscall.Stat_t).Dev == di.Sys().(*syscall.Stat_t).Dev {
		t.Skip("same filesystem")
	}
	cache2, shmStage := t.TempDir(), filepath.Join(shm, "stage")
	fatal(t, Prepare3pRO(src, shmStage, ws))
	ok, err = CommitStaged(cache2, key, shmStage)
	check(t, ok && err == nil && Has(cache2, key), "cross-fs commit = %v %v", ok, err)
	_, err = os.Lstat(shmStage)
	check(t, os.IsNotExist(err), "cross-fs commit kept stage: %v", err)
	st, err := Seed(cache, key, filepath.Join(shm, "target"))
	check(t, err == nil && st.Hit && st.Copied > 0 && st.Hardlinked == 0, "cross-fs seed %+v %v", st, err)
	os.Symlink("/etc/passwd", filepath.Join(src, "debug/deps/evil"))
	check(t, Prepare3pRO(src, filepath.Join(t.TempDir(), "s"), ws) != nil, "symlink accepted")
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	put(t, outside, "keep", 0o644)
	tree := filepath.Join(root, "tree")
	put(t, filepath.Join(tree, "d/f"), "data", 0o444)
	os.Chmod(filepath.Join(tree, "d"), 0o555)
	os.Symlink(outside, filepath.Join(tree, "link"))
	fatal(t, RemoveTreeForced(tree))
}
func stageMini(t *testing.T) string {
	ws := t.TempDir()
	put(t, filepath.Join(ws, "Cargo.toml"), "[package]\nname=\"mini\"\n", 0o644)
	put(t, filepath.Join(ws, "Cargo.lock"), "lock\n", 0o644)
	put(t, filepath.Join(ws, "target/debug/deps/libx-"+tpHash+".rlib"), "x", 0o644)
	put(t, filepath.Join(ws, "target/debug/.fingerprint/x-"+tpHash+"/f"), "f", 0o600)
	stage := filepath.Join(t.TempDir(), "stage")
	fatal(t, Prepare3pRO(filepath.Join(ws, "target"), stage, ws))
	return stage
}
func TestPruneAndLock(t *testing.T) {
	cache := t.TempDir()
	for i, k := range []string{"a" + strings.Repeat("0", 31), "b" + strings.Repeat("0", 31), "c" + strings.Repeat("0", 31)} {
		ok, err := CommitStaged(cache, k, stageMini(t))
		check(t, ok && err == nil, "commit %d: %v %v", i, ok, err)
		time.Sleep(15 * time.Millisecond)
	}
	ents, _ := os.ReadDir(cache)
	check(t, len(ents) >= 1 && len(ents) <= MaxEntries+1, "entries = %d", len(ents)-1)
	key := "d" + strings.Repeat("0", 31)
	stage := stageMini(t)
	l, ok, err := lockKey(cache, key, true)
	check(t, err == nil && ok, "lock: %v %v", ok, err)
	ok, err = CommitStaged(cache, key, stage)
	check(t, err == nil && !ok, "locked commit = %v %v", ok, err)
	_, err = os.Lstat(stage)
	check(t, os.IsNotExist(err), "locked commit kept stage")
	l.Close()
	stale, prewarm := filepath.Join(cache, ".stage-stale"), filepath.Join(cache, ".prewarm-stale")
	old := time.Now().Add(-2 * time.Hour)
	for _, p := range []string{stale, prewarm} {
		put(t, filepath.Join(p, "x"), "x", 0o444)
		os.Chtimes(p, old, old)
	}
	ok, err = CommitStaged(cache, key, stageMini(t))
	check(t, ok && err == nil, "commit after unlock: %v %v", ok, err)
	for _, p := range []string{stale, prewarm} {
		_, err := os.Lstat(p)
		check(t, os.IsNotExist(err), "stale %s kept: %v", p, err)
	}
	b, err := os.ReadFile(filepath.Join(cache, key, ".manifest-key"))
	check(t, err == nil && strings.TrimSpace(string(b)) == key, ".manifest-key = %q %v", b, err)
}
func TestSeedReadOnlyCacheRoot(t *testing.T) {
	ws, src := fixture(t)
	stage := filepath.Join(t.TempDir(), "stage")
	fatal(t, Prepare3pRO(src, stage, ws))
	key, _ := Key(ws, "tool-1")
	cache := t.TempDir()
	ok, err := CommitStaged(cache, key, stage)
	check(t, ok && err == nil, "commit %v %v", ok, err)
	entry, locks := filepath.Join(cache, key), filepath.Join(cache, ".locks")
	t.Cleanup(func() { os.Chmod(cache, 0o755); os.Chmod(entry, 0o755); os.Chmod(locks, 0o755) })
	for _, withLocks := range []bool{true, false} {
		if !withLocks {
			fatal(t, os.Chmod(cache, 0o755))
			fatal(t, RemoveTreeForced(locks))
		}
		fatal(t, os.Chmod(cache, 0o555))
		fatal(t, os.Chmod(entry, 0o555))
		if withLocks {
			fatal(t, os.Chmod(locks, 0o555))
		}
		before, _ := os.ReadDir(cache)
		locksBefore, _ := os.ReadDir(locks)
		dst := filepath.Join(t.TempDir(), "target")
		st, err := Seed(cache, key, dst)
		check(t, err == nil && st.Hit && st.Files > 0, "RO seed (locks=%v) %+v %v", withLocks, st, err)
		after, _ := os.ReadDir(cache)
		locksAfter, _ := os.ReadDir(locks)
		check(t, len(before) == len(after) && len(locksBefore) == len(locksAfter), "Seed wrote into cache root (locks=%v)", withLocks)
		if !withLocks {
			_, err := os.Lstat(locks)
			check(t, os.IsNotExist(err), "Seed recreated .locks: %v", err)
		}
	}
}
