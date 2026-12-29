package targetcache

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const wsHash, tpHash, memHash, otherHash = "1111111111111111", "2222222222222222", "3333333333333333", "4444444444444444"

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
func modeIs(t *testing.T, p string, want os.FileMode) os.FileInfo {
	fi, err := os.Lstat(p)
	check(t, err == nil && fi.Mode().Perm() == want, "%s: %v %v, want %o", p, fi, err, want)
	return fi
}
func fixture(t *testing.T) (ws, target string) {
	ws = t.TempDir()
	put(t, filepath.Join(ws, "Cargo.toml"), "[package]\nname = \"app\"\n[workspace]\nmembers = [\"crates/*\"]\n", 0o644)
	put(t, filepath.Join(ws, "Cargo.lock"), "version = 3\n", 0o644)
	put(t, filepath.Join(ws, "crates/member/Cargo.toml"), "[package]\nname = \"member\"\n", 0o644)
	put(t, filepath.Join(ws, "crates/other/Cargo.toml"), "[package]\nname = \"other\"\n", 0o644)
	target = filepath.Join(ws, "target")
	for _, f := range []struct {
		rel, body string
		mode      os.FileMode
	}{
		{".rustc_info.json", "{}", 0o644}, {"CACHEDIR.TAG", "Signature: 8a477f59", 0o644}, {"debug/deps/app-" + wsHash + ".d", "target: " + filepath.Join(ws, "src/main.rs") + "\n", 0o644},
		{"debug/deps/libapp-" + wsHash + ".rlib", "WS", 0o644}, {"debug/.fingerprint/app-" + wsHash + "/lib-app", "fp", 0o600}, {"debug/deps/member-" + memHash + ".d", "target: " + filepath.Join(ws, "crates/member/src/lib.rs") + "\n", 0o644},
		{"debug/.fingerprint/member-" + memHash + "/lib-member", "fp", 0o600}, {"debug/.fingerprint/other-" + otherHash + "/lib-other", "fpow", 0o600}, {"debug/deps/serde-" + tpHash + ".d", "target: /tmp/cargo-home/registry/serde/src/lib.rs\n", 0o644},
		{"debug/deps/libserde-" + tpHash + ".rlib", "THIRD-PARTY", 0o644}, {"debug/.fingerprint/serde-" + tpHash + "/lib-serde", "fp3p", 0o600}, {"debug/build/app-" + wsHash + "/x", "ws", 0o755},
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
	fatal(t, os.Symlink(filepath.Join(ws, "Cargo.lock"), filepath.Join(lws, "Cargo.lock")))
	put(t, filepath.Join(lws, "Cargo.toml"), "[package]\nname=\"a\"\n", 0o644)
	_, ok = Key(lws, "x")
	check(t, !ok, "symlinked manifest accepted")
}
func TestPrepareCommitSeed(t *testing.T) {
	ws, src := fixture(t)
	stage := filepath.Join(t.TempDir(), "stage")
	fatal(t, Prepare3pRO(src, stage, ws))
	staged := filepath.Join(stage, "target")
	for _, p := range []string{"debug/deps/libapp-" + wsHash + ".rlib", "debug/.fingerprint/app-" + wsHash,
		"debug/.fingerprint/member-" + memHash, "debug/.fingerprint/other-" + otherHash, "debug/build/app-" + wsHash} {
		_, err := os.Stat(filepath.Join(staged, p))
		check(t, os.IsNotExist(err), "workspace artifact %s kept", p)
	}
	for rel, want := range map[string]os.FileMode{
		"debug/deps/libserde-" + tpHash + ".rlib": 0o444, "debug/.fingerprint/serde-" + tpHash + "/lib-serde": 0o600,
		"debug/build/serde-" + tpHash + "/build-script-build": 0o555, ".rustc_info.json": 0o644, "CACHEDIR.TAG": 0o644,
	} {
		modeIs(t, filepath.Join(staged, rel), want)
	}
	key, ok := Key(ws, "tool-1")
	check(t, ok, "no key")
	cache := t.TempDir()
	committed, err := CommitStaged(cache, key, stage)
	check(t, err == nil && committed && Has(cache, key) && EntryDir(cache, key) != "", "commit = %v, %v", committed, err)
	dst := filepath.Join(t.TempDir(), "target")
	st, err := Seed(cache, key, dst)
	check(t, err == nil && st.Hit && st.Files > 0 && st.Hardlinked == 0 && st.Copied+st.Cloned > 0, "seed %+v %v", st, err)
	fi := modeIs(t, filepath.Join(dst, "debug/deps/libserde-"+tpHash+".rlib"), 0o444)
	check(t, fi.Sys().(*syscall.Stat_t).Nlink == 1, "seeded nlink = %d", fi.Sys().(*syscall.Stat_t).Nlink)
	fp := modeIs(t, filepath.Join(dst, "debug/.fingerprint/serde-"+tpHash+"/lib-serde"), 0o600)
	check(t, fp.Mode().Perm()&0o200 != 0 && fp.Sys().(*syscall.Stat_t).Nlink == 1, "fingerprint %v nlink", fp.Mode())
	modeIs(t, filepath.Join(dst, ".rustc_info.json"), 0o644)
	modeIs(t, filepath.Join(dst, "CACHEDIR.TAG"), 0o644)
	cached := filepath.Join(EntryDir(cache, key), "debug/deps/libserde-"+tpHash+".rlib")
	fatal(t, RemoveTreeForced(dst))
	_, err = os.Lstat(dst)
	check(t, os.IsNotExist(err), "seeded tree kept: %v", err)
	modeIs(t, cached, 0o444)
	st, err = Seed(cache, key, dst)
	check(t, err == nil && st.Hit, "second seed: %+v %v", st, err)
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
	fatal(t, os.Symlink("/etc/passwd", filepath.Join(src, "debug/deps/evil")))
	check(t, Prepare3pRO(src, filepath.Join(t.TempDir(), "s"), ws) != nil, "symlink accepted")
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	put(t, outside, "keep", 0o644)
	put(t, filepath.Join(root, "tree/d/f"), "data", 0o444)
	fatal(t, os.Chmod(filepath.Join(root, "tree/d"), 0o555))
	fatal(t, os.Symlink(outside, filepath.Join(root, "tree/link")))
	fatal(t, RemoveTreeForced(filepath.Join(root, "tree")))
	_, te := os.Lstat(filepath.Join(root, "tree"))
	_, oe := os.Lstat(outside)
	check(t, os.IsNotExist(te) && oe == nil, "tree/outside: %v %v", te, oe)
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
	for _, k := range []string{"a" + strings.Repeat("0", 31), "b" + strings.Repeat("0", 31), "c" + strings.Repeat("0", 31)} {
		ok, err := CommitStaged(cache, k, stageMini(t))
		check(t, ok && err == nil, "commit %v %v", ok, err)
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
	old := time.Now().Add(-2 * time.Hour)
	stale := []string{filepath.Join(cache, ".stage-stale"), filepath.Join(cache, ".prewarm-stale")}
	for _, p := range stale {
		put(t, filepath.Join(p, "x"), "x", 0o444)
		fatal(t, os.Chtimes(p, old, old))
	}
	ok, err = CommitStaged(cache, key, stageMini(t))
	check(t, ok && err == nil, "commit after unlock: %v %v", ok, err)
	for _, p := range stale {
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
		st, err := Seed(cache, key, filepath.Join(t.TempDir(), "target"))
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

func TestEnvDepCommentNotWorkspace(t *testing.T) {
	ws, src := fixture(t)
	put(t, filepath.Join(src, "debug/deps/serde-"+tpHash+".d"), "target: /tmp/cargo-home/registry/serde/src/lib.rs\n# env-dep:CARGO_PKG_NAME=ring\n# env-dep:CARGO_PKG_VERSION=0.17.0\n", 0o644)
	stage := filepath.Join(t.TempDir(), "stage")
	fatal(t, Prepare3pRO(src, stage, ws))
	staged := filepath.Join(stage, "target")
	for _, p := range []string{
		"debug/.fingerprint/serde-" + tpHash,
		"debug/deps/libserde-" + tpHash + ".rlib",
		"debug/deps/serde-" + tpHash + ".d",
		"debug/build/serde-" + tpHash + "/build-script-build",
	} {
		_, err := os.Stat(filepath.Join(staged, p))
		check(t, err == nil, "third-party artifact %s stripped: %v", p, err)
	}
}

func TestTransitiveWorkspaceDepStripped(t *testing.T) {
	ws := t.TempDir()
	put(t, filepath.Join(ws, "Cargo.toml"), "[package]\nname = \"app\"\n[workspace]\nmembers = [\"crates/*\"]\n", 0o644)
	put(t, filepath.Join(ws, "crates/member/Cargo.toml"), "[package]\nname = \"member\"\n", 0o644)
	put(t, filepath.Join(ws, "Cargo.lock"), `version = 4

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "dep-on-app"
version = "0.1.0"
source = "git+https://example.com/x#abc"
dependencies = [
 "app",
]

[[package]]
name = "dep-on-dep"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["dep-on-app"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`, 0o644)
	h1, h2, h3 := "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", "cccccccccccccccc"
	src := filepath.Join(ws, "target")
	for _, f := range []struct {
		rel, body string
		mode      os.FileMode
	}{
		{".rustc_info.json", "{}", 0o644},
		{"debug/.fingerprint/dep-on-app-" + h1 + "/lib-dep_on_app", "fp", 0o600},
		{"debug/.fingerprint/dep-on-dep-" + h2 + "/lib-dep_on_dep", "fp", 0o600},
		{"debug/.fingerprint/serde-" + h3 + "/lib-serde", "fp", 0o600},
		{"debug/deps/libdep_on_app-" + h1 + ".rlib", "GIT", 0o644},
		{"debug/deps/dep_on_app-" + h1 + ".d", "target: /tmp/cargo-home/git/checkouts/x/src/lib.rs\n", 0o644},
		{"debug/deps/libdep_on_dep-" + h2 + ".rlib", "REG", 0o644},
		{"debug/deps/dep_on_dep-" + h2 + ".d", "target: /tmp/cargo-home/registry/dep-on-dep/src/lib.rs\n", 0o644},
		{"debug/deps/libserde-" + h3 + ".rlib", "THIRD", 0o644},
		{"debug/deps/serde-" + h3 + ".d", "target: /tmp/cargo-home/registry/serde/src/lib.rs\n", 0o644},
		{"debug/build/dep-on-app-" + h1 + "/x", "x", 0o755},
		{"debug/build/dep-on-dep-" + h2 + "/x", "x", 0o755},
		{"debug/build/serde-" + h3 + "/build-script-build", "#!/bin/sh\n", 0o755},
	} {
		put(t, filepath.Join(src, f.rel), f.body, f.mode)
	}
	stage := filepath.Join(t.TempDir(), "stage")
	fatal(t, Prepare3pRO(src, stage, ws))
	staged := filepath.Join(stage, "target")
	for _, p := range []string{
		"debug/.fingerprint/dep-on-app-" + h1,
		"debug/.fingerprint/dep-on-dep-" + h2,
		"debug/deps/libdep_on_app-" + h1 + ".rlib",
		"debug/deps/dep_on_app-" + h1 + ".d",
		"debug/deps/libdep_on_dep-" + h2 + ".rlib",
		"debug/deps/dep_on_dep-" + h2 + ".d",
		"debug/build/dep-on-app-" + h1,
		"debug/build/dep-on-dep-" + h2,
	} {
		_, err := os.Stat(filepath.Join(staged, p))
		check(t, os.IsNotExist(err), "transitive workspace artifact %s kept: %v", p, err)
	}
	for _, p := range []string{
		"debug/.fingerprint/serde-" + h3 + "/lib-serde",
		"debug/deps/libserde-" + h3 + ".rlib",
		"debug/deps/serde-" + h3 + ".d",
		"debug/build/serde-" + h3 + "/build-script-build",
	} {
		_, err := os.Stat(filepath.Join(staged, p))
		check(t, err == nil, "independent third-party artifact %s stripped: %v", p, err)
	}
}

func TestPreservesMtimeAndPermissions(t *testing.T) {
	ws, src := fixture(t)
	old := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	paths := []string{
		filepath.Join(src, "debug/.fingerprint/serde-"+tpHash+"/lib-serde"),
		filepath.Join(src, "debug/deps/libserde-"+tpHash+".rlib"),
		filepath.Join(src, "debug/deps/serde-"+tpHash+".d"),
		filepath.Join(src, "debug/build/serde-"+tpHash+"/build-script-build"),
	}
	for i, p := range paths {
		mt := old.Add(time.Duration(i) * time.Second)
		fatal(t, os.Chtimes(p, mt, mt))
	}
	stage := filepath.Join(t.TempDir(), "stage")
	fatal(t, Prepare3pRO(src, stage, ws))
	key, _ := Key(ws, "tool-1")
	cache := t.TempDir()
	ok, err := CommitStaged(cache, key, stage)
	check(t, ok && err == nil, "commit %v %v", ok, err)
	staged := filepath.Join(EntryDir(cache, key))
	for i, rel := range []string{
		"debug/.fingerprint/serde-" + tpHash + "/lib-serde",
		"debug/deps/libserde-" + tpHash + ".rlib",
		"debug/deps/serde-" + tpHash + ".d",
		"debug/build/serde-" + tpHash + "/build-script-build",
	} {
		fi, err := os.Lstat(filepath.Join(staged, rel))
		want := old.Add(time.Duration(i) * time.Second)
		check(t, err == nil && fi.ModTime().Equal(want), "%s cache mtime = %v, want %v (%v)", rel, fi.ModTime(), want, err)
	}

	dst := filepath.Join(t.TempDir(), "target")
	st, err := Seed(cache, key, dst)
	check(t, err == nil && st.Hit, "seed %+v %v", st, err)
	fi, err := os.Lstat(filepath.Join(dst, "debug/.fingerprint/serde-"+tpHash+"/lib-serde"))
	check(t, err == nil && fi.ModTime().Equal(old) && fi.Mode().Perm()&0o200 != 0 && fi.Sys().(*syscall.Stat_t).Nlink == 1, "fingerprint %v %v", fi.ModTime(), fi.Mode())
	rlib := modeIs(t, filepath.Join(dst, "debug/deps/libserde-"+tpHash+".rlib"), 0o444)
	check(t, st.Hardlinked == 0 && rlib.Sys().(*syscall.Stat_t).Nlink == 1, "rlib nlink st=%+v", st)
	dep := modeIs(t, filepath.Join(dst, "debug/deps/serde-"+tpHash+".d"), 0o644)
	check(t, dep.Sys().(*syscall.Stat_t).Nlink == 1, "d nlink = %d", dep.Sys().(*syscall.Stat_t).Nlink)
	check(t, dep.ModTime().Equal(old.Add(2*time.Second)), "d mtime = %v", dep.ModTime())
	bs := modeIs(t, filepath.Join(dst, "debug/build/serde-"+tpHash+"/build-script-build"), 0o555)
	check(t, bs.ModTime().Equal(old.Add(3*time.Second)), "build mtime = %v", bs.ModTime())
	cacheDep := modeIs(t, filepath.Join(EntryDir(cache, key), "debug/deps/serde-"+tpHash+".d"), 0o444)
	check(t, cacheDep.ModTime().Equal(old.Add(2*time.Second)), "cache d mtime = %v", cacheDep.ModTime())

	shm, err := os.MkdirTemp("/dev/shm", "spawn-tc-mtime-")
	if err != nil {
		t.Skipf("no /dev/shm: %v", err)
	}
	defer RemoveTreeForced(shm)
	ci, _ := os.Stat(cache)
	di, _ := os.Stat(shm)
	if ci != nil && di != nil && ci.Sys().(*syscall.Stat_t).Dev == di.Sys().(*syscall.Stat_t).Dev {
		t.Skip("same filesystem")
	}
	crossDst := filepath.Join(shm, "target")
	st, err = Seed(cache, key, crossDst)
	check(t, err == nil && st.Hit && st.Copied > 0 && st.Hardlinked == 0, "cross-fs seed %+v %v", st, err)
	wantMT := map[string]time.Time{
		"debug/.fingerprint/serde-" + tpHash + "/lib-serde":   old,
		"debug/deps/libserde-" + tpHash + ".rlib":             old.Add(time.Second),
		"debug/deps/serde-" + tpHash + ".d":                   old.Add(2 * time.Second),
		"debug/build/serde-" + tpHash + "/build-script-build": old.Add(3 * time.Second),
	}
	err = filepath.WalkDir(crossDst, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		check(t, fi.Mode().Perm()&0o200 != 0, "cross-fs %s mode = %o", p, fi.Mode().Perm())
		check(t, fi.Sys().(*syscall.Stat_t).Nlink == 1, "cross-fs %s nlink = %d", p, fi.Sys().(*syscall.Stat_t).Nlink)
		if rel, _ := filepath.Rel(crossDst, p); wantMT[rel] != (time.Time{}) {
			check(t, fi.ModTime().Equal(wantMT[rel]), "cross-fs %s mtime = %v, want %v", rel, fi.ModTime(), wantMT[rel])
		}
		return nil
	})
	fatal(t, err)
	modeIs(t, filepath.Join(EntryDir(cache, key), "debug/deps/libserde-"+tpHash+".rlib"), 0o444)
	modeIs(t, filepath.Join(EntryDir(cache, key), "debug/deps/serde-"+tpHash+".d"), 0o444)
}

// TestSeedNeverHardlinksAndProtectsCacheInode verifies the copy/reflink
// seed path never shares an inode with the cached tree: modifying a seeded
// file in the workspace (after chmod) must not mutate the cache entry.
func TestSeedNeverHardlinksAndProtectsCacheInode(t *testing.T) {
	ws, src := fixture(t)
	stage := filepath.Join(t.TempDir(), "stage")
	fatal(t, Prepare3pRO(src, stage, ws))
	key, _ := Key(ws, "tool-1")
	cache := t.TempDir()
	ok, err := CommitStaged(cache, key, stage)
	check(t, ok && err == nil, "commit %v %v", ok, err)
	dst := filepath.Join(t.TempDir(), "target")
	st, err := Seed(cache, key, dst)
	check(t, err == nil && st.Hit && st.Hardlinked == 0, "seed %+v %v", st, err)
	seeded := filepath.Join(dst, "debug/deps/libserde-"+tpHash+".rlib")
	cached := filepath.Join(EntryDir(cache, key), "debug/deps/libserde-"+tpHash+".rlib")
	before, err := os.ReadFile(cached)
	fatal(t, err)
	fi := modeIs(t, seeded, 0o444)
	check(t, fi.Sys().(*syscall.Stat_t).Nlink == 1, "seeded nlink = %d", fi.Sys().(*syscall.Stat_t).Nlink)
	// An agent that can chmod its workspace file must not reach the cache.
	fatal(t, os.Chmod(seeded, 0o644))
	fatal(t, os.WriteFile(seeded, []byte("MUTATED"), 0o644))
	after, err := os.ReadFile(cached)
	fatal(t, err)
	check(t, string(after) == string(before), "cache mutated through seeded file: got %q want %q", after, before)
	modeIs(t, cached, 0o444)
}

// CommitStaged validates the key and the stage path before it schedules
// any removal: an invalid key or a stage reached through a symlink must
// never delete a directory outside the cache.
func TestCommitStagedRejectsInvalidKeyAndSymlinkStage(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(root, "victim")
	keep := filepath.Join(victim, "keep", "secret")
	fatal(t, os.MkdirAll(filepath.Dir(keep), 0o700))
	fatal(t, os.WriteFile(keep, []byte("keep"), 0o600))
	cache := filepath.Join(root, "cache")
	fatal(t, os.MkdirAll(cache, 0o755))
	if ok, err := CommitStaged(cache, "../evil", victim); ok || err == nil {
		t.Fatalf("invalid key: ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("invalid key removed the victim: %v", err)
	}
	link := filepath.Join(root, "link")
	fatal(t, os.Symlink(victim, link))
	if ok, err := CommitStaged(cache, "0123456789abcdef0123456789abcdef", filepath.Join(link, "keep")); ok || err == nil {
		t.Fatalf("symlinked stage path: ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("symlinked stage path removed the victim: %v", err)
	}
	relLink := filepath.Join(root, "rel-link")
	fatal(t, os.Symlink("victim", relLink))
	if ok, err := CommitStaged(cache, "0123456789abcdef0123456789abcdef", filepath.Join(relLink, "keep")); ok || err == nil {
		t.Fatalf("relative symlinked stage path: ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("relative symlinked stage path removed the victim: %v", err)
	}
}

func TestWalkStageDirRootDescriptorRelativeAndRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "stage", "sub")
	fatal(t, os.MkdirAll(realDir, 0o700))
	regFile := filepath.Join(root, "regular")
	fatal(t, os.WriteFile(regFile, []byte("x"), 0o600))
	absLink := filepath.Join(root, "abs-link")
	fatal(t, os.Symlink(realDir, absLink))
	relLink := filepath.Join(root, "rel-link")
	fatal(t, os.Symlink("stage/sub", relLink))

	if err := walkStageDirRoot(root, []string{"stage", "sub"}, realDir); err != nil {
		t.Fatalf("walkStageDirRoot real dir failed: %v", err)
	}
	for _, tc := range []struct {
		name  string
		comps []string
	}{
		{"abs symlink", []string{"abs-link"}},
		{"rel symlink", []string{"rel-link"}},
		{"regular file", []string{"regular"}},
	} {
		if err := walkStageDirRoot(root, tc.comps, filepath.Join(root, tc.comps[0])); err == nil {
			t.Fatalf("walkStageDirRoot accepted %s", tc.name)
		}
	}
}
