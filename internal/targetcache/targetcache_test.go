package targetcache

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	wsHash  = "1111111111111111"
	tpHash  = "2222222222222222"
	memHash = "3333333333333333"
)

func put(t *testing.T, p, body string, mode os.FileMode) {
	must(os.MkdirAll(filepath.Dir(p), 0o755))
	must(os.WriteFile(p, []byte(body), 0o600))
	must(os.Chmod(p, mode))
}

func fixture(t *testing.T) (ws, target string) {
	t.Helper()
	ws = t.TempDir()
	put(t, filepath.Join(ws, "Cargo.toml"), "[package]\nname = \"app\"\n[workspace]\nmembers = [\"crates/member\"]\n", 0o644)
	put(t, filepath.Join(ws, "Cargo.lock"), "version = 3\n", 0o644)
	put(t, filepath.Join(ws, "crates/member/Cargo.toml"), "[package]\nname = \"member\"\n", 0o644)
	target = filepath.Join(ws, "target")
	for rel, f := range map[string]string{
		".rustc_info.json": "{}", "CACHEDIR.TAG": "Signature: 8a477f59",
		"debug/app": "wsbin", "debug/incremental/x": "inc",
		"debug/deps/app-" + wsHash + ".d":                      "target: " + filepath.Join(ws, "src/main.rs") + "\n",
		"debug/deps/libapp-" + wsHash + ".rlib":                "WS",
		"debug/.fingerprint/app-" + wsHash + "/lib-app":        "fp",
		"debug/.fingerprint/member-" + memHash + "/lib-member": "fp",
		"debug/deps/serde-" + tpHash + ".d":                    "target: /tmp/cargo-home/registry/serde/src/lib.rs\n",
		"debug/deps/libserde-" + tpHash + ".rlib":              "THIRD-PARTY",
		"debug/deps/libserde-" + tpHash + ".so":                "SO",
		"debug/.fingerprint/serde-" + tpHash + "/lib-serde":    "fp3p",
		"debug/build/app-" + wsHash + "/x":                     "ws",
		"debug/build/serde-" + tpHash + "/build-script-build":  "#!/bin/sh\n",
	} {
		mode := os.FileMode(0o644)
		if strings.HasSuffix(rel, ".so") || strings.HasSuffix(rel, "debug/app") || strings.Contains(rel, "/build/") {
			mode = 0o755
		} else if strings.Contains(rel, "/.fingerprint/") {
			mode = 0o600
		}
		put(t, filepath.Join(target, rel), f, mode)
	}
	return ws, target
}

func TestKey(t *testing.T) {
	ws, _ := fixture(t)
	k1, ok := Key(ws, "rust-1.95.0")
	if !ok || len(k1) != 32 || !lowerHex(k1) {
		t.Fatalf("Key = %q, %v", k1, ok)
	}
	lws := t.TempDir()
	os.Symlink(filepath.Join(ws, "Cargo.lock"), filepath.Join(lws, "Cargo.lock"))
	put(t, filepath.Join(lws, "Cargo.toml"), "[package]\nname=\"a\"\n", 0o644)
	if _, ok := Key(lws, "x"); ok {
		t.Fatal("symlinked manifest accepted")
	}
}

func TestPrepareCommitSeed(t *testing.T) {
	ws, src := fixture(t)
	stage := filepath.Join(t.TempDir(), "stage")
	if err := Prepare3pRO(src, stage, ws); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(stage, "target")
	for _, p := range []string{"debug/app", "debug/incremental", "debug/deps/libapp-" + wsHash + ".rlib",
		"debug/.fingerprint/app-" + wsHash, "debug/.fingerprint/member-" + memHash, "debug/build/app-" + wsHash} {
		if _, err := os.Stat(filepath.Join(staged, p)); !os.IsNotExist(err) {
			t.Errorf("workspace/ignored artifact %s kept", p)
		}
	}
	for rel, want := range map[string]os.FileMode{
		"debug/deps/libserde-" + tpHash + ".rlib":           0o444,
		"debug/deps/libserde-" + tpHash + ".so":             0o555,
		"debug/.fingerprint/serde-" + tpHash + "/lib-serde": 0o600,
		".rustc_info.json":                                  0o644,
	} {
		if fi, err := os.Lstat(filepath.Join(staged, rel)); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %o", rel, fi, err, want)
		}
	}
	key, ok := Key(ws, "tool-1")
	if !ok {
		t.Fatal("no key")
	}
	_ = os.WriteFile(filepath.Join(stage, ".manifest-key"), []byte(key+"\n"), 0o644)
	cache := t.TempDir()
	if ok, err := CommitStaged(cache, key, stage); err != nil || !ok || !Has(cache, key) || EntryDir(cache, key) == "" {
		t.Fatalf("commit = %v, %v", ok, err)
	}
	dst := filepath.Join(t.TempDir(), "target")
	st, err := Seed(cache, key, dst)
	if err != nil || !st.Hit || st.Files == 0 || st.Hardlinked+st.Cloned == 0 {
		t.Fatalf("seed %+v %v", st, err)
	}
	fi, err := os.Lstat(filepath.Join(dst, "debug/deps/libserde-"+tpHash+".rlib"))
	if err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("seeded rlib: %v %v", fi, err)
	}
	if st.Hardlinked > 0 && fi.Sys().(*syscall.Stat_t).Nlink != 2 {
		t.Errorf("hardlinked nlink = %d", fi.Sys().(*syscall.Stat_t).Nlink)
	}
}

func TestCrossFSRejectAndRemove(t *testing.T) {
	ws, src := fixture(t)
	stage := filepath.Join(t.TempDir(), "stage")
	if err := Prepare3pRO(src, stage, ws); err != nil {
		t.Fatal(err)
	}
	key, _ := Key(ws, "tool-1")
	cache := t.TempDir()
	if ok, err := CommitStaged(cache, key, stage); err != nil || !ok {
		t.Fatalf("commit %v %v", ok, err)
	}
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
	dst := filepath.Join(shm, "target")
	st, err := Seed(cache, key, dst)
	if err != nil || !st.Hit || st.Copied == 0 || st.Hardlinked != 0 {
		t.Fatalf("cross-fs seed %+v %v", st, err)
	}
	os.Symlink("/etc/passwd", filepath.Join(src, "debug/deps/evil"))
	if err := Prepare3pRO(src, filepath.Join(t.TempDir(), "s"), ws); err == nil {
		t.Fatal("symlink accepted")
	}
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	put(t, outside, "keep", 0o644)
	tree := filepath.Join(root, "tree")
	put(t, filepath.Join(tree, "d/f"), "data", 0o444)
	os.Chmod(filepath.Join(tree, "d"), 0o555)
	os.Symlink(outside, filepath.Join(tree, "link"))
	linkRoot := filepath.Join(root, "linkroot")
	os.Symlink(outside, linkRoot)
	must(RemoveTreeForced(linkRoot))
	must(RemoveTreeForced(tree))
}

func stageMini(t *testing.T) string {
	ws := t.TempDir()
	put(t, filepath.Join(ws, "Cargo.toml"), "[package]\nname=\"mini\"\n", 0o644)
	put(t, filepath.Join(ws, "Cargo.lock"), "lock\n", 0o644)
	put(t, filepath.Join(ws, "target/debug/deps/libx-"+tpHash+".rlib"), "x", 0o644)
	put(t, filepath.Join(ws, "target/debug/.fingerprint/x-"+tpHash+"/f"), "f", 0o600)
	stage := filepath.Join(t.TempDir(), "stage")
	if err := Prepare3pRO(filepath.Join(ws, "target"), stage, ws); err != nil {
		t.Fatal(err)
	}
	return stage
}

func TestPruneAndLock(t *testing.T) {
	cache := t.TempDir()
	for i, k := range []string{"a" + strings.Repeat("0", 31), "b" + strings.Repeat("0", 31), "c" + strings.Repeat("0", 31)} {
		if ok, err := CommitStaged(cache, k, stageMini(t)); err != nil || !ok {
			t.Fatalf("commit %d: %v %v", i, ok, err)
		}
		time.Sleep(15 * time.Millisecond)
	}
	ents, _ := os.ReadDir(cache)
	n := 0
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".") {
			n++
		}
	}
	if n == 0 || n > MaxEntries {
		t.Fatalf("entries = %d", n)
	}
	key := "d" + strings.Repeat("0", 31)
	stage := stageMini(t)
	l, ok := lockKey(cache, key, true, true)
	if !ok {
		t.Fatal("locked")
	}
	if ok, err := CommitStaged(cache, key, stage); err != nil || ok {
		t.Fatalf("locked commit = %v %v", ok, err)
	}
	if _, err := os.Lstat(stage); !os.IsNotExist(err) {
		t.Error("locked commit kept stage")
	}
	l.Close()
	stale := filepath.Join(cache, ".stage-stale")
	put(t, filepath.Join(stale, "x"), "x", 0o444)
	old := time.Now().Add(-2 * time.Hour)
	os.Chtimes(stale, old, old)
	if ok, err := CommitStaged(cache, key, stageMini(t)); err != nil || !ok {
		t.Fatalf("commit after unlock: %v %v", ok, err)
	}
}
