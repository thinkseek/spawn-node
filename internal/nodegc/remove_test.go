//go:build unix

package nodegc

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

type fakeInfo struct {
	st    *syscall.Stat_t
	mtime time.Time
}

func (f fakeInfo) Name() string       { return "f" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return 0o600 }
func (f fakeInfo) ModTime() time.Time { return f.mtime }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any {
	if f.st == nil {
		return nil
	}
	return f.st
}

// Every file of a candidate is checked, not only its top: one on another
// filesystem (a submount, a bind mount from another device) is unsafe,
// another user's not owned, a recent one within its TTL, a locked one
// locked; one stat cannot describe is unsafe.
func TestEntryChecks(t *testing.T) {
	cutoff := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	st := func(dev, ino uint64, uid uint32) *syscall.Stat_t {
		s := &syscall.Stat_t{Ino: ino, Uid: uid}
		if v := reflect.ValueOf(s).Elem().FieldByName("Dev"); v.CanUint() { // st_dev's type differs by platform
			v.SetUint(dev)
		} else {
			v.SetInt(int64(dev))
		}
		return s
	}
	c := checks{dev: 42, uid: 1000, cutoff: cutoff, locked: map[FileID]bool{{Dev: 42, Ino: 9}: true}}
	old := cutoff.Add(-time.Hour)
	for _, tc := range []struct {
		name string
		fi   fakeInfo
		want verdict
	}{
		{"the daemon's, old, unlocked", fakeInfo{st(42, 1, 1000), old}, reclaim},
		{"another filesystem", fakeInfo{st(43, 1, 1000), old}, unsafe},
		{"another user's", fakeInfo{st(42, 1, 0), old}, notOwned},
		{"modified after the cutoff", fakeInfo{st(42, 1, 1000), cutoff.Add(time.Second)}, withinTTL},
		{"locked", fakeInfo{st(42, 9, 1000), old}, locked},
		{"another filesystem and another user's", fakeInfo{st(43, 1, 0), old}, unsafe},
		{"no stat", fakeInfo{nil, old}, unsafe},
	} {
		if got := c.entry(tc.fi); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func lstat(t *testing.T, p string) (fs.FileInfo, FileID) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := fileID(fi)
	return fi, id
}

// An entry swapped after it was judged is refused, not followed: for a
// symlink at the Lstat, and for one swapped in between the Lstat and the
// open (os.Root follows it; the identity check refuses it).
func TestRemoveRefusesSwappedEntries(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"spawn-judged", "spawn-live"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, d, "f"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	fi, id := lstat(t, filepath.Join(dir, "spawn-judged"))
	if err := os.Rename(filepath.Join(dir, "spawn-judged"), filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("spawn-live", filepath.Join(dir, "spawn-judged")); err != nil {
		t.Fatal(err)
	}
	if err := remove(root, "spawn-judged", id, os.Getuid()); !errors.Is(err, errChanged) {
		t.Fatalf("a symlink swapped in before the removal: %v, want errChanged", err)
	}
	if err := removeEntry(root, "spawn-judged", fi, id.Dev, os.Getuid()); !errors.Is(err, errChanged) {
		t.Fatalf("a symlink swapped in after the Lstat: %v, want errChanged", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "spawn-live", "f")); err != nil {
		t.Fatalf("the directory the symlink named was touched: %v", err)
	}
	mfi, mid := lstat(t, filepath.Join(dir, "moved"))
	if err := removeEntry(root, "moved", mfi, mid.Dev+1, os.Getuid()); !errors.Is(err, errBoundary) {
		t.Fatalf("an entry off the filesystem: %v, want errBoundary", err)
	}
	if err := removeEntry(root, "moved", mfi, mid.Dev, os.Getuid()+1); !errors.Is(err, errBoundary) {
		t.Fatalf("an entry of another user: %v, want errBoundary", err)
	}
	if err := remove(root, "moved", mid, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "moved")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the judged directory was not removed: %v", err)
	}
}
