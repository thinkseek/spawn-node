package cas_test

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
)

// Audit 110 P2-5: MakeReadOnly freezes regular trees FD-relative and
// leaves symlinks (and their targets outside) untouched.
func TestMakeReadOnlyPlainTreeAndNestedSymlinkAudit110(t *testing.T) {
	root := t.TempDir()
	t.Cleanup(func() { _ = cas.RemoveTree(root) })
	sub := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(sub, "file")
	execFile := filepath.Join(root, "run.sh")
	if err := os.WriteFile(plain, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(execFile, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	outFile := filepath.Join(outside, "victim")
	if err := os.WriteFile(outFile, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	outDirFile := filepath.Join(outside, "file")
	if err := os.WriteFile(outDirFile, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outDirFile, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := cas.MakeReadOnly(root); err != nil {
		t.Fatalf("MakeReadOnly: %v", err)
	}
	// The victim was never touched (the symlink is not followed; outFile
	// and outDirFile keep 0644).
	for path, want := range map[string]os.FileMode{
		root:                     0o555,
		filepath.Join(root, "a"): 0o555,
		sub:                      0o555,
		plain:                    0o444,
		execFile:                 0o555,
		outside:                  0o755,
		outFile:                  0o644,
		outDirFile:               0o644,
	} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("Lstat %s: %v", path, err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode = %04o, want %04o", path, fi.Mode().Perm(), want)
		}
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink %s changed: %v %v", link, fi, err)
	}
}

// Audit 110 P2-5: a subdirectory swapped for a symlink while MakeReadOnly
// walks must never chmod the symlink's target outside the pinned root.
func TestMakeReadOnlySwapNeverChmodsOutsideAudit110(t *testing.T) {
	base := t.TempDir()
	t.Cleanup(func() { _ = cas.RemoveTree(base) })
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	victimFile := filepath.Join(outside, "file")
	if err := os.WriteFile(victimFile, []byte("victim"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victimFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	stash := filepath.Join(base, "stash")
	for i := range 40 {
		root := filepath.Join(base, fmt.Sprintf("root-%d", i))
		sub := filepath.Join(root, "sub")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "file"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := os.Rename(sub, stash); err == nil {
					_ = os.Symlink(outside, sub)
					_ = os.Remove(sub)
					_ = os.Rename(stash, sub)
				} else {
					_ = os.Remove(sub)
					_ = os.Rename(stash, sub)
				}
			}
		}()
		_ = cas.MakeReadOnly(root)
		close(stop)
		wg.Wait()
		if fi, err := os.Lstat(victimFile); err != nil || fi.Mode().Perm() != 0o644 {
			var mode any
			if fi != nil {
				mode = fi.Mode().Perm()
			}
			t.Fatalf("iteration %d: victim file mode = %v (%v), want 0644", i, mode, err)
		}
		if fi, err := os.Lstat(outside); err != nil || fi.Mode().Perm() != 0o755 {
			var mode any
			if fi != nil {
				mode = fi.Mode().Perm()
			}
			t.Fatalf("iteration %d: outside dir mode = %v (%v), want 0755", i, mode, err)
		}
	}
}
