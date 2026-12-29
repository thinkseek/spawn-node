package nodesync

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Audit 134 P2-2: canonicalSyncRoot resolves dangling symlinks (relative and
// absolute) against their parent directory instead of leaving symlink
// components in the returned path, and bounds symlink loops with ELOOP.
func TestCanonicalSyncRootDanglingSymlinkAudit134(t *testing.T) {
	base := t.TempDir()
	canonBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}

	// Relative dangling symlink.
	relLink := filepath.Join(base, "rel-link")
	if err := os.Symlink("missing-target/sub", relLink); err != nil {
		t.Fatal(err)
	}
	got, err := canonicalSyncRoot(filepath.Join(relLink, "leaf"))
	if err != nil {
		t.Fatalf("canonicalSyncRoot(rel dangling): %v", err)
	}
	want := filepath.Join(canonBase, "missing-target", "sub", "leaf")
	if got != want {
		t.Fatalf("canonicalSyncRoot(rel dangling) = %q, want %q", got, want)
	}

	// Absolute dangling symlink.
	absTarget := filepath.Join(canonBase, "abs-missing", "inner")
	absLink := filepath.Join(base, "abs-link")
	if err := os.Symlink(absTarget, absLink); err != nil {
		t.Fatal(err)
	}
	gotAbs, err := canonicalSyncRoot(absLink)
	if err != nil {
		t.Fatalf("canonicalSyncRoot(abs dangling): %v", err)
	}
	if gotAbs != absTarget {
		t.Fatalf("canonicalSyncRoot(abs dangling) = %q, want %q", gotAbs, absTarget)
	}

	// Self-referencing dangling symlink loop (through a nonexistent directory so
	// EvalSymlinks returns ENOENT and our hop guard must bound it with ELOOP).
	loopLink := filepath.Join(base, "loop-link")
	if err := os.Symlink("no-such-dir/../loop-link", loopLink); err != nil {
		t.Fatal(err)
	}
	if _, err := canonicalSyncRoot(loopLink); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("canonicalSyncRoot(dangling loop) = %v, want ELOOP", err)
	}

	// Direct symlink loop is also rejected (by EvalSymlinks or our hop guard).
	directLoop := filepath.Join(base, "direct-loop")
	if err := os.Symlink("direct-loop/sub", directLoop); err != nil {
		t.Fatal(err)
	}
	if got, err := canonicalSyncRoot(directLoop); err == nil {
		t.Fatalf("canonicalSyncRoot(direct loop) succeeded with %q, want error", got)
	}
}

// Audit 134 P2-3: a symlink resolving to "/" must be rejected after
// EvalSymlinks so it cannot bypass the root == "/" guard.
func TestCanonicalSyncRootRejectsSymlinkToSlashAudit134(t *testing.T) {
	base := t.TempDir()
	toRoot := filepath.Join(base, "to-root")
	if err := os.Symlink("/", toRoot); err != nil {
		t.Fatal(err)
	}
	if got, err := canonicalSyncRoot(toRoot); err == nil {
		t.Fatalf("canonicalSyncRoot(symlink->/) succeeded with %q, want error", got)
	}
	// Dangling symlink whose cleaned target collapses to "/".
	toRootClean := filepath.Join(base, "to-root-clean")
	if err := os.Symlink("/nonexistent/..", toRootClean); err != nil {
		t.Fatal(err)
	}
	if got, err := canonicalSyncRoot(toRootClean); err == nil {
		t.Fatalf("canonicalSyncRoot(dangling->/) succeeded with %q, want error", got)
	}
}
