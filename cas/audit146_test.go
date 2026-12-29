package cas_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
)

// Audit 146 P2-8: Pin/Unpin refuse symlinked pins/ and pins/<owner> entries
// and never write through them.
func TestPinUnpinRejectSymlinksAudit146(t *testing.T) {
	s, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := cas.SHA256Of([]byte("pinned"))

	// Symlinked pins/<owner>.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(s.Root, "pins", "owner")); err != nil {
		t.Fatal(err)
	}
	if err := s.Pin("owner", "p", []cas.Digest{d}); !errors.Is(err, cas.ErrNotPlain) {
		t.Fatalf("Pin through symlinked owner = %v, want ErrNotPlain", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "p")); !os.IsNotExist(err) {
		t.Fatalf("Pin wrote through symlinked owner: %v", err)
	}
	victim := filepath.Join(outside, "p")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Unpin("owner", "p"); !errors.Is(err, cas.ErrNotPlain) {
		t.Fatalf("Unpin through symlinked owner = %v, want ErrNotPlain", err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "keep" {
		t.Fatalf("Unpin touched outside victim: %q err=%v", b, err)
	}

	// Symlinked pins/ root.
	root2 := t.TempDir()
	s2, err := cas.Open(root2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root2, "pins")); err != nil {
		t.Fatal(err)
	}
	outside2 := t.TempDir()
	if err := os.Symlink(outside2, filepath.Join(root2, "pins")); err != nil {
		t.Fatal(err)
	}
	if err := s2.Pin("owner", "p", []cas.Digest{d}); !errors.Is(err, cas.ErrNotPlain) {
		t.Fatalf("Pin through symlinked pins/ = %v, want ErrNotPlain", err)
	}
	if err := s2.Unpin("owner", "p"); !errors.Is(err, cas.ErrNotPlain) {
		t.Fatalf("Unpin through symlinked pins/ = %v, want ErrNotPlain", err)
	}
	if entries, err := os.ReadDir(outside2); err != nil || len(entries) != 0 {
		t.Fatalf("outside pins target polluted: %v err=%v", entries, err)
	}
}

// Audit 146 P2-8: Pinned refuses symlinked pin files and directories instead
// of following them outside the CAS root.
func TestPinnedRejectsSymlinksAudit146(t *testing.T) {
	root := t.TempDir()
	s, err := cas.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	d := cas.SHA256Of([]byte("secret-pin"))
	outsideDir := t.TempDir()
	outsidePin := filepath.Join(outsideDir, "pin")
	if err := os.WriteFile(outsidePin, []byte(d.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePin, filepath.Join(root, "pins", "evil")); err != nil {
		t.Fatal(err)
	}
	got, err := s.Pinned()
	if !errors.Is(err, cas.ErrNotPlain) {
		t.Fatalf("Pinned with symlinked pin file = %v, want ErrNotPlain", err)
	}
	if got[d] {
		t.Fatal("Pinned read a digest through a symlinked pin file")
	}

	root2 := t.TempDir()
	s2, err := cas.Open(root2)
	if err != nil {
		t.Fatal(err)
	}
	outsideDir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir2, "pin"), []byte(d.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir2, filepath.Join(root2, "pins", "linkdir")); err != nil {
		t.Fatal(err)
	}
	got, err = s2.Pinned()
	if !errors.Is(err, cas.ErrNotPlain) {
		t.Fatalf("Pinned with symlinked pin dir = %v, want ErrNotPlain", err)
	}
	if got[d] {
		t.Fatal("Pinned followed a symlinked pin directory")
	}
}

// Audit 146 P2-8: GC eviction and tmp cleanup refuse symlinked objects,
// access records, and tmp/ instead of deleting through them.
func TestGCRejectsSymlinksAudit146(t *testing.T) {
	t.Run("object_shard_symlink", func(t *testing.T) {
		root := t.TempDir()
		s, err := cas.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		payload := []byte("gc-victim-payload")
		d, err := s.PutBytes(cas.NSArtifacts, payload)
		if err != nil {
			t.Fatal(err)
		}
		shardDir := filepath.Dir(s.Path(d))
		outside := t.TempDir()
		victim := filepath.Join(outside, d.Hex)
		if err := os.WriteFile(victim, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(shardDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, shardDir); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GC(map[string]int64{cas.NSArtifacts: 0}); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("GC through symlinked shard = %v, want ErrNotPlain", err)
		}
		if _, err := os.Lstat(victim); err != nil {
			t.Fatalf("GC removed outside victim through symlinked shard: %v", err)
		}
	})

	t.Run("access_record_symlink", func(t *testing.T) {
		root := t.TempDir()
		s, err := cas.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		d, err := s.PutBytes(cas.NSArtifacts, []byte("access-victim"))
		if err != nil {
			t.Fatal(err)
		}
		accessPath := filepath.Join(root, "access", cas.NSArtifacts, d.Algo, d.Hex)
		outside := t.TempDir()
		victim := filepath.Join(outside, "access-victim")
		if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(accessPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, accessPath); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GC(map[string]int64{cas.NSArtifacts: 0}); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("GC through symlinked access record = %v, want ErrNotPlain", err)
		}
		if b, err := os.ReadFile(victim); err != nil || string(b) != "keep" {
			t.Fatalf("GC modified outside victim: %q err=%v", b, err)
		}
	})

	t.Run("tmp_dir_symlink", func(t *testing.T) {
		root := t.TempDir()
		s, err := cas.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(root, "tmp")); err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		stale := filepath.Join(outside, "stale")
		if err := os.WriteFile(stale, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-2 * cas.TmpMaxAge)
		if err := os.Chtimes(stale, old, old); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "tmp")); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GC(map[string]int64{cas.NSArtifacts: 0}); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("GC through symlinked tmp = %v, want ErrNotPlain", err)
		}
		if _, err := os.Lstat(stale); err != nil {
			t.Fatalf("GC removed outside stale file through symlinked tmp: %v", err)
		}
	})

	t.Run("pinned_symlink", func(t *testing.T) {
		root := t.TempDir()
		s, err := cas.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		outsidePin := filepath.Join(outside, "pin")
		if err := os.WriteFile(outsidePin, []byte(strings.Repeat("0", 63)+"0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsidePin, filepath.Join(root, "pins", "evil")); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GC(cas.DefaultQuotas); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("GC with symlinked pin = %v, want ErrNotPlain", err)
		}
		if _, err := os.Lstat(outsidePin); err != nil {
			t.Fatalf("GC touched outside pin target: %v", err)
		}
	})
}
