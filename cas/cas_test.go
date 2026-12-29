package cas_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
)

func TestParseDigest(t *testing.T) {
	h := strings.Repeat("ab", 32)
	for _, ok := range []string{"sha256:" + h, "blake3:" + h} {
		d, err := cas.ParseDigest(ok)
		if err != nil || d.String() != ok {
			t.Errorf("%s: %v %v", ok, d, err)
		}
	}
	for _, bad := range []string{h, "sha256:" + strings.ToUpper(h), "md5:" + h, "sha256:" + h[:63], "sha256:" + h + "0", "sha256:", ":" + h, "sha256:" + h[:62] + "zz"} {
		if _, err := cas.ParseDigest(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// blake3 parses, but this node cannot verify it and never uses it.
	if _, err := cas.MustDigest("blake3:" + h).NewHash(); !errors.Is(err, cas.ErrAlgoUnavailable) {
		t.Errorf("blake3 hash: %v", err)
	}
}

func TestPutLayoutAndVerify(t *testing.T) {
	s, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.PutBytes(cas.NSArtifacts, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	p := s.Path(d)
	if want := filepath.Join(s.Root, "objects", "sha256", d.Hex[:2], d.Hex); p != want {
		t.Fatalf("path %s, want %s", p, want)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("object mode %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(s.Root, cas.Marker)); err != nil {
		t.Fatal("no marker")
	}
	if err := s.Verify(d); err != nil {
		t.Fatal(err)
	}
	// Bytes that do not hash to the address are refused and removed.
	other := cas.SHA256Of([]byte("other"))
	if _, err := s.PutWithStats(cas.NSArtifacts, strings.NewReader("not other"), other); !cas.IsMismatch(err) {
		t.Fatalf("mismatch: %v", err)
	}
	if s.Has(other) {
		t.Fatal("a mismatching object was stored")
	}
	if ents, _ := os.ReadDir(filepath.Join(s.Root, "tmp")); len(ents) != 0 {
		t.Fatalf("tmp/ not empty: %v", ents)
	}
	// Damage on disk is caught on read.
	os.Chmod(p, 0o644)
	os.WriteFile(p, []byte("HELLO"), 0o444)
	if err := s.Verify(d); !cas.IsMismatch(err) {
		t.Fatalf("damaged object verified: %v", err)
	}
}

// Pinned blobs survive LRU eviction; unpinned old blobs are purged first;
// a namespace under its quota is left alone.
func TestLRUGCKeepsPinned(t *testing.T) {
	s, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_800_000_000, 0)
	s.Now = func() time.Time { return clock }
	var ds []cas.Digest
	for i := 0; i < 6; i++ {
		d, err := s.PutBytes(cas.NSArtifacts, bytes.Repeat([]byte{byte('a' + i)}, 100))
		if err != nil {
			t.Fatal(err)
		}
		ds = append(ds, d)
		clock = clock.Add(time.Minute)
	}
	base, err := s.PutBytes(cas.NSBaseCache, bytes.Repeat([]byte("z"), 1000))
	if err != nil {
		t.Fatal(err)
	}
	// The two oldest are pinned (a live lease, a warm base).
	if err := s.Pin("lease", "gate-aaaaaaaa.1", []cas.Digest{ds[0]}); err != nil {
		t.Fatal(err)
	}
	if err := s.Pin("warm", strings.Repeat("a", 40), []cas.Digest{ds[1]}); err != nil {
		t.Fatal(err)
	}
	// Using ds[2] again makes it recent.
	clock = clock.Add(time.Minute)
	if err := s.Touch(cas.NSArtifacts, ds[2]); err != nil {
		t.Fatal(err)
	}
	rep, err := s.GC(map[string]int64{cas.NSArtifacts: 300, cas.NSBaseCache: 5000})
	if err != nil {
		t.Fatal(err)
	}
	// 600 bytes, quota 300: oldest unpinned first: ds[3], ds[4]; then 400
	// left (ds0, ds1 pinned; ds2, ds5): ds5 is older than ds2's new use.
	for i, want := range []bool{true, true, true, false, false, false} {
		if s.Has(ds[i]) != want {
			t.Errorf("ds[%d] present=%v, want %v", i, s.Has(ds[i]), want)
		}
	}
	if !s.Has(base) || rep.NamespaceUse[cas.NSArtifacts] != 300 || rep.KeptPinned < 1 || len(rep.Evicted) != 3 {
		t.Fatalf("report %+v", rep)
	}
	// Unpinning makes them collectable.
	s.Unpin("lease", "gate-aaaaaaaa.1")
	s.Unpin("warm", strings.Repeat("a", 40))
	if _, err := s.GC(map[string]int64{cas.NSArtifacts: 100}); err != nil {
		t.Fatal(err)
	}
	if s.Has(ds[0]) || s.Has(ds[1]) || !s.Has(ds[2]) {
		t.Fatal("after unpinning, the LRU order was not followed")
	}
}

// Crash-only: an access record whose object is gone, and an object with a
// torn pin file, leave a store the next pass reads correctly.
func TestGCCrashOnly(t *testing.T) {
	s, _ := cas.Open(t.TempDir())
	d, _ := s.PutBytes(cas.NSArtifacts, []byte("x"))
	os.Chmod(filepath.Dir(s.Path(d)), 0o700)
	os.Remove(s.Path(d)) // a crash between object and record removal
	os.WriteFile(filepath.Join(s.Root, "pins", "torn"), []byte("sha256:abc\n"), 0o600)
	if _, err := s.GC(cas.DefaultQuotas); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.Root, "access", cas.NSArtifacts, "sha256", d.Hex)); !os.IsNotExist(err) {
		t.Fatal("dangling access record kept")
	}
}

func TestGCResults(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Second)
	mk := func(name string, age time.Duration, acked time.Duration) {
		p := filepath.Join(dir, name)
		os.MkdirAll(p, 0o700)
		if acked >= 0 {
			os.WriteFile(filepath.Join(p, cas.AckedMarker), nil, 0o600)
			os.Chtimes(filepath.Join(p, cas.AckedMarker), now.Add(-acked), now.Add(-acked))
		}
		os.Chtimes(p, now.Add(-age), now.Add(-age))
	}
	mk("acked-old.1", 48*time.Hour, 25*time.Hour)
	mk("acked-new.1", 48*time.Hour, time.Hour)
	mk("unacked-old.1", 8*24*time.Hour, -1)
	mk("unacked-new.1", 6*24*time.Hour, -1)
	mk("held.1", 30*24*time.Hour, -1)
	mk("acked-due.1", time.Hour, cas.AckedResultKeep)
	mk("unacked-due.1", cas.UnackedResultKeep, -1)
	// A self-referencing marker makes Stat fail with ELOOP, even as root.
	broken := filepath.Join(dir, "broken.1")
	if err := os.Mkdir(broken, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cas.AckedMarker, filepath.Join(broken, cas.AckedMarker)); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-2 * cas.UnackedResultKeep)
	if err := os.Chtimes(broken, old, old); err != nil {
		t.Fatal(err)
	}
	removed := cas.GCResults(dir, map[string]bool{"held.1": true}, now)
	if strings.Join(removed, ",") != "acked-due.1,acked-old.1,unacked-due.1,unacked-old.1" {
		t.Fatalf("removed %v", removed)
	}
}

func TestGCVersionsMissingList(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Second)
	for name, age := range map[string]time.Duration{
		"r1": 2 * time.Hour, ".staging-active": 2 * time.Hour,
		".staging-due": time.Hour, ".staging-new": time.Minute,
	} {
		path := filepath.Join(dir, name)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	inUse := map[string]bool{".staging-active": true}
	if got := cas.GCVersionsKeep(dir, inUse, now, 1); strings.Join(got, ",") != ".staging-due" {
		t.Fatalf("missing list: removed %v", got)
	}
	if got := cas.GCVersionsKeep(dir, inUse, now, 0); strings.Join(got, ",") != "r1" {
		t.Fatalf("keep=0: removed %v", got)
	}
}

func TestVersionsReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		data string
	}{
		{"unreadable", 0, "r1\n"},
		{"scanner error after valid entry", 0o600, "r1\n" + strings.Repeat("x", 1<<16)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mode == 0 && os.Geteuid() == 0 {
				t.Skip("root can read mode 0000")
			}
			dir := t.TempDir()
			for _, name := range []string{"r2", ".staging-old"} {
				if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, cas.VersionsFile)
			if err := os.WriteFile(path, []byte(tc.data), tc.mode); err != nil {
				t.Fatal(err)
			}
			if got := cas.ReadVersions(dir); got != nil {
				t.Fatalf("partial versions %v", got)
			}
			if got := cas.GCVersionsKeep(dir, nil, time.Now().Add(2*time.Hour), 1); got != nil {
				t.Fatalf("removed %v despite read error", got)
			}
			if err := cas.PushVersion(dir, "r2"); err == nil {
				t.Fatal("overwrote unreadable version list")
			}
		})
	}
}

func TestGCVersionsKeepsCurrentAndPrevious(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(dir) })
	for _, v := range []string{"r1", "r2", "r3", "r4"} {
		os.MkdirAll(filepath.Join(dir, v, "registry"), 0o755)
		os.WriteFile(filepath.Join(dir, v, "registry", "f"), []byte(v), 0o644)
		if err := cas.MakeReadOnly(filepath.Join(dir, v)); err != nil {
			t.Fatal(err)
		}
		if err := cas.PushVersion(dir, v); err != nil {
			t.Fatal(err)
		}
	}
	removed := cas.GCVersionsKeep(dir, map[string]bool{"r1": true}, time.Now(), 2)
	if strings.Join(removed, ",") != "r2" {
		t.Fatalf("removed %v", removed)
	}
	if got := cas.ReadVersions(dir); strings.Join(got, ",") != "r4,r3,r2,r1" {
		t.Fatalf("versions %v", got)
	}
}

func TestGCVersionsKeepZeroAndOne(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(dir) })
	for _, v := range []string{"r1", "r2", "r3"} {
		os.MkdirAll(filepath.Join(dir, v, "registry"), 0o755)
		os.WriteFile(filepath.Join(dir, v, "registry", "f"), []byte(v), 0o644)
		if err := cas.MakeReadOnly(filepath.Join(dir, v)); err != nil {
			t.Fatal(err)
		}
		if err := cas.PushVersion(dir, v); err != nil {
			t.Fatal(err)
		}
	}
	removed := cas.GCVersionsKeep(dir, map[string]bool{"r1": true}, time.Now(), 1)
	if strings.Join(removed, ",") != "r2" {
		t.Fatalf("keep=1 removed %v, want [r2]", removed)
	}
	if _, err := os.Stat(filepath.Join(dir, "r3")); err != nil {
		t.Fatalf("newest r3 missing after keep=1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "r1")); err != nil {
		t.Fatalf("inUse r1 missing after keep=1: %v", err)
	}

	removedZero := cas.GCVersionsKeep(dir, nil, time.Now(), 0)
	if len(removedZero) != 2 {
		t.Fatalf("keep=0 removed %v, want 2 remaining dirs", removedZero)
	}
	for _, v := range []string{"r1", "r2", "r3"} {
		if _, err := os.Stat(filepath.Join(dir, v)); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after keep=0", v)
		}
	}
}

func TestOpenLayoutMatchesD6CASInspect(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cas")
	if _, err := cas.Open(root); err != nil {
		t.Fatalf("cas.Open: %v", err)
	}
	rep := d6cas.Inspect(root)
	if !rep.Healthy || !rep.Initialized || !rep.MarkerValid || len(rep.Issues) != 0 {
		t.Fatalf("expected healthy d6-cas-v1 inspection for cas.Open layout, got %+v", rep)
	}
	if !rep.Layout["chunk-index"].IsDir {
		t.Fatalf("expected chunk-index directory in layout: %+v", rep.Layout["chunk-index"])
	}
}

func TestOpenRejectsSymlinkMarker(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("spawn-cas v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, cas.Marker)); err != nil {
		t.Fatal(err)
	}
	if _, err := cas.Open(root); err == nil {
		t.Fatal("cas.Open accepted symlinked .spawn-cas marker")
	}
}

func TestGCPreservesD6ChunkedBlobAccessRecord(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cas")
	st, err := cas.Open(root)
	if err != nil {
		t.Fatalf("cas.Open: %v", err)
	}
	d6, err := d6cas.Open(root)
	if err != nil {
		t.Fatalf("d6cas.Open: %v", err)
	}
	payload := bytes.Repeat([]byte("chunk-payload-x-"), (4*1024*1024+32768)/16)
	blob, err := d6.PutBlob(d6cas.NSBlob, bytes.NewReader(payload))
	if err != nil || !blob.Chunked {
		t.Fatalf("PutBlob: %+v err=%v", blob, err)
	}
	if _, err := st.GC(cas.DefaultQuotas); err != nil {
		t.Fatalf("GC: %v", err)
	}
	accessRec := filepath.Join(root, "access", d6cas.NSBlob, "sha256", blob.Digest.Hex())
	if _, err := os.Stat(accessRec); err != nil {
		t.Fatalf("GC deleted d6-cas-v1 chunked access record %s: %v", accessRec, err)
	}
	idxPath := filepath.Join(root, "chunk-index", "sha256", blob.Digest.Hex()[:2], blob.Digest.Hex())
	if _, err := os.Stat(idxPath); err != nil {
		t.Fatalf("chunk-index missing: %v", err)
	}
}
