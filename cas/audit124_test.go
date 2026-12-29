package cas

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Audit 124 P2-2: an invalid digest layout is rejected before any temp file
// is created, leaving tmp/ empty.
func TestPutWithStatsInvalidDigestCreatesNoTempAudit124(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Digest{
		{Algo: SHA256, Hex: ""},
		{Algo: SHA256, Hex: "ab"},
		{Algo: SHA256, Hex: strings.Repeat("a", 63)},
		{Algo: SHA256, Hex: strings.Repeat("z", 64)},
	} {
		if _, err := store.PutWithStats("artifacts", bytes.NewReader([]byte("data")), bad); err == nil {
			t.Fatalf("PutWithStats(%q) succeeded, want invalid digest error", bad.Hex)
		}
		entries, rerr := os.ReadDir(filepath.Join(store.Root, "tmp"))
		if rerr != nil {
			t.Fatal(rerr)
		}
		if len(entries) != 0 {
			t.Fatalf("PutWithStats(%q) leaked %d temp entries", bad.Hex, len(entries))
		}
	}
}

// Audit 124 P2-2: CommitWithStats and PutWithStats remove their temp file on
// every failure via a fail-closed defer.
func TestCASCommitCleansTempOnFailureAudit124(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := store.TempFile("put-*")
	if err != nil {
		t.Fatal(err)
	}
	tmpPath := f.Name()
	if _, err := f.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	want := SHA256Of([]byte("different"))
	_, err = store.CommitWithStats("artifacts", tmpPath, want)
	var me *MismatchError
	if !errors.As(err, &me) {
		t.Fatalf("CommitWithStats(mismatch) = %v, want *MismatchError", err)
	}
	if _, lerr := os.Lstat(tmpPath); !os.IsNotExist(lerr) {
		t.Fatalf("CommitWithStats left %s behind: %v", tmpPath, lerr)
	}

	want2 := SHA256Of([]byte("expected-bytes"))
	if _, err := store.PutWithStats("artifacts", bytes.NewReader([]byte("wrong-bytes")), want2); err == nil {
		t.Fatal("PutWithStats(mismatch) succeeded")
	}
	entries, err := os.ReadDir(filepath.Join(store.Root, "tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("PutWithStats failure leaked tmp entries: %v", entries)
	}
}

// Audit 124 P2-2: Path and accessPath never panic on short/empty digest hex.
func TestCASPathShortDigestNoPanicAudit124(t *testing.T) {
	s := &Store{Root: "/tmp/cas-root"}
	for _, hx := range []string{"", "a", "ab", "abc"} {
		d := Digest{Algo: SHA256, Hex: hx}
		if p := s.Path(d); p == "" {
			t.Fatalf("Path(%q) empty", hx)
		}
		if p := s.accessPath("artifacts", d); p == "" {
			t.Fatalf("accessPath(%q) empty", hx)
		}
	}
}
