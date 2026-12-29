package cas

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Audit 124 P2-3: Put/PutBytes verify an existing object's bytes before
// deduping and atomically replace a same-size corrupt object.
func TestPutReplacesSameSizeCorruptObjectAudit124(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatal(err)
	}

	data := []byte("good-payload-1234")
	d := SHA256Of(data)
	corrupt := []byte("evil-payload-1234") // same size, wrong digest
	if len(corrupt) != len(data) {
		t.Fatal("test bug: sizes differ")
	}
	if _, err := store.objectShardDir(d); err != nil {
		t.Fatal(err)
	}
	target := store.ObjectPath(d)
	if err := os.WriteFile(target, corrupt, 0o444); err != nil {
		t.Fatal(err)
	}

	// Put must not dedupe against the corrupt bytes.
	if _, err := store.Put(NSBlob, bytes.NewReader(data), d); err != nil {
		t.Fatalf("Put over corrupt same-size object: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("object after Put = %q (%v), want %q", got, err, data)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("replaced object mode = %v (%v), want 0444", fi, err)
	}

	// PutBytes (putHashedBytes) replaces a same-size corrupt object too.
	data2 := []byte("another payload 5678")
	d2 := SHA256Of(data2)
	corrupt2 := bytes.Repeat([]byte{'X'}, len(data2))
	if _, err := store.objectShardDir(d2); err != nil {
		t.Fatal(err)
	}
	target2 := store.ObjectPath(d2)
	if err := os.WriteFile(target2, corrupt2, 0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutBytes(NSBlob, data2); err != nil {
		t.Fatalf("PutBytes over corrupt same-size object: %v", err)
	}
	got2, err := os.ReadFile(target2)
	if err != nil || !bytes.Equal(got2, data2) {
		t.Fatalf("object after PutBytes = %q (%v), want %q", got2, err, data2)
	}

	// Identical valid dedupe still succeeds.
	if _, err := store.Put(NSBlob, bytes.NewReader(data), d); err != nil {
		t.Fatalf("dedupe Put of valid object: %v", err)
	}
	entries, err := os.ReadDir(store.TmpDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("leftover tmp entries: %v", entries)
	}
}
