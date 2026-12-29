package cas

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Audit 146 P1-3: a corrupted/truncated existing chunk index is detected and
// atomically replaced by PutChunkIndex instead of being trusted as dedupe.
func TestPutChunkIndexRepairsCorruptExistingIndexAudit146(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0x5a}, ChunkMax+1)
	blob, err := store.PutBlob(NSBlob, bytes.NewReader(payload))
	if err != nil || !blob.Chunked {
		t.Fatalf("PutBlob = (%+v, %v), want chunked blob", blob, err)
	}
	idx, err := store.ReadChunkIndex(blob.Digest)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := idx.Encode()
	if err != nil {
		t.Fatal(err)
	}
	idxPath := store.ChunkIndexPath(blob.Digest)
	if err := os.Chmod(idxPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(idxPath, []byte("corrupt-truncated"), 0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadChunkIndex(blob.Digest); err == nil {
		t.Fatal("corrupt chunk index unexpectedly decoded")
	}
	if err := store.PutChunkIndex(blob.Digest, valid); err != nil {
		t.Fatalf("PutChunkIndex repair failed: %v", err)
	}
	repaired, err := store.ReadChunkIndex(blob.Digest)
	if err != nil {
		t.Fatalf("ReadChunkIndex after repair: %v", err)
	}
	if repaired.FileID != blob.Digest || len(repaired.Chunks) != len(idx.Chunks) {
		t.Fatalf("repaired index = %+v, want file_id %s with %d chunks", repaired, blob.Digest, len(idx.Chunks))
	}
	if err := store.VerifyChunkIndex(blob.Digest); err != nil {
		t.Fatalf("VerifyChunkIndex after repair: %v", err)
	}
	if got, err := os.ReadFile(idxPath); err != nil || !bytes.Equal(got, valid) {
		t.Fatalf("repaired chunk index bytes mismatch: err=%v len=%d want %d", err, len(got), len(valid))
	}

	// A symlinked existing chunk index is refused as ErrNotPlain and its target
	// is left untouched.
	outside := filepath.Join(t.TempDir(), "outside-index")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(idxPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(idxPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, idxPath); err != nil {
		t.Fatal(err)
	}
	if err := store.PutChunkIndex(blob.Digest, valid); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("PutChunkIndex over symlink = %v, want ErrNotPlain", err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "outside" {
		t.Fatalf("symlink target modified: %q err=%v", got, err)
	}
}
