package cas

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Audit 154 P2-4: PutChunkIndex reads an existing index through a bounded
// LimitReader(ChunkMax+1) and treats an oversized existing file as corrupt,
// atomically replacing it without unbounded allocation or tmp leftovers.
func TestPutChunkIndexBoundsOversizedExistingIndexAudit154(t *testing.T) {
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
	oversized := bytes.Repeat([]byte{'x'}, ChunkMax+1)
	if err := os.WriteFile(idxPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadChunkIndex(blob.Digest); err == nil {
		t.Fatal("oversized chunk index unexpectedly decoded")
	}
	if err := store.PutChunkIndex(blob.Digest, valid); err != nil {
		t.Fatalf("PutChunkIndex repair of oversized index: %v", err)
	}
	repaired, err := store.ReadChunkIndex(blob.Digest)
	if err != nil {
		t.Fatalf("ReadChunkIndex after repair: %v", err)
	}
	if repaired.FileID != blob.Digest || len(repaired.Chunks) != len(idx.Chunks) {
		t.Fatalf("repaired index = %+v, want %s with %d chunks", repaired, blob.Digest, len(idx.Chunks))
	}
	if got, err := os.ReadFile(idxPath); err != nil || !bytes.Equal(got, valid) {
		t.Fatalf("repaired index bytes mismatch: err=%v len=%d want %d", err, len(got), len(valid))
	}
	entries, err := os.ReadDir(store.TmpDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("stageAndReplace left tmp entries: %v", entries)
	}
}
