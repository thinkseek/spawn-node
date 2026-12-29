package cassync

import (
	"bytes"
	"os"
	"testing"

	"github.com/thinkseek/spawn-node/internal/cas"
)

// Audit 154 P2-5: pullIndexes validates an existing local chunk index instead
// of trusting mere file presence, re-fetching and repairing a corrupt index.
func TestPullSnapshotRepairsCorruptLocalChunkIndexAudit154(t *testing.T) {
	hub := newTestHub(t)
	raw := bytes.Repeat([]byte{'a'}, cas.ChunkMax+1)
	blob, err := hub.store.PutBlob(cas.NSBlob, bytes.NewReader(raw))
	if err != nil || !blob.Chunked {
		t.Fatalf("hub PutBlob = (%+v, %v), want chunked blob", blob, err)
	}
	valid, err := hub.store.ReadChunkIndex(blob.Digest)
	if err != nil {
		t.Fatal(err)
	}
	validRaw, err := valid.Encode()
	if err != nil {
		t.Fatal(err)
	}
	tree, err := cas.NewTree([]cas.TreeEntry{cas.NewFileEntry([]byte("file"), blob.Digest, blob.Size)})
	if err != nil {
		t.Fatal(err)
	}
	treeID, err := hub.store.PutTree(tree)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := hub.store.PutSnapshot(&cas.Snapshot{Tree: treeID})
	if err != nil {
		t.Fatal(err)
	}
	node := hub.client(t, openTestStore(t))
	if err := node.PullSnapshot(t.Context(), testLease, snap); err != nil {
		t.Fatalf("initial PullSnapshot: %v", err)
	}
	if !node.store.HasChunkIndex(blob.Digest) {
		t.Fatal("initial pull did not store chunk index")
	}
	idxPath := node.store.ChunkIndexPath(blob.Digest)
	if err := os.Chmod(idxPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(idxPath, []byte("corrupt-local-index"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := node.store.ReadChunkIndex(blob.Digest); err == nil {
		t.Fatal("corrupt local chunk index unexpectedly decoded")
	}
	statsBefore := hub.takeStats()
	if err := node.PullSnapshot(t.Context(), testLease, snap); err != nil {
		t.Fatalf("repair PullSnapshot: %v", err)
	}
	stats := hub.takeStats()
	if stats.gets+stats.batchGetObjects == 0 {
		t.Fatalf("corrupt local index was not re-fetched from hub (stats=%+v before=%+v)", stats, statsBefore)
	}
	repaired, err := node.store.ReadChunkIndex(blob.Digest)
	if err != nil {
		t.Fatalf("local index not repaired: %v", err)
	}
	if repaired.FileID != blob.Digest || len(repaired.Chunks) != len(valid.Chunks) {
		t.Fatalf("repaired index = %+v, want file_id %s with %d chunks", repaired, blob.Digest, len(valid.Chunks))
	}
	got, err := os.ReadFile(idxPath)
	if err != nil || !bytes.Equal(got, validRaw) {
		t.Fatalf("repaired index bytes mismatch: err=%v len=%d want %d", err, len(got), len(validRaw))
	}
}
