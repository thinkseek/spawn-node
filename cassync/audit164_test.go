package cassync

import (
	"bytes"
	"os"
	"testing"

	"github.com/thinkseek/spawn-node/internal/cas"
)

// Audit 164 P2-8: a decodable cached chunk index with a flipped chunk digest
// is detected and replaced from the hub during PullSnapshot.
func TestPullSnapshotRepairsFlippedLocalChunkDigestAudit164(t *testing.T) {
	hub := newTestHub(t)
	raw := bytes.Repeat([]byte{'z'}, cas.ChunkMax+1)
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

	idxPath := node.store.ChunkIndexPath(blob.Digest)
	cached, err := node.store.ReadChunkIndex(blob.Digest)
	if err != nil {
		t.Fatal(err)
	}
	bad := *cached
	bad.Chunks = append([]cas.ChunkRef(nil), cached.Chunks...)
	hexID := []byte(bad.Chunks[0].ID.Hex())
	if hexID[0] == '0' {
		hexID[0] = '1'
	} else {
		hexID[0] = '0'
	}
	flippedID, err := cas.ParseDigest("sha256:" + string(hexID))
	if err != nil {
		t.Fatal(err)
	}
	if flippedID == bad.Chunks[0].ID || node.store.Has(flippedID) {
		t.Fatalf("fixture flip did not produce an absent distinct chunk digest: %s", flippedID)
	}
	bad.Chunks[0].ID = flippedID
	badRaw, err := bad.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(idxPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(idxPath, badRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	// The tampered index is still decodable and claims the right file size.
	if _, err := node.store.ReadChunkIndex(blob.Digest); err != nil {
		t.Fatalf("tampered index unexpectedly undecodable: %v", err)
	}

	statsBefore := hub.takeStats()
	if err := node.PullSnapshot(t.Context(), testLease, snap); err != nil {
		t.Fatalf("repair PullSnapshot: %v", err)
	}
	stats := hub.takeStats()
	if stats.gets+stats.batchGetObjects == 0 {
		t.Fatalf("flipped cached index was not re-fetched from hub (stats=%+v before=%+v)", stats, statsBefore)
	}
	repaired, err := node.store.ReadChunkIndex(blob.Digest)
	if err != nil {
		t.Fatalf("local index not repaired: %v", err)
	}
	if repaired.FileID != blob.Digest || len(repaired.Chunks) != len(valid.Chunks) || repaired.Chunks[0].ID != valid.Chunks[0].ID {
		t.Fatalf("repaired index = %+v, want original %+v", repaired, valid)
	}
	if err := node.store.VerifyChunkIndex(blob.Digest); err != nil {
		t.Fatalf("VerifyChunkIndex after repair: %v", err)
	}
	got, err := os.ReadFile(idxPath)
	if err != nil || !bytes.Equal(got, validRaw) {
		t.Fatalf("repaired index bytes mismatch: err=%v len=%d want %d", err, len(got), len(validRaw))
	}
}
