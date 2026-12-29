package cassync

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/internal/cas"
)

func corruptLocalObjectAudit175(t *testing.T, s *cas.Store, id cas.Digest, content []byte) {
	t.Helper()
	p := s.ObjectPath(id)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); err == nil {
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if verr := s.Verify(id); !errors.Is(verr, cas.ErrMismatch) {
		t.Fatalf("local object %s not corrupted: Verify = %v", id, verr)
	}
}

func snapshotFixtureAudit175(t *testing.T, hub *testHub, raw []byte) (cas.Digest, *cas.StoredBlob) {
	t.Helper()
	blob, err := hub.store.PutBlob(cas.NSBlob, bytes.NewReader(raw))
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
	return snap, &blob
}

// Audit 175 P1-6: a corrupt local small blob is removed and re-fetched from
// the hub instead of permanently failing PullSnapshot on ErrMismatch.
func TestPullSnapshotRepairsCorruptLocalSmallBlobAudit175(t *testing.T) {
	hub := newTestHub(t)
	raw := []byte("small-blob-content-audit175")
	snap, blob := snapshotFixtureAudit175(t, hub, raw)
	if blob.Chunked {
		t.Fatalf("fixture blob unexpectedly chunked: %+v", blob)
	}
	node := hub.client(t, openTestStore(t))
	if err := node.PullSnapshot(t.Context(), testLease, snap); err != nil {
		t.Fatalf("initial PullSnapshot: %v", err)
	}
	if err := node.store.Verify(blob.Digest); err != nil {
		t.Fatalf("initial local blob verify: %v", err)
	}
	// Different length and content forces verifyLocalBlob to classify the
	// corrupt object via its content hash, not a tree/size mismatch.
	corruptLocalObjectAudit175(t, node.store, blob.Digest, []byte("corrupt-small"))

	hub.takeStats()
	if err := node.PullSnapshot(t.Context(), testLease, snap); err != nil {
		t.Fatalf("repair PullSnapshot: %v", err)
	}
	stats := hub.takeStats()
	if stats.gets+stats.batchGetObjects == 0 {
		t.Fatalf("corrupt local small blob was not re-fetched from hub (stats=%+v)", stats)
	}
	if err := node.store.Verify(blob.Digest); err != nil {
		t.Fatalf("local blob not repaired: %v", err)
	}
	got, err := node.store.ReadBlob(blob.Digest)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("repaired blob = (%d bytes, %v), want %d bytes", len(got), err, len(raw))
	}
}

// Audit 175 P1-6: a corrupt local chunk of a large blob is removed and
// re-fetched on both the fresh-index and cached-index pull paths.
func TestPullSnapshotRepairsCorruptLocalChunkAudit175(t *testing.T) {
	raw := bytes.Repeat([]byte{'q'}, cas.ChunkMax+321)
	t.Run("cached index", func(t *testing.T) {
		hub := newTestHub(t)
		snap, blob := snapshotFixtureAudit175(t, hub, raw)
		if !blob.Chunked {
			t.Fatalf("fixture blob not chunked: %+v", blob)
		}
		idx, err := hub.store.ReadChunkIndex(blob.Digest)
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
		badChunk := idx.Chunks[0].ID
		corruptLocalObjectAudit175(t, node.store, badChunk, []byte("corrupt-chunk-cached"))

		hub.takeStats()
		if err := node.PullSnapshot(t.Context(), testLease, snap); err != nil {
			t.Fatalf("repair PullSnapshot: %v", err)
		}
		stats := hub.takeStats()
		if stats.gets+stats.batchGetObjects == 0 {
			t.Fatalf("corrupt local chunk was not re-fetched from hub (stats=%+v)", stats)
		}
		if err := node.store.Verify(badChunk); err != nil {
			t.Fatalf("chunk not repaired: %v", err)
		}
		if err := node.store.VerifyChunkIndex(blob.Digest); err != nil {
			t.Fatalf("VerifyChunkIndex after repair: %v", err)
		}
		got, err := node.store.ReadBlob(blob.Digest)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("repaired blob = (%d bytes, %v), want %d bytes", len(got), err, len(raw))
		}
	})

	t.Run("fresh index", func(t *testing.T) {
		hub := newTestHub(t)
		snap, blob := snapshotFixtureAudit175(t, hub, raw)
		if !blob.Chunked {
			t.Fatalf("fixture blob not chunked: %+v", blob)
		}
		idx, err := hub.store.ReadChunkIndex(blob.Digest)
		if err != nil {
			t.Fatal(err)
		}
		node := hub.client(t, openTestStore(t))
		badChunk := idx.Chunks[0].ID
		// Pre-seed only the corrupt chunk with no local index so the hub's
		// fresh index is published through the PutChunkIndex failure path.
		corruptLocalObjectAudit175(t, node.store, badChunk, []byte("corrupt-chunk-fresh"))
		if node.store.HasChunkIndex(blob.Digest) {
			t.Fatal("fixture unexpectedly has local chunk index")
		}

		hub.takeStats()
		if err := node.PullSnapshot(t.Context(), testLease, snap); err != nil {
			t.Fatalf("repair PullSnapshot: %v", err)
		}
		stats := hub.takeStats()
		if stats.gets+stats.batchGetObjects == 0 {
			t.Fatalf("corrupt local chunk was not re-fetched from hub (stats=%+v)", stats)
		}
		if err := node.store.Verify(badChunk); err != nil {
			t.Fatalf("chunk not repaired: %v", err)
		}
		if err := node.store.VerifyChunkIndex(blob.Digest); err != nil {
			t.Fatalf("VerifyChunkIndex after repair: %v", err)
		}
		got, err := node.store.ReadBlob(blob.Digest)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("repaired blob = (%d bytes, %v), want %d bytes", len(got), err, len(raw))
		}
	})
}
