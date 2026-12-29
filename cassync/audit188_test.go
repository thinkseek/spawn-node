package cassync

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/proto"
)

// Audit 188 P1-8: pullIndexes chunks its /cas/have probe of locally absent
// chunks by proto.MaxCASHaveDigests instead of exceeding the request cap when
// the indexes reference more than 1024 absent chunks.
func TestPullIndexesChunksHaveProbesAudit188(t *testing.T) {
	hub := newTestHub(t)

	const (
		indexCount = 16
		perIndex   = 65 // 16 * 65 = 1040 > MaxCASHaveDigests
	)
	bigChunk := bytes.Repeat([]byte{'M'}, cas.ChunkMax)
	bigDigest, err := hub.store.PutBytes(cas.NSBlob, bigChunk)
	if err != nil {
		t.Fatal(err)
	}

	entries := make([]cas.TreeEntry, 0, indexCount)
	fileIDs := make([]cas.Digest, 0, indexCount)
	for k := 0; k < indexCount; k++ {
		h := sha256.New()
		_, _ = h.Write(bigChunk)
		chunks := []cas.ChunkRef{{ID: bigDigest, Len: uint32(len(bigChunk))}}
		var total uint64 = uint64(len(bigChunk))
		for i := 0; i < perIndex; i++ {
			content := []byte(fmt.Sprintf("chunk-%02d-%03d", k, i))
			digest, perr := hub.store.PutBytes(cas.NSBlob, content)
			if perr != nil {
				t.Fatal(perr)
			}
			chunks = append(chunks, cas.ChunkRef{ID: digest, Len: uint32(len(content))})
			_, _ = h.Write(content)
			total += uint64(len(content))
		}
		var fileID cas.Digest
		{
			var raw [sha256.Size]byte
			copy(raw[:], h.Sum(nil))
			fileID = cas.FromRawSHA256(raw)
		}
		idx := cas.ChunkIndex{
			FileID:   fileID,
			FileSize: total,
			Chunker:  cas.ChunkerFastCDCV1,
			Chunks:   chunks,
		}
		encoded, eerr := idx.Encode()
		if eerr != nil {
			t.Fatal(eerr)
		}
		if perr := hub.store.PutChunkIndex(fileID, encoded); perr != nil {
			t.Fatalf("put hub chunk index: %v", perr)
		}
		entries = append(entries, cas.NewFileEntry([]byte(fmt.Sprintf("file-%02d", k)), fileID, total))
		fileIDs = append(fileIDs, fileID)
	}
	tree, err := cas.NewTree(entries)
	if err != nil {
		t.Fatal(err)
	}
	treeID, err := hub.store.PutTree(tree)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := hub.store.PutSnapshot(&cas.Snapshot{Tree: treeID})
	if err != nil {
		t.Fatal(err)
	}

	node := hub.client(t, openTestStore(t))
	hub.takeStats()
	if err := node.PullSnapshot(t.Context(), testLease, snapshot); err != nil {
		t.Fatalf("PullSnapshot with >%d absent chunks: %v", proto.MaxCASHaveDigests, err)
	}
	stats := hub.takeStats()
	sawHaveProbe := false
	for _, n := range stats.batchSizes {
		if n > proto.MaxCASHaveDigests {
			t.Fatalf("/cas/have probe batch size %d exceeds %d", n, proto.MaxCASHaveDigests)
		}
		if n > 0 {
			sawHaveProbe = true
		}
	}
	if !sawHaveProbe {
		t.Fatal("expected /cas/have probes during pull")
	}
	for _, id := range fileIDs {
		if !node.store.HasChunkIndex(id) {
			t.Fatalf("chunk index %s not stored after pull", id)
		}
	}
}
