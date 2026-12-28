package cas

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
)

type goldenManifest struct {
	V                 int    `json:"v"`
	PRNGSeedHex       string `json:"prng_seed_hex"`
	PRNGPayloadLen    int    `json:"prng_payload_len"`
	PRNGPayloadSHA256 string `json:"prng_payload_sha256"`
	FastCDCGear0Hex   string `json:"fastcdc_gear_0_hex"`
	FastCDCGear255Hex string `json:"fastcdc_gear_255_hex"`
	Chunks            []struct {
		SHA256 string `json:"sha256"`
		Len    uint32 `json:"len"`
	} `json:"chunks"`
	ChunksBinSHA256      string `json:"chunks_bin_sha256"`
	ChildTreeBinSHA256   string `json:"child_tree_bin_sha256"`
	TreeBinSHA256        string `json:"tree_bin_sha256"`
	SnapshotBinSHA256    string `json:"snapshot_bin_sha256"`
	ParentSnapshotSHA256 string `json:"parent_snapshot_sha256"`
	ParentSnapshotGitOID string `json:"parent_snapshot_git_oid"`
	ChildTreeGitOID      string `json:"child_tree_git_oid"`
	TreeGitOID           string `json:"tree_git_oid"`
	SnapshotGitOID       string `json:"snapshot_git_oid"`
	OversizedDummyDigest string `json:"oversized_dummy_digest"`
	OversizedSize        uint64 `json:"oversized_size"`
	PointerBinSHA256     string `json:"pointer_bin_sha256"`
	PointerGitOID        string `json:"pointer_git_oid"`
}

func splitMix64Bytes(length int, seed uint64) []byte {
	out := make([]byte, 0, ((length+7)/8)*8)
	x := seed
	var buf [8]byte
	for len(out) < length {
		x += 0x9e3779b97f4a7c15
		z := (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z ^= z >> 31
		binary.LittleEndian.PutUint64(buf[:], z)
		out = append(out, buf[:]...)
	}
	return out[:length]
}

func goldenDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "testdata", "d6-cas-v1"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func loadGoldenManifest(t *testing.T, dir string) goldenManifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var m goldenManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest.json: %v", err)
	}
	return m
}

func TestGoldenD6CasV1Parity(t *testing.T) {
	dir := goldenDir(t)
	m := loadGoldenManifest(t, dir)
	if m.V != 1 {
		t.Fatalf("manifest v = %d, want 1", m.V)
	}

	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// 1. FastCDC v1 gear table and SplitMix64 chunks.bin byte parity.
	gear := FastCDCGearTable()
	if got := fmt.Sprintf("%016x", gear[0]); got != m.FastCDCGear0Hex {
		t.Fatalf("gear[0] = %s, want %s", got, m.FastCDCGear0Hex)
	}
	if got := fmt.Sprintf("%016x", gear[255]); got != m.FastCDCGear255Hex {
		t.Fatalf("gear[255] = %s, want %s", got, m.FastCDCGear255Hex)
	}

	seed, err := strconv.ParseUint(m.PRNGSeedHex, 0, 64)
	if err != nil {
		t.Fatalf("parse seed %q: %v", m.PRNGSeedHex, err)
	}
	payload := splitMix64Bytes(m.PRNGPayloadLen, seed)
	payloadDigest := SHA256Of(payload)
	if payloadDigest.String() != m.PRNGPayloadSHA256 {
		t.Fatalf("prng payload sha256 = %s, want %s", payloadDigest, m.PRNGPayloadSHA256)
	}

	firstCut := NextChunkLen(payload[:ChunkMax])
	stored, err := store.PutBlob(NSBlob, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("PutBlob(payload): %v", err)
	}
	if !stored.Chunked || stored.Digest != payloadDigest || stored.ChunkCount != len(m.Chunks) {
		t.Fatalf("stored = %+v, want chunked=true digest=%s count=%d", stored, payloadDigest, len(m.Chunks))
	}

	idx, err := store.ReadChunkIndex(stored.Digest)
	if err != nil {
		t.Fatalf("ReadChunkIndex: %v", err)
	}
	if idx.Chunks[0].Len != uint32(firstCut) {
		t.Fatalf("chunk[0].len = %d, want %d", idx.Chunks[0].Len, firstCut)
	}
	for i, wantChunk := range m.Chunks {
		if idx.Chunks[i].ID.String() != wantChunk.SHA256 || idx.Chunks[i].Len != wantChunk.Len {
			t.Fatalf("chunk[%d] = %+v, want %+v", i, idx.Chunks[i], wantChunk)
		}
	}

	encodedChunks, err := idx.Encode()
	if err != nil {
		t.Fatalf("ChunkIndex.Encode: %v", err)
	}
	expectedChunks, err := os.ReadFile(filepath.Join(dir, "chunks.bin"))
	if err != nil {
		t.Fatalf("read chunks.bin: %v", err)
	}
	if !bytes.Equal(encodedChunks, expectedChunks) {
		t.Fatalf("encoded chunks.bin (%dB) != golden chunks.bin (%dB)", len(encodedChunks), len(expectedChunks))
	}
	if got := SHA256Of(encodedChunks).String(); got != m.ChunksBinSHA256 {
		t.Fatalf("chunks.bin sha256 = %s, want %s", got, m.ChunksBinSHA256)
	}
	decodedChunks, err := DecodeChunkIndex(expectedChunks)
	if err != nil {
		t.Fatalf("DecodeChunkIndex(chunks.bin): %v", err)
	}
	if decodedChunks.FileID != idx.FileID || decodedChunks.FileSize != idx.FileSize || !slices.Equal(decodedChunks.Chunks, idx.Chunks) {
		t.Fatalf("decoded chunks mismatch: %+v vs %+v", decodedChunks, idx)
	}
	roundTrip, err := store.ReadBlob(stored.Digest)
	if err != nil || !bytes.Equal(roundTrip, payload) {
		t.Fatalf("ReadBlob round-trip failed: err=%v len=%d", err, len(roundTrip))
	}

	// 2. child_tree.bin, tree.bin, snapshot.bin end-to-end byte & Git OID parity.
	zBlob, err := store.PutBlob(NSBlob, bytes.NewReader([]byte("z content\n")))
	if err != nil {
		t.Fatal(err)
	}
	aFile, err := store.PutBlob(NSBlob, bytes.NewReader([]byte("hello\n")))
	if err != nil {
		t.Fatal(err)
	}
	dotFile, err := store.PutBlob(NSBlob, bytes.NewReader([]byte("world\n")))
	if err != nil {
		t.Fatal(err)
	}
	sym, err := store.PutBlob(NSBlob, bytes.NewReader([]byte("a/z.txt")))
	if err != nil {
		t.Fatal(err)
	}
	runSh, err := store.PutBlob(NSBlob, bytes.NewReader([]byte("#!/bin/sh\necho ok\n")))
	if err != nil {
		t.Fatal(err)
	}

	childTree, err := NewTree([]TreeEntry{
		NewFileEntry([]byte("z.txt"), zBlob.Digest, 10),
	})
	if err != nil {
		t.Fatal(err)
	}
	encodedChild, err := childTree.Encode()
	if err != nil {
		t.Fatal(err)
	}
	expectedChild, err := os.ReadFile(filepath.Join(dir, "child_tree.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encodedChild, expectedChild) {
		t.Fatalf("encoded child_tree != golden child_tree.bin")
	}
	decodedChild, err := DecodeTree(expectedChild)
	if err != nil {
		t.Fatal(err)
	}
	childDigest, err := store.PutTree(decodedChild)
	if err != nil {
		t.Fatal(err)
	}
	if childDigest.String() != m.ChildTreeBinSHA256 {
		t.Fatalf("child_tree sha256 = %s, want %s", childDigest, m.ChildTreeBinSHA256)
	}

	gitlinkRaw, err := hex.DecodeString("112233445566778899aabbccddeeff0012345678")
	if err != nil {
		t.Fatal(err)
	}
	gitlinkEntry, err := NewGitlinkEntry([]byte("sub"), gitlinkRaw)
	if err != nil {
		t.Fatal(err)
	}
	rootTree, err := NewTree([]TreeEntry{
		NewExecutableEntry([]byte("run.sh"), runSh.Digest, 18),
		NewSymlinkEntry([]byte("a_file"), sym.Digest, 7),
		NewFileEntry([]byte("a-file"), aFile.Digest, 6),
		NewDirEntry([]byte("a"), childDigest),
		gitlinkEntry,
		NewFileEntry([]byte("a.file"), dotFile.Digest, 6),
	})
	if err != nil {
		t.Fatal(err)
	}
	encodedRoot, err := rootTree.Encode()
	if err != nil {
		t.Fatal(err)
	}
	expectedRoot, err := os.ReadFile(filepath.Join(dir, "tree.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encodedRoot, expectedRoot) {
		t.Fatalf("encoded root tree != golden tree.bin")
	}
	if _, err := DecodeTree(expectedRoot); err != nil {
		t.Fatalf("DecodeTree(tree.bin): %v", err)
	}
	rootDigest, err := store.PutTree(rootTree)
	if err != nil {
		t.Fatal(err)
	}
	if rootDigest.String() != m.TreeBinSHA256 {
		t.Fatalf("tree.bin sha256 = %s, want %s", rootDigest, m.TreeBinSHA256)
	}

	expectedSnap, err := os.ReadFile(filepath.Join(dir, "snapshot.bin"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := DecodeSnapshot(expectedSnap)
	if err != nil {
		t.Fatalf("DecodeSnapshot(snapshot.bin): %v", err)
	}
	encodedSnap, err := snap.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encodedSnap, expectedSnap) {
		t.Fatalf("encoded snapshot != golden snapshot.bin")
	}
	if snapDigest := SHA256Of(encodedSnap).String(); snapDigest != m.SnapshotBinSHA256 {
		t.Fatalf("snapshot.bin sha256 = %s, want %s", snapDigest, m.SnapshotBinSHA256)
	}
	storedSnapDigest, err := store.PutSnapshot(snap)
	if err != nil {
		t.Fatal(err)
	}
	if readSnap, err := store.ReadSnapshot(storedSnapDigest); err != nil || readSnap.Tree != snap.Tree || !slices.Equal(readSnap.Parents, snap.Parents) || !bytes.Equal(readSnap.CommitBody, snap.CommitBody) {
		t.Fatalf("ReadSnapshot mismatch: err=%v got=%+v", err, readSnap)
	}

	// 3. Git OID projection parity.
	cache := NewGitOidCache()
	childOID, err := store.ProjectTreeOID(childDigest, cache)
	if err != nil {
		t.Fatalf("ProjectTreeOID(child): %v", err)
	}
	if childOID.Hex() != m.ChildTreeGitOID {
		t.Fatalf("child_tree git oid = %s, want %s", childOID.Hex(), m.ChildTreeGitOID)
	}
	treeOID, err := store.ProjectTreeOID(rootDigest, cache)
	if err != nil {
		t.Fatalf("ProjectTreeOID(root): %v", err)
	}
	if treeOID.Hex() != m.TreeGitOID {
		t.Fatalf("tree git oid = %s, want %s", treeOID.Hex(), m.TreeGitOID)
	}
	parentOID, err := ParseGitOid(m.ParentSnapshotGitOID)
	if err != nil {
		t.Fatal(err)
	}
	snapOID, err := store.ProjectSnapshotOID(snap, []GitOid{parentOID}, cache)
	if err != nil {
		t.Fatalf("ProjectSnapshotOID: %v", err)
	}
	if snapOID.Hex() != m.SnapshotGitOID {
		t.Fatalf("snapshot git oid = %s, want %s", snapOID.Hex(), m.SnapshotGitOID)
	}

	// 4. pointer-100mib.bin parity (without storing 100 MiB object on disk).
	oversizedDigest, err := ParseDigest(m.OversizedDummyDigest)
	if err != nil {
		t.Fatal(err)
	}
	if m.OversizedSize <= GitPointerThreshold {
		t.Fatalf("oversized_size %d <= threshold %d", m.OversizedSize, GitPointerThreshold)
	}
	pointerBytes := GitPointerBytes(oversizedDigest, m.OversizedSize)
	expectedPointer, err := os.ReadFile(filepath.Join(dir, "pointer-100mib.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pointerBytes, expectedPointer) {
		t.Fatalf("GitPointerBytes != golden pointer-100mib.bin")
	}
	if got := SHA256Of(pointerBytes).String(); got != m.PointerBinSHA256 {
		t.Fatalf("pointer sha256 = %s, want %s", got, m.PointerBinSHA256)
	}
	parsedPtrDigest, parsedPtrSize, err := ParsePointerBytes(expectedPointer)
	if err != nil || parsedPtrDigest != oversizedDigest || parsedPtrSize != m.OversizedSize {
		t.Fatalf("ParsePointerBytes: err=%v digest=%s size=%d", err, parsedPtrDigest, parsedPtrSize)
	}
	projectedPtrOID, err := store.ProjectBlobOID(oversizedDigest, m.OversizedSize, cache)
	if err != nil {
		t.Fatal(err)
	}
	if projectedPtrOID.Hex() != m.PointerGitOID {
		t.Fatalf("pointer git oid = %s, want %s", projectedPtrOID.Hex(), m.PointerGitOID)
	}
	if GitBlobOIDOfBytes(pointerBytes).Hex() != m.PointerGitOID {
		t.Fatalf("GitBlobOIDOfBytes(pointer) mismatch")
	}
}

func TestFastCDCBoundariesAndCorruptionRecovery(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatal(err)
	}

	// Empty blob.
	emptyRes, err := store.PutBlob(NSBlob, bytes.NewReader(nil))
	if err != nil || emptyRes.Chunked || emptyRes.Size != 0 {
		t.Fatalf("empty blob: %+v err=%v", emptyRes, err)
	}
	if !store.HasBlob(emptyRes.Digest) {
		t.Fatal("HasBlob(empty) = false")
	}

	// Exact 4 MiB stored as single unchunked object.
	exact4M := splitMix64Bytes(ChunkMax, 0x1111)
	res4M, err := store.PutBlob(NSBlob, bytes.NewReader(exact4M))
	if err != nil || res4M.Chunked || res4M.ChunkCount != 1 {
		t.Fatalf("4M blob: %+v err=%v", res4M, err)
	}
	if !store.Has(res4M.Digest) || store.HasChunkIndex(res4M.Digest) {
		t.Fatal("exact 4M blob should live in objects/, not chunk-index/")
	}

	// ChunkMax + 1 triggers FastCDC chunking + chunk-index.
	over4M := splitMix64Bytes(ChunkMax+1, 0x2222)
	resOver, err := store.PutBlob(NSBlob, bytes.NewReader(over4M))
	if err != nil || !resOver.Chunked || resOver.ChunkCount < 2 {
		t.Fatalf("4M+1 blob: %+v err=%v", resOver, err)
	}
	if store.Has(resOver.Digest) || !store.HasChunkIndex(resOver.Digest) || !store.HasBlob(resOver.Digest) {
		t.Fatal("chunked blob placement mismatch")
	}
	gotOver, err := store.ReadBlob(resOver.Digest)
	if err != nil || !bytes.Equal(gotOver, over4M) {
		t.Fatalf("ReadBlob(4M+1): err=%v len=%d", err, len(gotOver))
	}

	// Corrupt one chunk and verify Verify/StreamBlob removes corrupt chunk and fails.
	idx, err := store.ReadChunkIndex(resOver.Digest)
	if err != nil {
		t.Fatal(err)
	}
	badChunkPath := store.ObjectPath(idx.Chunks[0].ID)
	rawChunk, err := os.ReadFile(badChunkPath)
	if err != nil {
		t.Fatal(err)
	}
	rawChunk[13] ^= 0xff
	if err := os.Chmod(badChunkPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badChunkPath, rawChunk, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := store.Verify(idx.Chunks[0].ID); !errors.Is(err, ErrMismatch) {
		t.Fatalf("Verify corrupt chunk: err=%v, want ErrMismatch", err)
	}
	if _, err := os.Stat(badChunkPath); err != nil {
		t.Fatalf("Verify should not delete corrupt file: %v", err)
	}
	if _, err := store.StreamBlob(resOver.Digest, io.Discard); !errors.Is(err, ErrMismatch) {
		t.Fatalf("StreamBlob corrupt chunk: err=%v, want ErrMismatch", err)
	}
	if _, err := os.Stat(badChunkPath); !os.IsNotExist(err) {
		t.Fatalf("corrupt chunk should have been removed after failed Read/StreamBlob")
	}
}

// forceMaxChunk builds a ChunkMax-byte buffer whose FastCDC v1 fingerprint
// never matches a cut mask before the position cap, so NextChunkLen returns
// ChunkMax deterministically.
func forceMaxChunk(n int) []byte {
	gear := FastCDCGearTable()
	buf := make([]byte, n)
	var fp uint64
	for i := ChunkMin; i < n; i++ {
		l := i + 1
		if l == ChunkMax {
			break // NextChunkLen returns ChunkMax at the cap before testing the mask
		}
		mask := fastCDCMaskS
		if l >= ChunkAvg {
			mask = fastCDCMaskL
		}
		for c := 0; c < 256; c++ {
			nf := (fp << 1) + gear[c]
			if nf&mask != 0 {
				buf[i] = byte(c)
				fp = nf
				break
			}
			if c == 255 {
				panic("no non-matching gear byte")
			}
		}
	}
	return buf
}

// TestPutBlobMultipleMaxChunksRegression verifies streams whose first two
// FastCDC cuts each hit ChunkMax are neither truncated nor rejected (the
// 2*ChunkMax+35 byte shape used to stop after the second full chunk).
func TestPutBlobMultipleMaxChunksRegression(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatal(err)
	}
	const totalLen = 2*ChunkMax + 35 // 8388643
	payload := make([]byte, 0, totalLen)
	payload = append(payload, forceMaxChunk(ChunkMax)...)
	payload = append(payload, forceMaxChunk(ChunkMax)...)
	payload = append(payload, splitMix64Bytes(35, 0x3333)...)
	res, err := store.PutBlob(NSBlob, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("PutBlob(%d bytes): %v", totalLen, err)
	}
	if !res.Chunked || res.Size != totalLen || res.ChunkCount != 3 {
		t.Fatalf("PutBlob result = %+v, want chunked size=%d chunks=3", res, totalLen)
	}
	idx, err := store.ReadChunkIndex(res.Digest)
	if err != nil {
		t.Fatalf("ReadChunkIndex: %v", err)
	}
	if idx.FileSize != totalLen || len(idx.Chunks) != 3 {
		t.Fatalf("index = %+v, want file_size=%d 3 chunks", idx, totalLen)
	}
	wantLens := []uint32{ChunkMax, ChunkMax, 35}
	for i, c := range idx.Chunks {
		if c.Len != wantLens[i] {
			t.Fatalf("chunk[%d] len=%d, want %d", i, c.Len, wantLens[i])
		}
	}
	got, err := store.ReadBlob(res.Digest)
	if err != nil {
		t.Fatalf("ReadBlob: %v", err)
	}
	if len(got) != totalLen || !bytes.Equal(got, payload) {
		t.Fatalf("round-trip mismatch: len=%d want=%d", len(got), totalLen)
	}
	if gotDigest := SHA256Of(payload); gotDigest != res.Digest {
		t.Fatalf("digest = %s, want %s", res.Digest, gotDigest)
	}
}

func TestStoreLayoutSymlinkAndValidationEdgeCases(t *testing.T) {
	// Non-empty directory without .spawn-cas is rejected.
	nonCas := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonCas, "stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(nonCas); !errors.Is(err, ErrNotCas) {
		t.Fatalf("Open(non-empty non-cas) = %v, want ErrNotCas", err)
	}
	insp := Inspect(nonCas)
	if insp.Initialized || insp.Healthy || len(insp.Issues) == 0 {
		t.Fatalf("Inspect(non-empty non-cas) = %+v", insp)
	}

	// Missing directory inspect must stay read-only and NOT create directory.
	missingRoot := filepath.Join(t.TempDir(), "does-not-exist")
	missingInsp := Inspect(missingRoot)
	if missingInsp.Exists || missingInsp.Initialized || missingInsp.Healthy {
		t.Fatalf("Inspect(missing) = %+v", missingInsp)
	}
	if _, err := os.Lstat(missingRoot); !os.IsNotExist(err) {
		t.Fatalf("Inspect created missing directory %s", missingRoot)
	}

	// Open clean store, test permissions, pins, symlinks, and FIFO rejection.
	casDir := filepath.Join(t.TempDir(), "cas")
	store, err := Open(casDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range LayoutDirs {
		fi, err := os.Stat(filepath.Join(casDir, sub))
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("layout dir %s: fi=%v err=%v", sub, fi, err)
		}
	}

	d, err := store.PutBytes(NSBlob, []byte("hello cas"))
	if err != nil {
		t.Fatal(err)
	}
	objInfo, err := os.Stat(store.ObjectPath(d))
	if err != nil || objInfo.Mode().Perm() != 0o444 {
		t.Fatalf("object mode = %v err=%v, want 0444", objInfo.Mode().Perm(), err)
	}
	if err := store.Pin("release_v1", d); err != nil {
		t.Fatalf("Pin: %v", err)
	}
	pinned, err := store.ReadPin("release_v1")
	if err != nil || pinned != d {
		t.Fatalf("ReadPin: %v %s", err, pinned)
	}

	// Inspect healthy initialized store accurately without mutating state.
	healthyInsp := Inspect(casDir)
	if !healthyInsp.Initialized || !healthyInsp.MarkerValid || !healthyInsp.Healthy || healthyInsp.ObjectCount != 1 || healthyInsp.PinCount != 1 {
		t.Fatalf("healthy Inspect = %+v", healthyInsp)
	}

	// Unpin removes pin cleanly.
	if err := store.Unpin("release_v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadPin("release_v1"); !os.IsNotExist(err) {
		t.Fatalf("ReadPin after Unpin = %v, want NotExist", err)
	}

	// Symlink at object path is refused.
	fakeDigest := SHA256Of([]byte("symlinked"))
	if _, err := store.objectShardDir(fakeDigest); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(targetFile, []byte("symlinked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, store.ObjectPath(fakeDigest)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenObject(fakeDigest); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("OpenObject(symlink) = %v, want ErrNotPlain", err)
	}

	// Named FIFO at object path is refused without blocking.
	fifoDigest := SHA256Of([]byte("fifo"))
	if _, err := store.objectShardDir(fifoDigest); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(store.ObjectPath(fifoDigest), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenObject(fifoDigest); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("OpenObject(fifo) = %v, want ErrNotPlain", err)
	}

	// Bad digest formats.
	for _, bad := range []string{
		"",
		"blake3:" + d.Hex(),
		d.Hex(),
		"sha256:" + string(bytes.Repeat([]byte{'A'}, 64)),
		"sha256:" + d.Hex()[:63],
		"sha256:" + d.Hex() + "0",
	} {
		if _, err := ParseDigest(bad); !errors.Is(err, ErrBadDigest) {
			t.Errorf("ParseDigest(%q) = %v, want ErrBadDigest", bad, err)
		}
	}

	// Bad pin/namespace names.
	for _, badName := range []string{"", ".lock", ".", "..", "a/b", "a b"} {
		if _, err := store.PinPath(badName); !errors.Is(err, ErrBadName) {
			t.Errorf("PinPath(%q) = %v, want ErrBadName", badName, err)
		}
	}
}

func TestMerkleAndSnapshotValidationRejections(t *testing.T) {
	sample := SHA256Of([]byte("sample"))
	for _, badName := range [][]byte{
		{},
		[]byte("."),
		[]byte(".."),
		[]byte("a/b"),
		[]byte("a\x00b"),
		[]byte(".git"),
		[]byte(".GIT"),
		[]byte(".git."),
		[]byte(".Git "),
	} {
		tree := Tree{Entries: []TreeEntry{NewFileEntry(badName, sample, 1)}}
		if _, err := tree.Encode(); !errors.Is(err, ErrBadFormat) {
			t.Errorf("Tree.Encode(%q) = %v, want ErrBadFormat", badName, err)
		}
	}

	// Unsorted entries fail Encode & DecodeTree.
	unsorted := Tree{Entries: []TreeEntry{
		NewFileEntry([]byte("b"), sample, 1),
		NewFileEntry([]byte("a"), sample, 1),
	}}
	if _, err := unsorted.Encode(); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("unsorted Encode = %v, want ErrBadFormat", err)
	}

	// Empty Dir or non-zero Dir size rejected.
	if _, err := (&Tree{Entries: []TreeEntry{NewDirEntry([]byte("d"), EmptyTreeDigest())}}).Encode(); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("empty dir entry allowed: %v", err)
	}
	if _, err := (&Tree{Entries: []TreeEntry{{Kind: TreeEntryDir, Name: []byte("d"), ID: sample.Bytes(), Size: 1}}}).Encode(); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("non-zero dir size allowed: %v", err)
	}

	// Gitlink validation.
	if _, err := NewGitlinkEntry([]byte("sub"), make([]byte, 19)); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("19-byte gitlink allowed: %v", err)
	}
	var badPad [sha256.Size]byte
	badPad[31] = 1
	if _, err := (&Tree{Entries: []TreeEntry{{Kind: TreeEntryGitlink, Name: []byte("sub"), ID: badPad, Size: 20}}}).Encode(); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("non-zero padded gitlink allowed: %v", err)
	}

	// Snapshot rejections.
	leadingZero := fmt.Sprintf("spawn-snapshot-v1\ntree %s\ncommit 01\na", sample)
	if _, err := DecodeSnapshot([]byte(leadingZero)); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("leading zero snapshot allowed: %v", err)
	}
	badLen := fmt.Sprintf("spawn-snapshot-v1\ntree %s\ncommit 2\na", sample)
	if _, err := DecodeSnapshot([]byte(badLen)); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("wrong commit len allowed: %v", err)
	}
}

func TestStoreConcurrentAccessRaceFree(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatal(err)
	}
	payload := splitMix64Bytes(ChunkMax+4096, 0xabcdef)

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			res, err := store.PutBlob(NSBlob, bytes.NewReader(payload))
			if err != nil {
				errs <- err
				return
			}
			got, err := store.ReadBlob(res.Digest)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errs <- fmt.Errorf("goroutine %d payload mismatch", id)
				return
			}
			pinName := fmt.Sprintf("pin_%d", id)
			if err := store.Pin(pinName, res.Digest); err != nil {
				errs <- err
				return
			}
			if _, err := store.ReadPin(pinName); err != nil {
				errs <- err
				return
			}
			tree, err := NewTree([]TreeEntry{NewFileEntry([]byte("blob.bin"), res.Digest, res.Size)})
			if err != nil {
				errs <- err
				return
			}
			td, err := store.PutTree(tree)
			if err != nil {
				errs <- err
				return
			}
			if _, err := store.ProjectTreeOID(td, nil); err != nil {
				errs <- err
				return
			}
			_ = Inspect(store.Root())
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenConcurrentInitSameEmptyDir(t *testing.T) {
	for _, precreate := range []bool{false, true} {
		name := "nonexistent_dir"
		if precreate {
			name = "empty_dir"
		}
		t.Run(name, func(t *testing.T) {
			casDir := filepath.Join(t.TempDir(), "cas")
			if precreate {
				if err := os.MkdirAll(casDir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			const workers = 24
			start := make(chan struct{})
			var wg sync.WaitGroup
			errs := make(chan error, workers)
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					_, err := Open(casDir)
					errs <- err
				}()
			}
			close(start)
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatalf("concurrent Open() failed: %v", err)
				}
			}

			raw, err := os.ReadFile(filepath.Join(casDir, MarkerFile))
			if err != nil || string(raw) != markerContent {
				t.Fatalf("marker contents = %q err=%v, want %q", raw, err, markerContent)
			}
			entries, err := os.ReadDir(casDir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if len(e.Name()) >= len(markerTempPrefix) && e.Name()[:len(markerTempPrefix)] == markerTempPrefix {
					t.Fatalf("leftover temp marker file: %s", e.Name())
				}
			}
			insp := Inspect(casDir)
			if !insp.Initialized || !insp.MarkerValid || !insp.Healthy {
				t.Fatalf("Inspect after concurrent Open = %+v", insp)
			}
		})
	}
}

func TestStreamBlobRejectsSymlinkObjectAndChunkIndex(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("outside content"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink at ObjectPath(d) must return ErrNotPlain, not os.ErrNotExist.
	dObj := SHA256Of([]byte("symlink-obj"))
	if _, err := store.objectShardDir(dObj); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, store.ObjectPath(dObj)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.StreamBlob(dObj, io.Discard); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("StreamBlob(symlink object) = %v, want ErrNotPlain", err)
	}

	// FIFO at ObjectPath(d) must return ErrNotPlain without blocking.
	dFIFO := SHA256Of([]byte("fifo-obj"))
	if _, err := store.objectShardDir(dFIFO); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(store.ObjectPath(dFIFO), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.StreamBlob(dFIFO, io.Discard); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("StreamBlob(fifo object) = %v, want ErrNotPlain", err)
	}

	// Missing object + symlink at ChunkIndexPath(d) must return ErrNotPlain.
	dIdx := SHA256Of([]byte("symlink-idx"))
	if _, err := store.chunkIndexShardDir(dIdx); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, store.ChunkIndexPath(dIdx)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.StreamBlob(dIdx, io.Discard); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("StreamBlob(symlink chunk-index) = %v, want ErrNotPlain", err)
	}
}

func TestCASReadAndMismatchRemovalRefuseIntermediateSymlinks(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cas")
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("real-payload")
	d := SHA256Of(data)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, d.Hex())
	if err := os.WriteFile(outsideFile, []byte("outside-wrong-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "objects", "sha256"), 0o700); err != nil {
		t.Fatal(err)
	}
	shard := filepath.Join(root, "objects", "sha256", d.Shard())
	if err := os.Symlink(outside, shard); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenObject(d); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("OpenObject through shard symlink = %v, want ErrNotPlain", err)
	}
	if _, err := store.Read(d); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("Read through shard symlink = %v, want ErrNotPlain", err)
	}
	if _, err := store.StreamBlob(d, io.Discard); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("StreamBlob through shard symlink = %v, want ErrNotPlain", err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("hash mismatch unlinked file outside CAS root: %v", err)
	}

	dIdx := SHA256Of([]byte("idx-only-payload"))
	idxOutside := filepath.Join(t.TempDir(), "idx-outside")
	if err := os.MkdirAll(idxOutside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(idxOutside, dIdx.Hex()), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "chunk-index", "sha256"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(idxOutside, filepath.Join(root, "chunk-index", "sha256", dIdx.Shard())); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadChunkIndex(dIdx); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("ReadChunkIndex through shard symlink = %v, want ErrNotPlain", err)
	}
	if _, err := store.StreamBlob(dIdx, io.Discard); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("StreamBlob chunk-index through shard symlink = %v, want ErrNotPlain", err)
	}
	if _, err := os.Stat(filepath.Join(idxOutside, dIdx.Hex())); err != nil {
		t.Fatalf("chunk-index symlink target touched: %v", err)
	}

	// A corrupt plain object inside the CAS is still removed on mismatch.
	dBad := SHA256Of([]byte("good-content"))
	if _, err := store.objectShardDir(dBad); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.ObjectPath(dBad), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(dBad); !errors.Is(err, ErrMismatch) {
		t.Fatalf("Read corrupt object = %v, want ErrMismatch", err)
	}
	if _, err := os.Lstat(store.ObjectPath(dBad)); !os.IsNotExist(err) {
		t.Fatalf("corrupt object not removed: %v", err)
	}
}

func TestPutAndPutBytesRejectNonPlainTarget(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "cas"))
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	// PutBytes against symlink target.
	p1 := []byte("putbytes-symlink")
	d1 := SHA256Of(p1)
	if _, err := store.objectShardDir(d1); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, store.ObjectPath(d1)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutBytes(NSBlob, p1); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("PutBytes(symlink target) = %v, want ErrNotPlain", err)
	}

	// PutBytes against directory target.
	p2 := []byte("putbytes-dir")
	d2 := SHA256Of(p2)
	if _, err := store.objectShardDir(d2); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(store.ObjectPath(d2), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutBytes(NSBlob, p2); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("PutBytes(dir target) = %v, want ErrNotPlain", err)
	}

	// Put against symlink target.
	p3 := []byte("put-symlink")
	d3 := SHA256Of(p3)
	if _, err := store.objectShardDir(d3); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, store.ObjectPath(d3)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(NSBlob, bytes.NewReader(p3), d3); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("Put(symlink target) = %v, want ErrNotPlain", err)
	}

	// Put against directory target.
	p4 := []byte("put-dir")
	d4 := SHA256Of(p4)
	if _, err := store.objectShardDir(d4); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(store.ObjectPath(d4), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(NSBlob, bytes.NewReader(p4), d4); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("Put(dir target) = %v, want ErrNotPlain", err)
	}

	// No staged temp files should remain in tmp/.
	tmpEntries, err := os.ReadDir(store.TmpDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(tmpEntries) != 0 {
		t.Fatalf("leftover tmp entries after ErrNotPlain: %d", len(tmpEntries))
	}
}

func TestMaterializeTreeGoldenParity(t *testing.T) {
	dir := goldenDir(t)
	m := loadGoldenManifest(t, dir)

	casDir := filepath.Join(t.TempDir(), "cas")
	store, err := Open(casDir)
	if err != nil {
		t.Fatal(err)
	}

	// Populate the exact golden leaf blobs and trees from testdata/d6-cas-v1.
	blobs := map[string][]byte{
		"z content\n":          []byte("z content\n"),
		"hello\n":              []byte("hello\n"),
		"world\n":              []byte("world\n"),
		"a/z.txt":              []byte("a/z.txt"),
		"#!/bin/sh\necho ok\n": []byte("#!/bin/sh\necho ok\n"),
	}
	for _, data := range blobs {
		if _, err := store.PutBlob(NSBlob, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
	}
	childBin, err := os.ReadFile(filepath.Join(dir, "child_tree.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutBytes(NSTree, childBin); err != nil {
		t.Fatal(err)
	}
	treeBin, err := os.ReadFile(filepath.Join(dir, "tree.bin"))
	if err != nil {
		t.Fatal(err)
	}
	treeDigest, err := store.PutBytes(NSTree, treeBin)
	if err != nil {
		t.Fatal(err)
	}
	if treeDigest.String() != m.TreeBinSHA256 {
		t.Fatalf("tree digest = %s, want %s", treeDigest, m.TreeBinSHA256)
	}

	// Also build a tree containing the 4.5M FastCDC chunked golden payload + exec + symlink.
	seed, err := strconv.ParseUint(m.PRNGSeedHex, 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	bigPayload := splitMix64Bytes(m.PRNGPayloadLen, seed)
	bigBlob, err := store.PutBlob(NSBlob, bytes.NewReader(bigPayload))
	if err != nil {
		t.Fatal(err)
	}
	execBytes := []byte("#!/bin/sh\necho materialized\n")
	execBlob, err := store.PutBlob(NSBlob, bytes.NewReader(execBytes))
	if err != nil {
		t.Fatal(err)
	}
	symTarget := []byte("../payload.bin")
	symBlob, err := store.PutBlob(NSBlob, bytes.NewReader(symTarget))
	if err != nil {
		t.Fatal(err)
	}
	subTree, err := NewTree([]TreeEntry{
		NewExecutableEntry([]byte("run.sh"), execBlob.Digest, execBlob.Size),
		NewSymlinkEntry([]byte("link.bin"), symBlob.Digest, symBlob.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	subDigest, err := store.PutTree(subTree)
	if err != nil {
		t.Fatal(err)
	}
	bigTree, err := NewTree([]TreeEntry{
		NewFileEntry([]byte("payload.bin"), bigBlob.Digest, bigBlob.Size),
		NewDirEntry([]byte("bin"), subDigest),
	})
	if err != nil {
		t.Fatal(err)
	}
	bigTreeDigest, err := store.PutTree(bigTree)
	if err != nil {
		t.Fatal(err)
	}

	// Open strictly read-only for all materializations.
	ro, err := OpenReadOnly(casDir)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Materialize frozen golden tree.bin into a new destination directory.
	goldenDest := filepath.Join(t.TempDir(), "golden-worktree")
	rep, err := ro.MaterializeTree(treeDigest, goldenDest)
	if err != nil {
		t.Fatalf("MaterializeTree(golden): %v", err)
	}
	if rep.Files != 4 || rep.Dirs != 1 || rep.Symlinks != 1 || len(rep.Gitlinks) != 1 {
		t.Fatalf("unexpected golden MaterializeReport: %+v", rep)
	}
	if rep.Gitlinks[0].Path != "sub" || rep.Gitlinks[0].OID != "112233445566778899aabbccddeeff0012345678" {
		t.Fatalf("unexpected gitlink report: %+v", rep.Gitlinks)
	}
	for rel, want := range map[string]struct {
		body []byte
		perm os.FileMode
	}{
		filepath.Join("a", "z.txt"): {[]byte("z content\n"), 0o644},
		"a-file":                    {[]byte("hello\n"), 0o644},
		"a.file":                    {[]byte("world\n"), 0o644},
		"run.sh":                    {[]byte("#!/bin/sh\necho ok\n"), 0o755},
	} {
		p := filepath.Join(goldenDest, rel)
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, want.body) {
			t.Fatalf("file %s content mismatch: err=%v got=%q want=%q", rel, err, got, want.body)
		}
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode().Perm() != want.perm {
			t.Fatalf("file %s perm = %o, want %o (err=%v)", rel, fi.Mode().Perm(), want.perm, err)
		}
	}
	if target, err := os.Readlink(filepath.Join(goldenDest, "a_file")); err != nil || target != "a/z.txt" {
		t.Fatalf("symlink a_file = (%q, %v), want \"a/z.txt\"", target, err)
	}

	// 2. Materialize FastCDC chunked large file tree into a pre-created empty directory.
	bigDest := t.TempDir()
	bigRep, err := ro.MaterializeTree(bigTreeDigest, bigDest)
	if err != nil {
		t.Fatalf("MaterializeTree(chunked): %v", err)
	}
	if bigRep.Bytes != bigBlob.Size+execBlob.Size {
		t.Fatalf("bigRep.Bytes = %d, want %d", bigRep.Bytes, bigBlob.Size+execBlob.Size)
	}
	gotBig, err := os.ReadFile(filepath.Join(bigDest, "payload.bin"))
	if err != nil || !bytes.Equal(gotBig, bigPayload) {
		t.Fatalf("materialized chunked payload mismatch: err=%v len=%d", err, len(gotBig))
	}
	fi, err := os.Lstat(filepath.Join(bigDest, "bin", "run.sh"))
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("bin/run.sh perm = %v err=%v, want 0755", fi, err)
	}
	if symOut, err := os.Readlink(filepath.Join(bigDest, "bin", "link.bin")); err != nil || symOut != "../payload.bin" {
		t.Fatalf("bin/link.bin = (%q, %v), want \"../payload.bin\"", symOut, err)
	}

	// Zero tmp/ writes side effect in CAS.
	if tmpEntries, err := os.ReadDir(store.TmpDir()); err != nil || len(tmpEntries) != 0 {
		t.Fatalf("CAS tmp/ modified or unreadable: entries=%d err=%v", len(tmpEntries), err)
	}

	// 3. Reject non-empty and symlink destinations without altering existing files.
	if _, err := ro.MaterializeTree(treeDigest, goldenDest); !errors.Is(err, ErrDestNotEmpty) {
		t.Fatalf("MaterializeTree(non-empty dest) = %v, want ErrDestNotEmpty", err)
	}
	symDest := filepath.Join(t.TempDir(), "sym-dest")
	if err := os.Symlink(t.TempDir(), symDest); err != nil {
		t.Fatal(err)
	}
	if _, err := ro.MaterializeTree(treeDigest, symDest); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("MaterializeTree(symlink dest) = %v, want ErrNotPlain", err)
	}
	if _, err := ro.MaterializeTree(treeDigest, filepath.Join(symDest, "child")); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("MaterializeTree(symlink parent) = %v, want ErrNotPlain", err)
	}

	// 4. Reject escaping symlinks (direct, nested, chained) and clean up partial outputs.
	escapeTargets := []struct {
		name  string
		build func(t *testing.T) Digest
	}{
		{
			name: "absolute_symlink",
			build: func(t *testing.T) Digest {
				tb, _ := store.PutBlob(NSBlob, bytes.NewReader([]byte("/etc/passwd")))
				tr, _ := NewTree([]TreeEntry{
					NewFileEntry([]byte("keep.txt"), execBlob.Digest, execBlob.Size),
					NewSymlinkEntry([]byte("bad"), tb.Digest, tb.Size),
				})
				d, _ := store.PutTree(tr)
				return d
			},
		},
		{
			name: "relative_parent_escape",
			build: func(t *testing.T) Digest {
				tb, _ := store.PutBlob(NSBlob, bytes.NewReader([]byte("../outside")))
				tr, _ := NewTree([]TreeEntry{NewSymlinkEntry([]byte("bad"), tb.Digest, tb.Size)})
				d, _ := store.PutTree(tr)
				return d
			},
		},
		{
			name: "nested_subdir_escape",
			build: func(t *testing.T) Digest {
				tb, _ := store.PutBlob(NSBlob, bytes.NewReader([]byte("a/../../../outside")))
				sub, _ := NewTree([]TreeEntry{NewSymlinkEntry([]byte("bad"), tb.Digest, tb.Size)})
				sd, _ := store.PutTree(sub)
				tr, _ := NewTree([]TreeEntry{NewDirEntry([]byte("sub"), sd)})
				d, _ := store.PutTree(tr)
				return d
			},
		},
		{
			name: "symlink_chain_escape",
			build: func(t *testing.T) Digest {
				l1B, _ := store.PutBlob(NSBlob, bytes.NewReader([]byte("..")))
				l2B, _ := store.PutBlob(NSBlob, bytes.NewReader([]byte("l1/..")))
				sub, _ := NewTree([]TreeEntry{
					NewSymlinkEntry([]byte("l1"), l1B.Digest, l1B.Size),
					NewSymlinkEntry([]byte("l2"), l2B.Digest, l2B.Size),
				})
				sd, _ := store.PutTree(sub)
				tr, _ := NewTree([]TreeEntry{NewDirEntry([]byte("sub"), sd)})
				d, _ := store.PutTree(tr)
				return d
			},
		},
	}
	for _, tc := range escapeTargets {
		t.Run(tc.name, func(t *testing.T) {
			d := tc.build(t)
			dest := filepath.Join(t.TempDir(), "escape-new")
			if _, err := ro.MaterializeTree(d, dest); !IsErrSymlinkEscape(err) {
				t.Fatalf("MaterializeTree(%s) = %v, want ErrSymlinkEscape", tc.name, err)
			}
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatalf("failed escape materialization left %s behind", dest)
			}

			preEmpty := t.TempDir()
			if _, err := ro.MaterializeTree(d, preEmpty); !IsErrSymlinkEscape(err) {
				t.Fatalf("MaterializeTree(%s preEmpty) = %v, want ErrSymlinkEscape", tc.name, err)
			}
			if entries, err := os.ReadDir(preEmpty); err != nil || len(entries) != 0 {
				t.Fatalf("pre-created dest not cleaned after failure: entries=%d err=%v", len(entries), err)
			}
		})
	}

	// 5. Reject malformed raw tree (.git entry) and corrupted chunk without deleting CAS files.
	sample := SHA256Of([]byte("x"))
	var badWire bytes.Buffer
	badWire.WriteString(treeMagic)
	_ = binary.Write(&badWire, binary.BigEndian, uint32(1))
	badWire.WriteByte(byte(TreeEntryFile))
	_ = binary.Write(&badWire, binary.BigEndian, uint16(4))
	badWire.WriteString(".git")
	badID := sample.Bytes()
	badWire.Write(badID[:])
	_ = binary.Write(&badWire, binary.BigEndian, uint64(1))
	badTreeDigest, err := store.PutBytes(NSTree, badWire.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ro.MaterializeTree(badTreeDigest, filepath.Join(t.TempDir(), "badtree")); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("MaterializeTree(.git entry) = %v, want ErrBadFormat", err)
	}

	idx, err := ro.ReadChunkIndex(bigBlob.Digest)
	if err != nil {
		t.Fatal(err)
	}
	chunkPath := ro.ObjectPath(idx.Chunks[0].ID)
	rawChunk, err := os.ReadFile(chunkPath)
	if err != nil {
		t.Fatal(err)
	}
	rawChunk[7] ^= 0x55
	if err := os.Chmod(chunkPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chunkPath, rawChunk, 0o444); err != nil {
		t.Fatal(err)
	}
	corruptDest := filepath.Join(t.TempDir(), "corrupt-dest")
	if _, err := ro.MaterializeTree(bigTreeDigest, corruptDest); !errors.Is(err, ErrMismatch) {
		t.Fatalf("MaterializeTree(corrupt chunk) = %v, want ErrMismatch", err)
	}
	if _, err := os.Lstat(corruptDest); !os.IsNotExist(err) {
		t.Fatalf("corrupt dest %s not cleaned on failure", corruptDest)
	}
	if _, err := os.Lstat(chunkPath); err != nil {
		t.Fatalf("read-only MaterializeTree deleted corrupt CAS chunk %s", chunkPath)
	}
}
