package rawarchive

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

type testSigner struct {
	priv   ed25519.PrivateKey
	nodeID string
	bootID string
	mu     sync.Mutex
	seq    uint64
}

func (s *testSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	return proto.NewSignedRequest(s.priv, method, target, s.nodeID, s.bootID, seq, uint64(time.Now().UnixMilli()), body)
}

func TestCollectorIncrementalAppendTruncationAndUploadRoundTrip(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()

	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	primaryPub, primaryPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	type receivedSeg struct {
		meta proto.RawSessionSegmentMeta
		ct   []byte
	}
	var recMu sync.Mutex
	var received []receivedSeg

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != proto.RawSessionSegmentsPath {
			http.Error(w, "bad route", http.StatusNotFound)
			return
		}
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		nl := bytes.IndexByte(rawBody, '\n')
		if nl < 0 {
			http.Error(w, "missing meta line", http.StatusBadRequest)
			return
		}
		metaLine := rawBody[:nl]
		ct := rawBody[nl+1:]
		var meta proto.RawSessionSegmentMeta
		if err := json.Unmarshal(metaLine, &meta); err != nil {
			http.Error(w, "bad meta json", http.StatusBadRequest)
			return
		}
		recMu.Lock()
		segID := int64(len(received) + 1)
		received = append(received, receivedSeg{meta: meta, ct: append([]byte(nil), ct...)})
		recMu.Unlock()

		ans := proto.RawSessionSegmentAnswer{
			V:              1,
			ServerTimeMs:   uint64(time.Now().UnixMilli()),
			SegmentID:      segID,
			Deduplicated:   false,
			StorageBackend: "local",
			StorageKey:     "raw-sessions/v1/test/" + meta.CiphertextSHA256 + ".srw1",
		}
		ansBytes, _ := json.Marshal(ans)
		env := proto.Envelope{
			NodeID: r.Header.Get(proto.HeaderNodeID),
			BootID: r.Header.Get(proto.HeaderNodeBoot),
		}
		env.Seq, _ = proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		hdr, err := proto.SignResponse(primaryPriv, env, http.StatusOK, ans.ServerTimeMs, ansBytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		for k, vs := range hdr {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ansBytes)
	}))
	defer srv.Close()

	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	signer := &testSigner{
		priv:   nodePriv,
		nodeID: proto.KeyID(nodePub),
		bootID: "0123456789abcdef0123456789abcdef",
	}

	root := t.TempDir()
	srcDir := filepath.Join(root, "sessions")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	transcriptPath := filepath.Join(srcDir, "sess-1.jsonl")
	line1 := []byte("{\"role\":\"user\",\"content\":\"first raw line with sk-secret-1\"}\n")
	if err := os.WriteFile(transcriptPath, line1, 0o600); err != nil {
		t.Fatal(err)
	}

	archiver, err := NewArchiver(UploaderOptions{
		StateDir: filepath.Join(root, "state"),
		CellID:   "c0",
		Config: &Config{
			ExtraRoots: []ExtraRoot{{Path: srcDir, SourceKind: "t3_code", Engine: "claude"}},
		},
		Gateway:          gw,
		Signer:           signer,
		Primary:          primaryPub,
		SkipDefaultRoots: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Before gateway advertises pubkey, archiver stays inactive.
	if archiver.Enabled() {
		t.Fatal("expected disabled before pubkey adoption")
	}
	archiver.SetGatewayPublicKey(pk.Encode())
	if !archiver.Enabled() {
		t.Fatal("expected enabled after pubkey adoption")
	}

	ctx := context.Background()
	// 1. Initial scan captures line1 at generation 0, offset 0.
	if n := archiver.ScanOnce(ctx); n != 1 {
		t.Fatalf("first scan enqueued %d, want 1", n)
	}
	if up := archiver.DrainSpoolOnce(ctx); up != 1 {
		t.Fatalf("first drain uploaded %d, want 1", up)
	}
	// Unchanged rescan enqueues nothing.
	if n := archiver.ScanOnce(ctx); n != 0 {
		t.Fatalf("unchanged scan enqueued %d, want 0", n)
	}

	// 2. Append line2 -> incremental segment at generation 0, offset len(line1).
	line2 := []byte("{\"role\":\"assistant\",\"content\":\"full verbatim response 2\"}\n")
	f, err := os.OpenFile(transcriptPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(line2)
	_ = f.Close()
	if n := archiver.ScanOnce(ctx); n != 1 {
		t.Fatalf("append scan enqueued %d, want 1", n)
	}
	if up := archiver.DrainSpoolOnce(ctx); up != 1 {
		t.Fatalf("append drain uploaded %d, want 1", up)
	}

	// 3. Truncate/rewrite file -> bumps generation to 1, captures from offset 0 without losing gen 0.
	rewritten := []byte("{\"role\":\"user\",\"content\":\"rewritten gen 1\"}\n")
	if err := os.WriteFile(transcriptPath, rewritten, 0o600); err != nil {
		t.Fatal(err)
	}
	if n := archiver.ScanOnce(ctx); n != 1 {
		t.Fatalf("rewrite scan enqueued %d, want 1", n)
	}
	if up := archiver.DrainSpoolOnce(ctx); up != 1 {
		t.Fatalf("rewrite drain uploaded %d, want 1", up)
	}

	recMu.Lock()
	defer recMu.Unlock()
	if len(received) != 3 {
		t.Fatalf("gateway received %d segments, want 3", len(received))
	}
	// Verify every segment decrypts verbatim with Owner's private key and offsets/generations match.
	p0, err := Open(sk, received[0].ct)
	if err != nil || !bytes.Equal(p0, line1) || received[0].meta.Generation != 0 || received[0].meta.ByteOffset != 0 {
		t.Fatalf("seg0 mismatch: err=%v gen=%d off=%d plain=%q", err, received[0].meta.Generation, received[0].meta.ByteOffset, p0)
	}
	p1, err := Open(sk, received[1].ct)
	if err != nil || !bytes.Equal(p1, line2) || received[1].meta.Generation != 0 || received[1].meta.ByteOffset != uint64(len(line1)) {
		t.Fatalf("seg1 mismatch: err=%v gen=%d off=%d plain=%q", err, received[1].meta.Generation, received[1].meta.ByteOffset, p1)
	}
	p2, err := Open(sk, received[2].ct)
	if err != nil || !bytes.Equal(p2, rewritten) || received[2].meta.Generation != 1 || received[2].meta.ByteOffset != 0 {
		t.Fatalf("seg2 mismatch: err=%v gen=%d off=%d plain=%q", err, received[2].meta.Generation, received[2].meta.ByteOffset, p2)
	}
}

// TestCollectorDetectsInPlaceGrowthOfSmallFile verifies HeadLen is persisted
// alongside HeadSHA256 so rewriting a fully synced <4096-byte file in place
// with a longer body bumps the generation and re-archives from offset 0
// instead of appending only the new tail.
func TestCollectorDetectsInPlaceGrowthOfSmallFile(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	srcDir := filepath.Join(root, "sessions")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(srcDir, "small.jsonl")
	first := []byte("{\"role\":\"user\",\"content\":\"small original\"}\n")
	if err := os.WriteFile(path, first, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewArchiver(UploaderOptions{
		StateDir: filepath.Join(root, "state"),
		CellID:   "c0",
		Config: &Config{
			PublicKey:  sk.PublicKey().Encode(),
			ExtraRoots: []ExtraRoot{{Path: srcDir, SourceKind: "t3_code", Engine: "claude"}},
		},
		SkipDefaultRoots: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if n := a.ScanOnce(ctx); n != 1 {
		t.Fatalf("initial scan enqueued %d, want 1", n)
	}
	a.cursorMu.Lock()
	var cur fileCursor
	for _, c := range a.cursors {
		cur = c
	}
	a.cursorMu.Unlock()
	if cur.HeadLen != len(first) {
		t.Fatalf("cursor HeadLen = %d, want %d", cur.HeadLen, len(first))
	}

	// Rewrite the same inode larger in place; prefix changes although size
	// grew beyond the previously synced offset.
	second := []byte("{\"role\":\"assistant\",\"content\":\"rewritten larger body with a different prefix than before\"}\n")
	if err := os.WriteFile(path, second, 0o600); err != nil {
		t.Fatal(err)
	}
	if n := a.ScanOnce(ctx); n != 1 {
		t.Fatalf("rewrite scan enqueued %d, want 1", n)
	}
	ents, err := os.ReadDir(a.spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".meta.json") {
			continue
		}
		rawMeta, err := os.ReadFile(filepath.Join(a.spoolDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var meta proto.RawSessionSegmentMeta
		if err := json.Unmarshal(bytes.TrimSpace(rawMeta), &meta); err != nil {
			t.Fatal(err)
		}
		if meta.Generation != 1 {
			continue
		}
		found = true
		if meta.ByteOffset != 0 || meta.PlainBytes != uint64(len(second)) {
			t.Fatalf("gen1 meta offset=%d bytes=%d, want 0/%d", meta.ByteOffset, meta.PlainBytes, len(second))
		}
		ct, err := os.ReadFile(filepath.Join(a.spoolDir, strings.TrimSuffix(e.Name(), ".meta.json")+".srw1"))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := Open(sk, ct)
		if err != nil || !bytes.Equal(plain, second) {
			t.Fatalf("gen1 plaintext mismatch: err=%v plain=%q", err, plain)
		}
	}
	if !found {
		t.Fatal("no generation 1 segment enqueued after in-place small-file growth")
	}
}

func TestCollectorPrunesVanishedCursors(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	srcDir := filepath.Join(root, "sessions")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keepPath := filepath.Join(srcDir, "keep.jsonl")
	gonePath := filepath.Join(srcDir, "gone.jsonl")
	if err := os.WriteFile(keepPath, []byte("{\"k\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gonePath, []byte("{\"g\":2}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewArchiver(UploaderOptions{
		StateDir: filepath.Join(root, "state"),
		CellID:   "c0",
		Config: &Config{
			PublicKey:  sk.PublicKey().Encode(),
			ExtraRoots: []ExtraRoot{{Path: srcDir, SourceKind: "t3_code", Engine: "claude"}},
		},
		SkipDefaultRoots: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if n := a.ScanOnce(ctx); n != 2 {
		t.Fatalf("initial scan enqueued %d, want 2", n)
	}
	a.cursorMu.Lock()
	if len(a.cursors) != 2 {
		a.cursorMu.Unlock()
		t.Fatalf("cursors = %d, want 2", len(a.cursors))
	}
	a.cursorMu.Unlock()

	if err := os.Remove(gonePath); err != nil {
		t.Fatal(err)
	}
	if n := a.ScanOnce(ctx); n != 0 {
		t.Fatalf("post-delete scan enqueued %d, want 0", n)
	}
	a.cursorMu.Lock()
	got := len(a.cursors)
	a.cursorMu.Unlock()
	if got != 1 {
		t.Fatalf("cursors after delete = %d, want 1", got)
	}
	raw, err := os.ReadFile(a.cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]fileCursor
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	if len(persisted) != 1 {
		t.Fatalf("persisted cursors = %d, want 1", len(persisted))
	}
}
