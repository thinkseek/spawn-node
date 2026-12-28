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
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

func TestSpoolReapsOrphansAndStaleTempFiles(t *testing.T) {
	a := newTestEnabledArchiver(t)
	old := time.Now().Add(-2 * spoolOrphanGrace)
	write := func(name string, mod time.Time) {
		t.Helper()
		p := filepath.Join(a.spoolDir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	write("00000000000000000001-000001-orphan-old.srw1", old)
	write("00000000000000000002-000001-orphan-fresh.srw1", time.Now())
	write("00000000000000000003-000001-ct.tmp.123", old)
	write("00000000000000000004-000001-meta.json.tmp.456", old)
	write("00000000000000000005-000001-matched.srw1", old)
	write("00000000000000000005-000001-matched.meta.json", time.Now())

	if got := a.DrainSpoolOnce(context.Background()); got != 0 {
		t.Fatalf("DrainSpoolOnce without gateway = %d, want 0", got)
	}
	has := func(name string) bool {
		_, err := os.Lstat(filepath.Join(a.spoolDir, name))
		return err == nil
	}
	for _, gone := range []string{
		"00000000000000000001-000001-orphan-old.srw1",
		"00000000000000000003-000001-ct.tmp.123",
		"00000000000000000004-000001-meta.json.tmp.456",
	} {
		if has(gone) {
			t.Errorf("stale file %s was not reaped", gone)
		}
	}
	for _, kept := range []string{
		"00000000000000000002-000001-orphan-fresh.srw1",
		"00000000000000000005-000001-matched.srw1",
		"00000000000000000005-000001-matched.meta.json",
	} {
		if !has(kept) {
			t.Errorf("live file %s was removed", kept)
		}
	}
}

func TestSpoolCorruptMetaDoesNotWedgeLaterItems(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	primaryPub, primaryPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var uploads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		var meta proto.RawSessionSegmentMeta
		if err := json.Unmarshal(rawBody[:nl], &meta); err != nil {
			http.Error(w, "bad meta json", http.StatusBadRequest)
			return
		}
		uploads.Add(1)
		ans := proto.RawSessionSegmentAnswer{
			V:              1,
			ServerTimeMs:   uint64(time.Now().UnixMilli()),
			SegmentID:      1,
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
	a, err := NewArchiver(UploaderOptions{
		StateDir: root,
		CellID:   "c0",
		Config:   &Config{PublicKey: sk.PublicKey().Encode()},
		Gateway:  gw,
		Signer:   signer,
		Primary:  primaryPub,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt and unreadable entries sort before the valid one.
	corruptID := "00000000000000000001-000001-aaaaaaaaaaaa"
	if err := os.WriteFile(filepath.Join(a.spoolDir, corruptID+".meta.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.spoolDir, corruptID+".srw1"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	unreadableID := "00000000000000000002-000001-bbbbbbbbbbbb"
	unreadableMeta := filepath.Join(a.spoolDir, unreadableID+".meta.json")
	if err := os.WriteFile(unreadableMeta, []byte("{\"v\":1}"), 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.spoolDir, unreadableID+".srw1"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableMeta, 0o600) })
	in := SegmentInput{
		SourceKind: "t3_code", Engine: "claude", ArtifactKind: "native_transcript",
		SessionKey: "sess", LogicalPath: "session.jsonl", CapturedAtMs: uint64(time.Now().UnixMilli()),
	}
	if err := a.EnqueuePlaintext(in, []byte("{\"ok\":true}\n")); err != nil {
		t.Fatal(err)
	}
	if got := a.DrainSpoolOnce(context.Background()); got < 1 {
		t.Fatalf("DrainSpoolOnce = %d, want >= 1", got)
	}
	if uploads.Load() != 1 {
		t.Fatalf("gateway uploads = %d, want 1 (only valid item)", uploads.Load())
	}
	ents, err := os.ReadDir(a.spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("spool still has entries after drain: %v", ents)
	}
}
