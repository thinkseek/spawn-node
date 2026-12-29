package rawarchive

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

func newAudit175UploadArchiver(t *testing.T) (*Archiver, *atomic.Int32) {
	t.Helper()
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	primaryPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var uploads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploads.Add(1)
		http.Error(w, "unexpected upload", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewArchiver(UploaderOptions{
		StateDir: t.TempDir(),
		CellID:   "c0",
		Config:   &Config{PublicKey: sk.PublicKey().Encode()},
		Gateway:  gw,
		Signer: &testSigner{
			priv:   nodePriv,
			nodeID: proto.KeyID(nodePub),
			bootID: "0123456789abcdef0123456789abcdef",
		},
		Primary:          primaryPub,
		SkipDefaultRoots: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return a, &uploads
}

func spoolPaths(t *testing.T, a *Archiver) (id, metaPath, ctPath string) {
	t.Helper()
	ents, err := os.ReadDir(a.spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if base, ok := cutSuffixMeta(e.Name()); ok {
			return base, filepath.Join(a.spoolDir, e.Name()), filepath.Join(a.spoolDir, base+".srw1")
		}
	}
	t.Fatalf("no spool metadata in %v", ents)
	return "", "", ""
}

func cutSuffixMeta(name string) (string, bool) {
	const suffix = ".meta.json"
	if len(name) > len(suffix) && name[len(name)-len(suffix):] == suffix {
		return name[:len(name)-len(suffix)], true
	}
	return "", false
}

// Audit 175 P2-8: uploadSpoolItem refuses a symlinked ciphertext, a size
// mismatch, and a digest mismatch before signing/uploading anything.
func TestSpoolUploadRejectsSymlinkAndTamperedCiphertext(t *testing.T) {
	enqueue := func(t *testing.T, a *Archiver) {
		t.Helper()
		in := SegmentInput{
			SourceKind: "t3_code", Engine: "claude", ArtifactKind: "native_transcript",
			SessionKey: "sess", LogicalPath: "session.jsonl", CapturedAtMs: uint64(time.Now().UnixMilli()),
		}
		if err := a.EnqueuePlaintext(in, []byte("{\"ok\":true}\n")); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name   string
		tamper func(t *testing.T, a *Archiver, ctPath string)
	}{
		{
			name: "symlink ciphertext",
			tamper: func(t *testing.T, a *Archiver, ctPath string) {
				canary := filepath.Join(t.TempDir(), "canary.srw1")
				body := []byte("CANARY-DO-NOT-UPLOAD")
				if err := os.WriteFile(canary, body, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(ctPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(canary, ctPath); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					got, err := os.ReadFile(canary)
					if err != nil || string(got) != string(body) {
						t.Errorf("canary was altered: %q err=%v", got, err)
					}
				})
			},
		},
		{
			name: "size mismatch",
			tamper: func(t *testing.T, a *Archiver, ctPath string) {
				if err := os.Truncate(ctPath, 51); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "digest mismatch",
			tamper: func(t *testing.T, a *Archiver, ctPath string) {
				body, err := os.ReadFile(ctPath)
				if err != nil {
					t.Fatal(err)
				}
				body[len(body)-1] ^= 0xff
				if err := os.WriteFile(ctPath, body, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, uploads := newAudit175UploadArchiver(t)
			enqueue(t, a)
			_, _, ctPath := spoolPaths(t, a)
			tc.tamper(t, a, ctPath)
			a.DrainSpoolOnce(context.Background())
			if n := uploads.Load(); n != 0 {
				t.Fatalf("gateway received %d requests for corrupt ciphertext", n)
			}
			if ents, err := os.ReadDir(a.spoolDir); err != nil || len(ents) != 0 {
				t.Fatalf("corrupt item was not dropped: entries=%v err=%v", ents, err)
			}
		})
	}
}
