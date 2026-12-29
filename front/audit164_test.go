package front

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Audit 164 P2-2: HEAD and 304 responses are bodyless but must still arm a
// write deadline via WriteHeader.
func TestEdgeWriteHeaderArmsDeadlineAudit164(t *testing.T) {
	webDir := t.TempDir()
	big := bytes.Repeat([]byte("B"), 64*1024)
	if err := os.WriteFile(filepath.Join(webDir, "file.bin"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	h := &EdgeHandler{webDir: webDir}

	wHead := &audit154DeadlineWriter{}
	h.ServeHTTP(wHead, httptest.NewRequest(http.MethodHead, "/file.bin", nil))
	if wHead.status != http.StatusOK || wHead.body.Len() != 0 {
		t.Fatalf("HEAD response = %d len=%d, want 200 len=0", wHead.status, wHead.body.Len())
	}
	if len(wHead.snapshotDeadlines()) == 0 {
		t.Fatal("HEAD response did not arm a write deadline")
	}

	wGet := &audit154DeadlineWriter{}
	h.ServeHTTP(wGet, httptest.NewRequest(http.MethodGet, "/file.bin", nil))
	etag := wGet.Header().Get("ETag")
	if etag == "" || wGet.body.Len() != len(big) {
		t.Fatalf("GET response etag=%q len=%d, want etag and %d bytes", etag, wGet.body.Len(), len(big))
	}

	w304 := &audit154DeadlineWriter{}
	req304 := httptest.NewRequest(http.MethodGet, "/file.bin", nil)
	req304.Header.Set("If-None-Match", etag)
	h.ServeHTTP(w304, req304)
	if w304.status != http.StatusNotModified || w304.body.Len() != 0 {
		t.Fatalf("304 response = %d len=%d, want 304 len=0", w304.status, w304.body.Len())
	}
	if len(w304.snapshotDeadlines()) == 0 {
		t.Fatal("304 response did not arm a write deadline")
	}
}

type audit164ReaderFromWriter struct {
	hdr           http.Header
	status        int
	buf           bytes.Buffer
	mu            sync.Mutex
	deadlines     []time.Time
	readFromCalls int
	readFromSizes []int64
}

func (w *audit164ReaderFromWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = http.Header{}
	}
	return w.hdr
}
func (w *audit164ReaderFromWriter) WriteHeader(code int) { w.status = code }
func (w *audit164ReaderFromWriter) Write(p []byte) (int, error) {
	return w.buf.Write(p)
}
func (w *audit164ReaderFromWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadlines = append(w.deadlines, t)
	w.mu.Unlock()
	return nil
}
func (w *audit164ReaderFromWriter) ReadFrom(r io.Reader) (int64, error) {
	n, err := io.Copy(&w.buf, r)
	w.mu.Lock()
	w.readFromCalls++
	w.readFromSizes = append(w.readFromSizes, n)
	w.mu.Unlock()
	return n, err
}

// Audit 164 P2-1: writeDeadlineWriter implements io.ReaderFrom in bounded
// 1 MiB slices so the underlying zero-copy path stays in use while the write
// deadline refreshes between chunks.
func TestEdgeReadFromPreservesReaderFromWithRollingRefreshAudit164(t *testing.T) {
	payload := bytes.Repeat([]byte("C"), 2*edgeSendfileChunkBytes+12345)
	path := filepath.Join(t.TempDir(), "large.bin")
	if err := os.WriteFile(path, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	tw := &audit164ReaderFromWriter{}
	w := withWriteDeadline(tw, edgeWriteTimeout)
	n, err := io.Copy(w, f)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(payload)) || tw.buf.Len() != len(payload) || !bytes.Equal(tw.buf.Bytes(), payload) {
		t.Fatalf("copied n=%d buf=%d want=%d, content equal=%v", n, tw.buf.Len(), len(payload), bytes.Equal(tw.buf.Bytes(), payload))
	}
	tw.mu.Lock()
	calls := tw.readFromCalls
	sizes := append([]int64(nil), tw.readFromSizes...)
	deadlines := append([]time.Time(nil), tw.deadlines...)
	tw.mu.Unlock()
	if calls < 3 {
		t.Fatalf("underlying ReaderFrom calls = %d (sizes=%v), want at least 3 bounded slices", calls, sizes)
	}
	var total int64
	for i, size := range sizes {
		if size <= 0 || size > edgeSendfileChunkBytes {
			t.Fatalf("ReaderFrom chunk[%d] size = %d, want 1..%d", i, size, edgeSendfileChunkBytes)
		}
		total += size
	}
	if total != int64(len(payload)) {
		t.Fatalf("ReaderFrom chunks total = %d, want %d", total, len(payload))
	}
	if len(deadlines) < calls {
		t.Fatalf("deadline refreshes = %d, want at least %d (one before each slice)", len(deadlines), calls)
	}
	now := time.Now()
	for i, d := range deadlines {
		if d.Before(now.Add(edgeWriteTimeout-time.Minute)) || d.After(now.Add(edgeWriteTimeout+time.Minute)) {
			t.Fatalf("deadline[%d] = %v, want ~%v from now", i, d, edgeWriteTimeout)
		}
	}
}

// Audit 164 P2-3: artifacts and the registry manifest are opened through held
// *os.Root descriptors with no intermediate symlink/re-open TOCTOU.
func TestArtifactAndManifestNoFollowTOCTOUAudit164(t *testing.T) {
	hexStr := strings.Repeat("ab", 32)
	shard := hexStr[:2]
	casDir := t.TempDir()
	objDir := filepath.Join(casDir, "objects", "sha256", shard)
	if err := os.MkdirAll(objDir, 0o700); err != nil {
		t.Fatal(err)
	}
	objPath := filepath.Join(objDir, hexStr)
	if err := os.WriteFile(objPath, []byte("original-artifact"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, ok := openArtifactFile(casDir, "", hexStr)
	if !ok {
		t.Fatal("openArtifactFile refused valid CAS artifact")
	}
	// Replace the path after the verified fd is held: serving must use the
	// verified descriptor, never re-open the path.
	if err := os.Remove(objPath); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := os.WriteFile(objPath, []byte("replacement-artifact"), 0o600); err != nil {
		f.Close()
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if !serveArtifactFileFD(rec, httptest.NewRequest(http.MethodGet, "/artifact", nil), f) {
		f.Close()
		t.Fatal("serveArtifactFileFD failed on verified descriptor")
	}
	f.Close()
	if got := rec.Body.String(); got != "original-artifact" {
		t.Fatalf("served artifact body = %q, want original-artifact", got)
	}

	// A symlinked intermediate component is refused by ServeArtifactFile.
	outside := t.TempDir()
	outDir := filepath.Join(outside, "sha256", shard)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, hexStr), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(linkRoot, "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "sha256"), filepath.Join(linkRoot, "objects", "sha256")); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	if ServeArtifactFile(rec, httptest.NewRequest(http.MethodGet, "/artifact", nil),
		filepath.Join(linkRoot, "objects", "sha256", shard, hexStr)) {
		t.Fatal("ServeArtifactFile accepted symlinked intermediate directory")
	}
	if _, ok := openArtifactFile(linkRoot, "", hexStr); ok {
		t.Fatal("openArtifactFile accepted symlinked intermediate directory")
	}

	// Manifest symlink and symlinked intermediate directory are refused.
	artDir := t.TempDir()
	manifest := []byte(`{"registry":"` + strings.Repeat("a", 64) + `","pack":{"digest":"sha256:` + hexStr + `","size":11}}`)
	manifestPath := filepath.Join(artDir, RegistryManifestFile)
	if err := os.WriteFile(manifestPath, manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRegistryManifest(artDir, 1234); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	if err := os.Remove(manifestPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(artDir, "target.json"), manifestPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRegistryManifest(artDir, 1234); !errors.Is(err, errManifestMissing) {
		t.Fatalf("symlink manifest error = %v, want errManifestMissing", err)
	}
	realDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(realDir, RegistryManifestFile), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(t.TempDir(), "linked-artifacts")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRegistryManifest(linkDir, 1234); !errors.Is(err, errManifestMissing) {
		t.Fatalf("symlinked artifacts dir error = %v, want errManifestMissing", err)
	}
}
