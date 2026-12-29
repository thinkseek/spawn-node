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
	"syscall"
	"testing"
	"time"
)

type audit175PanicReader struct{}

func (audit175PanicReader) Read([]byte) (int, error) {
	panic("ReadFrom read from an exhausted/negative LimitedReader")
}

type audit175LyingWriter struct {
	hdr http.Header
}

var errAudit175Stop = errors.New("audit175 stop after consuming")

func (w *audit175LyingWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = http.Header{}
	}
	return w.hdr
}
func (w *audit175LyingWriter) WriteHeader(int)             {}
func (w *audit175LyingWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *audit175LyingWriter) SetWriteDeadline(time.Time) error {
	return nil
}
func (w *audit175LyingWriter) ReadFrom(r io.Reader) (int64, error) {
	_, _ = io.Copy(io.Discard, r)
	return 0, errAudit175Stop
}

// Audit 175 P2-5: writeDeadlineWriter.ReadFrom returns immediately for
// N <= 0 (never negative sentinel), and decrements the caller's LimitedReader
// by bytes actually consumed from R rather than bytes written.
func TestEdgeReadFromLimitedReaderAudit175(t *testing.T) {
	for _, n := range []int64{0, -1, -4096} {
		w := withWriteDeadline(&audit164ReaderFromWriter{}, edgeWriteTimeout).(*writeDeadlineWriter)
		lr := &io.LimitedReader{R: audit175PanicReader{}, N: n}
		written, err := w.ReadFrom(lr)
		if written != 0 || err != nil {
			t.Fatalf("ReadFrom(LimitedReader N=%d) = (%d, %v), want (0, nil)", n, written, err)
		}
	}

	payload := bytes.Repeat([]byte("R"), 3*edgeSendfileChunkBytes+321)
	limit := int64(len(payload)) - 7
	lr := &io.LimitedReader{R: bytes.NewReader(payload), N: limit}
	tw := &audit164ReaderFromWriter{}
	w := withWriteDeadline(tw, edgeWriteTimeout).(*writeDeadlineWriter)
	written, err := w.ReadFrom(lr)
	if err != nil {
		t.Fatalf("ReadFrom limited payload: %v", err)
	}
	if written != limit || lr.N != 0 {
		t.Fatalf("ReadFrom limited payload = (%d, lr.N=%d), want (%d, 0)", written, lr.N, limit)
	}
	if tw.buf.Len() != int(limit) || !bytes.Equal(tw.buf.Bytes(), payload[:limit]) {
		t.Fatalf("copied body len=%d, want %d", tw.buf.Len(), limit)
	}

	// A lying ReaderFrom consumes 100 bytes from R but reports written=0 and
	// an error. The caller's LimitedReader must still reflect the 100 bytes
	// consumed from R, not the 0 bytes reported as written.
	src := bytes.Repeat([]byte("S"), 100)
	lrj := &io.LimitedReader{R: bytes.NewReader(src), N: 200}
	wj := withWriteDeadline(&audit175LyingWriter{}, edgeWriteTimeout).(*writeDeadlineWriter)
	written, err = wj.ReadFrom(lrj)
	if written != 0 || !errors.Is(err, errAudit175Stop) {
		t.Fatalf("lying ReadFrom = (%d, %v), want (0, errAudit175Stop)", written, err)
	}
	if lrj.N != 100 {
		t.Fatalf("limited reader remaining after consumed 100/written 0 = %d, want 100", lrj.N)
	}
}

// Audit 175 P2-6: artifact and manifest opens root at their configured store
// directory so symlinked system ancestors work, while symlinks inside the
// store remain refused.
func TestArtifactAndManifestSymlinkedParentRootAudit175(t *testing.T) {
	hexStr := strings.Repeat("ab", 32)
	shard := hexStr[:2]
	realParent := t.TempDir()
	linkParent := filepath.Join(t.TempDir(), "linked-parent")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}
	casDir := filepath.Join(linkParent, "cas")
	artifactsDir := filepath.Join(linkParent, "artifacts")
	casObjDir := filepath.Join(casDir, "objects", "sha256", shard)
	artObjDir := filepath.Join(artifactsDir, "sha256", shard)
	for _, d := range []string{casObjDir, artObjDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	casObj := filepath.Join(casObjDir, hexStr)
	if err := os.WriteFile(casObj, []byte("cas-artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	artObj := filepath.Join(artObjDir, hexStr)
	if err := os.WriteFile(artObj, []byte("art-artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"registry":"` + strings.Repeat("a", 64) + `","pack":{"digest":"sha256:` + hexStr + `","size":11}}`)
	if err := os.WriteFile(filepath.Join(artifactsDir, RegistryManifestFile), manifest, 0o644); err != nil {
		t.Fatal(err)
	}

	if p, ok := ResolveArtifactPath(casDir, "", hexStr); !ok || p != casObj {
		t.Fatalf("ResolveArtifactPath CAS under symlinked parent = (%q, %v), want %q", p, ok, casObj)
	}
	if p, ok := ResolveArtifactPath("", artifactsDir, hexStr); !ok || p != artObj {
		t.Fatalf("ResolveArtifactPath artifacts under symlinked parent = (%q, %v), want %q", p, ok, artObj)
	}
	for _, tc := range []struct {
		casDir, artDir, want string
	}{
		{casDir, "", "cas-artifact"},
		{"", artifactsDir, "art-artifact"},
	} {
		f, ok := openArtifactFile(tc.casDir, tc.artDir, hexStr)
		if !ok {
			t.Fatalf("openArtifactFile(%q, %q) refused valid artifact", tc.casDir, tc.artDir)
		}
		got, rerr := io.ReadAll(f)
		f.Close()
		if rerr != nil || string(got) != tc.want {
			t.Fatalf("openArtifactFile body = (%q, %v), want %q", got, rerr, tc.want)
		}
	}
	rec := httptest.NewRecorder()
	if !ServeArtifactFile(rec, httptest.NewRequest(http.MethodGet, "/artifact", nil), casObj) {
		t.Fatal("ServeArtifactFile refused CAS artifact under symlinked parent")
	}
	if rec.Body.String() != "cas-artifact" {
		t.Fatalf("ServeArtifactFile body = %q, want cas-artifact", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	if !ServeArtifactFile(rec, httptest.NewRequest(http.MethodGet, "/artifact", nil), artObj) {
		t.Fatal("ServeArtifactFile refused artifacts file under symlinked parent")
	}
	if rec.Body.String() != "art-artifact" {
		t.Fatalf("ServeArtifactFile body = %q, want art-artifact", rec.Body.String())
	}
	body, err := LoadRegistryManifest(artifactsDir, 4242)
	if err != nil {
		t.Fatalf("LoadRegistryManifest under symlinked parent: %v", err)
	}
	if !bytes.Contains(body, []byte(`"server_time_ms":4242`)) {
		t.Fatalf("manifest body = %s, want server_time_ms 4242", body)
	}

	// A symlink inside the store is still refused even with a symlinked parent.
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "sha256", shard), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "sha256", shard, hexStr), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	badCas := filepath.Join(linkParent, "bad-cas")
	if err := os.MkdirAll(filepath.Join(badCas, "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "sha256"), filepath.Join(badCas, "objects", "sha256")); err != nil {
		t.Fatal(err)
	}
	if _, ok := ResolveArtifactPath(badCas, "", hexStr); ok {
		t.Fatal("ResolveArtifactPath accepted symlinked objects/sha256 under symlinked parent")
	}
	if _, ok := openArtifactFile(badCas, "", hexStr); ok {
		t.Fatal("openArtifactFile accepted symlinked objects/sha256 under symlinked parent")
	}
	rec = httptest.NewRecorder()
	if ServeArtifactFile(rec, httptest.NewRequest(http.MethodGet, "/artifact", nil),
		filepath.Join(badCas, "objects", "sha256", shard, hexStr)) {
		t.Fatal("ServeArtifactFile accepted symlinked objects/sha256 under symlinked parent")
	}
}

// Audit 175 P2-7: static files are served through a held *os.Root on the
// resolved web root opened with O_NOFOLLOW|O_NONBLOCK and a regular-file
// check, refusing swapped-in symlinks and FIFOs without path re-open.
func TestEdgeStaticRootedNoFollowAndFIFOAudit175(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP_SECRET_LEAK"), 0o600); err != nil {
		t.Fatal(err)
	}
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>spa</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(webDir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	appPath := filepath.Join(webDir, "assets", "app.js")
	if err := os.WriteFile(appPath, []byte("console.log('ok')"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(appPath, filepath.Join(webDir, "app-link.js")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(webDir, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	h := &EdgeHandler{webDir: webDir}
	for _, tc := range []struct {
		path string
		code int
		body string
	}{
		{"/", http.StatusOK, "<html>spa</html>"},
		{"/app-link.js", http.StatusOK, "console.log('ok')"},
		{"/leak.txt", http.StatusForbidden, ""},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != tc.code || (tc.body != "" && rec.Body.String() != tc.body) {
			t.Fatalf("GET %s = %d %q, want %d %q", tc.path, rec.Code, rec.Body.String(), tc.code, tc.body)
		}
		if strings.Contains(rec.Body.String(), "TOP_SECRET_LEAK") {
			t.Fatalf("GET %s leaked outside secret", tc.path)
		}
	}

	// A web root reached through a symlinked ancestor serves normally.
	realBase := t.TempDir()
	if err := os.MkdirAll(filepath.Join(realBase, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realBase, "web", "index.html"), []byte("<html>parent</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkBase := filepath.Join(t.TempDir(), "linked-base")
	if err := os.Symlink(realBase, linkBase); err != nil {
		t.Fatal(err)
	}
	hParent := &EdgeHandler{webDir: filepath.Join(linkBase, "web")}
	recParent := httptest.NewRecorder()
	hParent.ServeHTTP(recParent, httptest.NewRequest(http.MethodGet, "/", nil))
	if recParent.Code != http.StatusOK || recParent.Body.String() != "<html>parent</html>" {
		t.Fatalf("symlinked-parent web root = %d %q", recParent.Code, recParent.Body.String())
	}

	// A FIFO in the web root must never block open or be served.
	fifoDir := t.TempDir()
	fifoPath := filepath.Join(fifoDir, "fifo.bin")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(fifoDir, "index.html"), []byte("<html>fifo</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(webDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.Symlink(secret, filepath.Join(webDir, "leak-direct.txt")); err != nil {
		t.Fatal(err)
	}
	if f, _, err := openStaticRegularFile(root, "leak-direct.txt"); err == nil {
		f.Close()
		t.Fatal("openStaticRegularFile followed a final symlink")
	}
	recFifoDirect := httptest.NewRecorder()
	doneFifoDirect := make(chan struct{})
	go func() {
		hFifo := &EdgeHandler{webDir: webDir}
		hFifo.serveStaticFile(recFifoDirect, httptest.NewRequest(http.MethodGet, "/leak-direct.txt", nil), root, "leak-direct.txt", "leak-direct.txt")
		close(doneFifoDirect)
	}()
	select {
	case <-doneFifoDirect:
	case <-time.After(3 * time.Second):
		t.Fatal("serveStaticFile blocked on swapped-in symlink")
	}
	if recFifoDirect.Code != http.StatusNotFound || strings.Contains(recFifoDirect.Body.String(), "TOP_SECRET_LEAK") {
		t.Fatalf("serveStaticFile symlink response = %d %q, want 404", recFifoDirect.Code, recFifoDirect.Body.String())
	}

	fifoRoot, err := os.OpenRoot(fifoDir)
	if err != nil {
		t.Fatal(err)
	}
	defer fifoRoot.Close()
	doneOpenFifo := make(chan error, 1)
	go func() {
		f, _, oerr := openStaticRegularFile(fifoRoot, "fifo.bin")
		if f != nil {
			f.Close()
		}
		doneOpenFifo <- oerr
	}()
	select {
	case oerr := <-doneOpenFifo:
		if oerr == nil {
			t.Fatal("openStaticRegularFile accepted a FIFO")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("openStaticRegularFile blocked opening a FIFO")
	}
	doneHTTPFifo := make(chan struct{})
	recHTTPFifo := httptest.NewRecorder()
	go func() {
		hFifo := &EdgeHandler{webDir: fifoDir}
		hFifo.ServeHTTP(recHTTPFifo, httptest.NewRequest(http.MethodGet, "/fifo.bin", nil))
		close(doneHTTPFifo)
	}()
	select {
	case <-doneHTTPFifo:
	case <-time.After(3 * time.Second):
		t.Fatal("static handler blocked on FIFO path")
	}
	if recHTTPFifo.Code != http.StatusNotFound {
		t.Fatalf("GET FIFO = %d %q, want 404", recHTTPFifo.Code, recHTTPFifo.Body.String())
	}

	// TOCTOU: once the verified descriptor is held, replacing its path with
	// an escaping symlink cannot change the served bytes or allow reopening.
	f, _, err := openStaticRegularFile(root, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(appPath); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := os.Symlink(secret, appPath); err != nil {
		f.Close()
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(got) != "console.log('ok')" {
		t.Fatalf("held descriptor bytes = (%q, %v), want original app.js", got, err)
	}
	if f2, _, ferr := openStaticRegularFile(root, "assets/app.js"); ferr == nil {
		f2.Close()
		t.Fatal("openStaticRegularFile reopened swapped-in symlink")
	}
}
