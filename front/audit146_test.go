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
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/proto"
)

// Audit 146 P1-2: upstream event names are validated against the safe SSE
// token grammar before framing; invalid names with embedded CR/LF are dropped
// and the formatter never emits them into the event: line.
func TestStreamHubRejectsSSEInjectionEventNameAudit146(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 0, RecordedAtMs: 1000})
	sub := &sseSubscriber{ch: make(chan []byte, 4)}
	hub.mu.Lock()
	hub.subscribers[sub] = struct{}{}
	hub.mu.Unlock()

	hub.IngestMessage(upstreamMsg{Type: "event", ID: 1, EventName: "evil\r\nevent: injected", RecordedAtMs: 1010})
	select {
	case f := <-sub.ch:
		t.Fatalf("invalid event name was framed and delivered: %q", f)
	default:
	}
	if hub.RingLen() != 0 {
		t.Fatalf("invalid event name retained in ring: len=%d", hub.RingLen())
	}

	frame := formatSSEEvent(upstreamMsg{ID: 2, EventName: "evil\r\nevent: injected", RecordedAtMs: 1020})
	if !bytes.HasPrefix(frame, []byte("id: 2\nevent: message\ndata: ")) {
		t.Fatalf("unsafe fallback framing = %q", frame)
	}
	if bytes.ContainsRune(frame, '\r') || bytes.Count(frame, []byte("\n")) != 4 {
		t.Fatalf("formatted frame contains injected line breaks: %q", frame)
	}
	if id, ok := sseFrameEventID(frame); !ok || id != 2 {
		t.Fatalf("sseFrameEventID = (%d, %v), want (2, true)", id, ok)
	}

	hub.IngestMessage(upstreamMsg{Type: "event", ID: 3, EventName: "Turn_completed-1.2:ok", RecordedAtMs: 1030})
	select {
	case f := <-sub.ch:
		if !bytes.Contains(f, []byte("\nevent: Turn_completed-1.2:ok\n")) {
			t.Fatalf("valid event frame = %q", f)
		}
	default:
		t.Fatal("valid event was not delivered")
	}
}

// Audit 146 P2-7: openArtifactFile rejects short digests before slicing
// and refuses symlink components at every level.
func TestOpenArtifactFileShortDigestAndSymlinksAudit146(t *testing.T) {
	for _, short := range []string{"", "a", "ab", "abc", strings.Repeat("a", 63)} {
		if f, ok := openArtifactFile(t.TempDir(), t.TempDir(), short); ok || f != nil {
			if f != nil {
				f.Close()
			}
			t.Fatalf("openArtifactFile(%q) = (%v, %v), want nil/false", short, f, ok)
		}
	}
	hexDigest := strings.Repeat("ab", 32)
	shard := hexDigest[:2]
	writeFile := func(dir string, parts ...string) string {
		p := filepath.Join(append([]string{dir}, parts...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("obj"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	casDir := t.TempDir()
	writeFile(casDir, "objects", "sha256", shard, hexDigest)
	if f, ok := openArtifactFile(casDir, "", hexDigest); !ok {
		t.Fatal("valid CAS openArtifactFile returned false")
	} else {
		got, err := io.ReadAll(f)
		f.Close()
		if err != nil || string(got) != "obj" {
			t.Fatalf("valid CAS content = (%q, %v), want obj", got, err)
		}
	}
	artDir := t.TempDir()
	writeFile(artDir, "sha256", shard, hexDigest)
	if f, ok := openArtifactFile("", artDir, hexDigest); !ok {
		t.Fatal("valid artifacts openArtifactFile returned false")
	} else {
		got, err := io.ReadAll(f)
		f.Close()
		if err != nil || string(got) != "obj" {
			t.Fatalf("valid artifacts content = (%q, %v), want obj", got, err)
		}
	}

	// Symlinked cas objects/component.
	outside := t.TempDir()
	writeFile(outside, "sha256", shard, hexDigest)
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "objects")); err != nil {
		t.Fatal(err)
	}
	if f, ok := openArtifactFile(root, "", hexDigest); ok {
		f.Close()
		t.Fatal("openArtifactFile accepted symlinked objects/")
	}

	// Symlinked objects/sha256.
	outside = t.TempDir()
	writeFile(outside, shard, hexDigest)
	root = t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "objects", "sha256")); err != nil {
		t.Fatal(err)
	}
	if f, ok := openArtifactFile(root, "", hexDigest); ok {
		f.Close()
		t.Fatal("openArtifactFile accepted symlinked objects/sha256")
	}

	// Symlinked shard directory.
	outside = t.TempDir()
	writeFile(outside, hexDigest)
	root = t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "objects", "sha256"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "objects", "sha256", shard)); err != nil {
		t.Fatal(err)
	}
	if f, ok := openArtifactFile(root, "", hexDigest); ok {
		f.Close()
		t.Fatal("openArtifactFile accepted symlinked shard directory")
	}
	if f, ok := openArtifactFile(root, outside, hexDigest); ok {
		f.Close()
		t.Fatal("openArtifactFile accepted symlinked artifacts directory")
	}

	// Symlinked artifacts shard directory.
	outside = t.TempDir()
	writeFile(outside, hexDigest)
	artDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(artDir, "sha256"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(artDir, "sha256", shard)); err != nil {
		t.Fatal(err)
	}
	if f, ok := openArtifactFile("", artDir, hexDigest); ok {
		f.Close()
		t.Fatal("openArtifactFile accepted symlinked artifacts shard directory")
	}

	// Symlinked CAS root itself.
	realRoot := t.TempDir()
	writeFile(realRoot, "objects", "sha256", shard, hexDigest)
	linkRoot := filepath.Join(t.TempDir(), "cas-link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatal(err)
	}
	if f, ok := openArtifactFile(linkRoot, "", hexDigest); ok {
		f.Close()
		t.Fatal("openArtifactFile accepted symlinked CAS root")
	}
}

// Audit 146 P2-7: writeCASObject refuses symlinked objects/sha256 and shard
// directories without writing to the symlink target.
func TestWriteCASObjectRejectsSymlinkParentsAudit146(t *testing.T) {
	payload := []byte("symlink-cas-payload")
	hexDigest := proto.SHA256Hex(payload)
	shard := hexDigest[:2]
	casDir := t.TempDir()
	store, err := cas.Open(casDir)
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()

	if err := os.Symlink(outside, filepath.Join(store.Root, "objects", "sha256")); err != nil {
		t.Fatal(err)
	}
	if _, err := writeCASObject(store.Root, hexDigest, uint64(len(payload)), 1<<20, bytes.NewReader(payload)); !errors.Is(err, cas.ErrNotPlain) {
		t.Fatalf("writeCASObject through symlinked objects/sha256 = %v, want ErrNotPlain", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, shard, hexDigest)); !os.IsNotExist(err) {
		t.Fatalf("writeCASObject wrote through objects/sha256 symlink: %v", err)
	}
	if err := os.Remove(filepath.Join(store.Root, "objects", "sha256")); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(store.Root, "objects", "sha256"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(store.Root, "objects", "sha256", shard)); err != nil {
		t.Fatal(err)
	}
	if _, err := writeCASObject(store.Root, hexDigest, uint64(len(payload)), 1<<20, bytes.NewReader(payload)); !errors.Is(err, cas.ErrNotPlain) {
		t.Fatalf("writeCASObject through symlinked shard = %v, want ErrNotPlain", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, hexDigest)); !os.IsNotExist(err) {
		t.Fatalf("writeCASObject wrote through shard symlink: %v", err)
	}
	if err := os.Remove(filepath.Join(store.Root, "objects", "sha256", shard)); err != nil {
		t.Fatal(err)
	}

	n, err := writeCASObject(store.Root, hexDigest, uint64(len(payload)), 1<<20, bytes.NewReader(payload))
	if err != nil || n != int64(len(payload)) {
		t.Fatalf("writeCASObject plain = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if _, err := os.Lstat(filepath.Join(store.Root, "objects", "sha256", shard, hexDigest)); err != nil {
		t.Fatalf("writeCASObject plain target missing: %v", err)
	}
}

type audit146DeadlineWriter struct {
	hdr       http.Header
	status    int
	body      bytes.Buffer
	deadlines []time.Time
}

func (w *audit146DeadlineWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = http.Header{}
	}
	return w.hdr
}

func (w *audit146DeadlineWriter) WriteHeader(code int) { w.status = code }

func (w *audit146DeadlineWriter) Write(p []byte) (int, error) { return w.body.Write(p) }

func (w *audit146DeadlineWriter) SetWriteDeadline(t time.Time) error {
	w.deadlines = append(w.deadlines, t)
	return nil
}

// Audit 146 P2-10: non-SSE EdgeHandler requests arm a write deadline through
// http.ResponseController; /api/stream SSE stays exempt.
func TestEdgeNonSSEHandlersSetWriteDeadlineAudit146(t *testing.T) {
	h := &EdgeHandler{serveToken: "secret"}
	checkDeadline := func(t *testing.T, w *audit146DeadlineWriter) {
		t.Helper()
		if len(w.deadlines) < 1 {
			t.Fatal("SetWriteDeadline was not called")
		}
		now := time.Now()
		for i, d := range w.deadlines {
			if d.Before(now.Add(edgeWriteTimeout-time.Minute)) || d.After(now.Add(edgeWriteTimeout+time.Minute)) {
				t.Fatalf("write deadline[%d] %v is not ~%v from now", i, d, edgeWriteTimeout)
			}
		}
	}

	wAPI := &audit146DeadlineWriter{}
	h.ServeHTTP(wAPI, httptest.NewRequest(http.MethodGet, "/api/jobs", nil))
	if wAPI.status != http.StatusUnauthorized {
		t.Fatalf("unauthorized /api status = %d, want 401", wAPI.status)
	}
	checkDeadline(t, wAPI)

	wStatic := &audit146DeadlineWriter{}
	h.ServeHTTP(wStatic, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if wStatic.status != http.StatusNotFound {
		t.Fatalf("missing static status = %d, want 404", wStatic.status)
	}
	checkDeadline(t, wStatic)

	wSSE := &audit146DeadlineWriter{}
	h.ServeHTTP(wSSE, httptest.NewRequest(http.MethodGet, "/api/stream", nil))
	if wSSE.status != http.StatusUnauthorized {
		t.Fatalf("unauthorized /api/stream status = %d, want 401", wSSE.status)
	}
	if len(wSSE.deadlines) != 0 {
		t.Fatalf("SSE path set %d edge-level write deadlines, want 0", len(wSSE.deadlines))
	}
}
