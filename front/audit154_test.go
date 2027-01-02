package front

import (
	"bytes"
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
)

// Audit 154 P2-2: edge writes refresh a rolling idle deadline instead of
// arming one absolute request-start deadline; /api/stream stays exempt.
type audit154DeadlineWriter struct {
	hdr       http.Header
	status    int
	body      bytes.Buffer
	mu        sync.Mutex
	deadlines []time.Time
}

func (w *audit154DeadlineWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = http.Header{}
	}
	return w.hdr
}
func (w *audit154DeadlineWriter) WriteHeader(code int)        { w.status = code }
func (w *audit154DeadlineWriter) Write(p []byte) (int, error) { return w.body.Write(p) }
func (w *audit154DeadlineWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadlines = append(w.deadlines, t)
	w.mu.Unlock()
	return nil
}
func (w *audit154DeadlineWriter) snapshotDeadlines() []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Time(nil), w.deadlines...)
}
func TestEdgeRollingWriteDeadlineAudit154(t *testing.T) {
	webDir := t.TempDir()
	big := bytes.Repeat([]byte("A"), 200*1024)
	if err := os.WriteFile(filepath.Join(webDir, "big.bin"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	h := &EdgeHandler{webDir: webDir}
	w := &audit154DeadlineWriter{}
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/big.bin", nil))
	if w.status != http.StatusOK || w.body.Len() != len(big) {
		t.Fatalf("static response = %d len=%d, want 200 len=%d", w.status, w.body.Len(), len(big))
	}
	deadlines := w.snapshotDeadlines()
	if len(deadlines) < 2 {
		t.Fatalf("rolling deadline calls = %d, want several per-chunk refreshes", len(deadlines))
	}
	first := deadlines[0]
	for i, d := range deadlines {
		now := time.Now()
		if d.Before(now.Add(edgeWriteTimeout-time.Minute)) || d.After(now.Add(edgeWriteTimeout+time.Minute)) {
			t.Fatalf("deadline[%d] = %v, want ~%v from now", i, d, edgeWriteTimeout)
		}
	}
	if deadlines[len(deadlines)-1].Before(first) {
		t.Fatalf("deadlines moved backwards: first=%v last=%v", first, deadlines[len(deadlines)-1])
	}
	// A write after a long upstream wait still arms a fresh deadline just
	// before the response body write (never an expired request-entry deadline).
	w2 := &audit154DeadlineWriter{}
	wrapped := withWriteDeadline(w2, 20*time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	if _, err := wrapped.Write([]byte("late-response")); err != nil {
		t.Fatal(err)
	}
	ds := w2.snapshotDeadlines()
	if len(ds) != 1 || !ds[0].After(time.Now().Add(10*time.Millisecond)) {
		t.Fatalf("write after wait deadlines = %v, want one fresh deadline", ds)
	}
	// /api/stream remains exempt from edge-level deadlines.
	hTok := &EdgeHandler{serveToken: "secret"}
	wSSE := &audit154DeadlineWriter{}
	hTok.ServeHTTP(wSSE, httptest.NewRequest(http.MethodGet, "/api/stream", nil))
	if wSSE.status != http.StatusUnauthorized {
		t.Fatalf("unauthorized /api/stream = %d, want 401", wSSE.status)
	}
	if got := len(wSSE.snapshotDeadlines()); got != 0 {
		t.Fatalf("/api/stream set %d edge deadlines, want 0", got)
	}
}

// Audit 154 P2-3: empty or otherwise invalid-safe event_name defaults to
// "message" and still advances cursor/ring; CR/LF control injection is dropped
// explicitly with a counter and cursor advance (never framed).
func TestStreamHubNormalizesEmptyEventNameAudit154(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 0, RecordedAtMs: 1000})
	sub := &sseSubscriber{ch: make(chan []byte, 8)}
	hub.mu.Lock()
	hub.subscribers[sub] = struct{}{}
	hub.mu.Unlock()
	hub.IngestMessage(upstreamMsg{Type: "event", ID: 1, EventName: "", Detail: json.RawMessage(`{}`), RecordedAtMs: 1010})
	select {
	case f := <-sub.ch:
		if !bytes.Contains(f, []byte("\nevent: message\n")) {
			t.Fatalf("empty event_name frame = %q, want event: message", f)
		}
		var payload map[string]any
		line := f[bytes.Index(f, []byte("data: "))+len("data: "):]
		line = bytes.TrimSuffix(bytes.TrimSpace(line), []byte("\n"))
		if err := json.Unmarshal(line, &payload); err != nil {
			t.Fatalf("payload invalid: %v (%q)", err, line)
		}
		if payload["event_name"] != "message" {
			t.Fatalf("payload event_name = %v, want message", payload["event_name"])
		}
	default:
		t.Fatal("empty event_name event was silently dropped")
	}
	hub.mu.Lock()
	if hub.cursorID != 1 || hub.latestID != 1 {
		hub.mu.Unlock()
		t.Fatalf("cursor/latest after empty event_name = %d/%d, want 1/1", hub.cursorID, hub.latestID)
	}
	hub.mu.Unlock()
	hub.IngestMessage(upstreamMsg{Type: "event", ID: 2, EventName: "bad name!", Detail: json.RawMessage(`{}`), RecordedAtMs: 1020})
	select {
	case f := <-sub.ch:
		if !bytes.Contains(f, []byte("\nevent: message\n")) {
			t.Fatalf("invalid safe event_name frame = %q, want event: message", f)
		}
	default:
		t.Fatal("invalid-safe event_name event was silently dropped")
	}
	// CR/LF control injection is still dropped without framing/ringing.
	hub.IngestMessage(upstreamMsg{Type: "event", ID: 3, EventName: "evil\r\nevent: injected", Detail: json.RawMessage(`{}`), RecordedAtMs: 1030})
	select {
	case f := <-sub.ch:
		t.Fatalf("control-char event_name was framed: %q", f)
	default:
	}
	if hub.RingLen() != 2 {
		t.Fatalf("ring len after dropped injection = %d, want 2", hub.RingLen())
	}
	if got := hub.DroppedEvents(); got != 1 {
		t.Fatalf("DroppedEvents = %d, want 1", got)
	}
	hub.mu.Lock()
	cursor := hub.cursorID
	hub.mu.Unlock()
	if cursor != 3 {
		t.Fatalf("cursor after dropped injection = %d, want 3 (no replay stall)", cursor)
	}
}

// Audit 154 P2-10: openArtifactFile + serveArtifactFileFD serves from an
// O_NOFOLLOW-opened fd and refuses symlinks without reading the target.
func TestServeArtifactFileNoFollowAudit154(t *testing.T) {
	dir := t.TempDir()
	realHex := strings.Repeat("aa", 32)
	linkHex := "aa" + strings.Repeat("bb", 31)
	shardDir := filepath.Join(dir, "objects", "sha256", realHex[:2])
	if err := os.MkdirAll(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(shardDir, realHex)
	if err := os.WriteFile(target, []byte("artifact-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(shardDir, linkHex)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if f, ok := openArtifactFile(dir, "", linkHex); ok {
		f.Close()
		t.Fatal("openArtifactFile followed symlink")
	}
	f, ok := openArtifactFile(dir, "", realHex)
	if !ok {
		t.Fatal("openArtifactFile refused regular file")
	}
	defer f.Close()
	rec := httptest.NewRecorder()
	if !serveArtifactFileFD(rec, httptest.NewRequest(http.MethodGet, "/artifact", nil), f) {
		t.Fatal("serveArtifactFileFD refused regular file")
	}
	body, _ := io.ReadAll(rec.Body)
	if string(body) != "artifact-bytes" {
		t.Fatalf("artifact body = %q", body)
	}
}
