package front

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func shortTempSock(t *testing.T, name string) string {
	t.Helper()
	// UNIX socket sun_path limit is ~104 bytes; prefer /tmp when writable since
	// TMPDIR may already be deeply nested.
	base := ""
	if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "sp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func TestValidateCoreSocketAndDialer(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err == nil {
		if err := ValidateCoreSocket(filepath.Join(t.TempDir(), "missing.sock")); err == nil {
			t.Fatal("expected error for missing socket")
		}
	}

	// Regular file must be refused.
	regFile := filepath.Join(t.TempDir(), "not-a-sock")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCoreSocket(regFile); err == nil {
		t.Fatal("expected error for regular file")
	}

	// Valid 0600 unix socket succeeds.
	sock := shortTempSock(t, "core.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCoreSocket(sock); err != nil {
		t.Fatalf("valid 0600 socket failed: %v", err)
	}

	// Symlink to valid socket must be refused (Lstat check).
	sym := shortTempSock(t, "link.sock")
	if err := os.Symlink(sock, sym); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCoreSocket(sym); err == nil {
		t.Fatal("expected symlink refusal")
	}

	// Loose permissions (group/world readable) must be refused.
	if err := os.Chmod(sock, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCoreSocket(sock); err == nil {
		t.Fatal("expected permission refusal for 0640")
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}

	tr := NewCoreTransport(sock)
	if tr.IdleConnTimeout != 30*time.Second {
		t.Fatalf("IdleConnTimeout = %v, want 30s", tr.IdleConnTimeout)
	}
}

func TestCheckZeroDatabaseEnv(t *testing.T) {
	if err := CheckZeroDatabaseEnv([]string{"HOME=/tmp", "XDG_RUNTIME_DIR=/run/user/1000"}); err != nil {
		t.Fatalf("unexpected error on clean env: %v", err)
	}
	for _, env := range []string{
		"SPAWN_DATABASE_URL=postgres://user:pass@localhost/db",
		"DATABASE_URL=postgres://x",
		"custom_database_url=postgres://y",
	} {
		if err := CheckZeroDatabaseEnv([]string{env}); err == nil {
			t.Fatalf("expected refusal for %q", strings.SplitN(env, "=", 2)[0])
		}
	}
}

func TestLockFreeCacheWeakETagAndInvalidation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := NewCache(time.Second)
	c.now = func() time.Time { return now }

	epoch := c.Epoch()
	c.PutIfEpoch("/api/overview", &CachedEntry{
		Status:      200,
		ContentType: "application/json; charset=utf-8",
		ETag:        `W/"abc123"`,
		Body:        []byte(`{"sessions":[]}`),
		FetchedAt:   now,
	}, epoch)

	// Concurrent lock-free readers hit.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, ok := c.Get("/api/overview", AcceptedCacheAge("", c.ttl))
			if !ok || string(got.Body) != `{"sessions":[]}` {
				t.Errorf("concurrent cache read miss: ok=%v", ok)
			}
		}()
	}
	wg.Wait()

	if !WeakETagMatches(`W/"abc123"`, `W/"abc123"`) || !WeakETagMatches(`"abc123"`, `W/"abc123"`) {
		t.Fatal("weak ETag matching failed")
	}
	if AcceptedCacheAge("no-cache", c.ttl) != 0 || AcceptedCacheAge("max-age=0", c.ttl) != 0 {
		t.Fatal("expected cache bypass for no-cache/max-age=0")
	}
	if !IsCacheablePath("/api/sessions/sess_1/pane") || !IsCacheablePath("/api/overview") {
		t.Fatal("expected shared paths cacheable")
	}
	if IsCacheablePath("/api/sessions/sess_1") {
		t.Fatal("session detail path should not be cached")
	}

	// Expiry and epoch invalidation race protection.
	now = now.Add(2 * time.Second)
	if _, ok := c.Get("/api/overview", c.ttl); ok {
		t.Fatal("expected expired entry miss")
	}
	staleEpoch := c.Epoch()
	c.Invalidate()
	c.PutIfEpoch("/api/overview", &CachedEntry{Status: 200, Body: []byte("stale"), FetchedAt: now}, staleEpoch)
	if _, ok := c.Get("/api/overview", c.ttl); ok {
		t.Fatal("stale epoch PutIfEpoch should be discarded after Invalidate")
	}
}

func TestStreamHubRingRollbackGapsAndSlowConsumer(t *testing.T) {
	if StreamRingCapacity < 4096 {
		t.Fatalf("StreamRingCapacity = %d, want >= 4096", StreamRingCapacity)
	}
	cache := NewCache(time.Second)
	epoch := cache.Epoch()
	cache.PutIfEpoch("/api/overview", &CachedEntry{Status: 200, Body: []byte("{}"), FetchedAt: time.Now()}, epoch)

	hub := NewStreamHub(nil, cache)
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 100, RecordedAtMs: 1_795_600_000_000})

	// Rollback sequence skip: 101 -> 104 must NOT trigger resync, MUST invalidate cache.
	hub.IngestMessage(upstreamMsg{
		Type:         "event",
		ID:           101,
		AgentID:      "builder-1",
		SessionID:    "session_a",
		Source:       "hook",
		EventName:    "TurnCompleted",
		Detail:       json.RawMessage(`{"ok":true}`),
		RecordedAtMs: 1_795_600_000_100,
	})
	if _, ok := cache.Get("/api/overview", time.Second); ok {
		t.Fatal("incoming event must invalidate L4 cache")
	}
	hub.IngestMessage(upstreamMsg{
		Type:         "event",
		ID:           104,
		AgentID:      "builder-1",
		SessionID:    "session_a",
		Source:       "bridge",
		EventName:    "ScreenObserved",
		Detail:       json.RawMessage(`{"state":"ready"}`),
		RecordedAtMs: 1_795_600_000_250,
	})

	// Client catching up from ?after=100 gets 101 and 104 without resync.
	srv := httptest.NewServer(http.HandlerFunc(hub.ServeSSE))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/stream?after=100")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	var frames strings.Builder
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			t.Fatal(err)
		}
		frames.WriteString(line)
		if strings.Contains(frames.String(), "event: ready") {
			break
		}
	}
	got := frames.String()
	if strings.Contains(got, "event: resync") {
		t.Fatalf("unexpected resync on normal rollback skip: %s", got)
	}
	if !strings.Contains(got, "id: 101\n") || !strings.Contains(got, "id: 104\n") {
		t.Fatalf("missing replayed frames in SSE output: %s", got)
	}

	// Cursor ahead emits resync.
	aheadResp, err := http.Get(srv.URL + "/api/stream?after=999")
	if err != nil {
		t.Fatal(err)
	}
	defer aheadResp.Body.Close()
	aheadReader := bufio.NewReader(aheadResp.Body)
	var aheadBuf strings.Builder
	for !strings.Contains(aheadBuf.String(), "event: ready") {
		line, err := aheadReader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		aheadBuf.WriteString(line)
	}
	if !strings.Contains(aheadBuf.String(), `"reason":"cursor_ahead"`) {
		t.Fatalf("expected cursor_ahead resync, got: %s", aheadBuf.String())
	}

	// Fill a slow subscriber past ClientBufferSize -> publisher disconnects slow consumer cleanly.
	slowSub := &sseSubscriber{ch: make(chan []byte, ClientBufferSize)}
	hub.mu.Lock()
	hub.subscribers[slowSub] = struct{}{}
	hub.mu.Unlock()
	for i := 0; i < ClientBufferSize+5; i++ {
		hub.IngestMessage(upstreamMsg{
			Type:         "event",
			ID:           uint64(200 + i),
			AgentID:      "builder-1",
			SessionID:    "session_a",
			Source:       "bridge",
			EventName:    "HeartBeat",
			Detail:       json.RawMessage(`{}`),
			RecordedAtMs: 1_795_600_001_000 + int64(i),
		})
	}
	hub.mu.Lock()
	_, stillPresent := hub.subscribers[slowSub]
	hub.mu.Unlock()
	if stillPresent {
		t.Fatal("expected slow consumer to be evicted")
	}
}

func TestStreamHubReconnectDoesNotSkipUnconsumedReplay(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	attempt := 0
	secondDone := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempt++
		n := attempt
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/x-ndjson")
		fl, _ := w.(http.Flusher)
		switch n {
		case 1:
			// Upstream announces latest_id=43 with 3 replay lines, then drops after event 41.
			_, _ = io.WriteString(w, `{"type":"ready","latest_id":43,"recorded_at_ms":430,"replayed":3}`+"\n")
			_, _ = io.WriteString(w, `{"type":"event","id":41,"event_name":"TurnCompleted","recorded_at_ms":410}`+"\n")
			if fl != nil {
				fl.Flush()
			}
		case 2:
			// Must reconnect at after=41&after_ts=410 (never after=43).
			_, _ = io.WriteString(w, `{"type":"ready","latest_id":43,"recorded_at_ms":430,"replayed":2}`+"\n")
			_, _ = io.WriteString(w, `{"type":"event","id":42,"event_name":"TurnCompleted","recorded_at_ms":420}`+"\n")
			_, _ = io.WriteString(w, `{"type":"event","id":43,"event_name":"TurnCompleted","recorded_at_ms":430}`+"\n")
			// Keepalive hb and a subsequent reconnect ready with replayed=0 must not jump past 43.
			_, _ = io.WriteString(w, `{"type":"hb","latest_id":99,"recorded_at_ms":990}`+"\n")
			if fl != nil {
				fl.Flush()
			}
		case 3:
			// Announce latest_id=9000 with replayed=0, then drop before any event/resync.
			_, _ = io.WriteString(w, `{"type":"ready","latest_id":9000,"recorded_at_ms":9000,"replayed":0}`+"\n")
			if fl != nil {
				fl.Flush()
			}
		default:
			_, _ = io.WriteString(w, `{"type":"ready","latest_id":9000,"recorded_at_ms":9000,"replayed":0}`+"\n")
			if fl != nil {
				fl.Flush()
			}
			if n == 4 {
				close(secondDone)
			}
			<-r.Context().Done()
		}
	}))
	defer srv.Close()

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	hub := NewStreamHub(tr, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		hub.Run(ctx)
	}()

	select {
	case <-secondDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reconnect attempts")
	}
	cancel()
	<-done

	mu.Lock()
	gotQueries := append([]string(nil), queries...)
	mu.Unlock()
	if len(gotQueries) < 4 {
		t.Fatalf("got queries %v, want >= 4", gotQueries)
	}
	if gotQueries[0] != "tail=500" || gotQueries[1] != "after=41&after_ts=410" || gotQueries[2] != "after=43&after_ts=430" || gotQueries[3] != "after=43&after_ts=430" {
		t.Fatalf("reconnect queries = %v, want [tail=500 after=41&after_ts=410 after=43&after_ts=430 after=43&after_ts=430]", gotQueries)
	}

	hub.mu.Lock()
	defer hub.mu.Unlock()
	if hub.cursorID != 43 || hub.cursorTsMs != 430 {
		t.Fatalf("upstream cursor jumped prematurely: cursorID=%d cursorTsMs=%d, want 43/430", hub.cursorID, hub.cursorTsMs)
	}
	var gotIDs []uint64
	for i := 0; i < hub.ringCount; i++ {
		gotIDs = append(gotIDs, hub.ring[(hub.ringStart+i)%len(hub.ring)].ID)
	}
	if !reflect.DeepEqual(gotIDs, []uint64{41, 42, 43}) {
		t.Fatalf("ring event IDs = %v, want [41 42 43]", gotIDs)
	}
}

func TestStreamHubDownstreamReadyCursorAndExplicitZeroResync(t *testing.T) {
	// 1. After ready(latest_id=100, replayed=2) and before replay events arrive,
	// downstream ?after=100 must NOT get cursor_ahead with latest_event_id=0.
	hub := NewStreamHub(nil, nil)
	var readyMsg upstreamMsg
	if err := json.Unmarshal([]byte(`{"type":"ready","latest_id":100,"recorded_at_ms":1000,"replayed":2}`), &readyMsg); err != nil {
		t.Fatal(err)
	}
	hub.IngestMessage(readyMsg)

	srv := httptest.NewServer(http.HandlerFunc(hub.ServeSSE))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/stream?after=100")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	var frames strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		frames.WriteString(line)
		if strings.Contains(frames.String(), "event: ready") && strings.HasPrefix(line, "data: ") {
			break
		}
	}
	got := frames.String()
	if strings.Contains(got, "cursor_ahead") {
		t.Fatalf("unexpected cursor_ahead during startup replay: %s", got)
	}
	if !strings.Contains(got, `"latest_event_id":100`) {
		t.Fatalf("expected latest_event_id:100 in ready frame, got: %s", got)
	}

	// Pending replay events <= subscriber's after cursor (99, 100) must be filtered out;
	// only event 101 should reach the ?after=100 subscriber.
	hub.IngestMessage(upstreamMsg{Type: "event", ID: 99, EventName: "e", RecordedAtMs: 990})
	hub.IngestMessage(upstreamMsg{Type: "event", ID: 100, EventName: "e", RecordedAtMs: 1000})
	hub.IngestMessage(upstreamMsg{Type: "event", ID: 101, EventName: "e", RecordedAtMs: 1010})
	var nextFrame strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		nextFrame.WriteString(line)
		if strings.HasPrefix(line, "data: ") {
			break
		}
	}
	if strings.Contains(nextFrame.String(), "id: 99\n") || strings.Contains(nextFrame.String(), "id: 100\n") || !strings.Contains(nextFrame.String(), "id: 101\n") {
		t.Fatalf("expected only event 101 for ?after=100 subscriber, got: %s", nextFrame.String())
	}

	// 2. Explicit JSON resync to latest_id=0 resets cursor so next reconnect uses tail=500.
	var mu sync.Mutex
	var queries []string
	secondReady := make(chan struct{})
	attempt := 0
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempt++
		n := attempt
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-ndjson")
		fl, _ := w.(http.Flusher)
		if n == 1 {
			_, _ = io.WriteString(w, `{"type":"ready","latest_id":43,"recorded_at_ms":430,"replayed":0}`+"\n")
			_, _ = io.WriteString(w, `{"type":"resync","reason":"stream_reset","latest_id":0,"recorded_at_ms":0}`+"\n")
			if fl != nil {
				fl.Flush()
			}
			return
		}
		_, _ = io.WriteString(w, `{"type":"ready","latest_id":0,"recorded_at_ms":0,"replayed":0}`+"\n")
		if fl != nil {
			fl.Flush()
		}
		if n == 2 {
			close(secondReady)
		}
		<-r.Context().Done()
	}))
	defer upSrv.Close()

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, upSrv.Listener.Addr().String())
		},
	}
	rhub := NewStreamHub(tr, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rhub.Run(ctx)
	}()
	select {
	case <-secondReady:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reconnect after zero resync")
	}
	cancel()
	<-done

	mu.Lock()
	gotQ := append([]string(nil), queries...)
	mu.Unlock()
	if len(gotQ) < 2 || gotQ[0] != "tail=500" || gotQ[1] != "tail=500" {
		t.Fatalf("reconnect queries after explicit zero resync = %v, want [tail=500 tail=500]", gotQ)
	}
	rhub.mu.Lock()
	defer rhub.mu.Unlock()
	if rhub.latestID != 0 || rhub.cursorID != 0 || rhub.cursorTsMs != 0 || rhub.lastRecorded != 0 {
		t.Fatalf("state after zero resync = latest:%d cursor:%d ts:%d last:%d, want all 0",
			rhub.latestID, rhub.cursorID, rhub.cursorTsMs, rhub.lastRecorded)
	}
}

func TestEdgeHTTPIntegrationWithMockUDSCore(t *testing.T) {
	sock := shortTempSock(t, "core.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}

	var overviewHits int
	var gotProbeIdemKey string
	var gotBodyLen int64
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1","build":"test","schema":1,"epoch":"e1","latest_id":1}`)
	})
	mux.HandleFunc("/ipc/v1/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, "{\"type\":\"ready\",\"latest_id\":1,\"recorded_at_ms\":1000,\"replayed\":0}\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		<-r.Context().Done()
	})
	mux.HandleFunc("/api/overview", func(w http.ResponseWriter, r *http.Request) {
		overviewHits++
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `W/"ov-1"`)
		_, _ = fmt.Fprintf(w, `{"hits":%d}`, overviewHits)
	})
	mux.HandleFunc("/api/master/message", func(w http.ResponseWriter, r *http.Request) {
		gotProbeIdemKey = r.Header.Get("Idempotency-Key")
		gotBodyLen = r.ContentLength
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"writable":true}`)
	})

	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	edge, err := NewEdgeHandler(Config{CoreSock: sock, CacheTTL: 5 * time.Second, AllowInsecureLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	edgeSrv := httptest.NewServer(edge)
	defer edgeSrv.Close()

	// First GET hits core, returns ETag.
	r1, err := http.Get(edgeSrv.URL + "/api/overview")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	r1.Body.Close()
	if r1.StatusCode != 200 || !strings.Contains(string(b1), `"hits":1`) {
		t.Fatalf("first overview = %d %s", r1.StatusCode, b1)
	}
	etag := r1.Header.Get("ETag")

	// Conditional GET hits L4 cache -> 304 without calling core again.
	req2, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/api/overview", nil)
	req2.Header.Set("If-None-Match", etag)
	r2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 304 || overviewHits != 1 {
		t.Fatalf("second conditional GET: status=%d hits=%d", r2.StatusCode, overviewHits)
	}

	// Probe POST injects Idempotency-Key & explicit Content-Length over UDS.
	pr, err := http.Post(edgeSrv.URL+"/api/master/message", "application/json", strings.NewReader(`{"probe":true}`))
	if err != nil {
		t.Fatal(err)
	}
	pr.Body.Close()
	if pr.StatusCode != 200 || gotProbeIdemKey == "" || gotBodyLen != int64(len(`{"probe":true}`)) {
		t.Fatalf("probe forward failed: status=%d key=%q len=%d", pr.StatusCode, gotProbeIdemKey, gotBodyLen)
	}
}

func TestMirroredIPCManifestMatchesFixtures(t *testing.T) {
	dir := filepath.Join("..", "testdata", "spawn-ipc-v1")
	raw, err := os.ReadFile(filepath.Join(dir, "MANIFEST.sha256"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	listed := make([]string, 0)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		wantHex, name, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("bad manifest line: %q", line)
		}
		listed = append(listed, name)
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if gotHex := hex.EncodeToString(sum[:]); gotHex != wantHex {
			t.Fatalf("%s sha256 mismatch: %s vs %s", name, gotHex, wantHex)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	actual := make([]string, 0)
	for _, e := range entries {
		if e.Name() != "MANIFEST.sha256" {
			actual = append(actual, e.Name())
		}
	}
	sort.Strings(listed)
	sort.Strings(actual)
	if !reflect.DeepEqual(listed, actual) {
		t.Fatalf("manifest mismatch: %v vs %v", listed, actual)
	}
}

func TestEdgeServeStaticSymlinkConfinement(t *testing.T) {
	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOP_SECRET_LEAK"), 0o600); err != nil {
		t.Fatal(err)
	}

	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>spa</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(webDir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "assets", "app.js"), []byte("console.log('ok')"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Valid symlink inside webDir -> allowed.
	if err := os.Symlink(filepath.Join(webDir, "assets", "app.js"), filepath.Join(webDir, "app-link.js")); err != nil {
		t.Fatal(err)
	}
	// Escaping symlinks (file, directory, broken) -> forbidden 403.
	if err := os.Symlink(secretFile, filepath.Join(webDir, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(webDir, "leakdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "does-not-exist"), filepath.Join(webDir, "broken-escape")); err != nil {
		t.Fatal(err)
	}

	h := &EdgeHandler{webDir: webDir}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Normal file & in-root symlink succeed.
	for _, tc := range []struct {
		path, want string
	}{
		{"/", "<html>spa</html>"},
		{"/assets/app.js", "console.log('ok')"},
		{"/app-link.js", "console.log('ok')"},
		{"/spa-route/123", "<html>spa</html>"},
		{"/../../etc/passwd", "<html>spa</html>"}, // Clean("/") stops traversal inside webDir -> SPA fallback
	} {
		resp, err := http.Get(srv.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(b) != tc.want {
			t.Fatalf("GET %s = %d %q, want 200 %q", tc.path, resp.StatusCode, b, tc.want)
		}
	}

	// Escaping symlinks are rejected with 403 and never leak outside data.
	for _, escPath := range []string{"/leak.txt", "/leakdir/secret.txt", "/leakdir/missing.txt", "/broken-escape"} {
		resp, err := http.Get(srv.URL + escPath)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s = %d (%s), want 403", escPath, resp.StatusCode, b)
		}
		if strings.Contains(string(b), "TOP_SECRET_LEAK") {
			t.Fatalf("GET %s leaked outside secret!", escPath)
		}
	}

	// If index.html itself is an escaping symlink, fallback also refuses with 403.
	_ = os.Remove(filepath.Join(webDir, "index.html"))
	if err := os.Symlink(secretFile, filepath.Join(webDir, "index.html")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(srv.URL + "/any")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || strings.Contains(string(b), "TOP_SECRET_LEAK") {
		t.Fatalf("escaping index.html = %d (%s), want 403 without secret", resp.StatusCode, b)
	}
}

func TestEdgeServeTokenGuardAndNonLoopbackRefusal(t *testing.T) {
	if !IsLoopbackListenAddr("127.0.0.1:8787") || !IsLoopbackListenAddr("[::1]:8787") || !IsLoopbackListenAddr("localhost:8787") {
		t.Fatal("expected explicit loopback addresses to return true")
	}
	for _, nonLoop := range []string{"0.0.0.0:8787", "[::]:8787", ":8787", "192.168.1.50:8787"} {
		if IsLoopbackListenAddr(nonLoop) {
			t.Fatalf("expected non-loopback for %q", nonLoop)
		}
		err := ListenAndServe(context.Background(), Config{
			CoreSock:      "/tmp/unused.sock",
			ListenAddr:    nonLoop,
			SkipStartPing: true,
		})
		if err == nil || !strings.Contains(err.Error(), "SPAWN_SERVE_TOKEN") {
			t.Fatalf("ListenAndServe(%q) without token err = %v, want SPAWN_SERVE_TOKEN refusal", nonLoop, err)
		}
	}

	if err := ValidateServeToken("bad token with space"); err == nil {
		t.Fatal("expected whitespace token rejection")
	}

	sock := shortTempSock(t, "core-auth.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)

	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, "{\"type\":\"ready\",\"latest_id\":1,\"recorded_at_ms\":1000,\"replayed\":0}\n")
		<-r.Context().Done()
	})
	mux.HandleFunc("/api/overview", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	webDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("public-ui"), 0o644)

	const secretToken = "edge-secret-token-42"
	edge, err := NewEdgeHandler(Config{CoreSock: sock, WebDir: webDir, ServeToken: secretToken})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	srv := httptest.NewServer(edge)
	defer srv.Close()

	// Static files stay accessible without token.
	staticResp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	staticResp.Body.Close()
	if staticResp.StatusCode != http.StatusOK {
		t.Fatalf("static GET = %d, want 200", staticResp.StatusCode)
	}

	// API requests without or with wrong token -> 401.
	for _, auth := range []string{"", "Bearer wrong", "Basic ZWRnZQ=="} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/overview", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("auth %q status = %d, want 401", auth, resp.StatusCode)
		}
	}
	sseNoAuth, err := http.Get(srv.URL + "/api/stream")
	if err != nil {
		t.Fatal(err)
	}
	sseNoAuth.Body.Close()
	if sseNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/api/stream without token = %d, want 401", sseNoAuth.StatusCode)
	}

	// Correct Bearer header passes.
	okReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/overview", nil)
	okReq.Header.Set("Authorization", "Bearer "+secretToken)
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("valid Bearer GET = %d, want 200", okResp.StatusCode)
	}

	// ?token= works for EventSource SSE.
	sseAuth, err := http.Get(srv.URL + "/api/stream?token=" + secretToken)
	if err != nil {
		t.Fatal(err)
	}
	sseAuth.Body.Close()
	if sseAuth.StatusCode != http.StatusOK {
		t.Fatalf("/api/stream with ?token = %d, want 200", sseAuth.StatusCode)
	}
}

func TestEdgeServeStaticPWAHeadersAndNoAssetFallback(t *testing.T) {
	webDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(webDir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"index.html":           "<html>spawn</html>",
		"sw.js":                `self.addEventListener("fetch", () => {});`,
		"manifest.webmanifest": `{"name":"Spawn","start_url":"/","display":"standalone"}`,
		"icon.svg":             `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"></svg>`,
		"assets/index-abc.js":  `console.log("asset");`,
	}
	for rel, body := range files {
		if err := os.WriteFile(filepath.Join(webDir, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	h := &EdgeHandler{webDir: webDir}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Exact PWA assets return exact Content-Type, Cache-Control: no-cache, weak ETag, and 304 on If-None-Match.
	for _, tc := range []struct {
		reqPath     string
		wantType    string
		wantBodySub string
	}{
		{"/sw.js", "application/javascript; charset=utf-8", `addEventListener("fetch"`},
		{"/sw.js?v=2", "application/javascript; charset=utf-8", `addEventListener("fetch"`},
		{"/manifest.webmanifest", "application/manifest+json", `"start_url":"/"`},
		{"/icon.svg", "image/svg+xml", `<svg`},
	} {
		resp, err := http.Get(srv.URL + tc.reqPath)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", tc.reqPath, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != tc.wantType {
			t.Fatalf("GET %s Content-Type = %q, want %q", tc.reqPath, got, tc.wantType)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("GET %s Cache-Control = %q, want no-cache", tc.reqPath, got)
		}
		etag := resp.Header.Get("ETag")
		if !strings.HasPrefix(etag, `W/"`) || !strings.HasSuffix(etag, `"`) {
			t.Fatalf("GET %s ETag = %q, want weak ETag W/\"...\"", tc.reqPath, etag)
		}
		if !strings.Contains(string(b), tc.wantBodySub) || strings.Contains(string(b), "<html>spawn</html>") {
			t.Fatalf("GET %s body unexpected: %q", tc.reqPath, b)
		}

		// Conditional requests with exact weak tag, unprefixed tag, comma list, and * -> 304.
		strongForm := strings.TrimPrefix(etag, "W/")
		for _, inm := range []string{etag, strongForm, `"other", ` + etag, "*"} {
			req, _ := http.NewRequest(http.MethodGet, srv.URL+tc.reqPath, nil)
			req.Header.Set("If-None-Match", inm)
			cResp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			cb, _ := io.ReadAll(cResp.Body)
			cResp.Body.Close()
			if cResp.StatusCode != http.StatusNotModified || len(cb) != 0 {
				t.Fatalf("GET %s If-None-Match=%q = %d (%dB), want 304 empty", tc.reqPath, inm, cResp.StatusCode, len(cb))
			}
			if got := cResp.Header.Get("Cache-Control"); got != "no-cache" {
				t.Fatalf("304 %s Cache-Control = %q, want no-cache", tc.reqPath, got)
			}
			if got := cResp.Header.Get("ETag"); got != etag {
				t.Fatalf("304 %s ETag = %q, want %q", tc.reqPath, got, etag)
			}
		}

		// Mismatched If-None-Match returns 200.
		missReq, _ := http.NewRequest(http.MethodGet, srv.URL+tc.reqPath, nil)
		missReq.Header.Set("If-None-Match", `W/"0000000000000000"`)
		missResp, err := http.DefaultClient.Do(missReq)
		if err != nil {
			t.Fatal(err)
		}
		missResp.Body.Close()
		if missResp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s mismatched ETag = %d, want 200", tc.reqPath, missResp.StatusCode)
		}

		// HEAD returns headers and empty body.
		headResp, err := http.Head(srv.URL + tc.reqPath)
		if err != nil {
			t.Fatal(err)
		}
		hb, _ := io.ReadAll(headResp.Body)
		headResp.Body.Close()
		if headResp.StatusCode != http.StatusOK || len(hb) != 0 || headResp.Header.Get("ETag") != etag {
			t.Fatalf("HEAD %s = %d len=%d etag=%q", tc.reqPath, headResp.StatusCode, len(hb), headResp.Header.Get("ETag"))
		}
	}

	// Hashed Vite assets get immutable Cache-Control + text/javascript + weak ETag + 304.
	assetResp, err := http.Get(srv.URL + "/assets/index-abc.js")
	if err != nil {
		t.Fatal(err)
	}
	assetResp.Body.Close()
	if assetResp.StatusCode != http.StatusOK ||
		assetResp.Header.Get("Content-Type") != "text/javascript; charset=utf-8" ||
		assetResp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" ||
		!strings.HasPrefix(assetResp.Header.Get("ETag"), `W/"`) {
		t.Fatalf("asset headers unexpected: status=%d ct=%q cc=%q etag=%q",
			assetResp.StatusCode, assetResp.Header.Get("Content-Type"), assetResp.Header.Get("Cache-Control"), assetResp.Header.Get("ETag"))
	}

	// Missing asset/PWA paths MUST return 404 and NEVER fall back to index.html.
	for _, missingPath := range []string{
		"/missing.webmanifest",
		"/assets/sw.js",
		"/assets/missing.js",
		"/assets/no-ext",
		"/assets/",
		"/sw.js/",
		"/missing.svg",
		"/missing.js",
	} {
		resp, err := http.Get(srv.URL + missingPath)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d (%s), want 404", missingPath, resp.StatusCode, b)
		}
		if strings.Contains(string(b), "<html>spawn</html>") {
			t.Fatalf("GET %s fell back to index.html", missingPath)
		}
	}

	// Extensionless SPA route still falls back to index.html with no-cache + weak ETag.
	spaResp, err := http.Get(srv.URL + "/sessions/sess_123")
	if err != nil {
		t.Fatal(err)
	}
	sb, _ := io.ReadAll(spaResp.Body)
	spaResp.Body.Close()
	if spaResp.StatusCode != http.StatusOK || string(sb) != "<html>spawn</html>" || spaResp.Header.Get("Cache-Control") != "no-cache" || !strings.HasPrefix(spaResp.Header.Get("ETag"), `W/"`) {
		t.Fatalf("SPA fallback unexpected: status=%d cc=%q etag=%q body=%q", spaResp.StatusCode, spaResp.Header.Get("Cache-Control"), spaResp.Header.Get("ETag"), sb)
	}

	// Missing PWA file itself returns 404 even when index.html exists.
	if err := os.Remove(filepath.Join(webDir, "sw.js")); err != nil {
		t.Fatal(err)
	}
	missSW, err := http.Get(srv.URL + "/sw.js")
	if err != nil {
		t.Fatal(err)
	}
	missSWB, _ := io.ReadAll(missSW.Body)
	missSW.Body.Close()
	if missSW.StatusCode != http.StatusNotFound || strings.Contains(string(missSWB), "<html>spawn</html>") {
		t.Fatalf("missing /sw.js = %d (%s), want 404 without SPA fallback", missSW.StatusCode, missSWB)
	}
}

func TestCacheMaxBytesDeterministicEvictionAndOversizedSkip(t *testing.T) {
	defCache := NewCache(time.Second)
	if defCache.MaxBytes() != DefaultCacheMaxBytes {
		t.Fatalf("default MaxBytes = %d, want %d", defCache.MaxBytes(), DefaultCacheMaxBytes)
	}

	now := time.Unix(1_795_600_000, 0)
	c := NewCacheWithMaxBytes(10*time.Second, 1024)
	c.now = func() time.Time { return now }
	if c.MaxEntryBytes() != 256 {
		t.Fatalf("MaxEntryBytes = %d, want 256", c.MaxEntryBytes())
	}

	payload := strings.Repeat("a", 200)
	for i := 1; i <= 6; i++ {
		key := fmt.Sprintf("/api/k%d", i)
		c.PutIfEpoch(key, &CachedEntry{
			Status:      http.StatusOK,
			ContentType: "application/json",
			ETag:        fmt.Sprintf(`W/"%d"`, i),
			Body:        []byte(payload),
			FetchedAt:   now.Add(time.Duration(i) * time.Millisecond),
		}, c.Epoch())
	}
	if c.Bytes() > c.MaxBytes() {
		t.Fatalf("cache bytes %d exceeded MaxBytes %d", c.Bytes(), c.MaxBytes())
	}
	if _, ok := c.Get("/api/k1", 10*time.Second); ok {
		t.Fatal("oldest entry /api/k1 should have been evicted")
	}
	if _, ok := c.Get("/api/k2", 10*time.Second); ok {
		t.Fatal("second oldest entry /api/k2 should have been evicted")
	}
	if _, ok := c.Get("/api/k6", 10*time.Second); !ok {
		t.Fatal("newest entry /api/k6 should remain cached")
	}

	// Single oversized entry (> maxEntryBytes) must be skipped without evicting retained keys.
	beforeLen := c.Len()
	beforeBytes := c.Bytes()
	c.PutIfEpoch("/api/overview", &CachedEntry{
		Status:      http.StatusOK,
		ContentType: "application/json",
		ETag:        `W/"big"`,
		Body:        []byte(strings.Repeat("b", 400)),
		FetchedAt:   now.Add(10 * time.Millisecond),
	}, c.Epoch())
	if _, ok := c.Get("/api/overview", 10*time.Second); ok {
		t.Fatal("oversized entry must not be cached")
	}
	if c.Len() != beforeLen || c.Bytes() != beforeBytes {
		t.Fatalf("oversized skip altered cache state: len=%d bytes=%d, want %d/%d", c.Len(), c.Bytes(), beforeLen, beforeBytes)
	}

	// EdgeHandler passes through uncacheable oversized upstream responses normally with HTTP 200.
	sock := shortTempSock(t, "cache-oversized.sock")
	bigBody := fmt.Sprintf(`{"sessions":[],"pad":%q}`, strings.Repeat("z", 400))
	var upstreamHits int
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, `{"type":"ready","latest_id":1,"recorded_at_ms":1}`+"\n")
	})
	mux.HandleFunc("/api/overview", func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("ETag", `W/"ov-big"`)
		_, _ = io.WriteString(w, bigBody)
	})
	us := &http.Server{Handler: mux}
	go func() { _ = us.Serve(ln) }()
	defer us.Close()

	edge, err := NewEdgeHandler(Config{CoreSock: sock, CacheMaxBytes: 512, AllowInsecureLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	srv := httptest.NewServer(edge)
	defer srv.Close()

	for i := 0; i < 2; i++ {
		resp, err := http.Get(srv.URL + "/api/overview")
		if err != nil {
			t.Fatal(err)
		}
		gotBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(gotBody) != bigBody {
			t.Fatalf("passthrough #%d status=%d len=%d, want 200/%d", i+1, resp.StatusCode, len(gotBody), len(bigBody))
		}
	}
	if upstreamHits != 2 || edge.Cache().Len() != 0 {
		t.Fatalf("expected 2 uncached upstream hits and 0 cached entries, got hits=%d len=%d", upstreamHits, edge.Cache().Len())
	}
}

func TestStreamHubMaxRingBytesEvictionAndResync(t *testing.T) {
	defHub := NewStreamHub(nil, nil)
	if defHub.MaxRingBytes() != DefaultMaxRingBytes {
		t.Fatalf("default MaxRingBytes = %d, want %d", defHub.MaxRingBytes(), DefaultMaxRingBytes)
	}

	hub := NewStreamHubWithMaxBytes(nil, nil, 900)
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 0, RecordedAtMs: 1_795_600_000_000})

	detail := fmt.Sprintf(`{"pad":%q}`, strings.Repeat("x", 180))
	for i := 1; i <= 6; i++ {
		hub.IngestMessage(upstreamMsg{
			Type:         "event",
			ID:           uint64(i),
			AgentID:      "builder-1",
			SessionID:    "session_a",
			Source:       "hook",
			EventName:    "TurnCompleted",
			Detail:       json.RawMessage(detail),
			RecordedAtMs: 1_795_600_000_000 + int64(i*10),
		})
	}

	if hub.RingBytes() > hub.MaxRingBytes() {
		t.Fatalf("RingBytes = %d exceeded MaxRingBytes %d", hub.RingBytes(), hub.MaxRingBytes())
	}
	hub.mu.Lock()
	ringBaseID := hub.ringBaseID
	tailTruncated := hub.tailTruncated
	oldestID := hub.ring[hub.ringStart].ID
	ringCount := hub.ringCount
	hub.mu.Unlock()
	if !tailTruncated || ringBaseID == 0 || ringCount >= 6 {
		t.Fatalf("expected byte-cap eviction: tailTruncated=%v ringBaseID=%d ringCount=%d", tailTruncated, ringBaseID, ringCount)
	}

	srv := httptest.NewServer(http.HandlerFunc(hub.ServeSSE))
	defer srv.Close()

	// Behind eviction watermark -> clean resync frame (no silent drop).
	reqBehind, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/stream", nil)
	reqBehind.Header.Set("Last-Event-ID", "1")
	respBehind, err := http.DefaultClient.Do(reqBehind)
	if err != nil {
		t.Fatal(err)
	}
	defer respBehind.Body.Close()
	rBehind := bufio.NewReader(respBehind.Body)
	var behindBuf strings.Builder
	for !strings.Contains(behindBuf.String(), "event: ready") {
		line, err := rBehind.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		behindBuf.WriteString(line)
	}
	if !strings.Contains(behindBuf.String(), "event: resync\n") || !strings.Contains(behindBuf.String(), `"reason":"behind"`) {
		t.Fatalf("expected behind resync for evicted Last-Event-ID=1, got: %s", behindBuf.String())
	}

	// Cursor at oldest retained ID replays remaining events without resync.
	reqCatchup, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/stream", nil)
	reqCatchup.Header.Set("Last-Event-ID", fmt.Sprintf("%d", oldestID))
	respCatchup, err := http.DefaultClient.Do(reqCatchup)
	if err != nil {
		t.Fatal(err)
	}
	defer respCatchup.Body.Close()
	rCatchup := bufio.NewReader(respCatchup.Body)
	var catchBuf strings.Builder
	for !strings.Contains(catchBuf.String(), "event: ready") {
		line, err := rCatchup.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		catchBuf.WriteString(line)
	}
	if strings.Contains(catchBuf.String(), "event: resync") {
		t.Fatalf("unexpected resync for retained cursor %d: %s", oldestID, catchBuf.String())
	}
	if !strings.Contains(catchBuf.String(), "id: 6\n") {
		t.Fatalf("expected event 6 catch-up from retained cursor %d, got: %s", oldestID, catchBuf.String())
	}

	// Single event exceeding maxRingBytes is evicted cleanly and advances ringBaseID.
	giantDetail := fmt.Sprintf(`{"pad":%q}`, strings.Repeat("y", 1200))
	hub.IngestMessage(upstreamMsg{
		Type:         "event",
		ID:           99,
		AgentID:      "builder-1",
		SessionID:    "session_a",
		Source:       "hook",
		EventName:    "TurnCompleted",
		Detail:       json.RawMessage(giantDetail),
		RecordedAtMs: 1_795_600_001_000,
	})
	if hub.RingLen() != 0 || hub.RingBytes() != 0 {
		t.Fatalf("expected giant event to leave ring empty, got len=%d bytes=%d", hub.RingLen(), hub.RingBytes())
	}
	reqGiant, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/stream", nil)
	reqGiant.Header.Set("Last-Event-ID", "6")
	respGiant, err := http.DefaultClient.Do(reqGiant)
	if err != nil {
		t.Fatal(err)
	}
	defer respGiant.Body.Close()
	rGiant := bufio.NewReader(respGiant.Body)
	var giantBuf strings.Builder
	for !strings.Contains(giantBuf.String(), "event: ready") {
		line, err := rGiant.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		giantBuf.WriteString(line)
	}
	if !strings.Contains(giantBuf.String(), `"reason":"behind"`) {
		t.Fatalf("expected behind resync when ring emptied past giant event, got: %s", giantBuf.String())
	}
}

func TestListenAndServeBindRetryTakeover(t *testing.T) {
	sock := shortTempSock(t, "bind-retry.sock")
	uxLn, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer uxLn.Close()
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, `{"type":"ready","latest_id":1,"recorded_at_ms":1}`+"\n")
	})
	mux.HandleFunc("/api/overview", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"sessions":[]}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
	})
	us := &http.Server{Handler: mux}
	go func() { _ = us.Serve(uxLn) }()
	defer us.Close()

	// 1. Pre-occupy TCP port, start Edge ListenAndServe, release after 150ms -> binds cleanly and serves 200.
	occLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := occLn.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- ListenAndServe(ctx, Config{
			CoreSock:              sock,
			ListenAddr:            addr,
			AllowInsecureLoopback: true,
			BindRetryTimeout:      2 * time.Second,
		})
	}()

	time.Sleep(150 * time.Millisecond)
	_ = occLn.Close()

	var ok bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/api/overview")
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && string(body) == `{"sessions":[]}` {
				ok = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ok {
		t.Fatalf("edge did not take over %s and serve 200 after release", addr)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("ListenAndServe returned unexpected error: %v", err)
	}

	// 2. Verify bind-retry returns EADDRINUSE when timeout elapses before release.
	heldLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer heldLn.Close()
	timeoutErr := ListenAndServe(context.Background(), Config{
		CoreSock:              sock,
		ListenAddr:            heldLn.Addr().String(),
		AllowInsecureLoopback: true,
		BindRetryTimeout:      120 * time.Millisecond,
	})
	if !errors.Is(timeoutErr, syscall.EADDRINUSE) {
		t.Fatalf("expected EADDRINUSE after retry timeout, got %v", timeoutErr)
	}

	// 3. Also verify NodeGW ListenAndServeNodeGW takes over occupied port after 150ms.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	occGW, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gwAddr := occGW.Addr().String()
	gwCtx, gwCancel := context.WithCancel(context.Background())
	defer gwCancel()
	gwErrCh := make(chan error, 1)
	go func() {
		gwErrCh <- ListenAndServeNodeGW(gwCtx, NodeGWConfig{
			CoreSock:         sock,
			ListenAddr:       gwAddr,
			PrimaryKey:       priv,
			BindRetryTimeout: 2 * time.Second,
		})
	}()
	time.Sleep(150 * time.Millisecond)
	_ = occGW.Close()

	var gwBound bool
	gwDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(gwDeadline) {
		select {
		case err := <-gwErrCh:
			t.Fatalf("ListenAndServeNodeGW exited unexpectedly: %v", err)
		default:
		}
		resp, err := http.Get("http://" + gwAddr + "/node/v1/unknown")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusBadRequest {
				gwBound = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !gwBound {
		t.Fatalf("node-gw did not take over %s after release", gwAddr)
	}
	gwCancel()
	if err := <-gwErrCh; err != nil {
		t.Fatalf("ListenAndServeNodeGW returned unexpected error: %v", err)
	}
}

func TestEdgeCacheTruthEpisodesTokenStripAndHEADParity(t *testing.T) {
	if !IsCacheablePath("/api/features/truth") || !IsCacheablePath("/api/episodes") {
		t.Fatal("expected /api/features/truth and /api/episodes to be cacheable")
	}
	if got := CanonicalCacheKey("/api/features/truth", "token=sec-1&project=alpha&mission=7"); got != "/api/features/truth?mission=7&project=alpha" {
		t.Fatalf("CanonicalCacheKey truth = %q", got)
	}
	if got := CanonicalCacheKey("/api/episodes", "token=sec-1"); got != "/api/episodes" {
		t.Fatalf("CanonicalCacheKey episodes = %q", got)
	}
	if got := CanonicalCacheKey("/api/episodes", "%74oken=sec-1&mission=3"); got != "/api/episodes?mission=3" {
		t.Fatalf("CanonicalCacheKey encoded token = %q", got)
	}
	if got := StripTokenQuery("token=secret&mission=9&%74oken=secret2&project=p"); got != "mission=9&project=p" {
		t.Fatalf("StripTokenQuery = %q", got)
	}

	sock := shortTempSock(t, "edge-parity.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var upstreamReqs []string
	var truthHits, episodesHits int
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, "{\"type\":\"ready\",\"latest_id\":1,\"recorded_at_ms\":1000,\"replayed\":0}\n")
		<-r.Context().Done()
	})
	recordReq := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		upstreamReqs = append(upstreamReqs, r.Method+" "+r.URL.RequestURI()+" auth="+r.Header.Get("Authorization"))
	}
	mux.HandleFunc("/api/features/truth", func(w http.ResponseWriter, r *http.Request) {
		recordReq(r)
		if r.URL.Query().Get("project") == "missing" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"project missing not found"}`)
			return
		}
		truthHits++
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("ETag", `W/"truth-1"`)
		_, _ = fmt.Fprintf(w, `{"truth":true,"hits":%d,"project":%q}`, truthHits, r.URL.Query().Get("project"))
	})
	mux.HandleFunc("/api/episodes", func(w http.ResponseWriter, r *http.Request) {
		recordReq(r)
		if r.URL.Query().Get("mission") == "abc" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"bad_request: bad mission abc"}`)
			return
		}
		episodesHits++
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("ETag", `W/"ep-1"`)
		_, _ = fmt.Fprintf(w, `{"episodes":[],"hits":%d,"mission":%q}`, episodesHits, r.URL.Query().Get("mission"))
	})
	mux.HandleFunc("/api/nodes", func(w http.ResponseWriter, r *http.Request) {
		recordReq(r)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"nodes":[]}`)
	})

	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	const serveToken = "unit-edge-secret-token"
	edge, err := NewEdgeHandler(Config{CoreSock: sock, ServeToken: serveToken, CacheTTL: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	srv := httptest.NewServer(edge)
	defer srv.Close()

	// 1. GET /api/features/truth?project=demo&token=... strips token before upstream AND shares cache key across callers.
	rTruth, err := http.Get(srv.URL + "/api/features/truth?project=demo&token=" + serveToken)
	if err != nil {
		t.Fatal(err)
	}
	bTruth, _ := io.ReadAll(rTruth.Body)
	rTruth.Body.Close()
	if rTruth.StatusCode != http.StatusOK || rTruth.Header.Get("ETag") != `W/"truth-1"` {
		t.Fatalf("GET truth = %d %s (etag=%q)", rTruth.StatusCode, bTruth, rTruth.Header.Get("ETag"))
	}

	// HEAD hits cache and preserves exact Content-Length & empty body.
	reqHeadTruth, _ := http.NewRequest(http.MethodHead, srv.URL+"/api/features/truth?project=demo", nil)
	reqHeadTruth.Header.Set("Authorization", "Bearer "+serveToken)
	hTruth, err := http.DefaultClient.Do(reqHeadTruth)
	if err != nil {
		t.Fatal(err)
	}
	hbTruth, _ := io.ReadAll(hTruth.Body)
	hTruth.Body.Close()
	if hTruth.StatusCode != http.StatusOK || len(hbTruth) != 0 || hTruth.Header.Get("Content-Length") != strconv.Itoa(len(bTruth)) || truthHits != 1 {
		t.Fatalf("HEAD truth = %d len=%d cl=%q hits=%d (want cl=%d hits=1)", hTruth.StatusCode, len(hbTruth), hTruth.Header.Get("Content-Length"), truthHits, len(bTruth))
	}

	// Conditional 304 on /api/features/truth.
	condTruth, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/features/truth?project=demo&token="+serveToken, nil)
	condTruth.Header.Set("If-None-Match", `W/"truth-1"`)
	cTruthResp, err := http.DefaultClient.Do(condTruth)
	if err != nil {
		t.Fatal(err)
	}
	cTruthResp.Body.Close()
	if cTruthResp.StatusCode != http.StatusNotModified || truthHits != 1 {
		t.Fatalf("304 truth status=%d hits=%d", cTruthResp.StatusCode, truthHits)
	}

	// 2. /api/episodes cache + HEAD Content-Length + 304.
	rEp, err := http.Get(srv.URL + "/api/episodes?mission=12&token=" + serveToken)
	if err != nil {
		t.Fatal(err)
	}
	bEp, _ := io.ReadAll(rEp.Body)
	rEp.Body.Close()
	if rEp.StatusCode != http.StatusOK || rEp.Header.Get("ETag") != `W/"ep-1"` {
		t.Fatalf("GET episodes = %d %s", rEp.StatusCode, bEp)
	}
	hEpReq, _ := http.NewRequest(http.MethodHead, srv.URL+"/api/episodes?mission=12", nil)
	hEpReq.Header.Set("Authorization", "Bearer "+serveToken)
	hEp, err := http.DefaultClient.Do(hEpReq)
	if err != nil {
		t.Fatal(err)
	}
	hbEp, _ := io.ReadAll(hEp.Body)
	hEp.Body.Close()
	if hEp.StatusCode != http.StatusOK || len(hbEp) != 0 || hEp.Header.Get("Content-Length") != strconv.Itoa(len(bEp)) || episodesHits != 1 {
		t.Fatalf("HEAD episodes = %d len=%d cl=%q hits=%d (want cl=%d)", hEp.StatusCode, len(hbEp), hEp.Header.Get("Content-Length"), episodesHits, len(bEp))
	}

	// 3. Uncacheable 404/400 preserve status & HEAD Content-Length cleanly.
	head404Req, _ := http.NewRequest(http.MethodHead, srv.URL+"/api/features/truth?project=missing", nil)
	head404Req.Header.Set("Authorization", "Bearer "+serveToken)
	head404Resp, err := http.DefaultClient.Do(head404Req)
	if err != nil {
		t.Fatal(err)
	}
	head404Body, _ := io.ReadAll(head404Resp.Body)
	head404Resp.Body.Close()
	want404Len := strconv.Itoa(len(`{"error":"project missing not found"}`))
	if head404Resp.StatusCode != http.StatusNotFound || len(head404Body) != 0 || head404Resp.Header.Get("Content-Length") != want404Len {
		t.Fatalf("HEAD 404 truth = %d len=%d cl=%q, want 404 len=0 cl=%s", head404Resp.StatusCode, len(head404Body), head404Resp.Header.Get("Content-Length"), want404Len)
	}

	// 4. Non-cacheable proxy route /api/nodes?token=...&limit=5 also strips token and Authorization.
	nodesResp, err := http.Get(srv.URL + "/api/nodes?token=" + serveToken + "&limit=5")
	if err != nil {
		t.Fatal(err)
	}
	nodesResp.Body.Close()
	if nodesResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/nodes = %d", nodesResp.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, seen := range upstreamReqs {
		if strings.Contains(seen, serveToken) || strings.Contains(seen, "token=") {
			t.Fatalf("upstream request leaked edge token: %q", seen)
		}
	}
}

func TestEdgeWriteMethodForwarding405AllowParity(t *testing.T) {
	sock := shortTempSock(t, "edge-405.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}

	type seenReq struct {
		method string
		uri    string
		clHdr  string
		teHdr  string
		idem   string
	}
	var mu sync.Mutex
	var seen []seenReq

	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, "{\"type\":\"ready\",\"latest_id\":1,\"recorded_at_ms\":1000,\"replayed\":0}\n")
		<-r.Context().Done()
	})
	record := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, seenReq{
			method: r.Method,
			uri:    r.URL.RequestURI(),
			clHdr:  strconv.FormatInt(r.ContentLength, 10),
			teHdr:  strings.Join(r.TransferEncoding, ","),
			idem:   r.Header.Get("Idempotency-Key"),
		})
	}
	getOnly405 := func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = io.WriteString(w, `{"error":"method not allowed: this path takes GET only"}`)
	}
	mux.HandleFunc("/api/fleet", getOnly405)
	mux.HandleFunc("/api/features/truth", getOnly405)
	mux.HandleFunc("/api/episodes", getOnly405)
	mux.HandleFunc("/api/sessions/s1/input", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Allow", "POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = io.WriteString(w, `{"error":"method not allowed: this path takes POST only"}`)
			return
		}
		if r.Header.Get("Idempotency-Key") == "" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"Idempotency-Key required"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})

	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	edge, err := NewEdgeHandler(Config{CoreSock: sock, AllowInsecureLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	srv := httptest.NewServer(edge)
	defer srv.Close()

	cases := []struct {
		method    string
		path      string
		wantCode  int
		wantAllow string
	}{
		{http.MethodPut, "/api/fleet", http.StatusMethodNotAllowed, "GET"},
		{http.MethodDelete, "/api/features/truth", http.StatusMethodNotAllowed, "GET"},
		{http.MethodPatch, "/api/episodes", http.StatusMethodNotAllowed, "GET"},
		{http.MethodPost, "/api/features/truth", http.StatusMethodNotAllowed, "GET"},
		{http.MethodPut, "/api/sessions/s1/input", http.StatusMethodNotAllowed, "POST"},
		{http.MethodDelete, "/api/sessions/s1/input", http.StatusMethodNotAllowed, "POST"},
		{http.MethodPost, "/api/sessions/s1/input", http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path+"?token=dropme", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.wantCode || resp.Header.Get("Allow") != tc.wantAllow {
			t.Fatalf("%s %s = %d Allow=%q, want %d Allow=%q", tc.method, tc.path, resp.StatusCode, resp.Header.Get("Allow"), tc.wantCode, tc.wantAllow)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != len(cases) {
		t.Fatalf("seen %d upstream requests, want %d", len(seen), len(cases))
	}
	for i, tc := range cases {
		got := seen[i]
		if got.method != tc.method || got.uri != tc.path || got.clHdr != "0" || got.teHdr != "" {
			t.Fatalf("case %d (%s %s) upstream = %+v", i, tc.method, tc.path, got)
		}
		if tc.wantCode == http.StatusMethodNotAllowed && got.idem == "" {
			t.Fatalf("case %d (%s %s) missing synthetic Idempotency-Key for Rust IPC pre-route check", i, tc.method, tc.path)
		}
		if tc.method == http.MethodPost && tc.path == "/api/sessions/s1/input" && got.idem != "" {
			t.Fatalf("POST write route must NOT synthesize Idempotency-Key when caller omitted it: got %q", got.idem)
		}
	}
}
