package front

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type sseFrame struct {
	ID    string
	Event string
	Data  string
}

// TestCutoverParityRustServeVsGoEdge exercises full Phase 2a parity and live
// cutover between Rust `spawn serve` and Go `front --serve edge` over `core.sock`:
//  1. All GET /api/* routes + weak ETag 304 + static PWA /sw.js, /manifest.webmanifest, /icon.svg.
//  2. SSE /api/stream?after=0 frame parity + zero-downtime 50ms bind-retry takeover of
//     Rust's HTTP port by Go edge with seamless Last-Event-ID catch-up.
//  3. Guard vectors (400 missing Idempotency-Key, 401 wrong token, 405 bad method,
//     403 escaping symlink) and zero `*DATABASE_URL*` isolation in Go.
func TestCutoverParityRustServeVsGoEdge(t *testing.T) {
	spawnBin := os.Getenv("SPAWN_BIN")
	pgPort := os.Getenv("SPAWN_CROSS_PROCESS_PG_PORT")
	if spawnBin == "" || pgPort == "" {
		t.Skip("SPAWN_BIN or SPAWN_CROSS_PROCESS_PG_PORT unset; skipping live Rust vs Go parity/cutover E2E test")
	}
	pwFile := os.Getenv("SPAWN_CROSS_PROCESS_PG_PWFILE")
	if pwFile == "" {
		t.Fatal("SPAWN_CROSS_PROCESS_PG_PWFILE is required when SPAWN_BIN and SPAWN_CROSS_PROCESS_PG_PORT are set")
	}
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		t.Fatalf("Go test process must not carry DATABASE_URL env: %v", err)
	}

	pwBytes, err := os.ReadFile(pwFile)
	if err != nil {
		t.Fatalf("read pwfile: %v", err)
	}
	pw := strings.TrimSpace(string(pwBytes))
	ownerURL := fmt.Sprintf("postgres://spawn_test:%s@127.0.0.1:%s/spawn_test", pw, pgPort)
	rustEnv := append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)

	baseTmp := ""
	if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
		baseTmp = "/tmp"
	}
	workDir, err := os.MkdirTemp(baseTmp, "sp-cut-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })

	sockPath := filepath.Join(workDir, "core.sock")
	casDir := filepath.Join(workDir, "cas")
	webDir := filepath.Join(workDir, "web")
	outsideSecret := filepath.Join(workDir, "outside-secret.txt")
	for _, d := range []string{casDir, webDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const secretPayload = "SECRET_OUTSIDE_WEBROOT_113"
	if err := os.WriteFile(outsideSecret, []byte(secretPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<!doctype html><html>spawn</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(webDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}

	// 1. Initialize schema and seed initial event #1 in PostgreSQL.
	initCmd := exec.Command(spawnBin, "init-db")
	initCmd.Dir = workDir
	initCmd.Env = rustEnv
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("spawn init-db failed: %v\n%s", err, out)
	}

	tag := fmt.Sprintf("cutover-%d", time.Now().UnixNano())
	truthRepo := filepath.Join(workDir, "truth-repo")
	seedTruthFixtureRepo(t, truthRepo)
	rustEnv = append(rustEnv, "SPAWN_FEATURE_ROOT="+truthRepo)
	seedGradedMissionAndTask(t, spawnBin, workDir, rustEnv, truthRepo)
	ev1ID := recordTestAlert(t, spawnBin, workDir, rustEnv, tag+"-1", "cutover initial event 1")

	// 2. Start Rust UDS core server (`spawn serve --ipc`).
	ipcCmd := exec.Command(spawnBin, "serve", "--ipc", "--ipc-sock", sockPath, "--cas", casDir)
	ipcCmd.Dir = workDir
	ipcCmd.Env = rustEnv
	ipcLog, err := os.Create(filepath.Join(workDir, "ipc.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer ipcLog.Close()
	ipcCmd.Stdout = ipcLog
	ipcCmd.Stderr = ipcLog
	if err := ipcCmd.Start(); err != nil {
		t.Fatalf("start spawn serve --ipc: %v", err)
	}
	t.Cleanup(func() { terminateCmd(ipcCmd) })

	waitForCoreSockReady(t, sockPath, filepath.Join(workDir, "ipc.log"))

	// 3. Allocate free port and start Rust HTTP server (`spawn serve`) on cutoverAddr.
	portLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cutoverAddr := portLn.Addr().String()
	_ = portLn.Close()

	const serveToken = "cutover-parity-token-113"
	rustEnvWithToken := append(append([]string(nil), rustEnv...), "SPAWN_SERVE_TOKEN="+serveToken)
	rustHTTP := exec.Command(spawnBin, "serve", "--address", cutoverAddr, "--web", webDir)
	rustHTTP.Dir = workDir
	rustHTTP.Env = rustEnvWithToken
	rustHTTPLog, err := os.Create(filepath.Join(workDir, "rust-http.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer rustHTTPLog.Close()
	rustHTTP.Stdout = rustHTTPLog
	rustHTTP.Stderr = rustHTTPLog
	if err := rustHTTP.Start(); err != nil {
		t.Fatalf("start Rust spawn serve: %v", err)
	}
	rustStopped := false
	t.Cleanup(func() {
		if !rustStopped {
			terminateCmd(rustHTTP)
		}
	})

	rustBaseURL := "http://" + cutoverAddr
	waitForHTTPReady(t, rustBaseURL+"/api/overview", serveToken, filepath.Join(workDir, "rust-http.log"))

	// Mirror Rust's embedded PWA assets into externalized webDir for Go edge static parity.
	pwaPaths := []string{"/sw.js", "/manifest.webmanifest", "/icon.svg"}
	for _, p := range pwaPaths {
		resp, body := doAuthGET(t, rustBaseURL+p, serveToken, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Rust GET %s = %d, want 200", p, resp.StatusCode)
		}
		if err := os.WriteFile(filepath.Join(webDir, strings.TrimPrefix(p, "/")), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Start Go comparison EdgeHandler against the same core.sock while Rust still owns cutoverAddr.
	cmpEdge, err := NewEdgeHandler(Config{
		CoreSock:   sockPath,
		WebDir:     webDir,
		ServeToken: serveToken,
	})
	if err != nil {
		t.Fatalf("NewEdgeHandler: %v", err)
	}
	cmpEdge.StreamHub().WaitReady(3 * time.Second)
	cmpSrv := httptest.NewServer(cmpEdge)

	// === Phase A: Full GET /api/* parity + weak ETag 304 + static PWA parity ===
	apiPaths := []string{
		"/api/health",
		"/api/overview",
		"/api/fleet",
		"/api/missions",
		"/api/tasks",
		"/api/tasks/999999",
		"/api/nodes",
		"/api/events",
		"/api/context/digest",
		"/api/approvals",
		"/api/grading",
		"/api/features",
		"/api/features/coverage",
		"/api/features/coverage/projects",
		"/api/features/truth",
		"/api/episodes",
		"/api/attention",
		"/api/scorecard",
		"/api/capabilities",
	}
	for _, p := range apiPaths {
		rustResp, rustBody := doAuthGET(t, rustBaseURL+p, serveToken, map[string]string{"Cache-Control": "no-cache"})
		goResp, goBody := doAuthGET(t, cmpSrv.URL+p, serveToken, map[string]string{"Cache-Control": "no-cache"})

		if rustResp.StatusCode != goResp.StatusCode {
			t.Fatalf("status mismatch on %s: rust=%d (%s) vs go=%d (%s)", p, rustResp.StatusCode, rustBody, goResp.StatusCode, goBody)
		}
		// Unmapped routes (/api/health, bare /api/tasks) return 404 on both sides.
		if rustResp.StatusCode == http.StatusNotFound && len(rustBody) == 0 {
			continue
		}
		rustCT := rustResp.Header.Get("Content-Type")
		goCT := goResp.Header.Get("Content-Type")
		if rustCT != goCT {
			t.Fatalf("Content-Type mismatch on %s: rust=%q vs go=%q", p, rustCT, goCT)
		}
		var rustVal, goVal any
		if err := json.Unmarshal(rustBody, &rustVal); err != nil {
			t.Fatalf("unmarshal rust %s JSON (%s): %v", p, rustBody, err)
		}
		if err := json.Unmarshal(goBody, &goVal); err != nil {
			t.Fatalf("unmarshal go %s JSON (%s): %v", p, goBody, err)
		}
		if !reflect.DeepEqual(normalizeVolatileJSON(rustVal), normalizeVolatileJSON(goVal)) {
			t.Fatalf("JSON semantic mismatch on %s:\nrust=%s\ngo=%s", p, rustBody, goBody)
		}

		rustETag := rustResp.Header.Get("ETag")
		goETag := goResp.Header.Get("ETag")
		if rustETag != "" {
			if !strings.HasPrefix(goETag, `W/"`) {
				t.Fatalf("expected weak ETag on Go %s matching Rust %q, got %q", p, rustETag, goETag)
			}
			// Warm both shared caches with max-age=1 and verify If-None-Match -> 304
			// on all cacheable shared routes and deterministic clock-free endpoints.
			rustWarm, _ := doAuthGET(t, rustBaseURL+p, serveToken, map[string]string{"Cache-Control": "max-age=1"})
			goWarm, _ := doAuthGET(t, cmpSrv.URL+p, serveToken, map[string]string{"Cache-Control": "max-age=1"})
			if warmTag := rustWarm.Header.Get("ETag"); warmTag != "" {
				rustETag = warmTag
			}
			if warmTag := goWarm.Header.Get("ETag"); warmTag != "" {
				goETag = warmTag
			}
			rustCond, _ := doAuthGET(t, rustBaseURL+p, serveToken, map[string]string{
				"Cache-Control": "max-age=1",
				"If-None-Match": rustETag,
			})
			goCond, _ := doAuthGET(t, cmpSrv.URL+p, serveToken, map[string]string{
				"Cache-Control": "max-age=1",
				"If-None-Match": goETag,
			})
			expect304 := IsCacheablePath(p) || p == "/api/nodes" || p == "/api/grading"
			if expect304 && (rustCond.StatusCode != http.StatusNotModified || goCond.StatusCode != http.StatusNotModified) {
				t.Fatalf("expected 304 for If-None-Match on %s: rust=%d go=%d", p, rustCond.StatusCode, goCond.StatusCode)
			}
		}
	}

	for _, p := range pwaPaths {
		rustResp, rustBody := doAuthGET(t, rustBaseURL+p, "", nil)
		goResp, goBody := doAuthGET(t, cmpSrv.URL+p, "", nil)
		if rustResp.StatusCode != http.StatusOK || goResp.StatusCode != http.StatusOK {
			t.Fatalf("PWA %s status rust=%d go=%d", p, rustResp.StatusCode, goResp.StatusCode)
		}
		if rustResp.Header.Get("Content-Type") != goResp.Header.Get("Content-Type") {
			t.Fatalf("PWA %s Content-Type mismatch: rust=%q go=%q", p, rustResp.Header.Get("Content-Type"), goResp.Header.Get("Content-Type"))
		}
		if rustResp.Header.Get("Cache-Control") != goResp.Header.Get("Cache-Control") {
			t.Fatalf("PWA %s Cache-Control mismatch: rust=%q go=%q", p, rustResp.Header.Get("Cache-Control"), goResp.Header.Get("Cache-Control"))
		}
		if string(rustBody) != string(goBody) {
			t.Fatalf("PWA %s body mismatch", p)
		}
		goETag := goResp.Header.Get("ETag")
		rustETag := rustResp.Header.Get("ETag")
		if !strings.HasPrefix(goETag, `W/"`) || !strings.HasPrefix(rustETag, `W/"`) {
			t.Fatalf("PWA %s expected weak ETags, got rust=%q go=%q", p, rustETag, goETag)
		}
		rustCond, _ := doAuthGET(t, rustBaseURL+p, "", map[string]string{"If-None-Match": rustETag})
		goCond, _ := doAuthGET(t, cmpSrv.URL+p, "", map[string]string{"If-None-Match": goETag})
		if rustCond.StatusCode != http.StatusNotModified || goCond.StatusCode != http.StatusNotModified {
			t.Fatalf("PWA %s 304 mismatch: rust=%d go=%d", p, rustCond.StatusCode, goCond.StatusCode)
		}
	}

	// === Phase A2: Truth, Episodes, Missions grading fields, HEAD Content-Length, and 405 Allow parity ===
	verifyExtendedPhaseAParity(t, rustBaseURL, cmpSrv.URL, serveToken)

	// === Phase B: SSE /api/stream?after=0 parity & zero-downtime 50ms bind-retry cutover ===
	rustEvents := readSSEAfterZero(t, rustBaseURL+"/api/stream?after=0", serveToken)
	goEvents := readSSEAfterZero(t, cmpSrv.URL+"/api/stream?after=0", serveToken)
	if len(rustEvents) == 0 || len(goEvents) == 0 {
		t.Fatalf("expected >= 1 SSE event on ?after=0, got rust=%d go=%d", len(rustEvents), len(goEvents))
	}
	if !sseEventSlicesEqual(rustEvents, goEvents) {
		t.Fatalf("SSE ?after=0 frame mismatch:\nrust=%+v\ngo=%+v", rustEvents, goEvents)
	}
	lastSeenID, err := strconv.ParseInt(goEvents[len(goEvents)-1].ID, 10, 64)
	if err != nil || lastSeenID < ev1ID {
		t.Fatalf("unexpected lastSeenID=%q (ev1ID=%d): %v", goEvents[len(goEvents)-1].ID, ev1ID, err)
	}

	// Tear down temporary comparison server; start real Go Edge on Rust's occupied cutoverAddr.
	cmpSrv.Close()
	cmpEdge.Close()

	cutoverCtx, cutoverCancel := context.WithCancel(context.Background())
	defer cutoverCancel()
	cutoverErrCh := make(chan error, 1)
	go func() {
		cutoverErrCh <- ListenAndServe(cutoverCtx, Config{
			CoreSock:         sockPath,
			ListenAddr:       cutoverAddr,
			WebDir:           webDir,
			ServeToken:       serveToken,
			BindRetryTimeout: 5 * time.Second,
		})
	}()

	// Let Go enter its 50ms EADDRINUSE retry loop and establish upstream core.sock stream.
	time.Sleep(150 * time.Millisecond)

	// Emit event #2 while Rust HTTP still binds port; then stop Rust HTTP server so Go takes over.
	ev2ID := recordTestAlert(t, spawnBin, workDir, rustEnv, tag+"-2", "cutover handover event 2")
	time.Sleep(150 * time.Millisecond)

	terminateCmd(rustHTTP)
	rustStopped = true

	// Poll same cutoverAddr until Go responds 200 (also allow a brief moment for StreamHub ready).
	waitForHTTPReady(t, rustBaseURL+"/api/overview", serveToken, "")

	// Emit event #3 after Go owns cutoverAddr.
	ev3ID := recordTestAlert(t, spawnBin, workDir, rustEnv, tag+"-3", "cutover post-takeover event 3")

	// Reconnect SSE client to same cutoverAddr with Last-Event-ID = lastSeenID -> catches ev2 & ev3 seamlessly.
	reqCatch, _ := http.NewRequest(http.MethodGet, rustBaseURL+"/api/stream", nil)
	reqCatch.Header.Set("Authorization", "Bearer "+serveToken)
	reqCatch.Header.Set("Last-Event-ID", strconv.FormatInt(lastSeenID, 10))
	catchClient := &http.Client{Timeout: 8 * time.Second}
	catchResp, err := catchClient.Do(reqCatch)
	if err != nil {
		t.Fatalf("SSE reconnect after cutover failed: %v", err)
	}
	defer catchResp.Body.Close()
	if catchResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE reconnect status = %d, want 200", catchResp.StatusCode)
	}

	caught := collectSSEUntilIDs(t, catchResp.Body, []int64{ev2ID, ev3ID}, 5*time.Second)
	if len(caught) < 2 {
		t.Fatalf("expected both ev2 (%d) and ev3 (%d) after cutover, got %+v", ev2ID, ev3ID, caught)
	}

	// === Phase C: Guard vectors & zero DATABASE_URL isolation on live Go edge ===
	// 1. Missing Idempotency-Key -> 400.
	noKeyReq, _ := http.NewRequest(http.MethodPost, rustBaseURL+"/api/sessions/session_nonexistent/input", strings.NewReader(`{"text":"hello"}`))
	noKeyReq.Header.Set("Authorization", "Bearer "+serveToken)
	noKeyReq.Header.Set("Content-Type", "application/json")
	noKeyResp, err := http.DefaultClient.Do(noKeyReq)
	if err != nil {
		t.Fatal(err)
	}
	noKeyBody, _ := io.ReadAll(noKeyResp.Body)
	noKeyResp.Body.Close()
	if noKeyResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing Idempotency-Key status = %d (%s), want 400", noKeyResp.StatusCode, noKeyBody)
	}

	// 2. Wrong token -> 401.
	badTokResp, _ := doAuthGET(t, rustBaseURL+"/api/overview", "wrong-token-value", nil)
	if badTokResp.StatusCode != http.StatusUnauthorized || badTokResp.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("wrong token status = %d www-auth=%q, want 401 Bearer", badTokResp.StatusCode, badTokResp.Header.Get("WWW-Authenticate"))
	}

	// 3. Invalid method -> 405 with exact Allow: GET.
	delReq, _ := http.NewRequest(http.MethodDelete, rustBaseURL+"/api/overview", nil)
	delReq.Header.Set("Authorization", "Bearer "+serveToken)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusMethodNotAllowed || delResp.Header.Get("Allow") != "GET" {
		t.Fatalf("DELETE /api/overview status = %d allow=%q, want 405 Allow=GET", delResp.StatusCode, delResp.Header.Get("Allow"))
	}
	postGetReq, _ := http.NewRequest(http.MethodPost, rustBaseURL+"/api/overview", strings.NewReader(`{}`))
	postGetReq.Header.Set("Authorization", "Bearer "+serveToken)
	postGetReq.Header.Set("Content-Type", "application/json")
	postGetReq.Header.Set("Idempotency-Key", "cutover-method-check-1")
	postGetResp, err := http.DefaultClient.Do(postGetReq)
	if err != nil {
		t.Fatal(err)
	}
	postGetResp.Body.Close()
	if postGetResp.StatusCode != http.StatusMethodNotAllowed || postGetResp.Header.Get("Allow") != "GET" {
		t.Fatalf("POST /api/overview status = %d allow=%q, want 405 Allow=GET", postGetResp.StatusCode, postGetResp.Header.Get("Allow"))
	}

	// 4. Escaping symlink -> 403.
	escResp, escBody := doAuthGET(t, rustBaseURL+"/escape.txt", "", nil)
	if escResp.StatusCode != http.StatusForbidden || strings.Contains(string(escBody), secretPayload) {
		t.Fatalf("GET /escape.txt status=%d leaked=%v, want 403", escResp.StatusCode, strings.Contains(string(escBody), secretPayload))
	}

	// 5. Re-verify zero *DATABASE_URL* in Go process environment.
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		t.Fatalf("Go environment leaked DATABASE_URL: %v", err)
	}

	cutoverCancel()
	if err := <-cutoverErrCh; err != nil {
		t.Fatalf("cutover ListenAndServe exited with error: %v", err)
	}
}

func recordTestAlert(t *testing.T, spawnBin, workDir string, env []string, key, text string) int64 {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"type":     "alert.fired",
		"key":      key,
		"kind":     "memory_low",
		"subject":  "host",
		"text":     text,
		"notice":   true,
		"evidence": map[string]any{"reading_ms": time.Now().UnixMilli()},
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(spawnBin, "alert", "record")
	cmd.Dir = workDir
	cmd.Env = env
	cmd.Stdin = strings.NewReader(string(payload))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("spawn alert record (%s) failed: %v\n%s", key, err, out)
	}
	var res struct {
		Event int64 `json:"event"`
	}
	if err := json.Unmarshal(out, &res); err != nil || res.Event <= 0 {
		t.Fatalf("unexpected spawn alert record output %q: %v", out, err)
	}
	return res.Event
}

func terminateCmd(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}

func waitForCoreSockReady(t *testing.T, sockPath, logPath string) {
	t.Helper()
	client := &http.Client{Transport: NewCoreTransport(sockPath), Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(10 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		if err := ValidateCoreSocket(sockPath); err == nil {
			resp, err := client.Get("http://spawn-core/ipc/v1/hello")
			if err == nil {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK && strings.Contains(string(body), `"proto":"spawn-ipc-v1"`) {
					return
				}
				lastErr = fmt.Errorf("status=%d body=%s", resp.StatusCode, body)
			} else {
				lastErr = err
			}
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	logBytes, _ := os.ReadFile(logPath)
	t.Fatalf("core.sock not ready: %v\n%s", lastErr, logBytes)
}

func waitForHTTPReady(t *testing.T, url, token, logPath string) {
	t.Helper()
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(10 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			lastErr = fmt.Errorf("status=%d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(25 * time.Millisecond)
	}
	var logText string
	if logPath != "" {
		b, _ := os.ReadFile(logPath)
		logText = string(b)
	}
	t.Fatalf("HTTP server at %s not ready: %v\n%s", url, lastErr, logText)
}

func doAuthGET(t *testing.T, rawURL, token string, extra map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body %s: %v", rawURL, err)
	}
	return resp, body
}

func normalizeVolatileJSON(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			switch k {
			case "generated_at_ms", "captured_at_ms", "now_ms", "server_time_ms", "read_at_ms", "probed_at_ms", "scanned_at_ms":
				if val != nil {
					out[k] = "<volatile-ts>"
				} else {
					out[k] = nil
				}
			case "available_bytes", "free_bytes":
				if val != nil {
					out[k] = "<volatile-bytes>"
				} else {
					out[k] = nil
				}
			default:
				out[k] = normalizeVolatileJSON(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = normalizeVolatileJSON(item)
		}
		return out
	default:
		return v
	}
}

func readSSEAfterZero(t *testing.T, rawURL, token string) []sseFrame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d", rawURL, resp.StatusCode)
	}

	frameCh := make(chan sseFrame, 64)
	errCh := make(chan error, 1)
	go func() {
		errCh <- streamSSEFrames(resp.Body, frameCh)
	}()

	var events []sseFrame
	seenReady := false
	wantReplayed := -1
	for {
		if seenReady && wantReplayed >= 0 && len(events) >= wantReplayed {
			return events
		}
		select {
		case err := <-errCh:
			t.Fatalf("SSE stream %s ended early (%v); events=%d seenReady=%v wantReplayed=%d", rawURL, err, len(events), seenReady, wantReplayed)
		case <-ctx.Done():
			t.Fatalf("timed out reading SSE %s; events=%d seenReady=%v wantReplayed=%d", rawURL, len(events), seenReady, wantReplayed)
		case f := <-frameCh:
			switch f.Event {
			case "resync":
				t.Fatalf("unexpected resync frame on %s: %s", rawURL, f.Data)
			case "ready":
				var ready struct {
					Replayed int `json:"replayed"`
				}
				if err := json.Unmarshal([]byte(f.Data), &ready); err != nil {
					t.Fatalf("invalid ready JSON %q: %v", f.Data, err)
				}
				seenReady = true
				wantReplayed = ready.Replayed
			default:
				if f.ID != "" {
					events = append(events, f)
				}
			}
		}
	}
}

func collectSSEUntilIDs(t *testing.T, body io.Reader, wantIDs []int64, timeout time.Duration) []sseFrame {
	t.Helper()
	wantSet := make(map[int64]bool, len(wantIDs))
	for _, id := range wantIDs {
		wantSet[id] = false
	}
	frameCh := make(chan sseFrame, 64)
	errCh := make(chan error, 1)
	go func() {
		errCh <- streamSSEFrames(body, frameCh)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var got []sseFrame
	for {
		allSeen := true
		for _, seen := range wantSet {
			if !seen {
				allSeen = false
				break
			}
		}
		if allSeen {
			return got
		}
		select {
		case err := <-errCh:
			t.Fatalf("SSE catch-up stream ended (%v) before receiving %v; got=%+v", err, wantIDs, got)
		case <-timer.C:
			t.Fatalf("timed out waiting for SSE event IDs %v; got=%+v", wantIDs, got)
		case f := <-frameCh:
			if f.Event == "resync" {
				t.Fatalf("unexpected resync frame during Last-Event-ID cutover catch-up: %s", f.Data)
			}
			if f.ID == "" {
				continue
			}
			idNum, err := strconv.ParseInt(f.ID, 10, 64)
			if err != nil {
				t.Fatalf("invalid SSE frame ID %q: %v", f.ID, err)
			}
			got = append(got, f)
			if _, tracked := wantSet[idNum]; tracked {
				wantSet[idNum] = true
			}
		}
	}
}

func streamSSEFrames(r io.Reader, out chan<- sseFrame) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), MaxNDJSONLineBytes)
	var cur sseFrame
	hasData := false
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			if hasData || cur.Event != "" || cur.ID != "" {
				out <- cur
			}
			cur = sseFrame{}
			hasData = false
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if v, ok := strings.CutPrefix(line, "id:"); ok {
			cur.ID = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "event:"); ok {
			cur.Event = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			v = strings.TrimPrefix(v, " ")
			if hasData {
				cur.Data += "\n" + v
			} else {
				cur.Data = v
				hasData = true
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return io.EOF
}

func sseEventSlicesEqual(a, b []sseFrame) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Event != b[i].Event {
			return false
		}
		var ja, jb any
		if err := json.Unmarshal([]byte(a[i].Data), &ja); err != nil {
			return false
		}
		if err := json.Unmarshal([]byte(b[i].Data), &jb); err != nil {
			return false
		}
		if !reflect.DeepEqual(ja, jb) {
			return false
		}
	}
	return true
}

func seedTruthFixtureRepo(t *testing.T, root string) {
	t.Helper()
	for _, sub := range []string{"src", filepath.Join("docs", "feature-map")} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"Cargo.toml": "[package]\nname = \"fx\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
		"src/lib.rs": "pub mod a;\npub mod b;\n",
		"src/a.rs":   "use crate::b::val;\npub fn f() -> u32 { val() }\n",
		"src/b.rs":   "pub fn val() -> u32 { 7 }\n",
		"docs/feature-map/registry.json": `{
  "schema_version": 1,
  "initiative_id": "fx",
  "boundary": {
    "project_name": "TruthSample",
    "description": "Fixture for /api/features/truth",
    "included_categories": ["tracked-source"],
    "exclusions": []
  },
  "features": [
    {
      "id": "dom-root",
      "title": "Root Domain",
      "kind": "domain",
      "summary": "Domain root",
      "files": [],
      "relations": [],
      "provenance": {}
    },
    {
      "id": "cap-a",
      "title": "Feature A",
      "kind": "capability",
      "parent": "dom-root",
      "summary": "Depends on B in code",
      "files": ["src/a.rs"],
      "relations": [{"kind": "depends_on", "target": "cap-b"}],
      "provenance": {}
    },
    {
      "id": "cap-b",
      "title": "Feature B",
      "kind": "capability",
      "parent": "dom-root",
      "summary": "Library base",
      "files": ["Cargo.toml", "src/b.rs", "src/lib.rs"],
      "relations": [],
      "provenance": {}
    }
  ]
}
`,
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitEnv := append(cleanEnvWithoutDB(),
		"GIT_AUTHOR_NAME=Spawn Test",
		"GIT_AUTHOR_EMAIL=spawn-test@example.invalid",
		"GIT_COMMITTER_NAME=Spawn Test",
		"GIT_COMMITTER_EMAIL=spawn-test@example.invalid",
	)
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"commit", "-q", "-m", "init truth fixture"},
	} {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		cmd.Env = gitEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, root, err, out)
		}
	}
}

func seedGradedMissionAndTask(t *testing.T, spawnBin, workDir string, rustEnv []string, repoDir string) {
	t.Helper()
	runJSON := func(args ...string) []byte {
		cmd := exec.Command(spawnBin, args...)
		cmd.Dir = workDir
		cmd.Env = rustEnv
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("spawn %v failed: %v\n%s", args, err, out)
		}
		return out
	}

	_ = runJSON("grade", "init-topdown", "--with-l1", "--json")
	mOut := runJSON("mission", "add", "--text", "Phase 2 final parity mission", "--source", repoDir)
	var mRes struct {
		Mission int64 `json:"mission"`
	}
	if err := json.Unmarshal(mOut, &mRes); err != nil || mRes.Mission <= 0 {
		t.Fatalf("unexpected spawn mission add output %q: %v", mOut, err)
	}
	_ = runJSON(
		"task", "assign",
		"--mission", strconv.FormatInt(mRes.Mission, 10),
		"--kind", "ephemeral",
		"--worker", "parity-worker",
		"--difficulty", "l2",
		"--brief", "Parity test task with native grading fields",
	)
}

func verifyExtendedPhaseAParity(t *testing.T, rustBaseURL, goBaseURL, serveToken string) {
	t.Helper()

	// 1. HEAD parity on /api/features/truth, /api/episodes, and /api/fleet (exact Content-Length & ETag, empty body).
	for _, p := range []string{"/api/features/truth", "/api/episodes", "/api/fleet"} {
		rustGet, rustBody := doAuthGET(t, rustBaseURL+p, serveToken, map[string]string{"Cache-Control": "no-cache"})
		goGet, goBody := doAuthGET(t, goBaseURL+p, serveToken, map[string]string{"Cache-Control": "no-cache"})
		if rustGet.StatusCode != http.StatusOK || goGet.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200: rust=%d go=%d", p, rustGet.StatusCode, goGet.StatusCode)
		}
		if len(rustBody) == 0 || len(goBody) == 0 {
			t.Fatalf("GET %s returned empty body", p)
		}

		rustHead, rustHeadBody := doAuthReq(t, http.MethodHead, rustBaseURL+p, serveToken, "", map[string]string{"Cache-Control": "max-age=1"})
		goHead, goHeadBody := doAuthReq(t, http.MethodHead, goBaseURL+p, serveToken, "", map[string]string{"Cache-Control": "max-age=1"})
		if rustHead.StatusCode != http.StatusOK || goHead.StatusCode != http.StatusOK {
			t.Fatalf("HEAD %s status rust=%d go=%d", p, rustHead.StatusCode, goHead.StatusCode)
		}
		if len(rustHeadBody) != 0 || len(goHeadBody) != 0 {
			t.Fatalf("HEAD %s non-empty body: rust=%d go=%d", p, len(rustHeadBody), len(goHeadBody))
		}
		wantGoCL := strconv.Itoa(len(goBody))
		gotGoCL := goHead.Header.Get("Content-Length")
		if gotGoCL != wantGoCL {
			t.Fatalf("Go HEAD %s Content-Length = %q, want %s (rust CL=%q)", p, gotGoCL, wantGoCL, rustHead.Header.Get("Content-Length"))
		}
		if rustCL := rustHead.Header.Get("Content-Length"); rustCL != "" && rustCL != gotGoCL {
			t.Fatalf("HEAD %s Content-Length mismatch: rust=%q go=%q", p, rustCL, gotGoCL)
		}
		if !strings.HasPrefix(goHead.Header.Get("ETag"), `W/"`) {
			t.Fatalf("HEAD %s missing weak ETag on Go: %q", p, goHead.Header.Get("ETag"))
		}
	}

	// 2. ?token= query parameter parity on /api/features/truth & error parity (?project=unknown -> 404, /api/episodes?mission=abc -> 400).
	for _, tc := range []struct {
		path       string
		useQueryTk bool
		wantStatus int
	}{
		{"/api/features/truth?project=TruthSample&token=" + serveToken, true, http.StatusOK},
		{"/api/features/truth?project=nonexistent-project-parity", false, http.StatusNotFound},
		{"/api/episodes?mission=abc", false, http.StatusBadRequest},
	} {
		tok := serveToken
		if tc.useQueryTk {
			tok = ""
		}
		rResp, rBody := doAuthReq(t, http.MethodGet, rustBaseURL+tc.path, tok, "", nil)
		gResp, gBody := doAuthReq(t, http.MethodGet, goBaseURL+tc.path, tok, "", nil)
		if rResp.StatusCode != tc.wantStatus || gResp.StatusCode != tc.wantStatus {
			t.Fatalf("GET %s status rust=%d (%s) go=%d (%s), want %d", tc.path, rResp.StatusCode, rBody, gResp.StatusCode, gBody, tc.wantStatus)
		}
		if rResp.Header.Get("Content-Type") != gResp.Header.Get("Content-Type") {
			t.Fatalf("GET %s Content-Type rust=%q go=%q", tc.path, rResp.Header.Get("Content-Type"), gResp.Header.Get("Content-Type"))
		}
		var rVal, gVal any
		if err := json.Unmarshal(rBody, &rVal); err != nil {
			t.Fatalf("unmarshal rust %s: %v", tc.path, err)
		}
		if err := json.Unmarshal(gBody, &gVal); err != nil {
			t.Fatalf("unmarshal go %s: %v", tc.path, err)
		}
		if !reflect.DeepEqual(normalizeVolatileJSON(rVal), normalizeVolatileJSON(gVal)) {
			t.Fatalf("JSON mismatch on %s:\nrust=%s\ngo=%s", tc.path, rBody, gBody)
		}
	}

	// 3. GET /api/missions native grading fields parity on seeded mission+task.
	rMResp, rMBody := doAuthGET(t, rustBaseURL+"/api/missions", serveToken, map[string]string{"Cache-Control": "no-cache"})
	gMResp, gMBody := doAuthGET(t, goBaseURL+"/api/missions", serveToken, map[string]string{"Cache-Control": "no-cache"})
	if rMResp.StatusCode != http.StatusOK || gMResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/missions status rust=%d go=%d", rMResp.StatusCode, gMResp.StatusCode)
	}
	var mDoc struct {
		Missions []struct {
			ID    int64            `json:"id"`
			Tasks []map[string]any `json:"tasks"`
		} `json:"missions"`
	}
	if err := json.Unmarshal(gMBody, &mDoc); err != nil {
		t.Fatalf("unmarshal Go /api/missions: %v (%s)", err, gMBody)
	}
	if len(mDoc.Missions) == 0 || len(mDoc.Missions[0].Tasks) == 0 {
		t.Fatalf("expected seeded mission and task in /api/missions, got %s", gMBody)
	}
	task := mDoc.Missions[0].Tasks[0]
	for _, requiredKey := range []string{"difficulty", "routed_difficulty", "preset_id", "first_preset_id", "tier_role", "engine_label", "model_label", "rework_step_up"} {
		if _, ok := task[requiredKey]; !ok {
			t.Fatalf("Go /api/missions task missing grading field %q: %+v", requiredKey, task)
		}
	}
	if task["difficulty"] != "l2" || task["routed_difficulty"] != "l2" || task["preset_id"] == "" {
		t.Fatalf("unexpected seeded task grading values: %+v (rust=%s)", task, rMBody)
	}

	// 4. Method/405/Allow header parity across GET-only and POST-only routes.
	methodCases := []struct {
		method    string
		path      string
		headers   map[string]string
		wantCode  int
		wantAllow string
	}{
		{http.MethodPost, "/api/features/truth", nil, http.StatusMethodNotAllowed, "GET"},
		{http.MethodPost, "/api/features/truth", map[string]string{"Idempotency-Key": "parity-truth-1"}, http.StatusMethodNotAllowed, "GET"},
		{http.MethodPost, "/api/episodes", nil, http.StatusMethodNotAllowed, "GET"},
		{http.MethodPost, "/api/episodes", map[string]string{"Idempotency-Key": "parity-ep-1"}, http.StatusMethodNotAllowed, "GET"},
		{http.MethodPut, "/api/fleet", nil, http.StatusMethodNotAllowed, "GET"},
		{http.MethodDelete, "/api/overview", nil, http.StatusMethodNotAllowed, "GET"},
		{http.MethodDelete, "/api/features/truth", nil, http.StatusMethodNotAllowed, "GET"},
		{http.MethodPatch, "/api/episodes", nil, http.StatusMethodNotAllowed, "GET"},
		{http.MethodPut, "/api/sessions/session_nonexistent/input", nil, http.StatusMethodNotAllowed, "POST"},
		{http.MethodDelete, "/api/master/message", nil, http.StatusMethodNotAllowed, "POST"},
	}
	for _, mc := range methodCases {
		rResp, rBody := doAuthReq(t, mc.method, rustBaseURL+mc.path, serveToken, "{}", mc.headers)
		gResp, gBody := doAuthReq(t, mc.method, goBaseURL+mc.path, serveToken, "{}", mc.headers)
		if rResp.StatusCode != mc.wantCode || gResp.StatusCode != mc.wantCode {
			t.Fatalf("%s %s status rust=%d (%s) go=%d (%s), want %d", mc.method, mc.path, rResp.StatusCode, rBody, gResp.StatusCode, gBody, mc.wantCode)
		}
		if rResp.Header.Get("Allow") != mc.wantAllow || gResp.Header.Get("Allow") != mc.wantAllow {
			t.Fatalf("%s %s Allow mismatch: rust=%q go=%q, want %q", mc.method, mc.path, rResp.Header.Get("Allow"), gResp.Header.Get("Allow"), mc.wantAllow)
		}
		if rResp.Header.Get("Content-Type") != gResp.Header.Get("Content-Type") {
			t.Fatalf("%s %s Content-Type mismatch: rust=%q go=%q", mc.method, mc.path, rResp.Header.Get("Content-Type"), gResp.Header.Get("Content-Type"))
		}
	}
}

func doAuthReq(t *testing.T, method, rawURL, token, body string, extra map[string]string) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if method != http.MethodGet && method != http.MethodHead && body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if bodyReader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	respBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body %s %s: %v", method, rawURL, err)
	}
	return resp, respBody
}
