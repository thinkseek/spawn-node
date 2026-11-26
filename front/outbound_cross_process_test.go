package front

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCrossProcessOutboundOutSock exercises live multi-process execution of the
// compiled `spawn-node front --serve outbound` binary over `out.sock`:
//   - Configured via systemd-style `CREDENTIALS_DIRECTORY/typesafe.api-key`:
//     0600 UDS mode, `/out/v1/health` (GET & HEAD -> 200), `POST /out/v1/health` -> 405 Allow: GET, HEAD,
//     `/out/v1/jev/call` via `curl --unix-socket` and raw HTTP/1.1 UDS injecting
//     `Authorization: Bearer <secret>` to upstream, 502 error redaction (zero secret leakage),
//     and open-proxy refusal (`403 proxy_forbidden`).
//   - Unconfigured (missing credential): `/out/v1/health` (GET & HEAD -> 503 with ok:false,
//     jev_configured:false) and `/out/v1/jev/call` -> 503 `credential_missing`.
func TestCrossProcessOutboundOutSock(t *testing.T) {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		t.Fatalf("Go test process must not carry DATABASE_URL env: %v", err)
	}
	binPath := ensureSpawnNodeBinary(t)

	const secretKey = "test-outbound-bearer-secret-113"
	var mu sync.Mutex
	var seenAuthHeaders []string

	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenAuthHeaders = append(seenAuthHeaders, r.Header.Get("Authorization"))
		mu.Unlock()

		if r.URL.Path != JevSystemOnePath || r.Method != http.MethodPost {
			http.Error(w, "unexpected path or method", http.StatusNotFound)
			return
		}
		if strings.Contains(string(body), `"trigger_error":true`) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "upstream failed Authorization: Bearer "+secretKey+" raw="+secretKey)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"model":"jev-latest","answers":{"semantic_state":{"type":"choice","choice":"WAITING","confidence":0.91}}}`)
	}))
	defer mockAPI.Close()

	baseTmp := ""
	if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
		baseTmp = "/tmp"
	}

	t.Run("configured_credentials_directory", func(t *testing.T) {
		sockDir, err := os.MkdirTemp(baseTmp, "sp-out-ok-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

		credDir := filepath.Join(sockDir, "creds")
		if err := os.MkdirAll(credDir, 0o700); err != nil {
			t.Fatal(err)
		}
		keyFile := filepath.Join(credDir, OutboundCredentialName)
		if err := os.WriteFile(keyFile, []byte(secretKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sockPath := filepath.Join(sockDir, "out.sock")

		cmd := exec.Command(binPath,
			"front",
			"--serve", "outbound",
			"--out-sock", sockPath,
			"--jev-base-url", mockAPI.URL,
			"--jev-allowlist", mockAPI.URL+JevSystemOnePath,
		)
		cmd.Env = append(cleanOutboundEnv(), "CREDENTIALS_DIRECTORY="+credDir)
		var outBuf safeBuffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		if err := cmd.Start(); err != nil {
			t.Fatalf("start spawn-node outbound: %v", err)
		}
		t.Cleanup(func() { terminateCmd(cmd) })

		waitForUnixSock0600(t, sockPath, cmd, &outBuf)

		// 1. Verify /out/v1/health via real `curl --unix-socket` (GET 200, HEAD 200, POST 405).
		code, hdrs, body := runCurlUnixSocket(t, sockPath, http.MethodGet, "/out/v1/health", "", "")
		if code != http.StatusOK {
			t.Fatalf("curl GET /out/v1/health = %d body=%s", code, body)
		}
		if strings.Contains(body, secretKey) {
			t.Fatalf("GET /out/v1/health leaked secret")
		}
		var hdoc struct {
			OK            bool   `json:"ok"`
			Role          string `json:"role"`
			JevConfigured bool   `json:"jev_configured"`
		}
		if err := json.Unmarshal([]byte(body), &hdoc); err != nil {
			t.Fatalf("unmarshal health JSON: %v (%s)", err, body)
		}
		if !hdoc.OK || hdoc.Role != "outbound" || !hdoc.JevConfigured {
			t.Fatalf("unexpected configured health JSON: %+v", hdoc)
		}

		headCode, headHdrs, headBody := runCurlUnixSocket(t, sockPath, http.MethodHead, "/out/v1/health", "", "")
		if headCode != http.StatusOK || len(headBody) != 0 {
			t.Fatalf("curl HEAD /out/v1/health = %d body=%q", headCode, headBody)
		}
		if gotCL := headerValueCI(headHdrs, "content-length"); gotCL != strconv.Itoa(len(body)) {
			t.Fatalf("HEAD /out/v1/health Content-Length = %q, want %d (GET headers=%q)", gotCL, len(body), hdrs)
		}

		postHCode, postHHdrs, _ := runCurlUnixSocket(t, sockPath, http.MethodPost, "/out/v1/health", "application/json", "{}")
		if postHCode != http.StatusMethodNotAllowed || headerValueCI(postHHdrs, "allow") != "GET, HEAD" {
			t.Fatalf("POST /out/v1/health = %d Allow=%q, want 405 Allow=GET, HEAD", postHCode, headerValueCI(postHHdrs, "allow"))
		}

		// 2. Verify POST /out/v1/jev/call via curl --unix-socket injects Bearer <secret>.
		reqPayload := `{"model":"jev-latest","state":{"session_id":"s1"},"questions":{}}`
		callCode, _, callBody := runCurlUnixSocket(t, sockPath, http.MethodPost, "/out/v1/jev/call", "application/json", reqPayload)
		if callCode != http.StatusOK || !strings.Contains(callBody, `"WAITING"`) {
			t.Fatalf("curl /out/v1/jev/call = %d body=%s", callCode, callBody)
		}

		// 3. Also exercise raw HTTP/1.1 unary framing matching Rust `spawn-jev` (`Host: spawn-out`, Connection: close).
		rawStatus, _, rawBody := rawUnixHTTP(t, sockPath, "POST /out/v1/jev/call HTTP/1.1\r\nHost: spawn-out\r\nContent-Type: application/json\r\nContent-Length: "+strconv.Itoa(len(reqPayload))+"\r\nConnection: close\r\n\r\n"+reqPayload)
		if rawStatus != http.StatusOK || !strings.Contains(rawBody, `"WAITING"`) {
			t.Fatalf("raw UDS POST /out/v1/jev/call = %d body=%s", rawStatus, rawBody)
		}

		mu.Lock()
		authCount := len(seenAuthHeaders)
		for i, hdr := range seenAuthHeaders {
			if hdr != "Bearer "+secretKey {
				mu.Unlock()
				t.Fatalf("upstream call #%d missing Bearer injection (got len=%d)", i, len(hdr))
			}
		}
		mu.Unlock()
		if authCount != 2 {
			t.Fatalf("expected 2 authenticated upstream calls, got %d", authCount)
		}

		// 4. Verify 502 error response completely redacts API key and Bearer token.
		errPayload := `{"trigger_error":true}`
		errCode, _, errBody := runCurlUnixSocket(t, sockPath, http.MethodPost, "/out/v1/jev/call", "application/json", errPayload)
		if errCode != http.StatusBadGateway {
			t.Fatalf("expected 502 on error call, got %d (%s)", errCode, errBody)
		}
		if strings.Contains(errBody, secretKey) {
			t.Fatalf("502 error payload leaked secretKey: %s", errBody)
		}
		if !strings.Contains(errBody, "[key]") || !strings.Contains(errBody, "Bearer [redacted]") {
			t.Fatalf("expected redaction markers in 502 response: %s", errBody)
		}

		// 5. Verify open proxy request over out.sock is rejected with 403 proxy_forbidden.
		for _, proxyReq := range []string{
			"GET http://example.com/v1/systemone HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
			"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n",
		} {
			pStatus, _, pBody := rawUnixHTTP(t, sockPath, proxyReq)
			if pStatus != http.StatusForbidden || !strings.Contains(pBody, `"proxy_forbidden"`) {
				t.Fatalf("open proxy request status=%d body=%s, want 403 proxy_forbidden", pStatus, pBody)
			}
		}
		if strings.Contains(outBuf.String(), secretKey) {
			t.Fatalf("spawn-node stdout/stderr leaked secretKey")
		}
	})

	t.Run("unconfigured_returns_503", func(t *testing.T) {
		sockDir, err := os.MkdirTemp(baseTmp, "sp-out-miss-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockPath := filepath.Join(sockDir, "out.sock")

		cmd := exec.Command(binPath,
			"front",
			"--serve", "outbound",
			"--out-sock", sockPath,
			"--jev-base-url", mockAPI.URL,
			"--jev-allowlist", mockAPI.URL+JevSystemOnePath,
		)
		cmd.Env = cleanOutboundEnv()
		var outBuf safeBuffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		if err := cmd.Start(); err != nil {
			t.Fatalf("start spawn-node outbound (unconfigured): %v", err)
		}
		t.Cleanup(func() { terminateCmd(cmd) })

		waitForUnixSock0600(t, sockPath, cmd, &outBuf)

		code, _, body := runCurlUnixSocket(t, sockPath, http.MethodGet, "/out/v1/health", "", "")
		if code != http.StatusServiceUnavailable {
			t.Fatalf("unconfigured GET /out/v1/health = %d (%s), want 503", code, body)
		}
		var hdoc struct {
			OK            bool `json:"ok"`
			JevConfigured bool `json:"jev_configured"`
		}
		if err := json.Unmarshal([]byte(body), &hdoc); err != nil {
			t.Fatalf("unmarshal 503 health JSON: %v (%s)", err, body)
		}
		if hdoc.OK || hdoc.JevConfigured {
			t.Fatalf("expected ok=false & jev_configured=false, got %+v", hdoc)
		}

		headCode, headHdrs, headBody := runCurlUnixSocket(t, sockPath, http.MethodHead, "/out/v1/health", "", "")
		if headCode != http.StatusServiceUnavailable || len(headBody) != 0 {
			t.Fatalf("unconfigured HEAD /out/v1/health = %d body=%q, want 503 empty", headCode, headBody)
		}
		if gotCL := headerValueCI(headHdrs, "content-length"); gotCL != strconv.Itoa(len(body)) {
			t.Fatalf("unconfigured HEAD Content-Length = %q, want %d", gotCL, len(body))
		}

		callCode, _, callBody := runCurlUnixSocket(t, sockPath, http.MethodPost, "/out/v1/jev/call", "application/json", `{"probe":1}`)
		if callCode != http.StatusServiceUnavailable || !strings.Contains(callBody, `"credential_missing"`) {
			t.Fatalf("unconfigured /out/v1/jev/call = %d (%s), want 503 credential_missing", callCode, callBody)
		}
	})
}

func ensureSpawnNodeBinary(t *testing.T) string {
	t.Helper()
	if existing := os.Getenv("SPAWN_NODE_BIN"); existing != "" {
		if fi, err := os.Stat(existing); err == nil && !fi.IsDir() {
			return existing
		}
	}
	binPath := filepath.Join(t.TempDir(), "spawn-node")
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	cmd := exec.Command(goBin, "build", "-o", binPath, "../cmd/spawn-node")
	cmd.Env = append(cleanOutboundEnv(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("CGO_ENABLED=0 go build ./cmd/spawn-node failed: %v\n%s", err, out)
	}
	return binPath
}

func cleanOutboundEnv() []string {
	var out []string
	for _, entry := range os.Environ() {
		k, _, _ := strings.Cut(entry, "=")
		uk := strings.ToUpper(k)
		if strings.Contains(uk, "DATABASE_URL") ||
			k == "CREDENTIALS_DIRECTORY" ||
			k == "TYPESAFE_API_KEY" ||
			uk == "HTTP_PROXY" ||
			uk == "HTTPS_PROXY" ||
			uk == "ALL_PROXY" ||
			uk == "NO_PROXY" {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func waitForUnixSock0600(t *testing.T, sockPath string, cmd *exec.Cmd, outBuf *safeBuffer) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if fi, err := os.Lstat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 && fi.Mode().Perm() == 0o600 {
			if c, err := net.DialTimeout("unix", sockPath, time.Second); err == nil {
				_ = c.Close()
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("out.sock %s did not become 0600 unix socket in time; output:\n%s", sockPath, outBuf.String())
}

func runCurlUnixSocket(t *testing.T, sockPath, method, path, contentType, body string) (int, string, string) {
	t.Helper()
	hdrFile := filepath.Join(t.TempDir(), "hdrs.txt")
	args := []string{
		"-sS",
		"-m", "5",
		"--unix-socket", sockPath,
		"-D", hdrFile,
		"-X", method,
		"-o", "-",
	}
	if method == http.MethodHead {
		args = append(args, "--head")
	}
	if contentType != "" {
		args = append(args, "-H", "Content-Type: "+contentType)
	}
	if body != "" {
		args = append(args, "-H", "Content-Length: "+strconv.Itoa(len(body)), "--data-binary", body)
	}
	args = append(args, "http://localhost"+path)
	cmd := exec.Command("curl", args...)
	outBytes, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			t.Fatalf("curl %s %s failed: %v stderr=%s", method, path, err, exitErr.Stderr)
		}
		t.Fatalf("curl %s %s failed: %v", method, path, err)
	}
	hdrBytes, _ := os.ReadFile(hdrFile)
	hdrText := string(hdrBytes)
	rawOut := string(outBytes)
	if method == http.MethodHead {
		// curl --head writes response headers to stdout as well; strip header block if echoed.
		if idx := strings.Index(rawOut, "\r\n\r\n"); idx != -1 {
			rawOut = rawOut[idx+4:]
		}
	}
	return parseHTTPStatusLine(t, hdrText), hdrText, rawOut
}

func rawUnixHTTP(t *testing.T, sockPath, rawReq string) (int, string, string) {
	t.Helper()
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", sockPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write raw HTTP request: %v", err)
	}
	rawResp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read raw HTTP response: %v", err)
	}
	head, body, ok := strings.Cut(string(rawResp), "\r\n\r\n")
	if !ok {
		t.Fatalf("malformed HTTP response over UDS: %q", string(rawResp))
	}
	return parseHTTPStatusLine(t, head), head, body
}

func parseHTTPStatusLine(t *testing.T, head string) int {
	t.Helper()
	firstLine, _, _ := strings.Cut(head, "\r\n")
	fields := strings.Fields(firstLine)
	if len(fields) < 2 {
		t.Fatalf("malformed HTTP status line %q", firstLine)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatalf("invalid HTTP status code in %q: %v", firstLine, err)
	}
	return code
}

func headerValueCI(hdrText, wantLower string) string {
	for _, line := range strings.Split(hdrText, "\r\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), wantLower) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
