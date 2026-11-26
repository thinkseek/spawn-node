package front

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestOutboundUDSBindPermissionsAndPeerCred(t *testing.T) {
	sock := shortTempSock(t, "out.sock")
	credDir := t.TempDir()
	keyPath := filepath.Join(credDir, OutboundCredentialName)
	const secretKey = "test-typesafe-secret-key"
	if err := os.WriteFile(keyPath, []byte(secretKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	var seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"verdict":"allow"}`)
	}))
	defer upstream.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- ListenAndServeOutbound(ctx, OutboundConfig{
			OutSock:    sock,
			JevBaseURL: upstream.URL,
			Allowlist:  []string{upstream.URL + JevSystemOnePath},
		})
	}()

	// Wait for out.sock to appear with 0600 permissions + .lock file.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case earlyErr := <-errCh:
			t.Fatalf("ListenAndServeOutbound exited early: %v", earlyErr)
		default:
		}
		if fi, err := os.Lstat(sock); err == nil && fi.Mode().Perm() == 0o600 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	fi, err := os.Lstat(sock)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("out.sock stat = %v (%v), want 0600 unix socket", fi, err)
	}
	if _, err := os.Stat(sock + ".lock"); err != nil {
		t.Fatalf("missing flock file: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sock)
			},
		},
		Timeout: 3 * time.Second,
	}

	// Same UID succeeds for /out/v1/health (GET & HEAD) and /out/v1/jev/call.
	hr, err := client.Get("http://spawn-out/out/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := io.ReadAll(hr.Body)
	hr.Body.Close()
	if hr.StatusCode != http.StatusOK || !strings.Contains(string(hb), `"ok":true`) || !strings.Contains(string(hb), `"jev_configured":true`) {
		t.Fatalf("/out/v1/health = %d %s", hr.StatusCode, hb)
	}
	if hr.Header.Get("Content-Length") != strconv.Itoa(len(hb)) {
		t.Fatalf("/out/v1/health Content-Length = %q, want %d", hr.Header.Get("Content-Length"), len(hb))
	}
	hHead, err := client.Head("http://spawn-out/out/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	hHeadBody, _ := io.ReadAll(hHead.Body)
	hHead.Body.Close()
	if hHead.StatusCode != http.StatusOK || len(hHeadBody) != 0 || hHead.Header.Get("Content-Length") != strconv.Itoa(len(hb)) {
		t.Fatalf("HEAD /out/v1/health = %d len=%d cl=%q, want 200 len=0 cl=%d", hHead.StatusCode, len(hHeadBody), hHead.Header.Get("Content-Length"), len(hb))
	}

	jr, err := client.Post("http://spawn-out/out/v1/jev/call", "application/json", strings.NewReader(`{"evidence":"ok"}`))
	if err != nil {
		t.Fatal(err)
	}
	jb, _ := io.ReadAll(jr.Body)
	jr.Body.Close()
	if jr.StatusCode != http.StatusOK || string(jb) != `{"verdict":"allow"}` {
		t.Fatalf("/out/v1/jev/call = %d %s", jr.StatusCode, jb)
	}
	if seenAuth != "Bearer "+secretKey {
		t.Fatalf("Authorization header = %q, want Bearer [redacted]", seenAuth)
	}

	// Simulate foreign UID failing SO_PEERCRED: connection dropped immediately.
	client.CloseIdleConnections()
	restoreMatch := setPeerUIDMatch(func(_, _ uint32) bool { return false })
	defer restoreMatch()
	_, peerErr := client.Get("http://spawn-out/out/v1/health")
	if peerErr == nil {
		t.Fatal("expected connection drop when SO_PEERCRED UID mismatches")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("ListenAndServeOutbound exited with error: %v", err)
	}
}

func TestOutboundStrictAllowlistRedactionAndNoOpenProxy(t *testing.T) {
	if _, err := LoadJevAPIKey([]string{"CREDENTIALS_DIRECTORY=" + t.TempDir()}, ""); !errors.Is(err, ErrCredentialConfig) {
		t.Fatalf("expected ErrCredentialConfig for missing credential file, got %v", err)
	}
	emptyCredDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(emptyCredDir, OutboundCredentialName), []byte("\n"), 0o600)
	if _, err := LoadJevAPIKey([]string{"CREDENTIALS_DIRECTORY=" + emptyCredDir}, ""); !errors.Is(err, ErrCredentialConfig) {
		t.Fatalf("expected ErrCredentialConfig for empty credential file, got %v", err)
	}

	const secretKey = "sk-secret-value-999"
	mode := "ok"
	var redirectAuthHeader string
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectAuthHeader = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "redirect":
			http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
		case "echo_secret":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "bad key: "+secretKey+" Authorization: Bearer another-token")
		default:
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer upstream.Close()

	h, err := NewOutboundHandler(OutboundConfig{
		JevBaseURL: upstream.URL,
		Allowlist:  []string{upstream.URL + JevSystemOnePath},
		JevAPIKey:  secretKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Must refuse startup for non-allowlisted JevBaseURL.
	if _, err := NewOutboundHandler(OutboundConfig{
		JevBaseURL: "https://evil.example.com",
		Allowlist:  []string{"https://api.typesafe.ai/v1/systemone"},
		JevAPIKey:  secretKey,
	}); err == nil {
		t.Fatal("expected non-allowlisted JevBaseURL refusal")
	}

	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. Refuse open proxy headers / CONNECT / unknown paths.
	conReq, _ := http.NewRequest(http.MethodConnect, srv.URL+"/out/v1/jev/call", nil)
	cr, _ := http.DefaultClient.Do(conReq)
	cr.Body.Close()
	if cr.StatusCode != http.StatusForbidden && cr.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("CONNECT status = %d", cr.StatusCode)
	}

	pxReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/out/v1/jev/call", strings.NewReader(`{"a":1}`))
	pxReq.Header.Set("Content-Type", "application/json")
	pxReq.Header.Set("Proxy-Connection", "keep-alive")
	pr, _ := http.DefaultClient.Do(pxReq)
	pr.Body.Close()
	if pr.StatusCode != http.StatusForbidden {
		t.Fatalf("Proxy-Connection status = %d, want 403", pr.StatusCode)
	}

	uReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/out/v1/jev/call", strings.NewReader(`{"a":1}`))
	uReq.Header.Set("Content-Type", "application/json")
	uReq.Header.Set("X-Spawn-Outbound-Target", "https://attacker.invalid/v1/systemone")
	ur, _ := http.DefaultClient.Do(uReq)
	ur.Body.Close()
	if ur.StatusCode != http.StatusForbidden {
		t.Fatalf("non-allowlisted target header = %d, want 403", ur.StatusCode)
	}

	unk, _ := http.Get(srv.URL + "/anything-else")
	unk.Body.Close()
	if unk.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path = %d, want 404", unk.StatusCode)
	}

	// 2. Reject oversized > 256 KiB payload.
	bigBody := []byte(`{"pad":"` + strings.Repeat("a", MaxJevRequestBytes) + `"}`)
	bigResp, _ := http.Post(srv.URL+"/out/v1/jev/call", "application/json", bytes.NewReader(bigBody))
	bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized jev call = %d, want 413", bigResp.StatusCode)
	}

	// 3. Block redirect without sending Authorization header.
	mode = "redirect"
	redResp, _ := http.Post(srv.URL+"/out/v1/jev/call", "application/json", strings.NewReader(`{"x":1}`))
	redResp.Body.Close()
	if redResp.StatusCode != http.StatusBadGateway || redirectAuthHeader != "" {
		t.Fatalf("redirect status=%d auth=%q", redResp.StatusCode, redirectAuthHeader)
	}

	// 4. Redact API key / Bearer token if echoed in upstream error response.
	mode = "echo_secret"
	errResp, _ := http.Post(srv.URL+"/out/v1/jev/call", "application/json", strings.NewReader(`{"x":1}`))
	eb, _ := io.ReadAll(errResp.Body)
	errResp.Body.Close()
	if errResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("upstream 500 status = %d", errResp.StatusCode)
	}
	if strings.Contains(string(eb), secretKey) || strings.Contains(string(eb), "another-token") {
		t.Fatalf("upstream error leaked secret: %s", eb)
	}
	if !strings.Contains(string(eb), "[key]") || !strings.Contains(string(eb), "[redacted]") {
		t.Fatalf("expected redaction markers in %s", eb)
	}
}

func TestOutboundHealthConfiguredUnconfiguredHEADAndMethods(t *testing.T) {
	// Ensure ambient TYPESAFE_API_KEY / CREDENTIALS_DIRECTORY do not leak into test.
	t.Setenv("TYPESAFE_API_KEY", "")
	t.Setenv("CREDENTIALS_DIRECTORY", "")

	// 1. Unconfigured (apiKey == "") MUST return 503 Service Unavailable with ok:false & jev_configured:false.
	unconfHandler, err := NewOutboundHandler(OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer unconfHandler.Close()
	unconfSrv := httptest.NewServer(unconfHandler)
	defer unconfSrv.Close()

	resp503, err := http.Get(unconfSrv.URL + "/out/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	body503, _ := io.ReadAll(resp503.Body)
	resp503.Body.Close()
	if resp503.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured GET /out/v1/health status = %d (%s), want 503", resp503.StatusCode, body503)
	}
	if resp503.Header.Get("Content-Length") != strconv.Itoa(len(body503)) {
		t.Fatalf("unconfigured GET Content-Length = %q, want %d", resp503.Header.Get("Content-Length"), len(body503))
	}
	var doc503 struct {
		OK            bool     `json:"ok"`
		Role          string   `json:"role"`
		Routes        []string `json:"routes"`
		JevConfigured bool     `json:"jev_configured"`
	}
	if err := json.Unmarshal(body503, &doc503); err != nil {
		t.Fatalf("unmarshal 503 health: %v (%s)", err, body503)
	}
	if doc503.OK || doc503.JevConfigured || doc503.Role != "outbound" {
		t.Fatalf("unexpected 503 health payload: %+v", doc503)
	}

	head503, err := http.Head(unconfSrv.URL + "/out/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	head503Body, _ := io.ReadAll(head503.Body)
	head503.Body.Close()
	if head503.StatusCode != http.StatusServiceUnavailable || len(head503Body) != 0 || head503.Header.Get("Content-Length") != strconv.Itoa(len(body503)) {
		t.Fatalf("unconfigured HEAD /out/v1/health = %d len=%d cl=%q, want 503 len=0 cl=%d", head503.StatusCode, len(head503Body), head503.Header.Get("Content-Length"), len(body503))
	}

	// 2. Configured (apiKey != "") returns 200 OK on GET & HEAD without leaking key.
	const secretKey = "sk-health-unit-secret-001"
	confHandler, err := NewOutboundHandler(OutboundConfig{JevAPIKey: secretKey})
	if err != nil {
		t.Fatal(err)
	}
	defer confHandler.Close()
	confSrv := httptest.NewServer(confHandler)
	defer confSrv.Close()

	resp200, err := http.Get(confSrv.URL + "/out/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	body200, _ := io.ReadAll(resp200.Body)
	resp200.Body.Close()
	if resp200.StatusCode != http.StatusOK || strings.Contains(string(body200), secretKey) {
		t.Fatalf("configured GET /out/v1/health status=%d body=%s", resp200.StatusCode, body200)
	}
	if resp200.Header.Get("Content-Length") != strconv.Itoa(len(body200)) {
		t.Fatalf("configured GET Content-Length = %q, want %d", resp200.Header.Get("Content-Length"), len(body200))
	}
	var doc200 struct {
		OK            bool   `json:"ok"`
		JevConfigured bool   `json:"jev_configured"`
		Role          string `json:"role"`
	}
	if err := json.Unmarshal(body200, &doc200); err != nil {
		t.Fatalf("unmarshal 200 health: %v", err)
	}
	if !doc200.OK || !doc200.JevConfigured || doc200.Role != "outbound" {
		t.Fatalf("unexpected 200 health payload: %+v", doc200)
	}

	head200, err := http.Head(confSrv.URL + "/out/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	head200Body, _ := io.ReadAll(head200.Body)
	head200.Body.Close()
	if head200.StatusCode != http.StatusOK || len(head200Body) != 0 || head200.Header.Get("Content-Length") != strconv.Itoa(len(body200)) {
		t.Fatalf("configured HEAD /out/v1/health = %d len=%d cl=%q, want 200 len=0 cl=%d", head200.StatusCode, len(head200Body), head200.Header.Get("Content-Length"), len(body200))
	}

	// 3. Disallowed methods -> 405 with Allow: GET, HEAD.
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req, _ := http.NewRequest(m, confSrv.URL+"/out/v1/health", nil)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusMethodNotAllowed || r.Header.Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s /out/v1/health = %d Allow=%q, want 405 Allow=GET, HEAD", m, r.StatusCode, r.Header.Get("Allow"))
		}
	}
}
