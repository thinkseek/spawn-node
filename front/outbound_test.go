package front

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

	// Same UID succeeds for /out/v1/health and /out/v1/jev/call.
	hr, err := client.Get("http://spawn-out/out/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := io.ReadAll(hr.Body)
	hr.Body.Close()
	if hr.StatusCode != http.StatusOK || !strings.Contains(string(hb), `"jev_configured":true`) {
		t.Fatalf("/out/v1/health = %d %s", hr.StatusCode, hb)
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
	origMatch := peerUIDMatch
	peerUIDMatch = func(_, _ uint32) bool { return false }
	defer func() { peerUIDMatch = origMatch }()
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
