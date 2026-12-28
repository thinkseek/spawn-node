package front

import (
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
)

func TestLoadServeTokenCredentialAndCompatibility(t *testing.T) {
	const (
		fileSecret = "edge-cred-secret-alpha-123"
		envSecret  = "edge-env-fallback-beta-456"
	)

	t.Run("valid LoadCredential without trailing newline overrides env", func(t *testing.T) {
		credDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(credDir, EdgeCredentialName), []byte(fileSecret), 0o600); err != nil {
			t.Fatal(err)
		}
		tok, err := LoadServeToken([]string{
			"CREDENTIALS_DIRECTORY=" + credDir,
			"SPAWN_SERVE_TOKEN=" + envSecret,
		}, false)
		if err != nil || tok != fileSecret {
			t.Fatalf("LoadServeToken = (%q, %v), want (%q, nil)", tok, err, fileSecret)
		}
	})

	t.Run("valid LoadCredential with single trailing newline strips one LF", func(t *testing.T) {
		credDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(credDir, EdgeCredentialName), []byte(fileSecret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tok, err := LoadServeToken([]string{
			"CREDENTIALS_DIRECTORY=" + credDir,
			"SPAWN_SERVE_TOKEN=" + envSecret,
		}, true)
		if err != nil || tok != fileSecret {
			t.Fatalf("LoadServeToken = (%q, %v), want (%q, nil)", tok, err, fileSecret)
		}
	})

	t.Run("empty or invalid LoadCredential fails closed without env fallback or secret leak", func(t *testing.T) {
		badPayloads := map[string]string{
			"empty":           "",
			"newline_only":    "\n",
			"double_newline":  "CANARY_FILE_DOUBLE_LF\n\n",
			"crlf":            "CANARY_FILE_CRLF\r\n",
			"space":           "CANARY FILE SPACE",
			"tab":             "CANARY\tFILE\tTAB",
			"control_bel":     "CANARY\x07FILE",
			"non_ascii":       "CANARY_tök_UTF8",
			"exceeds_max_len": "CANARY_" + strings.Repeat("x", MaxServeTokenLen),
		}
		for name, body := range badPayloads {
			t.Run(name, func(t *testing.T) {
				credDir := t.TempDir()
				if err := os.WriteFile(filepath.Join(credDir, EdgeCredentialName), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				tok, err := LoadServeToken([]string{
					"CREDENTIALS_DIRECTORY=" + credDir,
					"SPAWN_SERVE_TOKEN=" + envSecret,
				}, false)
				if !errors.Is(err, ErrCredentialConfig) || tok != "" {
					t.Fatalf("LoadServeToken(%s) = (%q, %v), want ErrCredentialConfig", name, tok, err)
				}
				msg := err.Error()
				if !strings.Contains(msg, EdgeCredentialName) {
					t.Fatalf("error %q should mention %s", msg, EdgeCredentialName)
				}
				for _, canary := range []string{body, strings.TrimSpace(body), envSecret, "CANARY"} {
					if canary != "" && strings.Contains(msg, canary) {
						t.Fatalf("error %q leaked canary %q", msg, canary)
					}
				}
			})
		}

		// Symlinked credential file fails closed.
		symDir := t.TempDir()
		target := filepath.Join(t.TempDir(), "real")
		if err := os.WriteFile(target, []byte(fileSecret), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(symDir, EdgeCredentialName)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadServeToken([]string{
			"CREDENTIALS_DIRECTORY=" + symDir,
			"SPAWN_SERVE_TOKEN=" + envSecret,
		}, false); !errors.Is(err, ErrCredentialConfig) {
			t.Fatalf("symlinked credential should fail with ErrCredentialConfig")
		}
	})

	t.Run("transitional fallback vs requireCredential boundary", func(t *testing.T) {
		// Unset CREDENTIALS_DIRECTORY falls back to SPAWN_SERVE_TOKEN when not required.
		tok, err := LoadServeToken([]string{"SPAWN_SERVE_TOKEN=" + envSecret}, false)
		if err != nil || tok != envSecret {
			t.Fatalf("fallback unset CREDENTIALS_DIRECTORY = (%q, %v), want %q", tok, err, envSecret)
		}

		// CREDENTIALS_DIRECTORY with unrelated credential (typesafe.api-key only) falls back when requireCredential=false.
		otherDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(otherDir, OutboundCredentialName), []byte("outbound-key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tok, err = LoadServeToken([]string{
			"CREDENTIALS_DIRECTORY=" + otherDir,
			"SPAWN_SERVE_TOKEN=" + envSecret,
		}, false)
		if err != nil || tok != envSecret {
			t.Fatalf("fallback without spawn-serve.token = (%q, %v), want %q", tok, err, envSecret)
		}

		// Same unrelated CREDENTIALS_DIRECTORY with requireCredential=true fails closed without fallback.
		if _, err := LoadServeToken([]string{
			"CREDENTIALS_DIRECTORY=" + otherDir,
			"SPAWN_SERVE_TOKEN=" + envSecret,
		}, true); !errors.Is(err, ErrCredentialConfig) {
			t.Fatalf("requireCredential=true missing file should return ErrCredentialConfig")
		}

		// Unset CREDENTIALS_DIRECTORY with requireCredential=true fails closed without fallback.
		if _, err := LoadServeToken([]string{"SPAWN_SERVE_TOKEN=" + envSecret}, true); !errors.Is(err, ErrCredentialConfig) {
			t.Fatalf("requireCredential=true without CREDENTIALS_DIRECTORY should return ErrCredentialConfig")
		}
	})
}

func TestEdgeHandlerAndListenAndServeUseLoadCredential(t *testing.T) {
	const (
		credSecret = "edge-live-credential-789"
		envSecret  = "edge-stale-env-000"
	)

	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, EdgeCredentialName), []byte(credSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	t.Setenv("SPAWN_SERVE_TOKEN", envSecret)

	sock := shortTempSock(t, "core.sock")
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
		_, _ = io.WriteString(w, "{\"type\":\"ready\",\"latest_id\":1,\"recorded_at_ms\":1000,\"replayed\":0}\n")
		<-r.Context().Done()
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	h, err := NewEdgeHandler(Config{CoreSock: sock})
	if err != nil {
		t.Fatalf("NewEdgeHandler: %v", err)
	}
	defer h.Close()

	// Env token must NOT grant access when LoadCredential is present.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://edge/api/health", nil)
	req.Header.Set("Authorization", "Bearer "+envSecret)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("env token status = %d, want 401", rec.Code)
	}

	// Credential file token grants access.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://edge/api/health", nil)
	req.Header.Set("Authorization", "Bearer "+credSecret)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("credential token status = %d, want 200", rec.Code)
	}

	// Non-loopback ListenAndServe without any token refuses even when RequireServeTokenCredential is false.
	t.Setenv("CREDENTIALS_DIRECTORY", t.TempDir())
	t.Setenv("SPAWN_SERVE_TOKEN", "")
	if err := ListenAndServe(context.Background(), Config{
		CoreSock:      sock,
		ListenAddr:    "0.0.0.0:18787",
		SkipStartPing: true,
	}); err == nil || !strings.Contains(err.Error(), "SPAWN_SERVE_TOKEN") {
		t.Fatalf("non-loopback without token = %v", err)
	}

	// CheckZeroDatabaseEnv takes precedence over credential loading.
	t.Setenv("SPAWN_DATABASE_URL", "postgres://redacted")
	if _, err := NewEdgeHandler(Config{CoreSock: sock, SkipStartPing: true, RequireServeTokenCredential: true}); err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("expected DATABASE_URL refusal, got %v", err)
	}
}

// P1-4: loopback is not an authorization bypass: without a serve token
// /api/overview returns 401 even on 127.0.0.1, and only an explicit
// AllowInsecureLoopback opt-in permits it.
func TestEdgeLoopbackRequiresServeToken(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("SPAWN_SERVE_TOKEN", "")

	sock := shortTempSock(t, "core-edge-loopback.sock")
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

	h, err := NewEdgeHandler(Config{CoreSock: sock})
	if err != nil {
		t.Fatalf("NewEdgeHandler: %v", err)
	}
	defer h.Close()
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/overview")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "unauthorized") {
		t.Fatalf("loopback /api/overview without token = %d %s, want 401", resp.StatusCode, body)
	}

	insecure, err := NewEdgeHandler(Config{CoreSock: sock, AllowInsecureLoopback: true})
	if err != nil {
		t.Fatalf("NewEdgeHandler(insecure): %v", err)
	}
	defer insecure.Close()
	isrv := httptest.NewServer(insecure)
	defer isrv.Close()
	okResp, err := http.Get(isrv.URL + "/api/overview")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(okResp.Body)
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("AllowInsecureLoopback /api/overview = %d, want 200", okResp.StatusCode)
	}
}
