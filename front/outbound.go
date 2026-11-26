package front

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultJevBaseURL is the hosted TypeSafe API origin.
	DefaultJevBaseURL = "https://api.typesafe.ai"
	// JevSystemOnePath is the sole remote Jev RPC path.
	JevSystemOnePath = "/v1/systemone"
	// DefaultJevTimeout matches `scripts/jev-relay.py::DEFAULT_TIMEOUT_SECS`.
	DefaultJevTimeout = 12 * time.Second
	// MaxJevRequestBytes caps JSON evidence payloads at 256 KiB.
	MaxJevRequestBytes = 256 * 1024
	// OutboundCredentialName matches `LoadCredential=typesafe.api-key:...`.
	OutboundCredentialName = "typesafe.api-key"
	// OutboundCredentialExit is EX_CONFIG (78) for systemd RestartPreventExitStatus.
	OutboundCredentialExit = 78
)

// ErrCredentialConfig indicates missing or unreadable systemd/file credential configuration.
var ErrCredentialConfig = errors.New("outbound: credential missing or invalid")

var bearerRedactRE = regexp.MustCompile(`(?i)bearer\s+\S+`)

// OutboundConfig configures `spawn-node front --serve outbound` (`out.sock`).
type OutboundConfig struct {
	OutSock    string
	JevBaseURL string
	Allowlist  []string
	JevKeyFile string
	JevAPIKey  string
	Timeout    time.Duration
	Transport  http.RoundTripper // optional override (tests)
}

// OutboundHandler exposes strict named unary RPCs (`/out/v1/health` and
// `/out/v1/jev/call`) over local UDS (`out.sock`, mode 0600, SO_PEERCRED).
// It is NEVER an open/generic HTTP proxy.
type OutboundHandler struct {
	jevURL    *url.URL
	allowlist []*url.URL
	apiKey    string
	timeout   time.Duration
	client    *http.Client
}

// LoadJevAPIKey resolves the Jev API key strictly without exposing secrets in errors:
//  1. If CREDENTIALS_DIRECTORY is set (systemd LoadCredential), read ONLY
//     `$CREDENTIALS_DIRECTORY/typesafe.api-key`; missing/unreadable/empty fails
//     with ErrCredentialConfig.
//  2. Else if keyFile is set, verify mode 0600 regular file and read it.
//  3. Else read TYPESAFE_API_KEY from environ (empty permitted only when absent).
func LoadJevAPIKey(environ []string, keyFile string) (string, error) {
	var credDir, envKey string
	for _, entry := range environ {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch k {
		case "CREDENTIALS_DIRECTORY":
			credDir = v
		case "TYPESAFE_API_KEY":
			envKey = v
		}
	}
	if credDir != "" {
		credPath := filepath.Join(credDir, OutboundCredentialName)
		raw, err := readCredentialFile(credPath, false)
		if err != nil {
			return "", fmt.Errorf("%w: credential %s: %v", ErrCredentialConfig, OutboundCredentialName, err)
		}
		return raw, nil
	}
	if keyFile != "" {
		raw, err := readCredentialFile(keyFile, true)
		if err != nil {
			return "", fmt.Errorf("%w: key file: %v", ErrCredentialConfig, err)
		}
		return raw, nil
	}
	return envKey, nil
}

func readCredentialFile(path string, checkMode0600 bool) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", errors.New("cannot stat credential file")
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", errors.New("credential is not a regular file")
	}
	if checkMode0600 && fi.Mode().Perm()&0o077 != 0 {
		return "", errors.New("credential file permissions must be 0600")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot open credential file")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 8192))
	if err != nil {
		return "", errors.New("cannot read credential file")
	}
	val := strings.TrimSuffix(string(raw), "\n")
	if val == "" {
		return "", errors.New("credential file is empty")
	}
	return val, nil
}

// ValidateOutboundTarget validates rawURL strictly against allowlist origins/paths.
// Rejects userinfo, fragments, query strings, percent escapes, dot segments, and
// any host/scheme/path not explicitly allowlisted.
func ValidateOutboundTarget(rawURL string, allowlist []string) (*url.URL, error) {
	if len(allowlist) == 0 {
		return nil, errors.New("outbound: empty target allowlist")
	}
	parsed, err := parseStrictOutboundURL(rawURL)
	if err != nil {
		return nil, err
	}
	for _, entry := range allowlist {
		allowed, err := parseStrictOutboundURL(entry)
		if err != nil {
			continue
		}
		if sameOutboundEndpoint(parsed, allowed) {
			return parsed, nil
		}
	}
	return nil, fmt.Errorf("outbound: target %s://%s%s is not in allowlist", parsed.Scheme, parsed.Host, parsed.Path)
}

func parseStrictOutboundURL(rawURL string) (*url.URL, error) {
	if rawURL == "" || strings.ContainsAny(rawURL, " \t\r\n\\#?%") {
		return nil, errors.New("outbound: forbidden URL character")
	}
	u, err := url.Parse(rawURL)
	if err != nil || !u.IsAbs() {
		return nil, errors.New("outbound: absolute URL required")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("outbound: unsupported scheme")
	}
	if u.User != nil {
		return nil, errors.New("outbound: userinfo forbidden")
	}
	if u.Hostname() == "" {
		return nil, errors.New("outbound: missing host")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return nil, errors.New("outbound: dot segment forbidden")
		}
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if strings.Contains(u.Path, "//") {
		return nil, errors.New("outbound: empty path segment forbidden")
	}
	u.Host = strings.ToLower(u.Host)
	return u, nil
}

func sameOutboundEndpoint(a, b *url.URL) bool {
	if a.Scheme != b.Scheme || a.Path != b.Path {
		return false
	}
	return canonicalHostPort(a) == canonicalHostPort(b)
}

func canonicalHostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

// NewOutboundHandler validates zero-DB env, API credential, and target allowlist.
func NewOutboundHandler(cfg OutboundConfig) (*OutboundHandler, error) {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return nil, err
	}
	base := cfg.JevBaseURL
	if base == "" {
		base = DefaultJevBaseURL
	}
	targetStr := strings.TrimRight(base, "/") + JevSystemOnePath
	allow := cfg.Allowlist
	if len(allow) == 0 {
		allow = []string{DefaultJevBaseURL + JevSystemOnePath}
	}
	targetURL, err := ValidateOutboundTarget(targetStr, allow)
	if err != nil {
		return nil, err
	}
	parsedAllow := make([]*url.URL, 0, len(allow))
	for _, raw := range allow {
		u, uerr := parseStrictOutboundURL(raw)
		if uerr != nil {
			return nil, fmt.Errorf("outbound: invalid allowlist entry: %w", uerr)
		}
		parsedAllow = append(parsedAllow, u)
	}

	apiKey := cfg.JevAPIKey
	if apiKey == "" {
		loaded, err := LoadJevAPIKey(os.Environ(), cfg.JevKeyFile)
		if err != nil {
			return nil, err
		}
		apiKey = loaded
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultJevTimeout
	}
	if timeout < time.Second || timeout > 300*time.Second {
		return nil, errors.New("outbound: timeout must be between 1s and 300s")
	}

	rt := cfg.Transport
	if rt == nil {
		rt = &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DisableCompression:  false,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		}
	}
	client := &http.Client{
		Transport: rt,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Never copy Authorization to any redirect target.
			return http.ErrUseLastResponse
		},
	}

	return &OutboundHandler{
		jevURL:    targetURL,
		allowlist: parsedAllow,
		apiKey:    apiKey,
		timeout:   timeout,
		client:    client,
	}, nil
}

// Close releases idle upstream connections.
func (h *OutboundHandler) Close() {
	h.client.CloseIdleConnections()
}

func (h *OutboundHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Refuse any HTTP proxy-style request semantics unconditionally.
	if r.Method == http.MethodConnect || r.URL.IsAbs() || strings.Contains(r.RequestURI, "://") ||
		r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Proxy-Connection") != "" {
		writeJSONError(w, http.StatusForbidden, "proxy_forbidden", "open proxy requests are forbidden on out.sock")
		return
	}

	switch r.URL.Path {
	case "/out/v1/health":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or HEAD only")
			return
		}
		configured := h.apiKey != ""
		status := http.StatusOK
		if !configured {
			status = http.StatusServiceUnavailable
		}
		payload, _ := json.Marshal(map[string]any{
			"ok":             configured,
			"role":           "outbound",
			"routes":         []string{"/out/v1/health", "/out/v1/jev/call"},
			"jev_configured": configured,
		})
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, no-transform")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_, _ = w.Write(payload)
		}

	case "/out/v1/jev/call":
		h.handleJevCall(w, r)

	default:
		writeJSONError(w, http.StatusNotFound, "not_found", "only /out/v1/health and /out/v1/jev/call are exposed")
	}
}

func (h *OutboundHandler) handleJevCall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	if len(r.TransferEncoding) > 0 || len(r.Header.Values("Transfer-Encoding")) > 0 {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "Transfer-Encoding not allowed")
		return
	}
	clStr := r.Header.Get("Content-Length")
	if clStr == "" {
		writeJSONError(w, http.StatusLengthRequired, "length_required", "Content-Length required")
		return
	}
	cl, err := strconv.ParseInt(clStr, 10, 64)
	if err != nil || cl <= 0 || cl > MaxJevRequestBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "body is empty or exceeds 256 KiB")
		return
	}
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/json") {
		writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type: application/json required")
		return
	}

	target := h.jevURL
	if hdrTarget := strings.TrimSpace(r.Header.Get("X-Spawn-Outbound-Target")); hdrTarget != "" {
		allowed, err := h.matchAllowlist(hdrTarget)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, "target_forbidden", err.Error())
			return
		}
		target = allowed
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, cl+1))
	if err != nil || int64(len(body)) != cl {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "body length mismatch")
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "Jev call body must be a JSON object")
		return
	}

	if h.apiKey == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "credential_missing", "Jev API key is not configured")
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal", "failed to construct upstream request")
		return
	}
	upReq.ContentLength = int64(len(body))
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Authorization", "Bearer "+h.apiKey)

	resp, err := h.client.Do(upReq)
	if err != nil {
		reason := fmt.Sprintf("relay: %s", redactSecretText(err.Error(), h.apiKey))
		writeJSONError(w, http.StatusBadGateway, "upstream_unavailable", reason)
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, MaxIPCBodyBytes+1))
	if err != nil {
		reason := fmt.Sprintf("relay: upstream read failed (%s)", redactSecretText(err.Error(), h.apiKey))
		writeJSONError(w, http.StatusBadGateway, "upstream_unavailable", reason)
		return
	}
	if len(respBody) > MaxIPCBodyBytes {
		writeJSONError(w, http.StatusBadGateway, "upstream_too_large", "upstream response exceeds 4 MiB")
		return
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		writeJSONError(w, http.StatusBadGateway, "redirect_blocked", fmt.Sprintf("relay: upstream returned redirect %d", resp.StatusCode))
		return
	}
	if resp.StatusCode >= 400 {
		snippet := redactSecretText(string(respBody), h.apiKey)
		if snippet == "" {
			snippet = "(no body)"
		}
		reason := fmt.Sprintf("relay: the hosted API answered %d: %s", resp.StatusCode, snippet)
		out, _ := json.Marshal(map[string]string{"error": reason})
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(out)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (h *OutboundHandler) matchAllowlist(rawURL string) (*url.URL, error) {
	parsed, err := parseStrictOutboundURL(rawURL)
	if err != nil {
		return nil, err
	}
	for _, a := range h.allowlist {
		if sameOutboundEndpoint(parsed, a) {
			return parsed, nil
		}
	}
	return nil, fmt.Errorf("outbound: target %s://%s%s is not allowlisted", parsed.Scheme, parsed.Host, parsed.Path)
}

func redactSecretText(payload, secret string) string {
	text := payload
	if secret != "" {
		text = strings.ReplaceAll(text, secret, "[key]")
		if esc, err := json.Marshal(secret); err == nil && len(esc) >= 2 {
			inner := string(esc[1 : len(esc)-1])
			text = strings.ReplaceAll(text, inner, "[key]")
			text = strings.ReplaceAll(text, strings.ReplaceAll(inner, "/", `\/`), "[key]")
		}
	}
	text = strings.Join(strings.Fields(text), " ")
	if secret != "" {
		words := strings.Join(strings.Fields(secret), " ")
		if words != "" {
			text = strings.ReplaceAll(text, words, "[key]")
		}
	}
	text = bearerRedactRE.ReplaceAllString(text, "Bearer [redacted]")
	if len(text) > 300 {
		text = text[:300]
	}
	return text
}

// ListenAndServeOutbound publishes out.sock atomically under flock (0600 + SO_PEERCRED)
// and serves OutboundHandler until ctx is canceled.
func ListenAndServeOutbound(ctx context.Context, cfg OutboundConfig) error {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return err
	}
	handler, err := NewOutboundHandler(cfg)
	if err != nil {
		return err
	}
	defer handler.Close()

	ln, cleanup, err := BindPrivateUnixSocket(cfg.OutSock)
	if err != nil {
		return err
	}
	defer cleanup()

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}
