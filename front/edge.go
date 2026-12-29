package front

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// MaxIPCBodyBytes mirrors `MAX_IPC_BODY_BYTES` (4 MiB) enforced on core.sock.
const MaxIPCBodyBytes = 4 * 1024 * 1024

// MaxServeTokenLen matches `serve.rs::MAX_TOKEN_LEN`.
const MaxServeTokenLen = 256

const (
	// EdgeCredentialName matches systemd LoadCredential=spawn-serve.token:...
	EdgeCredentialName = "spawn-serve.token"
	// EdgeCredentialExit is EX_CONFIG (78) for systemd RestartPreventExitStatus.
	EdgeCredentialExit = OutboundCredentialExit
)

const (
	// DefaultBindRetryInterval is the polling period on EADDRINUSE during zero-downtime handover.
	DefaultBindRetryInterval = 50 * time.Millisecond
	// DefaultBindRetryTimeout is the CLI default window to wait for an exiting listener to release its port.
	DefaultBindRetryTimeout = 5 * time.Second
	// edgeWriteTimeout bounds non-SSE edge handler writes so a stalled client
	// cannot pin a handler goroutine. SSE streams set their own per-write deadlines.
	edgeWriteTimeout = 30 * time.Second
	// edgeSendfileChunkBytes bounds each io.ReaderFrom slice so sendfile(2)
	// stays zero-copy while the rolling write deadline refreshes between chunks.
	edgeSendfileChunkBytes = 1 << 20
)

// Config configures `spawn-node front --serve edge`.
type Config struct {
	CoreSock                    string
	ListenAddr                  string
	WebDir                      string
	ServeToken                  string
	RequireServeTokenCredential bool
	// AllowInsecureLoopback permits unauthenticated /api/* access when no
	// serve token is configured (tests and explicit loopback development
	// only; never use for an exposed listener). Default false: every /api/*
	// request requires a non-empty bearer token on every listen address.
	AllowInsecureLoopback bool
	CacheTTL              time.Duration
	CacheMaxBytes         int64
	MaxRingBytes          int64
	BindRetryTimeout      time.Duration
	ShutdownTimeout       time.Duration
	SkipStartPing         bool
}

type edgeCredentialError struct {
	reason string
}

func (e edgeCredentialError) Error() string {
	return fmt.Sprintf("front: credential %s: %s", EdgeCredentialName, e.reason)
}

func (e edgeCredentialError) Unwrap() error {
	return ErrCredentialConfig
}

// CheckZeroDatabaseEnv enforces that this edge process environment contains zero
// `*DATABASE_URL*` variables (`docs/api.md#local-ipc-v1` §1).
func CheckZeroDatabaseEnv(environ []string) error {
	for _, entry := range environ {
		k, _, _ := strings.Cut(entry, "=")
		if strings.Contains(strings.ToUpper(k), "DATABASE_URL") {
			return fmt.Errorf("front: forbidden database environment variable %q in edge process", k)
		}
	}
	return nil
}

// ValidateServeToken validates SPAWN_SERVE_TOKEN: 1..=256 visible ASCII
// characters (0x21..=0x7e), matching Rust serve.rs::access_token.
func ValidateServeToken(token string) error {
	if token == "" {
		return nil
	}
	if len(token) > MaxServeTokenLen {
		return fmt.Errorf("front: SPAWN_SERVE_TOKEN exceeds %d bytes", MaxServeTokenLen)
	}
	for i := 0; i < len(token); i++ {
		b := token[i]
		if b < 0x21 || b > 0x7e {
			return errors.New("front: SPAWN_SERVE_TOKEN must contain visible ASCII only (no space or control bytes)")
		}
	}
	return nil
}

// LoadServeToken resolves the edge API bearer token without leaking any secret
// value in errors:
//  1. When requireCredential is true, CREDENTIALS_DIRECTORY must be set and
//     `$CREDENTIALS_DIRECTORY/spawn-serve.token` must be a valid non-empty
//     visible ASCII token (failing closed with ErrCredentialConfig, exit 78,
//     never falling back to SPAWN_SERVE_TOKEN).
//  2. When requireCredential is false (transitional compatibility), if
//     CREDENTIALS_DIRECTORY is non-empty and `$CREDENTIALS_DIRECTORY/spawn-serve.token`
//     exists (or cannot be stat'd), ONLY that file is read and validated
//     (failing closed with ErrCredentialConfig on empty/invalid/unreadable file,
//     never falling back to SPAWN_SERVE_TOKEN).
//  3. Otherwise (CREDENTIALS_DIRECTORY unset, or spawn-serve.token absent when
//     requireCredential is false), SPAWN_SERVE_TOKEN is read from environ and
//     validated.
func LoadServeToken(environ []string, requireCredential bool) (string, error) {
	var credDir, envToken string
	for _, entry := range environ {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch k {
		case "CREDENTIALS_DIRECTORY":
			credDir = v
		case "SPAWN_SERVE_TOKEN":
			envToken = v
		}
	}
	if requireCredential {
		if credDir == "" {
			return "", edgeCredentialError{reason: "CREDENTIALS_DIRECTORY is not set"}
		}
		return loadEdgeCredentialFromDir(credDir)
	}
	if credDir != "" {
		credPath := filepath.Join(credDir, EdgeCredentialName)
		_, err := os.Lstat(credPath)
		switch {
		case err == nil:
			return loadEdgeCredentialFromDir(credDir)
		case !os.IsNotExist(err):
			return "", edgeCredentialError{reason: "cannot stat credential file"}
		}
	}
	if err := ValidateServeToken(envToken); err != nil {
		return "", err
	}
	return envToken, nil
}

func loadEdgeCredentialFromDir(credDir string) (string, error) {
	credPath := filepath.Join(credDir, EdgeCredentialName)
	raw, err := readCredentialFile(credPath, false)
	if err != nil {
		return "", edgeCredentialError{reason: err.Error()}
	}
	if err := ValidateServeToken(raw); err != nil {
		return "", edgeCredentialError{reason: fmt.Sprintf("must contain 1..=%d visible ASCII bytes", MaxServeTokenLen)}
	}
	return raw, nil
}

func resolveServeToken(cfg Config) (string, error) {
	if cfg.RequireServeTokenCredential {
		return LoadServeToken(os.Environ(), true)
	}
	if cfg.ServeToken != "" {
		if err := ValidateServeToken(cfg.ServeToken); err != nil {
			return "", err
		}
		return cfg.ServeToken, nil
	}
	return LoadServeToken(os.Environ(), false)
}

// IsLoopbackListenAddr reports whether addr explicitly names a loopback host
// (127.0.0.0/8, ::1, or localhost). Empty host (e.g. ":8787"), 0.0.0.0, and [::]
// bind all interfaces and therefore return false.
func IsLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

const maxStaticETagEntries = 4096

type staticETagEntry struct {
	mtimeNs int64
	size    int64
	etag    string
}

// EdgeHandler serves browser/PWA `/api/*` and `/api/stream` traffic by validating
// L4 caches and forwarding over UDS (`core.sock`) to Rust `spawn serve --ipc`.
type EdgeHandler struct {
	sockPath              string
	transport             *http.Transport
	cache                 *Cache
	stream                *StreamHub
	proxy                 *httputil.ReverseProxy
	webDir                string
	webDirReal            string
	etagMu                sync.RWMutex
	etagCache             map[string]staticETagEntry
	serveToken            string
	allowInsecureLoopback bool
	seq                   atomic.Uint64
	cancel                context.CancelFunc
	streamDone            chan struct{}
}

// NewEdgeHandler validates the zero-DB boundary and UDS socket, starts the
// background `/ipc/v1/events` stream hub, and returns the HTTP handler.
func NewEdgeHandler(cfg Config) (*EdgeHandler, error) {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return nil, err
	}
	serveToken, err := resolveServeToken(cfg)
	if err != nil {
		return nil, err
	}
	if err := ValidateCoreSocket(cfg.CoreSock); err != nil {
		return nil, err
	}
	transport := NewCoreTransport(cfg.CoreSock)
	if !cfg.SkipStartPing {
		if err := probeCoreHello(transport); err != nil {
			transport.CloseIdleConnections()
			return nil, err
		}
	}
	cache := NewCacheWithMaxBytes(cfg.CacheTTL, cfg.CacheMaxBytes)
	stream := NewStreamHubWithMaxBytes(transport, cache, cfg.MaxRingBytes)

	target, _ := url.Parse("http://spawn-core")
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = transport
	origDirector := proxy.Director
	proxy.Director = func(r *http.Request) {
		origDirector(r)
		r.Host = "spawn-core"
		r.URL.ForceQuery = false
		r.URL.RawQuery = StripTokenQuery(r.URL.RawQuery)
		r.Header.Del("Authorization")
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		writeJSONError(w, http.StatusBadGateway, "upstream_unavailable", fmt.Sprintf("core ipc error: %v", err))
	}

	var webDirReal string
	if cfg.WebDir != "" {
		if resolved, err := filepath.EvalSymlinks(cfg.WebDir); err == nil {
			if abs, aerr := filepath.Abs(resolved); aerr == nil {
				webDirReal = abs
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	streamDone := make(chan struct{})
	h := &EdgeHandler{
		sockPath:              cfg.CoreSock,
		transport:             transport,
		cache:                 cache,
		stream:                stream,
		proxy:                 proxy,
		webDir:                cfg.WebDir,
		webDirReal:            webDirReal,
		etagCache:             make(map[string]staticETagEntry),
		serveToken:            serveToken,
		allowInsecureLoopback: cfg.AllowInsecureLoopback,
		cancel:                cancel,
		streamDone:            streamDone,
	}
	go func() {
		defer close(streamDone)
		stream.Run(ctx)
	}()
	return h, nil
}

func probeCoreHello(transport *http.Transport) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://spawn-core/ipc/v1/hello", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("front: probe /ipc/v1/hello failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("front: probe /ipc/v1/hello returned %d", resp.StatusCode)
	}
	return nil
}

// DrainStreams signals active SSE stream clients to terminate cleanly during
// HTTP graceful shutdown without tearing down core.sock transport needed by
// in-flight unary `/api/*` requests.
func (h *EdgeHandler) DrainStreams() {
	if h.stream != nil {
		h.stream.Shutdown()
	}
}

// Close stops the upstream event hub and closes idle UDS connections.
func (h *EdgeHandler) Close() {
	h.DrainStreams()
	if h.cancel != nil {
		h.cancel()
	}
	if h.streamDone != nil {
		<-h.streamDone
	}
	if h.transport != nil {
		h.transport.CloseIdleConnections()
	}
}

// Cache returns the D5 lock-free L4 API cache.
func (h *EdgeHandler) Cache() *Cache { return h.cache }

// StreamHub returns the upstream NDJSON -> SSE fan-out hub.
func (h *EdgeHandler) StreamHub() *StreamHub { return h.stream }

type writeDeadlineWriter struct {
	http.ResponseWriter
	rc      *http.ResponseController
	timeout time.Duration
}

// withWriteDeadline wraps w so every body write refreshes an idle write
// deadline instead of using one absolute request-start deadline that would
// abort slow-but-progressing uploads/downloads or long upstream waits.
func withWriteDeadline(w http.ResponseWriter, timeout time.Duration) http.ResponseWriter {
	if timeout <= 0 {
		timeout = edgeWriteTimeout
	}
	if _, ok := w.(*writeDeadlineWriter); ok {
		return w
	}
	return &writeDeadlineWriter{
		ResponseWriter: w,
		rc:             http.NewResponseController(w),
		timeout:        timeout,
	}
}

func (w *writeDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *writeDeadlineWriter) refresh() {
	_ = w.rc.SetWriteDeadline(time.Now().Add(w.timeout))
}

func (w *writeDeadlineWriter) WriteHeader(code int) {
	w.refresh()
	w.ResponseWriter.WriteHeader(code)
}

func (w *writeDeadlineWriter) Write(p []byte) (int, error) {
	w.refresh()
	return w.ResponseWriter.Write(p)
}

// writeOnlyWriter hides any io.ReaderFrom from io.CopyBuffer so the chunked
// fallback below cannot recurse into this ReadFrom.
type writeOnlyWriter struct{ w io.Writer }

func (o writeOnlyWriter) Write(p []byte) (int, error) { return o.w.Write(p) }

// ReadFrom copies in bounded chunks, refreshing the idle write deadline before
// each slice. Passing *io.LimitedReader slices to the underlying
// io.ReaderFrom preserves net/http's zero-copy sendfile(2) path for *os.File
// sources while keeping a rolling 30s deadline on large transfers.
func (w *writeDeadlineWriter) ReadFrom(r io.Reader) (written int64, err error) {
	var origLR *io.LimitedReader
	limited := false
	remaining := int64(0)
	if lr, ok := r.(*io.LimitedReader); ok {
		origLR = lr
		if lr.N <= 0 {
			return 0, nil
		}
		limited = true
		remaining = lr.N
		r = lr.R
	}
	var consumed int64
	defer func() {
		if origLR != nil && consumed > 0 {
			origLR.N -= consumed
		}
	}()
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		for {
			if limited && remaining <= 0 {
				return written, nil
			}
			chunk := int64(edgeSendfileChunkBytes)
			if limited && remaining < chunk {
				chunk = remaining
			}
			slice := &io.LimitedReader{R: r, N: chunk}
			w.refresh()
			n, rerr := rf.ReadFrom(slice)
			read := chunk - slice.N
			if read < 0 {
				read = 0
			} else if read > chunk {
				read = chunk
			}
			if read > 0 {
				consumed += read
				if limited {
					remaining -= read
				}
			}
			written += n
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					return written, nil
				}
				return written, rerr
			}
			if slice.N > 0 {
				return written, nil
			}
		}
	}
	buf := make([]byte, 32*1024)
	for {
		if limited && remaining <= 0 {
			return written, nil
		}
		chunk := int64(edgeSendfileChunkBytes)
		if limited && remaining < chunk {
			chunk = remaining
		}
		slice := &io.LimitedReader{R: r, N: chunk}
		w.refresh()
		n, cerr := io.CopyBuffer(writeOnlyWriter{w}, slice, buf)
		read := chunk - slice.N
		if read < 0 {
			read = 0
		} else if read > chunk {
			read = chunk
		}
		if read > 0 {
			consumed += read
			if limited {
				remaining -= read
			}
		}
		written += n
		if cerr != nil {
			return written, cerr
		}
		if slice.N > 0 {
			return written, nil
		}
	}
}

func (w *writeDeadlineWriter) Flush() {
	w.refresh()
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
		return
	}
	_ = w.rc.Flush()
}

// ServeHTTP dispatches `/api/stream`, `/api/*`, and optional static web assets.
func (h *EdgeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path != "/api/stream" {
		w = withWriteDeadline(w, edgeWriteTimeout)
	}
	if path == "/api/stream" || strings.HasPrefix(path, "/api/") {
		if !h.authorizeAPIRequest(w, r) {
			return
		}
	}
	if path == "/api/stream" {
		h.stream.ServeSSE(w, r)
		return
	}
	if strings.HasPrefix(path, "/api/") {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			h.serveAPIGet(w, r)
			return
		}
		h.serveAPIWrite(w, r)
		return
	}
	if h.webDir != "" {
		h.serveStatic(w, r)
		return
	}
	writeJSONError(w, http.StatusNotFound, "not_found", "not found")
}

func (h *EdgeHandler) authorizeAPIRequest(w http.ResponseWriter, r *http.Request) bool {
	if h.serveToken == "" {
		if h.allowInsecureLoopback {
			return true
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeJSONError(w, http.StatusUnauthorized, "unauthorized", "unauthorized: bearer token required")
		return false
	}
	if tok, ok := bearerToken(r.Header.Get("Authorization")); ok {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(h.serveToken)) == 1 {
			return true
		}
	}
	if qtok := r.URL.Query().Get("token"); qtok != "" {
		if subtle.ConstantTimeCompare([]byte(qtok), []byte(h.serveToken)) == 1 {
			return true
		}
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeJSONError(w, http.StatusUnauthorized, "unauthorized", "unauthorized: bearer token required")
	return false
}

func bearerToken(authHeader string) (string, bool) {
	tok, ok := strings.CutPrefix(authHeader, "Bearer ")
	if !ok || tok == "" {
		return "", false
	}
	return tok, true
}

func sanitizedRequestURI(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	q := StripTokenQuery(u.RawQuery)
	if q == "" {
		return path
	}
	return path + "?" + q
}

func (h *EdgeHandler) serveAPIGet(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if IsCacheablePath(path) {
		key := CanonicalCacheKey(path, r.URL.RawQuery)
		acceptedAge := AcceptedCacheAge(r.Header.Get("Cache-Control"), h.cache.ttl)
		if entry, ok := h.cache.Get(key, acceptedAge); ok {
			writeCachedAnswer(w, r, entry)
			return
		}
		epoch := h.cache.Epoch()
		entry, err := h.fetchUpstreamGet(r.Context(), sanitizedRequestURI(r.URL))
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, "upstream_unavailable", fmt.Sprintf("core ipc error: %v", err))
			return
		}
		if entry.Status == http.StatusOK {
			h.cache.PutIfEpoch(key, entry, epoch)
		}
		writeCachedAnswer(w, r, entry)
		return
	}
	h.proxy.ServeHTTP(w, r)
}

func (h *EdgeHandler) fetchUpstreamGet(ctx context.Context, requestURI string) (*CachedEntry, error) {
	client := &http.Client{Transport: h.transport, Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://spawn-core"+requestURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxIPCBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxIPCBodyBytes {
		return nil, fmt.Errorf("upstream response exceeded %d bytes", MaxIPCBodyBytes)
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	return &CachedEntry{
		Status:      resp.StatusCode,
		ContentType: ct,
		ETag:        resp.Header.Get("ETag"),
		Body:        body,
		FetchedAt:   h.cache.now(),
	}, nil
}

func writeCachedAnswer(w http.ResponseWriter, r *http.Request, entry *CachedEntry) {
	if entry.Status == http.StatusOK && entry.ETag != "" && WeakETagMatches(r.Header.Get("If-None-Match"), entry.ETag) {
		w.Header().Set("ETag", entry.ETag)
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", entry.ContentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(entry.Body)))
	if entry.ETag != "" {
		w.Header().Set("ETag", entry.ETag)
	}
	w.WriteHeader(entry.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(entry.Body)
	}
}

func (h *EdgeHandler) serveAPIWrite(w http.ResponseWriter, r *http.Request) {
	limited := http.MaxBytesReader(w, r.Body, MaxIPCBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds 4 MiB cap")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("read request body: %v", err))
		return
	}

	outURL := "http://spawn-core" + sanitizedRequestURI(r.URL)
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL, bytes.NewReader(body))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	// Always set explicit Content-Length (even 0) and strip Transfer-Encoding so
	// Go net/http never sends chunked encoding over core.sock (`spawn-ipc-v1` §2).
	// For zero-length bodies (e.g. DELETE/PUT), force identity TransferEncoding so
	// Go's transport emits `Content-Length: 0` without a `Transfer-Encoding` header.
	upReq.ContentLength = int64(len(body))
	if len(body) == 0 {
		upReq.TransferEncoding = []string{"identity"}
	} else {
		upReq.TransferEncoding = nil
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	} else {
		upReq.Header.Set("Content-Type", "application/json")
	}

	idemKey := r.Header.Get("Idempotency-Key")
	if idemKey == "" {
		if bodyKey := extractJSONKey(body); bodyKey != "" {
			idemKey = bodyKey
		} else if r.Method != http.MethodPost || IsCacheablePath(r.URL.Path) || isJSONProbe(body) || r.URL.Path == "/api/features/scan" || r.URL.Path == "/api/features/associate" {
			idemKey = fmt.Sprintf("edge-%d-%d", time.Now().UnixNano(), h.seq.Add(1))
		}
	}
	if idemKey != "" {
		upReq.Header.Set("Idempotency-Key", idemKey)
	}

	client := &http.Client{Transport: h.transport, Timeout: 30 * time.Second}
	resp, err := client.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_unavailable", fmt.Sprintf("core ipc error: %v", err))
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, MaxIPCBodyBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_unavailable", err.Error())
		return
	}
	if len(respBody) > MaxIPCBodyBytes {
		writeJSONError(w, http.StatusBadGateway, "upstream_unavailable", fmt.Sprintf("upstream response exceeded %d bytes", MaxIPCBodyBytes))
		return
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && !isJSONProbe(body) {
		h.cache.Invalidate()
	}

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	if allow := resp.Header.Get("Allow"); allow != "" {
		w.Header().Set("Allow", allow)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func extractJSONKey(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var obj struct {
		Key string `json:"key"`
	}
	if json.Unmarshal(body, &obj) == nil {
		return obj.Key
	}
	return ""
}

func isJSONProbe(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	var obj struct {
		Probe bool `json:"probe"`
	}
	return json.Unmarshal(body, &obj) == nil && obj.Probe
}

func isPathWithin(rootReal, targetReal string) bool {
	rel, err := filepath.Rel(rootReal, targetReal)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func hasEscapingSymlink(rootReal, rel string) bool {
	if rel == "" || rel == "." {
		return false
	}
	cur := rootReal
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err != nil {
			return false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return true
			}
			absResolved, err := filepath.Abs(resolved)
			if err != nil || !isPathWithin(rootReal, absResolved) {
				return true
			}
		}
	}
	return false
}

func pwaContentType(rel string) (string, bool) {
	switch rel {
	case "sw.js":
		return "application/javascript; charset=utf-8", true
	case "manifest.webmanifest":
		return "application/manifest+json", true
	case "icon.svg":
		return "image/svg+xml", true
	default:
		return "", false
	}
}

func staticContentType(rel string) string {
	if ct, ok := pwaContentType(rel); ok {
		return ct
	}
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".webmanifest":
		return "application/manifest+json"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".woff2":
		return "font/woff2"
	default:
		return "application/octet-stream"
	}
}

func staticCacheControl(rel string) string {
	if strings.HasPrefix(rel, "assets/") {
		return "public, max-age=31536000, immutable"
	}
	return "no-cache"
}

func shouldDenySPAFallback(rel string) bool {
	if rel == "sw.js" || rel == "manifest.webmanifest" || rel == "icon.svg" {
		return true
	}
	if rel == "assets" || strings.HasPrefix(rel, "assets/") {
		return true
	}
	return filepath.Ext(rel) != ""
}

func (h *EdgeHandler) lookupStaticETag(path string, mtimeNs, size int64) (string, bool) {
	h.etagMu.RLock()
	ent, ok := h.etagCache[path]
	h.etagMu.RUnlock()
	if ok && ent.mtimeNs == mtimeNs && ent.size == size {
		return ent.etag, true
	}
	return "", false
}

func (h *EdgeHandler) storeStaticETag(path string, ent staticETagEntry) {
	h.etagMu.Lock()
	if h.etagCache == nil {
		h.etagCache = make(map[string]staticETagEntry)
	} else if len(h.etagCache) >= maxStaticETagEntries {
		clear(h.etagCache)
	}
	h.etagCache[path] = ent
	h.etagMu.Unlock()
}

var errStaticNotRegular = errors.New("static file is not a regular file")

// openStaticRegularFile opens rel beneath root with O_NOFOLLOW|O_NONBLOCK so a
// swapped-in symlink or FIFO can neither escape the web root nor block the
// handler, and verifies the opened descriptor itself is a regular file.
func openStaticRegularFile(root *os.Root, rel string) (*os.File, os.FileInfo, error) {
	clean := filepath.Clean(rel)
	if rel == "" || clean == "." || clean == ".." || filepath.IsAbs(rel) ||
		strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, nil, errStaticNotRegular
	}
	f, err := root.OpenFile(clean, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, errStaticNotRegular
	}
	return f, fi, nil
}

func relWithinRoot(rootReal, absPath string) (string, error) {
	rel, err := filepath.Rel(rootReal, absPath)
	if err != nil {
		return "", err
	}
	if rel == "" || rel == "." || rel == ".." || filepath.IsAbs(rel) ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errStaticNotRegular
	}
	return rel, nil
}

func (h *EdgeHandler) serveStaticFile(w http.ResponseWriter, r *http.Request, root *os.Root, evalRel, rel string) {
	w = withWriteDeadline(w, edgeWriteTimeout)
	f, fi, err := openStaticRegularFile(root, evalRel)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	defer f.Close()
	size := fi.Size()
	mtimeNs := fi.ModTime().UnixNano()
	etag, hit := h.lookupStaticETag(evalRel, mtimeNs, size)
	if !hit {
		sum := sha256.New()
		if _, err := io.Copy(sum, f); err != nil {
			writeJSONError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		etag = fmt.Sprintf("W/\"%x\"", sum.Sum(nil)[:8])
		h.storeStaticETag(evalRel, staticETagEntry{mtimeNs: mtimeNs, size: size, etag: etag})
	}
	cc := staticCacheControl(rel)
	if WeakETagMatches(r.Header.Get("If-None-Match"), etag) {
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", cc)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method != http.MethodHead && size > 0 && !hit {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			writeJSONError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
	}
	w.Header().Set("Content-Type", staticContentType(rel))
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", cc)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead && size > 0 {
		_, _ = io.CopyN(w, f, size)
	}
}

func (h *EdgeHandler) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	rootReal := h.webDirReal
	if rootReal == "" {
		rootResolved, err := filepath.EvalSymlinks(h.webDir)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		absRoot, err := filepath.Abs(rootResolved)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		rootReal = absRoot
	}
	root, err := os.OpenRoot(rootReal)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	defer root.Close()

	trailingSlash := r.URL.Path != "/" && strings.HasSuffix(r.URL.Path, "/")
	clean := filepath.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" {
		rel = "index.html"
	}
	candidate := filepath.Join(rootReal, filepath.FromSlash(rel))
	if !isPathWithin(rootReal, candidate) || hasEscapingSymlink(rootReal, rel) {
		writeJSONError(w, http.StatusForbidden, "forbidden", "path escapes web root")
		return
	}

	if evalPath, err := filepath.EvalSymlinks(candidate); err == nil {
		absEval, absErr := filepath.Abs(evalPath)
		if absErr != nil || !isPathWithin(rootReal, absEval) {
			writeJSONError(w, http.StatusForbidden, "forbidden", "path escapes web root")
			return
		}
		if fi, statErr := os.Stat(absEval); statErr == nil {
			if fi.IsDir() {
				dirRel := "index.html"
				if rel != "" && rel != "index.html" {
					dirRel = rel + "/index.html"
				}
				dirIdx := filepath.Join(absEval, "index.html")
				if evalIdx, derr := filepath.EvalSymlinks(dirIdx); derr == nil {
					if absIdx, aerr := filepath.Abs(evalIdx); aerr == nil && isPathWithin(rootReal, absIdx) {
						evalRel, rerr := relWithinRoot(rootReal, absIdx)
						if rerr != nil {
							writeJSONError(w, http.StatusForbidden, "forbidden", "path escapes web root")
							return
						}
						h.serveStaticFile(w, r, root, evalRel, dirRel)
						return
					}
					writeJSONError(w, http.StatusForbidden, "forbidden", "path escapes web root")
					return
				}
			} else if fi.Mode().IsRegular() {
				if trailingSlash {
					writeJSONError(w, http.StatusNotFound, "not_found", "not found")
					return
				}
				evalRel, rerr := relWithinRoot(rootReal, absEval)
				if rerr != nil {
					writeJSONError(w, http.StatusForbidden, "forbidden", "path escapes web root")
					return
				}
				h.serveStaticFile(w, r, root, evalRel, rel)
				return
			}
		}
	}

	if shouldDenySPAFallback(rel) {
		writeJSONError(w, http.StatusNotFound, "not_found", "not found")
		return
	}

	idxCandidate := filepath.Join(rootReal, "index.html")
	if hasEscapingSymlink(rootReal, "index.html") {
		writeJSONError(w, http.StatusForbidden, "forbidden", "index.html escapes web root")
		return
	}
	if idxEval, idxErr := filepath.EvalSymlinks(idxCandidate); idxErr == nil {
		absIdx, absErr := filepath.Abs(idxEval)
		if absErr != nil || !isPathWithin(rootReal, absIdx) {
			writeJSONError(w, http.StatusForbidden, "forbidden", "index.html escapes web root")
			return
		}
		idxRel, rerr := relWithinRoot(rootReal, absIdx)
		if rerr != nil {
			writeJSONError(w, http.StatusForbidden, "forbidden", "index.html escapes web root")
			return
		}
		h.serveStaticFile(w, r, root, idxRel, "index.html")
		return
	}
	writeJSONError(w, http.StatusNotFound, "not_found", "not found")
}

// ListenAndServe runs the HTTP edge listener until ctx is canceled.
func ListenAndServe(ctx context.Context, cfg Config) error {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return err
	}
	if cfg.ShutdownTimeout < 0 {
		return fmt.Errorf("front edge: negative shutdown timeout %s", cfg.ShutdownTimeout)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8787"
	}
	serveToken, err := resolveServeToken(cfg)
	if err != nil {
		return err
	}
	if !IsLoopbackListenAddr(cfg.ListenAddr) && serveToken == "" {
		return fmt.Errorf("front: refusing to serve edge on non-loopback %s without SPAWN_SERVE_TOKEN", cfg.ListenAddr)
	}
	cfg.ServeToken = serveToken
	cfg.RequireServeTokenCredential = false
	handler, err := NewEdgeHandler(cfg)
	if err != nil {
		return err
	}
	defer handler.Close()

	ln, err := listenTCPWithRetry(ctx, cfg.ListenAddr, cfg.BindRetryTimeout)
	if err != nil {
		return fmt.Errorf("front: listen %s: %w", cfg.ListenAddr, err)
	}
	srv := newEdgeHTTPServer(handler)
	return serveGracefully(ctx, "edge", srv, ln, cfg.ShutdownTimeout, handler.DrainStreams)
}

// newEdgeHTTPServer builds the edge HTTP server: ReadHeaderTimeout bounds
// slow header tricks and ReadTimeout bounds request-body drains (Slowloris);
// bodyless SSE GET /api/stream streams keep running under Go net/http since
// ReadTimeout only bounds reads of the request, never handler writes.
func newEdgeHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func listenTCPWithRetry(ctx context.Context, addr string, timeout time.Duration) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err == nil || timeout <= 0 || !errors.Is(err, syscall.EADDRINUSE) {
		return ln, err
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(DefaultBindRetryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			ln, err = net.Listen("tcp", addr)
			if err == nil {
				return ln, nil
			}
			if !errors.Is(err, syscall.EADDRINUSE) || !time.Now().Before(deadline) {
				return nil, err
			}
		}
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	payload, _ := json.Marshal(map[string]any{
		"error": msg,
		"code":  code,
	})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}
