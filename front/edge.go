package front

import (
	"bytes"
	"context"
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
	"strings"
	"sync/atomic"
	"time"
)

// MaxIPCBodyBytes mirrors `MAX_IPC_BODY_BYTES` (4 MiB) enforced on core.sock.
const MaxIPCBodyBytes = 4 * 1024 * 1024

// Config configures `spawn-node front --serve edge`.
type Config struct {
	CoreSock      string
	ListenAddr    string
	WebDir        string
	CacheTTL      time.Duration
	SkipStartPing bool
}

// CheckZeroDatabaseEnv enforces that this edge process environment contains zero
// `*DATABASE_URL*` variables (`docs/spawn-ipc-v1.md` §1).
func CheckZeroDatabaseEnv(environ []string) error {
	for _, entry := range environ {
		k, _, _ := strings.Cut(entry, "=")
		if strings.Contains(strings.ToUpper(k), "DATABASE_URL") {
			return fmt.Errorf("front: forbidden database environment variable %q in edge process", k)
		}
	}
	return nil
}

// EdgeHandler serves browser/PWA `/api/*` and `/api/stream` traffic by validating
// L4 caches and forwarding over UDS (`core.sock`) to Rust `spawn serve --ipc`.
type EdgeHandler struct {
	sockPath  string
	transport *http.Transport
	cache     *Cache
	stream    *StreamHub
	proxy     *httputil.ReverseProxy
	webDir    string
	seq       atomic.Uint64
	cancel    context.CancelFunc
}

// NewEdgeHandler validates the zero-DB boundary and UDS socket, starts the
// background `/ipc/v1/events` stream hub, and returns the HTTP handler.
func NewEdgeHandler(cfg Config) (*EdgeHandler, error) {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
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
	cache := NewCache(cfg.CacheTTL)
	stream := NewStreamHub(transport, cache)

	target, _ := url.Parse("http://spawn-core")
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = transport
	origDirector := proxy.Director
	proxy.Director = func(r *http.Request) {
		origDirector(r)
		r.Host = "spawn-core"
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		writeJSONError(w, http.StatusBadGateway, "upstream_unavailable", fmt.Sprintf("core ipc error: %v", err))
	}

	ctx, cancel := context.WithCancel(context.Background())
	h := &EdgeHandler{
		sockPath:  cfg.CoreSock,
		transport: transport,
		cache:     cache,
		stream:    stream,
		proxy:     proxy,
		webDir:    cfg.WebDir,
		cancel:    cancel,
	}
	go stream.Run(ctx)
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

// Close stops the upstream event hub and closes idle UDS connections.
func (h *EdgeHandler) Close() {
	if h.cancel != nil {
		h.cancel()
	}
	if h.transport != nil {
		h.transport.CloseIdleConnections()
	}
}

// Cache returns the D5 lock-free L4 API cache.
func (h *EdgeHandler) Cache() *Cache { return h.cache }

// StreamHub returns the upstream NDJSON -> SSE fan-out hub.
func (h *EdgeHandler) StreamHub() *StreamHub { return h.stream }

// ServeHTTP dispatches `/api/stream`, `/api/*`, and optional static web assets.
func (h *EdgeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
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
		entry, err := h.fetchUpstreamGet(r.Context(), r.URL.RequestURI())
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
	if entry.ETag != "" {
		w.Header().Set("ETag", entry.ETag)
	}
	w.WriteHeader(entry.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(entry.Body)
	}
}

func (h *EdgeHandler) serveAPIWrite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed: this path takes POST only")
		return
	}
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

	outURL := "http://spawn-core" + r.URL.RequestURI()
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, outURL, bytes.NewReader(body))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	// Always set explicit Content-Length (even 0) and strip Transfer-Encoding so
	// Go net/http never sends chunked encoding over core.sock (`spawn-ipc-v1` §2).
	upReq.ContentLength = int64(len(body))
	upReq.TransferEncoding = nil
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	} else {
		upReq.Header.Set("Content-Type", "application/json")
	}

	idemKey := r.Header.Get("Idempotency-Key")
	if idemKey == "" {
		if bodyKey := extractJSONKey(body); bodyKey != "" {
			idemKey = bodyKey
		} else if isJSONProbe(body) || r.URL.Path == "/api/features/scan" || r.URL.Path == "/api/features/associate" {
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
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && !isJSONProbe(body) {
		h.cache.Invalidate()
	}

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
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

func (h *EdgeHandler) serveStatic(w http.ResponseWriter, r *http.Request) {
	clean := filepath.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" {
		rel = "index.html"
	}
	full := filepath.Join(h.webDir, rel)
	if _, err := os.Stat(full); err != nil {
		index := filepath.Join(h.webDir, "index.html")
		if _, idxErr := os.Stat(index); idxErr == nil {
			http.ServeFile(w, r, index)
			return
		}
		writeJSONError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	http.ServeFile(w, r, full)
}

// ListenAndServe runs the HTTP edge listener until ctx is canceled.
func ListenAndServe(ctx context.Context, cfg Config) error {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8787"
	}
	handler, err := NewEdgeHandler(cfg)
	if err != nil {
		return err
	}
	defer handler.Close()

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("front: listen %s: %w", cfg.ListenAddr, err)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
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

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	payload, _ := json.Marshal(map[string]any{
		"error": msg,
		"code":  code,
	})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}
