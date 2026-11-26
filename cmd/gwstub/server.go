package main

import (
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

type serverConfig struct {
	listen              string
	publicPrefix        string
	primarySeedHex      string
	nodePubkeyB64U      string
	enrollTokenFile     string
	p3ArtifactBytes     int64
	nextBeatMs          int64
	injectUnsignedEvery int
	requestLog          string
}

type startupSummary struct {
	Listen            string `json:"listen"`
	PrimaryPubkeyB64U string `json:"primary_pubkey_b64u"`
	PrimaryKeyID      string `json:"primary_key_id"`
	P3ArtifactDigest  string `json:"p3_artifact_digest"`
	P3ArtifactSize    int64  `json:"p3_artifact_size"`
}

type requestLogEntry struct {
	TsMs           int64  `json:"ts_ms"`
	Method         string `json:"method"`
	RawTarget      string `json:"raw_target"`
	Status         int    `json:"status"`
	BytesIn        int64  `json:"bytes_in"`
	BytesOut       int64  `json:"bytes_out"`
	Range          string `json:"range"`
	AcceptEncoding string `json:"accept_encoding"`
}

func runServer(ctx context.Context, cfg serverConfig, stdin io.Reader, stdout, stderr io.Writer) int {
	if cfg.p3ArtifactBytes < 0 {
		fmt.Fprintln(stderr, "gwstub: --p3-artifact-bytes must be >= 0")
		return exitUsage
	}
	if cfg.nextBeatMs <= 0 {
		fmt.Fprintln(stderr, "gwstub: --next-beat-ms must be > 0")
		return exitUsage
	}
	if cfg.injectUnsignedEvery < 0 {
		fmt.Fprintln(stderr, "gwstub: --inject-unsigned-every must be >= 0")
		return exitUsage
	}

	prefix := strings.TrimSuffix(cfg.publicPrefix, "/")
	if prefix != "" && (!strings.HasPrefix(prefix, "/") || strings.ContainsAny(prefix, "%?#")) {
		fmt.Fprintf(stderr, "gwstub: invalid --public-prefix %q\n", cfg.publicPrefix)
		return exitUsage
	}

	var primary ed25519.PrivateKey
	var err error
	if cfg.primarySeedHex != "" {
		primary, err = keyFromSeedHex(cfg.primarySeedHex)
		if err != nil {
			fmt.Fprintln(stderr, "gwstub: --primary-seed-hex:", err)
			return exitUsage
		}
	} else {
		_, primary, err = ed25519.GenerateKey(crand.Reader)
		if err != nil {
			fmt.Fprintln(stderr, "gwstub: generate primary key:", err)
			return exitFailure
		}
	}
	primaryPub := primary.Public().(ed25519.PublicKey)

	gw := fakegw.New(primary)
	gw.DiscardSeen = true
	gw.DiscardResults = true

	if cfg.nodePubkeyB64U != "" {
		pub, err := proto.DecodeB64U(cfg.nodePubkeyB64U)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			fmt.Fprintln(stderr, "gwstub: --node-pubkey-b64u: want unpadded base64url 32-byte key")
			return exitUsage
		}
		gw.AddNode(ed25519.PublicKey(pub))
	}

	if cfg.enrollTokenFile != "" {
		tok, err := enroll.ReadToken(cfg.enrollTokenFile, stdin)
		if err != nil {
			fmt.Fprintln(stderr, "gwstub: --enroll-token-file:", err)
			return exitFailure
		}
		gw.AddToken(tok.Raw, "probe")
	}

	artFile, artDigest, err := createDeterministicArtifact(cfg.p3ArtifactBytes)
	if err != nil {
		fmt.Fprintln(stderr, "gwstub: create P3 artifact:", err)
		return exitFailure
	}
	artPath := artFile.Name()
	defer func() {
		_ = artFile.Close()
		_ = os.Remove(artPath)
	}()

	var reqLog *jsonlLogger
	if cfg.requestLog != "" {
		reqLog, err = openJSONLLogger(cfg.requestLog)
		if err != nil {
			fmt.Fprintln(stderr, "gwstub: --request-log:", err)
			return exitFailure
		}
		defer reqLog.Close()
	}

	var beatCount atomic.Uint64
	gw.OnBeat = func(_ proto.Envelope, _ proto.Heartbeat, _ []byte) fakegw.Reply {
		n := beatCount.Add(1)
		reply := gw.Ack(proto.Ack{
			NextBeatMs: cfg.nextBeatMs,
			LeaseTTLS:  90,
		})
		if cfg.injectUnsignedEvery > 0 && n%uint64(cfg.injectUnsignedEvery) == 0 {
			reply.Unsigned = true
		}
		return reply
	}

	gw.OnResult = func(_ proto.Envelope, _ []byte, logBytes []byte) fakegw.Reply {
		body, _ := json.Marshal(struct {
			V              int    `json:"v"`
			ServerTimeMs   uint64 `json:"server_time_ms"`
			ReceivedBytes  int    `json:"received_bytes"`
			ReceivedSHA256 string `json:"received_sha256"`
		}{
			V:              1,
			ServerTimeMs:   gw.Now(),
			ReceivedBytes:  len(logBytes),
			ReceivedSHA256: proto.SHA256Hex(logBytes),
		})
		return fakegw.Reply{Status: http.StatusOK, Body: body}
	}

	gw.ServeArtifact = func(w http.ResponseWriter, r *http.Request, digest string) bool {
		if digest != artDigest {
			return false
		}
		serveFileArtifact(w, r, artFile, cfg.p3ArtifactBytes)
		return true
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-transform")

		rawTarget := r.RequestURI
		if rawTarget == "" {
			rawTarget = r.URL.RequestURI()
		}
		rc := &countingReadCloser{ReadCloser: r.Body}
		lw := &loggingResponseWriter{ResponseWriter: w}

		defer func() {
			status := lw.status
			if status == 0 {
				status = http.StatusOK
			}
			if reqLog != nil {
				reqLog.Write(requestLogEntry{
					TsMs:           time.Now().UnixMilli(),
					Method:         r.Method,
					RawTarget:      rawTarget,
					Status:         status,
					BytesIn:        rc.n.Load(),
					BytesOut:       lw.bytesOut,
					Range:          r.Header.Get("Range"),
					AcceptEncoding: r.Header.Get("Accept-Encoding"),
				})
			}
		}()

		if prefix != "" {
			if !strings.HasPrefix(rawTarget, prefix+"/") || !strings.HasPrefix(r.URL.Path, prefix+"/") {
				http.NotFound(lw, r)
				return
			}
			r2 := r.Clone(r.Context())
			r2.Body = rc
			r2.RequestURI = strings.TrimPrefix(rawTarget, prefix)
			r2.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
			if r2.URL.RawPath != "" {
				r2.URL.RawPath = strings.TrimPrefix(r2.URL.RawPath, prefix)
			}
			gw.ServeHTTP(lw, r2)
			return
		}

		r2 := r.Clone(r.Context())
		r2.Body = rc
		r2.RequestURI = rawTarget
		gw.ServeHTTP(lw, r2)
	})

	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		fmt.Fprintln(stderr, "gwstub: listen:", err)
		return exitFailure
	}
	defer ln.Close()

	srv := &http.Server{
		Handler:           handler,
		IdleTimeout:       180 * time.Second,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      120 * time.Second,
	}

	summary, _ := json.Marshal(startupSummary{
		Listen:            ln.Addr().String(),
		PrimaryPubkeyB64U: proto.B64U(primaryPub),
		PrimaryKeyID:      proto.KeyID(primaryPub),
		P3ArtifactDigest:  artDigest,
		P3ArtifactSize:    cfg.p3ArtifactBytes,
	})
	fmt.Fprintln(stdout, string(summary))

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		err = <-errCh
	case err = <-errCh:
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "gwstub: serve:", err)
		return exitFailure
	}
	return exitOK
}

// createDeterministicArtifact generates a deterministic, incompressible temp
// file of size bytes using ChaCha8 and returns its open handle and sha256:<hex>
// digest.
func createDeterministicArtifact(size int64) (*os.File, string, error) {
	f, err := os.CreateTemp("", "gwstub-p3-artifact-*")
	if err != nil {
		return nil, "", err
	}
	var seed [32]byte
	copy(seed[:], "spawn-node-p3-deterministic-v1!!")
	rng := mrand.NewChaCha8(seed)
	h := sha256.New()
	buf := make([]byte, 1<<20) // 1 MiB chunk
	rem := size
	for rem > 0 {
		n := int64(len(buf))
		if rem < n {
			n = rem
		}
		chunk := buf[:n]
		_, _ = rng.Read(chunk)
		if _, err := f.Write(chunk); err != nil {
			name := f.Name()
			_ = f.Close()
			_ = os.Remove(name)
			return nil, "", err
		}
		_, _ = h.Write(chunk)
		rem -= n
	}
	digest := "sha256:" + hex.EncodeToString(h.Sum(nil))
	return f, digest, nil
}

// serveFileArtifact serves a file-backed artifact with Accept-Ranges: bytes,
// 206/Content-Range/416, and Cache-Control: no-store, no-transform.
func serveFileArtifact(w http.ResponseWriter, r *http.Request, f *os.File, size int64) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Type", "application/octet-stream")

	rg := r.Header.Get("Range")
	if rg == "" {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)
		if size > 0 {
			buf := make([]byte, 64<<10)
			_, _ = io.CopyBuffer(w, io.NewSectionReader(f, 0, size), buf)
		}
		return
	}

	start, end, ok := parseSingleByteRange(rg, size)
	if !ok {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", size))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	length := end - start + 1
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
	w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	w.WriteHeader(http.StatusPartialContent)
	buf := make([]byte, 64<<10)
	_, _ = io.CopyBuffer(w, io.NewSectionReader(f, start, length), buf)
}

func parseSingleByteRange(rg string, size int64) (start, end int64, ok bool) {
	if size <= 0 {
		return 0, 0, false
	}
	spec, hasPrefix := strings.CutPrefix(rg, "bytes=")
	if !hasPrefix || strings.Contains(spec, ",") {
		return 0, 0, false
	}
	a, b, hasDash := strings.Cut(spec, "-")
	if !hasDash || a == "" {
		return 0, 0, false
	}
	start, err := strconv.ParseInt(a, 10, 64)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false
	}
	end = size - 1
	if b != "" {
		e, err := strconv.ParseInt(b, 10, 64)
		if err != nil || e < 0 {
			return 0, 0, false
		}
		if e < end {
			end = e
		}
	}
	if end < start {
		return 0, 0, false
	}
	return start, end, true
}

type countingReadCloser struct {
	io.ReadCloser
	n atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

type loggingResponseWriter struct {
	http.ResponseWriter
	status   int
	bytesOut int64
}

func (w *loggingResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *loggingResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytesOut += int64(n)
	return n, err
}

func (w *loggingResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type jsonlLogger struct {
	mu sync.Mutex
	f  *os.File
}

func openJSONLLogger(path string) (*jsonlLogger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &jsonlLogger{f: f}, nil
}

func (l *jsonlLogger) Write(entry requestLogEntry) {
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	_, _ = l.f.Write(b)
	l.mu.Unlock()
}

func (l *jsonlLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
