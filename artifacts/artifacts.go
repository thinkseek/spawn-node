// Package artifacts fetches content-addressed inputs (sections 3.1, 3.4,
// 4.2): GET /node/v1/artifacts/<algo:hex> from the gateway with the request
// envelope, or an absolute https:// URL (a presigned object-store URL)
// strictly without it. A download resumes with Range from the partial file
// in the store's tmp/, and the bytes are believed only if they hash to the
// digest: a corrupt download is deleted and fetched again from zero.
package artifacts

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// Signer makes envelope-signed requests from the node's one sequence of
// the current boot (heartbeat.Loop implements it).
type Signer interface {
	NewRequest(method, target string, body []byte) (*proto.SignedRequest, error)
}

// Fetcher downloads into a cas.Store.
type Fetcher struct {
	Store   *cas.Store
	Gateway *transport.Gateway
	Signer  Signer
	Primary ed25519.PublicKey // verifies the registry manifest's signed answer
	// HTTPS is the client of absolute URLs (default: a plain http.Client).
	HTTPS *http.Client
	// NoProgress abandons a download that moved no byte for this long
	// (default 30 s).
	NoProgress time.Duration
	// Attempts per Fetch (default 4); a digest mismatch restarts from zero.
	Attempts int
	Logf     func(format string, a ...any)
	// Sleep between attempts (tests make it instant).
	Sleep func(ctx context.Context, d time.Duration) bool
	// OnTelemetry is notified outside locks when CAS hit/miss or transient
	// refusal metrics change.
	OnTelemetry func()

	mu    sync.Mutex
	stats Telemetry
}

// Error codes a job reports as wrapper_error.
const (
	CodeDigestMismatch = "digest_mismatch"
	CodeFetchFailed    = "fetch_failed"
)

// Error is a failed fetch with the wrapper_error code it maps to.
type Error struct {
	Code   string
	Digest string
	Err    error
}

func (e *Error) Error() string { return fmt.Sprintf("%s %s: %v", e.Code, e.Digest, e.Err) }
func (e *Error) Unwrap() error { return e.Err }

func (f *Fetcher) logf(format string, a ...any) {
	if f.Logf != nil {
		f.Logf(format, a...)
	}
}

func (f *Fetcher) sleep(ctx context.Context, d time.Duration) bool {
	if f.Sleep != nil {
		return f.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Fetch makes the object a names present and verified in the store, in
// namespace ns, and returns its path. An object already stored is
// re-verified first (it may have been damaged on disk) and fetched again if
// it does not verify.
func (f *Fetcher) Fetch(ctx context.Context, ns string, a proto.ArtifactURL) (string, error) {
	st, err := f.FetchWithStats(ctx, ns, a)
	if err != nil {
		return "", err
	}
	return st.Path, nil
}

// FetchWithStats behaves like Fetch and additionally returns CAS cache-hit,
// byte accounting, and transient gateway refusal statistics.
func (f *Fetcher) FetchWithStats(ctx context.Context, ns string, a proto.ArtifactURL) (FetchStats, error) {
	d, err := cas.ParseDigest(a.Digest)
	if err != nil {
		return FetchStats{}, &Error{CodeFetchFailed, a.Digest, err}
	}
	if _, err := d.NewHash(); err != nil {
		return FetchStats{}, &Error{CodeFetchFailed, a.Digest, err}
	}
	if f.Store.Has(d) {
		if err := f.Store.Verify(d); err == nil {
			if err := f.Store.Touch(ns, d); err != nil {
				return FetchStats{}, err
			}
			p := f.Store.Path(d)
			var size int64
			if fi, lerr := os.Lstat(p); lerr == nil && fi.Mode().IsRegular() {
				size = fi.Size()
			}
			f.recordCASHit(size)
			return FetchStats{Path: p, Bytes: size, CacheHit: true}, nil
		}
		f.logf("artifacts: stored %s does not verify; fetching again", d)
		_ = os.Remove(f.Store.Path(d))
	}
	attempts := f.Attempts
	if attempts == 0 {
		attempts = 4
	}
	var (
		last             error
		mismatch         bool
		transientRefusal int64
		gw502            int64
		gw503            int64
		totalBackoffMs   int64
	)
	for i := 0; i < attempts; i++ {
		if i > 0 {
			dly := equalJitterDelay(i-1, time.Second, 30*time.Second)
			bMs := durationMsNonZero(dly)
			totalBackoffMs += bMs
			f.recordBackoff(bMs)
			if !f.sleep(ctx, dly) {
				return FetchStats{}, &Error{CodeFetchFailed, a.Digest, ctx.Err()}
			}
		}
		_, status, err := f.download(ctx, d, a)
		if isTransientGatewayStatus(status) {
			transientRefusal++
			if status == http.StatusBadGateway {
				gw502++
			} else if status == http.StatusServiceUnavailable {
				gw503++
			}
			f.recordTransientHTTP(status)
		}
		if err == nil {
			res, err := f.Store.CommitWithStats(ns, f.Store.PartialPath(d), d)
			if err == nil {
				if res.Deduped {
					f.recordCASHit(res.Size)
				} else {
					f.recordCASMiss(res.Size)
				}
				return FetchStats{
					Path:              res.Path,
					Bytes:             res.Size,
					CacheHit:          res.Deduped,
					TransientRefusals: transientRefusal,
					Gateway502:        gw502,
					Gateway503:        gw503,
					BackoffMs:         totalBackoffMs,
				}, nil
			}
			last = err
			if cas.IsMismatch(err) {
				// Commit removed the partial file: the next attempt
				// starts from zero.
				mismatch = true
				f.logf("artifacts: %s refused: %v; fetching again from zero", d, err)
			}
			continue
		}
		last = err
		if ctx.Err() != nil {
			break
		}
		f.logf("artifacts: %s: attempt %d: %v", d, i+1, err)
	}
	code := CodeFetchFailed
	if mismatch && cas.IsMismatch(last) {
		code = CodeDigestMismatch
	}
	return FetchStats{}, &Error{code, a.Digest, last}
}

// download appends to the partial file, resuming with Range when part of
// it is already there, until the server says it is complete.
func (f *Fetcher) download(ctx context.Context, d cas.Digest, a proto.ArtifactURL) (int64, int, error) {
	part := f.Store.PartialPath(d)
	var have int64
	if fi, err := os.Stat(part); err == nil {
		have = fi.Size()
	}
	if a.Size > 0 && have > a.Size {
		_ = os.Remove(part) // longer than the object can be: corrupt
		have = 0
	}
	if a.Size > 0 && have == a.Size {
		return have, 0, nil // complete: Commit verifies it
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	prog := transport.NewProgress(cancel, f.NoProgress)
	defer prog.Stop()
	extra := http.Header{}
	if have > 0 {
		extra.Set("Range", "bytes="+strconv.FormatInt(have, 10)+"-")
	}
	resp, err := f.open(ctx, a.URL, extra)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	flags := os.O_WRONLY | os.O_CREATE
	switch {
	case resp.StatusCode == http.StatusPartialContent && have > 0:
		start, err := contentRangeStart(resp.Header.Get("Content-Range"))
		if err != nil || start != have {
			return 0, resp.StatusCode, fmt.Errorf("206 with Content-Range %q for a resume at %d", resp.Header.Get("Content-Range"), have)
		}
		flags |= os.O_APPEND
	case resp.StatusCode == http.StatusOK:
		flags |= os.O_TRUNC // the server ignored Range: start again
		have = 0
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		_ = os.Remove(part)
		return 0, resp.StatusCode, errors.New("416: partial file does not match the object; restarting")
	default:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, resp.StatusCode, fmt.Errorf("status %d", resp.StatusCode)
	}
	out, err := os.OpenFile(part, flags, 0o600)
	if err != nil {
		return 0, resp.StatusCode, err
	}
	limit := int64(1) << 62
	if a.Size > 0 {
		limit = a.Size - have + 1 // one more byte proves "too long"
	}
	n, werr := io.CopyBuffer(out, io.LimitReader(prog.Reader(resp.Body), limit), make([]byte, 64<<10))
	cerr := out.Close()
	if werr != nil || cerr != nil {
		return 0, resp.StatusCode, errors.Join(werr, cerr)
	}
	if a.Size > 0 && have+n != a.Size {
		if have+n > a.Size {
			_ = os.Remove(part)
		}
		return 0, resp.StatusCode, fmt.Errorf("got %d of %d bytes", have+n, a.Size)
	}
	return have + n, resp.StatusCode, nil
}

func contentRangeStart(v string) (int64, error) {
	rest, ok := strings.CutPrefix(v, "bytes ")
	if !ok {
		return 0, errors.New("no bytes unit")
	}
	start, _, ok := strings.Cut(rest, "-")
	if !ok {
		return 0, errors.New("no range")
	}
	return strconv.ParseInt(start, 10, 64)
}

// open sends the GET: relative targets go to the gateway with the
// envelope; absolute https:// URLs go out with no envelope header at all.
func (f *Fetcher) open(ctx context.Context, raw string, extra http.Header) (*http.Response, error) {
	if strings.HasPrefix(raw, "/") {
		if !strings.HasPrefix(raw, "/node/v1/artifacts/") {
			return nil, fmt.Errorf("artifact URL %q: not an artifact target", raw)
		}
		req, err := f.Signer.NewRequest("GET", raw, nil)
		if err != nil {
			return nil, err
		}
		return f.Gateway.Open(ctx, req, extra)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("artifact URL %q: want /node/v1/artifacts/… or https://", raw)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range extra {
		req.Header[k] = v
	}
	c := f.HTTPS
	if c == nil {
		c = &http.Client{}
	}
	return c.Do(req)
}

// Manifest is the answer of GET /node/v1/registry-manifest.
type Manifest struct {
	Registry string `json:"registry"`
	Pack     struct {
		Digest string `json:"digest"`
		Size   int64  `json:"size"`
	} `json:"pack"`
}

// RegistryManifest asks the gateway which registry it serves now. The
// answer is signed like every gateway answer and believed only if it
// verifies.
func (f *Fetcher) RegistryManifest(ctx context.Context) (*Manifest, error) {
	req, err := f.Signer.NewRequest("GET", "/node/v1/registry-manifest", nil)
	if err != nil {
		return nil, err
	}
	res, err := f.Gateway.Do(ctx, req, 10*time.Second, proto.MaxResponseBody)
	if err != nil {
		return nil, err
	}
	if res.Truncated {
		return nil, errors.New("registry-manifest: answer over cap")
	}
	if _, err := proto.VerifyResponse(f.Primary, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		if isTransientGatewayStatus(res.Status) {
			f.recordTransientHTTP(res.Status)
		}
		return nil, fmt.Errorf("registry-manifest: status %d: %w", res.Status, err)
	}
	if res.Status != 200 {
		if isTransientGatewayStatus(res.Status) {
			f.recordTransientHTTP(res.Status)
		}
		return nil, fmt.Errorf("registry-manifest: signed refusal %d: %s", res.Status, res.Body)
	}
	var m Manifest
	if err := json.Unmarshal(res.Body, &m); err != nil {
		return nil, fmt.Errorf("registry-manifest: %w", err)
	}
	if !proto.IsLowerHex(m.Registry, 64) {
		return nil, errors.New("registry-manifest: registry is not 64 hex")
	}
	if _, err := cas.ParseDigest(m.Pack.Digest); err != nil {
		return nil, fmt.Errorf("registry-manifest: %w", err)
	}
	return &m, nil
}
