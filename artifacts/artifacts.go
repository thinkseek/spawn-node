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
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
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
	// HTTPS is the client of absolute URLs (default: a lazily initialized
	// shared pooled *http.Client backed by transport.DefaultTransport).
	HTTPS *http.Client
	// PeerMirrors are optional HTTP(S) mirror base URLs tried in order on CAS
	// cache miss before falling back to the primary URL. Update live with
	// SetPeerMirrors.
	PeerMirrors []string
	// PeerHTTP is the client for peer mirror requests (default: a lazily
	// initialized shared pooled *http.Client with fast 2s dial / 5s header
	// timeouts and no proxy).
	PeerHTTP *http.Client
	// NoProgress abandons a download that moved no byte for this long
	// (default 30 s).
	NoProgress time.Duration
	// Attempts per Fetch (default 4); a digest mismatch restarts from zero.
	Attempts int
	// MaxBytes overrides the default hard cap enforced when an artifact does
	// not declare a positive Size (default MaxArtifactBytes).
	MaxBytes int64
	Logf     func(format string, a ...any)
	// Sleep between attempts (tests make it instant).
	Sleep func(ctx context.Context, d time.Duration) bool
	// OnTelemetry is notified outside locks when CAS hit/miss or transient
	// refusal metrics change.
	OnTelemetry func()

	mu       sync.Mutex
	stats    transport.Counters
	inFlight map[cas.Digest]*digestSlot
}

type digestSlot struct {
	sem  chan struct{} // cap 1; send acquires, recv releases
	refs int
}

func (f *Fetcher) acquireDigest(ctx context.Context, d cas.Digest) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	if f.inFlight == nil {
		f.inFlight = make(map[cas.Digest]*digestSlot)
	}
	s := f.inFlight[d]
	if s == nil {
		s = &digestSlot{sem: make(chan struct{}, 1)}
		f.inFlight[d] = s
	}
	s.refs++
	f.mu.Unlock()

	dropRef := func() {
		f.mu.Lock()
		s.refs--
		if s.refs == 0 && f.inFlight[d] == s {
			delete(f.inFlight, d)
		}
		f.mu.Unlock()
	}
	select {
	case s.sem <- struct{}{}:
		return func() {
			<-s.sem
			dropRef()
		}, nil
	case <-ctx.Done():
		dropRef()
		return nil, ctx.Err()
	}
}

func (f *Fetcher) cached(ns string, d cas.Digest, removeCorrupt bool) (FetchStats, bool, error) {
	if !f.Store.Has(d) {
		return FetchStats{}, false, nil
	}
	if err := f.Store.Verify(d); err == nil {
		if err := f.Store.Touch(ns, d); err != nil {
			return FetchStats{}, false, err
		}
		p := f.Store.Path(d)
		var size int64
		if fi, lerr := os.Lstat(p); lerr == nil && fi.Mode().IsRegular() {
			size = fi.Size()
		}
		f.recordCASHit(size)
		return FetchStats{Path: p, Bytes: size, CacheHit: true}, true, nil
	}
	if removeCorrupt {
		f.logf("artifacts: stored %s does not verify; fetching again", d)
		_ = os.Remove(f.Store.Path(d))
	}
	return FetchStats{}, false, nil
}

// MaxArtifactBytes is the hard download cap enforced when an ArtifactURL
// omits its declared Size, preventing a hostile or misconfigured server from
// exhausting local disk.
const MaxArtifactBytes int64 = 256 << 20

func (f *Fetcher) maxArtifactBytes() int64 {
	if f.MaxBytes > 0 {
		return f.MaxBytes
	}
	return MaxArtifactBytes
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
	if st, ok, err := f.cached(ns, d, false); err != nil {
		return FetchStats{}, err
	} else if ok {
		return st, nil
	}
	release, err := f.acquireDigest(ctx, d)
	if err != nil {
		return FetchStats{}, &Error{CodeFetchFailed, a.Digest, err}
	}
	defer release()
	if st, ok, err := f.cached(ns, d, true); err != nil {
		return FetchStats{}, err
	} else if ok {
		return st, nil
	}
	if st, ok := f.fetchFromPeerMirrors(ctx, ns, d, a); ok {
		return st, nil
	}
	if err := ctx.Err(); err != nil {
		return FetchStats{}, &Error{CodeFetchFailed, a.Digest, err}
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
	backoffPol := transport.DefaultFetchBackoffPolicy()
	for i := 0; i < attempts; i++ {
		if i > 0 {
			dly := backoffPol.Delay(i-1, nil)
			totalBackoffMs += f.recordBackoff(dly)
			if !f.sleep(ctx, dly) {
				return FetchStats{}, &Error{CodeFetchFailed, a.Digest, ctx.Err()}
			}
		}
		_, status, err := f.download(ctx, d, a)
		if f.recordTransientHTTP(status) {
			transientRefusal++
			if status == http.StatusBadGateway {
				gw502++
			} else if status == http.StatusServiceUnavailable {
				gw503++
			}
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

// Segmented parallel download constants for fresh large artifacts
// (perf/network-100x Track 2A). The first probe requests exactly the first
// 4 MiB; a 206 answer enables concurrent 4 MiB segment fetches (up to four
// workers), while a 200 answer falls back to finishing that same stream
// sequentially without discarding the already-received prefix.
const (
	segmentChunkSize = 4 << 20 // 4 MiB per Range segment
	segmentWorkers   = 4       // concurrent remaining-segment downloads
	segmentMinSize   = 8 << 20 // only segment fresh artifacts >= 8 MiB
)

var segBufPool = sync.Pool{
	New: func() any { return new([64 << 10]byte) },
}

// download appends to the partial file, resuming with Range when part of
// it is already there, until the server says it is complete.
func (f *Fetcher) download(ctx context.Context, d cas.Digest, a proto.ArtifactURL) (int64, int, error) {
	part := f.Store.PartialPath(d)
	var have int64
	if fi, err := os.Stat(part); err == nil {
		have = fi.Size()
	}
	maxBytes := f.maxArtifactBytes()
	if (a.Size > 0 && have > a.Size) || (a.Size <= 0 && have > maxBytes) {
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

	// Fresh large artifact with no local prefix: probe the first 4 MiB and
	// either fan out segmented Range downloads or ride the 200 stream.
	// A pre-existing partial (have > 0) keeps the single-stream resume path.
	if a.Size >= segmentMinSize && have == 0 {
		return f.downloadSegmented(ctx, a.URL, part, a.Size, prog)
	}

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
	limit := maxBytes - have + 1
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
	if a.Size <= 0 && have+n > maxBytes {
		_ = os.Remove(part)
		return 0, resp.StatusCode, fmt.Errorf("artifact exceeds %d byte cap", maxBytes)
	}
	return have + n, resp.StatusCode, nil
}

// contentRange is a parsed "bytes start-end/total" header. total is -1 when
// the server uses the unresolved "*" form.
type contentRange struct {
	start, end, total int64
}

func parseContentRange(v string) (contentRange, error) {
	var cr contentRange
	cr.total = -1
	rest, ok := strings.CutPrefix(v, "bytes ")
	if !ok {
		return cr, errors.New("no bytes unit")
	}
	rangePart, totalPart, ok := strings.Cut(rest, "/")
	if !ok {
		return cr, errors.New("missing /total")
	}
	startS, endS, ok := strings.Cut(rangePart, "-")
	if !ok {
		return cr, errors.New("no range")
	}
	var err error
	if cr.start, err = strconv.ParseInt(startS, 10, 64); err != nil {
		return cr, fmt.Errorf("bad start: %w", err)
	}
	if cr.end, err = strconv.ParseInt(endS, 10, 64); err != nil {
		return cr, fmt.Errorf("bad end: %w", err)
	}
	if totalPart != "*" {
		if cr.total, err = strconv.ParseInt(totalPart, 10, 64); err != nil {
			return cr, fmt.Errorf("bad total: %w", err)
		}
	}
	return cr, nil
}

func contentRangeStart(v string) (int64, error) {
	cr, err := parseContentRange(v)
	if err != nil {
		return 0, err
	}
	return cr.start, nil
}

// downloadSegmented issues the initial bytes=0-4194303 probe and dispatches
// the 206/200 branches. It returns the number of bytes written and the
// final HTTP status.
func (f *Fetcher) downloadSegmented(ctx context.Context, rawURL, part string, size int64, prog *transport.Progress) (int64, int, error) {
	return f.downloadSegmentedWith(ctx, f.open, rawURL, part, size, prog, true)
}

type openFunc func(ctx context.Context, raw string, extra http.Header) (*http.Response, error)

func (f *Fetcher) downloadSegmentedWith(ctx context.Context, openFn openFunc, rawURL, part string, size int64, prog *transport.Progress, preservePrefix bool) (int64, int, error) {
	firstEnd := int64(segmentChunkSize - 1)
	probe := http.Header{"Range": []string{fmt.Sprintf("bytes=0-%d", firstEnd)}}
	resp, err := openFn(ctx, rawURL, probe)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		// The server ignored the Range probe and streams the whole object
		// from byte zero. The open stream already contains chunk 0 as its
		// prefix; write it sequentially (truncating any stale file) without
		// a second request or discarding the prefix.
		n, status, err := f.writeWholeStream(part, size, resp.Body, prog, http.StatusOK)
		if err != nil && !preservePrefix {
			_ = os.Remove(part)
		}
		return n, status, err
	case http.StatusPartialContent:
		cr, err := parseContentRange(resp.Header.Get("Content-Range"))
		if err != nil || cr.start != 0 || cr.end != firstEnd {
			return 0, resp.StatusCode, fmt.Errorf("segmented: first Content-Range %q is not bytes 0-%d",
				resp.Header.Get("Content-Range"), firstEnd)
		}
		total := size
		if cr.total > 0 {
			if cr.total != size {
				return 0, resp.StatusCode, fmt.Errorf("segmented: Content-Range total %d disagrees with artifact size %d", cr.total, size)
			}
		}
		return f.writeSegmentedWith(ctx, openFn, rawURL, part, total, resp.Body, prog, preservePrefix)
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, resp.StatusCode, fmt.Errorf("segmented probe: status %d", resp.StatusCode)
	}
}

// writeWholeStream copies a complete response body into part with the
// progress watchdog and enforces the expected size.
func (f *Fetcher) writeWholeStream(part string, size int64, body io.Reader, prog *transport.Progress, status int) (int64, int, error) {
	out, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, status, err
	}
	maxBytes := f.maxArtifactBytes()
	limit := maxBytes + 1
	if size > 0 {
		limit = size + 1 // one more byte proves "too long"
	}
	bp := segBufPool.Get().(*[64 << 10]byte)
	n, werr := io.CopyBuffer(out, io.LimitReader(prog.Reader(body), limit), bp[:])
	segBufPool.Put(bp)
	cerr := out.Close()
	if werr != nil || cerr != nil {
		return 0, status, errors.Join(werr, cerr)
	}
	if size > 0 && n != size {
		if n > size {
			_ = os.Remove(part)
		}
		return 0, status, fmt.Errorf("got %d of %d bytes", n, size)
	}
	if size <= 0 && n > maxBytes {
		_ = os.Remove(part)
		return 0, status, fmt.Errorf("artifact exceeds %d byte cap", maxBytes)
	}
	return n, status, nil
}

// segmentPlan is one remaining 4 MiB range after the initial chunk 0.
type segmentPlan struct {
	index      int
	start, end int64
}

// writeSegmented stages the already-open first chunk and the remaining
// segments in part.seg, pre-sized to total so each WriteAt lands at its range
// offset. A complete staging file is promoted to part atomically. On failure,
// when preservePrefix is true, only a fully written contiguous prefix is
// promoted, never a sparse tail. Every chunk read feeds the shared no-progress
// watchdog.
func (f *Fetcher) writeSegmentedWith(ctx context.Context, openFn openFunc, rawURL, part string, total int64, firstBody io.Reader, prog *transport.Progress, preservePrefix bool) (int64, int, error) {
	segPart := part + ".seg"
	out, err := os.OpenFile(segPart, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, http.StatusPartialContent, err
	}
	promoted := false
	defer func() {
		if !promoted {
			_ = os.Remove(segPart)
		}
	}()
	if err := out.Truncate(total); err != nil {
		_ = out.Close()
		return 0, http.StatusPartialContent, err
	}
	segCtx, segCancel := context.WithCancel(ctx)
	defer segCancel()

	firstN, err := copySegmentAt(out, 0, int64(segmentChunkSize), firstBody, prog)
	if err != nil {
		_ = out.Close()
		return 0, http.StatusPartialContent, err
	}
	if firstN != int64(segmentChunkSize) {
		_ = out.Close()
		return 0, http.StatusPartialContent, fmt.Errorf("segment 0: wrote %d bytes, want %d", firstN, segmentChunkSize)
	}

	var plans []segmentPlan
	for start := int64(segmentChunkSize); start < total; start += segmentChunkSize {
		end := start + segmentChunkSize - 1
		if end >= total {
			end = total - 1
		}
		plans = append(plans, segmentPlan{index: len(plans) + 1, start: start, end: end})
	}
	done := make([]bool, len(plans)+1)
	done[0] = true

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
		sem      = make(chan struct{}, segmentWorkers)
	)
	setErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
		segCancel()
	}
	for _, p := range plans {
		wg.Add(1)
		go func(p segmentPlan) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-segCtx.Done():
				setErr(segCtx.Err())
				return
			}
			defer func() { <-sem }()
			hdr := http.Header{"Range": []string{fmt.Sprintf("bytes=%d-%d", p.start, p.end)}}
			resp, err := openFn(segCtx, rawURL, hdr)
			if err != nil {
				setErr(fmt.Errorf("segment %d: %w", p.index, err))
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusPartialContent {
				setErr(fmt.Errorf("segment %d: expected 206, got %d", p.index, resp.StatusCode))
				return
			}
			cr, err := parseContentRange(resp.Header.Get("Content-Range"))
			if err != nil || cr.start != p.start || cr.end != p.end {
				setErr(fmt.Errorf("segment %d: Content-Range %q does not match bytes=%d-%d",
					p.index, resp.Header.Get("Content-Range"), p.start, p.end))
				return
			}
			want := p.end - p.start + 1
			n, err := copySegmentAt(out, p.start, want, resp.Body, prog)
			if err != nil {
				setErr(fmt.Errorf("segment %d: %w", p.index, err))
				return
			}
			if n != want {
				setErr(fmt.Errorf("segment %d: wrote %d of %d bytes", p.index, n, want))
				return
			}
			done[p.index] = true
		}(p)
	}
	wg.Wait()
	closeErr := out.Close()
	errMu.Lock()
	errToReturn := firstErr
	errMu.Unlock()
	if closeErr == nil && errToReturn == nil {
		if err := os.Rename(segPart, part); err != nil {
			return 0, http.StatusPartialContent, err
		}
		promoted = true
		return total, http.StatusPartialContent, nil
	}

	if preservePrefix {
		var contiguousEnd int64
		for i := 0; i < len(done) && done[i]; i++ {
			if i == 0 {
				contiguousEnd = segmentChunkSize
			} else {
				contiguousEnd = plans[i-1].end + 1
			}
		}
		if closeErr == nil && contiguousEnd > 0 && contiguousEnd < total {
			if err := os.Truncate(segPart, contiguousEnd); err == nil {
				if err := os.Rename(segPart, part); err == nil {
					promoted = true
				}
			}
		}
	}
	if errToReturn == nil {
		errToReturn = closeErr
	}
	return 0, http.StatusPartialContent, errToReturn
}

// sectionWriter is an io.Writer that appends at a fixed advancing offset
// via WriterAt (used to place parallel Range segments into one pre-sized
// partial file).
type sectionWriter struct {
	w   io.WriterAt
	off int64
}

func (s *sectionWriter) Write(p []byte) (int, error) {
	n, err := s.w.WriteAt(p, s.off)
	s.off += int64(n)
	return n, err
}

// copySegmentAt copies at most want+1 bytes from r into w at offset off via
// WriteAt, wrapping r with the shared progress watchdog.
func copySegmentAt(w io.WriterAt, off, want int64, r io.Reader, prog *transport.Progress) (int64, error) {
	section := &sectionWriter{w: w, off: off}
	limited := io.LimitReader(prog.Reader(r), want+1)
	bp := segBufPool.Get().(*[64 << 10]byte)
	defer segBufPool.Put(bp)
	return io.CopyBuffer(section, limited, bp[:])
}

var (
	defaultHTTPSOnce   sync.Once
	defaultHTTPSClient *http.Client
)

func sharedHTTPSClient() *http.Client {
	defaultHTTPSOnce.Do(func() {
		defaultHTTPSClient = newDefaultHTTPSClient(transport.DefaultTransport())
	})
	return defaultHTTPSClient
}

func newDefaultHTTPSClient(rt http.RoundTripper) *http.Client {
	return &http.Client{
		Transport:     rt,
		CheckRedirect: httpsCheckRedirect,
	}
}

func (f *Fetcher) httpsClient() *http.Client {
	if f.HTTPS != nil {
		return f.HTTPS
	}
	return sharedHTTPSClient()
}

func isForbiddenExternalHeader(k string) bool {
	lk := strings.ToLower(k)
	return lk == "authorization" ||
		lk == "proxy-authorization" ||
		lk == "cookie" ||
		lk == "cookie2" ||
		strings.HasPrefix(lk, "x-spawn-") ||
		strings.HasPrefix(lk, "spawn-")
}

// MaxPeerMirrors caps the number of configured peer mirror base URLs.
const MaxPeerMirrors = 8

const (
	peerDialTimeout           = 2 * time.Second
	peerResponseHeaderTimeout = 5 * time.Second
)

// NormalizePeerMirror validates and normalizes one peer mirror base URL
// (http:// or https://, non-empty host, no userinfo/query/fragment/dot-segments,
// and no trailing slash).
func NormalizePeerMirror(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", errors.New("peer mirror URL must not be empty or have surrounding whitespace")
	}
	if strings.ContainsAny(raw, "?#") {
		return "", errors.New("peer mirror URL must not have a query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid peer mirror URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("peer mirror URL must use http:// or https://")
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return "", errors.New("peer mirror URL must have a non-empty host")
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("peer mirror URL has invalid port %q", port)
		}
	}
	if u.User != nil {
		return "", errors.New("peer mirror URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("peer mirror URL must not have a query or fragment")
	}
	if strings.ContainsAny(u.Path, "%?#") || (u.RawPath != "" && u.RawPath != u.Path) {
		return "", errors.New("peer mirror URL path must be plain")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return "", errors.New("peer mirror URL path must not contain dot segments")
		}
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

func peerMirrorArtifactURL(mirror string, d cas.Digest) (string, error) {
	norm, err := NormalizePeerMirror(mirror)
	if err != nil {
		return "", err
	}
	if d.Algo != cas.SHA256 || !proto.IsLowerHex(d.Hex, 64) {
		return "", fmt.Errorf("peer mirror digest %q invalid", d)
	}
	return fmt.Sprintf("%s/artifacts/%s/%s/%s", norm, d.Algo, d.Hex[:2], d.Hex), nil
}

// SetPeerMirrors validates, normalizes, and replaces the ordered list of peer
// mirror base URLs used on CAS cache misses. Safe for concurrent use with
// Fetch and FetchWithStats.
func (f *Fetcher) SetPeerMirrors(mirrors []string) {
	var norm []string
	for i, raw := range mirrors {
		if len(norm) >= MaxPeerMirrors {
			f.logf("artifacts: ignoring peer mirror[%d]: limit %d reached", i, MaxPeerMirrors)
			break
		}
		u, err := NormalizePeerMirror(raw)
		if err != nil {
			f.logf("artifacts: ignoring invalid peer mirror[%d]: %v", i, err)
			continue
		}
		norm = append(norm, u)
	}
	f.mu.Lock()
	f.PeerMirrors = norm
	f.mu.Unlock()
}

// GetPeerMirrors returns a snapshot copy of the configured peer mirror base URLs.
func (f *Fetcher) GetPeerMirrors() []string {
	return f.peerMirrors()
}

func (f *Fetcher) peerMirrors() []string {
	f.mu.Lock()
	mirrors := slices.Clone(f.PeerMirrors)
	f.mu.Unlock()
	return mirrors
}

var (
	defaultPeerOnce   sync.Once
	defaultPeerClient *http.Client
)

func sharedPeerClient() *http.Client {
	defaultPeerOnce.Do(func() {
		defaultPeerClient = newDefaultPeerClient(nil)
	})
	return defaultPeerClient
}

func newDefaultPeerClient(rt http.RoundTripper) *http.Client {
	if rt == nil {
		tr := transport.DefaultTransport()
		tr.Proxy = nil
		tr.DialContext = (&net.Dialer{
			Timeout:   peerDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext
		tr.TLSHandshakeTimeout = peerDialTimeout
		tr.ResponseHeaderTimeout = peerResponseHeaderTimeout
		rt = tr
	}
	return &http.Client{
		Transport:     rt,
		CheckRedirect: peerCheckRedirect,
	}
}

func (f *Fetcher) peerClient() *http.Client {
	if f.PeerHTTP != nil {
		return f.PeerHTTP
	}
	return sharedPeerClient()
}

func peerCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL == nil || req.URL.Host == "" || req.URL.Hostname() == "" || req.URL.User != nil {
		return fmt.Errorf("peer mirror redirect %q: want http:// or https://", req.URL)
	}
	if len(via) > 0 && via[0].URL != nil && via[0].URL.Scheme == "https" {
		if err := httpsCheckRedirect(req, via); err != nil {
			return err
		}
		stripSensitiveRedirectHeaders(req.Header)
		return nil
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return fmt.Errorf("peer mirror redirect %q: want http:// or https://", req.URL)
	}
	stripSensitiveRedirectHeaders(req.Header)
	return nil
}

func (f *Fetcher) openPeer(ctx context.Context, raw string, extra http.Header) (*http.Response, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" ||
		u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("peer mirror URL %q: want http:// or https://", raw)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range extra {
		if isForbiddenExternalHeader(k) {
			continue
		}
		req.Header[k] = append([]string(nil), v...)
	}
	stripSensitiveRedirectHeaders(req.Header)
	return f.peerClient().Do(req)
}

func (f *Fetcher) downloadPeer(ctx context.Context, mirrorURL, part string, size int64) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	prog := transport.NewProgress(cancel, f.NoProgress)
	defer prog.Stop()

	if size >= segmentMinSize {
		_, _, err := f.downloadSegmentedWith(ctx, f.openPeer, mirrorURL, part, size, prog, false)
		return err
	}
	resp, err := f.openPeer(ctx, mirrorURL, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var expectedSize int64
	switch resp.StatusCode {
	case http.StatusOK:
		expectedSize = size
	case http.StatusPartialContent:
		cr, err := parseContentRange(resp.Header.Get("Content-Range"))
		if err != nil || cr.start != 0 {
			return fmt.Errorf("peer 206 with Content-Range %q", resp.Header.Get("Content-Range"))
		}
		switch {
		case cr.total > 0:
			if (size > 0 && cr.total != size) || cr.end != cr.total-1 {
				return fmt.Errorf("peer 206 Content-Range %q disagrees with size %d", resp.Header.Get("Content-Range"), size)
			}
			expectedSize = cr.total
		case size > 0 && cr.end == size-1:
			expectedSize = size
		default:
			return fmt.Errorf("peer 206 Content-Range %q incomplete for size %d", resp.Header.Get("Content-Range"), size)
		}
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("status %d", resp.StatusCode)
	}

	if size <= 0 && expectedSize > f.maxArtifactBytes() {
		return fmt.Errorf("peer artifact exceeds %d byte cap", f.maxArtifactBytes())
	}
	if _, _, err := f.writeWholeStream(part, expectedSize, resp.Body, prog, resp.StatusCode); err != nil {
		_ = os.Remove(part)
		return err
	}
	return nil
}

func (f *Fetcher) fetchFromPeerMirrors(ctx context.Context, ns string, d cas.Digest, a proto.ArtifactURL) (FetchStats, bool) {
	mirrors := f.peerMirrors()
	if len(mirrors) == 0 {
		return FetchStats{}, false
	}
	part := f.Store.PartialPath(d)
	for _, mirror := range mirrors {
		if ctx.Err() != nil {
			return FetchStats{}, false
		}
		mirrorURL, err := peerMirrorArtifactURL(mirror, d)
		if err != nil {
			f.logf("artifacts: invalid peer mirror for %s: %v", d, err)
			continue
		}
		if err := f.downloadPeer(ctx, mirrorURL, part, a.Size); err != nil {
			f.logf("artifacts: peer mirror %s for %s failed: %v; falling back", mirror, d, err)
			continue
		}
		res, err := f.Store.CommitWithStats(ns, part, d)
		if err != nil {
			_ = os.Remove(part)
			f.logf("artifacts: peer mirror %s for %s refused: %v; falling back", mirror, d, err)
			continue
		}
		if res.Deduped {
			f.recordCASHit(res.Size)
		} else {
			f.recordCASMiss(res.Size)
		}
		return FetchStats{
			Path:     res.Path,
			Bytes:    res.Size,
			CacheHit: res.Deduped,
		}, true
	}
	return FetchStats{}, false
}

func stripSpawnHeaders(h http.Header) {
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-spawn-") || strings.HasPrefix(lk, "spawn-") {
			delete(h, k)
		}
	}
}

func stripSensitiveRedirectHeaders(h http.Header) {
	for k := range h {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "proxy-authorization" ||
			lk == "cookie" || lk == "cookie2" ||
			strings.HasPrefix(lk, "x-spawn-") || strings.HasPrefix(lk, "spawn-") {
			delete(h, k)
		}
	}
}

func canonicalHTTPSHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" && strings.EqualFold(u.Scheme, "https") {
		port = "443"
	}
	return net.JoinHostPort(host, port)
}

func sameHTTPSHost(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return canonicalHTTPSHost(a) == canonicalHTTPSHost(b)
}

func httpsCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL == nil || req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.Hostname() == "" || req.URL.User != nil {
		return fmt.Errorf("artifact redirect %q: want https://", req.URL)
	}
	for _, prev := range via {
		if !sameHTTPSHost(prev.URL, req.URL) {
			stripSensitiveRedirectHeaders(req.Header)
			break
		}
	}
	stripSpawnHeaders(req.Header)
	return nil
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
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("artifact URL %q: want /node/v1/artifacts/… or https://", raw)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range extra {
		if isForbiddenExternalHeader(k) {
			continue
		}
		req.Header[k] = append([]string(nil), v...)
	}
	return f.httpsClient().Do(req)
}

// Manifest is the answer of GET /node/v1/registry-manifest.
type Manifest struct {
	Registry string `json:"registry"`
	Pack     struct {
		Digest string `json:"digest"`
		Size   int64  `json:"size"`
		URL    string `json:"url,omitempty"`
	} `json:"pack"`
}

func validatePackURL(raw, digest string) error {
	if raw == "/node/v1/artifacts/"+digest {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("pack.url %q: want /node/v1/artifacts/%s or https://", raw, digest)
	}
	return nil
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
		_ = f.recordTransientHTTP(res.Status)
		return nil, fmt.Errorf("registry-manifest: status %d: %w", res.Status, err)
	}
	if res.Status != 200 {
		_ = f.recordTransientHTTP(res.Status)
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
	if m.Pack.URL != "" {
		if err := validatePackURL(m.Pack.URL, m.Pack.Digest); err != nil {
			return nil, fmt.Errorf("registry-manifest: %w", err)
		}
	}
	return &m, nil
}
