package front

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	// RateWindow matches Rust `limits.rs::WINDOW`.
	RateWindow = 10 * time.Second
	// APIPerWindow matches Rust `limits.rs::API_PER_WINDOW`.
	APIPerWindow = 20
	// ArtifactPerWindow matches Rust `limits.rs::ARTIFACT_PER_WINDOW`.
	ArtifactPerWindow = 200
	// PeerAPIPerWindow and PeerArtifactPerWindow are the aggregate budgets
	// for the actual TCP peer bucket (the loopback reverse proxy in front of
	// the gateway), independent of the per-source budgets applied to each
	// X-Forwarded-For source behind it. The policy limit stays on each source
	// bucket; the peer bucket only caps fleet-wide abuse of the proxy socket.
	PeerAPIPerWindow      = 4096
	PeerArtifactPerWindow = 16384
	ratePruneAt           = 16 * 1024
	rateMaxBuckets        = 64 * 1024

	// MaxManifestBytes matches Rust `artifacts.rs::MAX_MANIFEST` (1 MiB).
	MaxManifestBytes = 1024 * 1024
	// RegistryManifestFile matches Rust `artifacts.rs::REGISTRY_MANIFEST`.
	RegistryManifestFile = "registry-manifest.json"
)

type limitClass int

const (
	limitClassAPI limitClass = iota
	limitClassArtifact
)

func (c limitClass) perWindow() float64 {
	if c == limitClassArtifact {
		return ArtifactPerWindow
	}
	return APIPerWindow
}

type bucketKey struct {
	class   limitClass
	isNode  bool
	peer    bool
	subject string
}

type tokenBucket struct {
	tokens float64
	at     time.Time
}

// NodeLimiter enforces per-source-IP and per-node_id token-bucket rate limits
// mirroring Rust `spawn-node-gateway/src/limits.rs`.
type NodeLimiter struct {
	mu        sync.Mutex
	buckets   map[bucketKey]tokenBucket
	lastPrune time.Time
	now       func() time.Time
	// peerAPI and peerArtifact override PeerAPIPerWindow/PeerArtifactPerWindow
	// when positive (tests may lower them).
	peerAPI      int
	peerArtifact int
}

// NewNodeLimiter constructs a rate limiter with an optional custom clock.
func NewNodeLimiter(now func() time.Time) *NodeLimiter {
	if now == nil {
		now = time.Now
	}
	return &NodeLimiter{
		buckets:      make(map[bucketKey]tokenBucket),
		now:          now,
		peerAPI:      PeerAPIPerWindow,
		peerArtifact: PeerArtifactPerWindow,
	}
}

// capacity is the bucket's full token count: the per-source/node budget for
// policy buckets and the dedicated aggregate peer budget for the peer bucket.
func (l *NodeLimiter) capacity(key bucketKey) float64 {
	if !key.peer {
		return key.class.perWindow()
	}
	if key.class == limitClassArtifact {
		if l.peerArtifact > 0 {
			return float64(l.peerArtifact)
		}
		return PeerArtifactPerWindow
	}
	if l.peerAPI > 0 {
		return float64(l.peerAPI)
	}
	return PeerAPIPerWindow
}

// AllowSource checks and consumes one token from the actual TCP peer bucket
// (dedicated aggregate budget) when the peer differs from the source, and the
// per-source bucket, never the node_id bucket: the node bucket is charged
// only after its Ed25519 signature verifies.
func (l *NodeLimiter) AllowSource(class limitClass, source, peer netip.Addr) bool {
	var keys [2]bucketKey
	n := 0
	if peer.IsValid() && peer != source {
		keys[n] = bucketKey{class: class, peer: true, subject: peer.String()}
		n++
	}
	keys[n] = bucketKey{class: class, subject: source.String()}
	n++
	return l.allow(keys[:n])
}

// AllowNode checks and consumes one token from the per-node_id bucket only.
func (l *NodeLimiter) AllowNode(class limitClass, nodeID string) bool {
	return l.allow([]bucketKey{{class: class, isNode: true, subject: nodeID}})
}

// allow checks and consumes one token from each key bucket atomically: every
// required bucket is checked before any is mutated, so a refused request
// consumes no token from any bucket.
func (l *NodeLimiter) allow(keys []bucketKey) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) >= ratePruneAt && (l.lastPrune.IsZero() || now.Sub(l.lastPrune) >= RateWindow) {
		l.lastPrune = now
		for k, b := range l.buckets {
			capVal := l.capacity(k)
			if refillBucket(capVal, b, now) >= capVal {
				delete(l.buckets, k)
			}
		}
	}
	available := make([]float64, len(keys))
	newBuckets := 0
	for i, key := range keys {
		b, exists := l.buckets[key]
		var tokens float64
		if !exists {
			newBuckets++
			tokens = l.capacity(key)
		} else {
			tokens = refillBucket(l.capacity(key), b, now)
		}
		if tokens < 1.0 {
			return false
		}
		available[i] = tokens
	}
	if len(l.buckets)+newBuckets > rateMaxBuckets {
		return false
	}
	for i, key := range keys {
		l.buckets[key] = tokenBucket{tokens: available[i] - 1.0, at: now}
	}
	return true
}

func refillBucket(capVal float64, b tokenBucket, now time.Time) float64 {
	rate := capVal / RateWindow.Seconds()
	elapsed := now.Sub(b.at).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	tokens := b.tokens + elapsed*rate
	if tokens > capVal {
		tokens = capVal
	}
	return tokens
}

// ResultInFlight claims `<job_id>.<lease_epoch>` so concurrent uploads for the
// same result do not race on disk.
type ResultInFlight struct {
	mu    sync.Mutex
	names map[string]struct{}
}

func NewResultInFlight() *ResultInFlight {
	return &ResultInFlight{names: make(map[string]struct{})}
}

func (f *ResultInFlight) Claim(name string) (release func(), ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.names[name]; exists {
		return nil, false
	}
	f.names[name] = struct{}{}
	return func() {
		f.mu.Lock()
		delete(f.names, name)
		f.mu.Unlock()
	}, true
}

var (
	errResultMismatch = errors.New("result log length or sha256 mismatch")
	errResultTooLarge = errors.New("result log exceeds 32 MiB")
	errResultConflict = errors.New("result for job and epoch already stored with different metadata")
)

// StoreResult streams a job result log and metadata atomically under `<resultsDir>/<jobID>.<epoch>/`.
func StoreResult(resultsDir, jobID string, epoch uint64, metaLine []byte, logBytes uint64, logSHA256 string, body io.Reader) (written bool, err error) {
	if resultsDir == "" {
		return false, errors.New("results directory not configured")
	}
	if logBytes > uint64(proto.MaxResultLog) {
		return false, errResultTooLarge
	}
	dir := ResultDir(resultsDir, jobID, epoch)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}

	logPart := filepath.Join(dir, "log.part")
	if err := streamVerifiedFile(logPart, logBytes, logSHA256, body); err != nil {
		_ = os.Remove(logPart)
		return false, err
	}

	metaPath := filepath.Join(dir, "meta.json")
	if existing, rerr := os.ReadFile(metaPath); rerr == nil {
		_ = os.Remove(logPart)
		if bytes.Equal(existing, metaLine) {
			return false, nil
		}
		return false, errResultConflict
	} else if !errors.Is(rerr, os.ErrNotExist) {
		_ = os.Remove(logPart)
		return false, rerr
	}

	if err := os.Rename(logPart, filepath.Join(dir, "log")); err != nil {
		_ = os.Remove(logPart)
		return false, err
	}
	metaPart := filepath.Join(dir, "meta.json.part")
	mf, err := os.OpenFile(metaPart, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return false, err
	}
	_, werr := mf.Write(metaLine)
	serr := mf.Sync()
	cerr := mf.Close()
	if jerr := errors.Join(werr, serr, cerr); jerr != nil {
		_ = os.Remove(metaPart)
		return false, jerr
	}
	if err := os.Rename(metaPart, metaPath); err != nil {
		_ = os.Remove(metaPart)
		return false, err
	}
	if df, derr := os.Open(dir); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return true, nil
}

// ResultDir returns `<root>/<jobID>.<epoch>`.
func ResultDir(root, jobID string, epoch uint64) string {
	return filepath.Join(root, fmt.Sprintf("%s.%d", jobID, epoch))
}

// RemoveResultDir removes files written for an evicted/fenced result directory.
func RemoveResultDir(resultsDir, jobID string, epoch uint64) {
	if resultsDir == "" {
		return
	}
	dir := ResultDir(resultsDir, jobID, epoch)
	for _, name := range []string{"log.part", "log", "meta.json.part", "meta.json"} {
		_ = os.Remove(filepath.Join(dir, name))
	}
	_ = os.Remove(dir)
}

func streamVerifiedFile(partPath string, wantBytes uint64, wantSHA256 string, body io.Reader) error {
	f, err := os.OpenFile(partPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	buf := make([]byte, 64*1024)
	limited := io.LimitReader(body, int64(wantBytes)+1)
	var total uint64
	for {
		n, rerr := limited.Read(buf)
		if n > 0 {
			total += uint64(n)
			if total > uint64(proto.MaxResultLog) {
				_ = f.Close()
				return errResultTooLarge
			}
			_, _ = h.Write(buf[:n])
			if _, werr := f.Write(buf[:n]); werr != nil {
				_ = f.Close()
				return werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			return rerr
		}
	}
	if total != wantBytes || hex.EncodeToString(h.Sum(nil)) != wantSHA256 {
		_ = f.Close()
		return errResultMismatch
	}
	serr := f.Sync()
	cerr := f.Close()
	return errors.Join(serr, cerr)
}

// ParseArtifactDigest validates `sha256:<64 lowercase hex>` and returns the hex part.
func ParseArtifactDigest(s string) (string, bool) {
	hexPart, ok := strings.CutPrefix(s, "sha256:")
	if !ok || !proto.IsLowerHex(hexPart, 64) {
		return "", false
	}
	return hexPart, true
}

// openPlainDirNoFollow opens rootDir and walks parts through os.Root,
// refusing symlinks or non-directories at every component and checking each
// opened directory is the inode lstat observed. Missing components are created
// when create is true.
func openPlainDirNoFollow(rootDir string, create bool, parts ...string) (*os.Root, error) {
	fi, err := os.Lstat(rootDir)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("%w: %s", cas.ErrNotPlain, rootDir)
	}
	cur, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	for i, part := range parts {
		display := filepath.Join(append([]string{rootDir}, parts[:i+1]...)...)
		fi, err := cur.Lstat(part)
		if errors.Is(err, os.ErrNotExist) && create {
			if merr := cur.Mkdir(part, 0o700); merr != nil && !errors.Is(merr, os.ErrExist) {
				cur.Close()
				return nil, merr
			}
			fi, err = cur.Lstat(part)
		}
		if err != nil {
			cur.Close()
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			cur.Close()
			return nil, fmt.Errorf("%w: %s", cas.ErrNotPlain, display)
		}
		next, err := cur.OpenRoot(part)
		if err != nil {
			cur.Close()
			if errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %s", cas.ErrNotPlain, display)
		}
		nfi, serr := next.Stat(".")
		if serr != nil || !os.SameFile(fi, nfi) {
			next.Close()
			cur.Close()
			return nil, fmt.Errorf("%w: %s", cas.ErrNotPlain, display)
		}
		cur.Close()
		cur = next
	}
	return cur, nil
}

func openRootRegularNoFollow(root *os.Root, name string) (*os.File, error) {
	lfi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, cas.ErrNotPlain
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || strings.Contains(err.Error(), "path escapes from parent") {
			return nil, cas.ErrNotPlain
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		f.Close()
		return nil, cas.ErrNotPlain
	}
	return f, nil
}

func plainArtifactCandidateExists(rootDir string, parts ...string) bool {
	if len(parts) < 2 {
		return false
	}
	dir, err := openPlainDirNoFollow(rootDir, false, parts[:len(parts)-1]...)
	if err != nil {
		return false
	}
	defer dir.Close()
	name := parts[len(parts)-1]
	fi, err := dir.Lstat(name)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return false
	}
	f, err := openRootRegularNoFollow(dir, name)
	if err != nil {
		return false
	}
	ffi, serr := f.Stat()
	_ = f.Close()
	return serr == nil && ffi.Mode().IsRegular() && os.SameFile(fi, ffi)
}

// ResolveArtifactPath resolves `<cas>/objects/sha256/<2>/<hex>` or `<artifacts>/sha256/<2>/<hex>`
// without following symlinks at any path component.
func ResolveArtifactPath(casDir, artifactsDir, hexStr string) (string, bool) {
	if !proto.IsLowerHex(hexStr, 64) {
		return "", false
	}
	shard := hexStr[:2]
	type candidate struct {
		dir   string
		parts []string
	}
	candidates := make([]candidate, 0, 2)
	if casDir != "" {
		candidates = append(candidates, candidate{casDir, []string{"objects", "sha256", shard, hexStr}})
	}
	if artifactsDir != "" {
		candidates = append(candidates, candidate{artifactsDir, []string{"sha256", shard, hexStr}})
	}
	for _, c := range candidates {
		if !plainArtifactCandidateExists(c.dir, c.parts...) {
			continue
		}
		return filepath.Join(append([]string{c.dir}, c.parts...)...), true
	}
	return "", false
}

// artifactPathRoot splits path into the configured store directory to open as
// an os.Root and the relative components to walk inside it without following
// symlinks. Store-layout paths are rooted at their cas/artifacts directory so
// symlinked system ancestors (e.g. /tmp -> /private/tmp, /var, /home) work
// while every component inside the store is still checked with O_NOFOLLOW.
func artifactPathRoot(path string) (string, []string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", nil, err
	}
	vol := filepath.VolumeName(abs)
	rest := strings.TrimPrefix(abs[len(vol):], string(filepath.Separator))
	if rest == "" {
		return "", nil, cas.ErrNotPlain
	}
	parts := strings.Split(rest, string(filepath.Separator))
	n := len(parts)
	if n >= 5 && parts[n-4] == "objects" && parts[n-3] == "sha256" {
		root := vol + string(filepath.Separator) + filepath.Join(parts[:n-4]...)
		return root, parts[n-4:], nil
	}
	if n >= 4 && parts[n-3] == "sha256" {
		root := vol + string(filepath.Separator) + filepath.Join(parts[:n-3]...)
		return root, parts[n-3:], nil
	}
	return filepath.Dir(abs), []string{filepath.Base(abs)}, nil
}

// openRegularPathNoFollow opens path by walking its relative components from
// the configured store directory through held *os.Root descriptors with
// O_NOFOLLOW/O_NONBLOCK and inode checks, then verifies the opened fd itself is
// a regular file. No path string is re-opened after verification.
func openRegularPathNoFollow(path string) (*os.File, error) {
	rootDir, parts, err := artifactPathRoot(path)
	if err != nil || len(parts) == 0 {
		return nil, cas.ErrNotPlain
	}
	dir, err := openPlainDirNoFollow(rootDir, false, parts[:len(parts)-1]...)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return openRootRegularNoFollow(dir, parts[len(parts)-1])
}

// openArtifactCandidate opens and verifies one artifact candidate fd directly
// through a held *os.Root chain instead of a path string round-trip.
func openArtifactCandidate(rootDir string, parts ...string) (*os.File, bool) {
	if len(parts) < 2 {
		return nil, false
	}
	dir, err := openPlainDirNoFollow(rootDir, false, parts[:len(parts)-1]...)
	if err != nil {
		return nil, false
	}
	defer dir.Close()
	f, err := openRootRegularNoFollow(dir, parts[len(parts)-1])
	if err != nil {
		return nil, false
	}
	return f, true
}

// openArtifactFile opens the verified artifact descriptor for hexStr under
// casDir or artifactsDir via held *os.Root descriptors.
func openArtifactFile(casDir, artifactsDir, hexStr string) (*os.File, bool) {
	if !proto.IsLowerHex(hexStr, 64) {
		return nil, false
	}
	shard := hexStr[:2]
	if casDir != "" {
		if f, ok := openArtifactCandidate(casDir, "objects", "sha256", shard, hexStr); ok {
			return f, true
		}
	}
	if artifactsDir != "" {
		if f, ok := openArtifactCandidate(artifactsDir, "sha256", shard, hexStr); ok {
			return f, true
		}
	}
	return nil, false
}

// serveArtifactFileFD serves an already-open, verified regular artifact file
// descriptor with 200, single-Range 206, or 416.
func serveArtifactFileFD(w http.ResponseWriter, r *http.Request, f *os.File) bool {
	fstat, err := f.Stat()
	if err != nil || !fstat.Mode().IsRegular() {
		return false
	}
	size := fstat.Size()
	w = withWriteDeadline(w, edgeWriteTimeout)

	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Type", "application/octet-stream")

	kind, start, end := parseArtifactRange(r.Header.Get("Range"), size)
	switch kind {
	case rangeWhole:
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead && size > 0 {
			_, _ = io.Copy(w, f)
		}
	case rangePart:
		length := end - start + 1
		if r.Method != http.MethodHead && start > 0 {
			if _, err := f.Seek(start, io.SeekStart); err != nil {
				return false
			}
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusPartialContent)
		if r.Method != http.MethodHead {
			_, _ = io.CopyN(w, f, length)
		}
	case rangeUnsatisfiable:
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", size))
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
	}
	return true
}

// ServeArtifactFile serves a regular artifact file with 200, single-Range 206, or 416.
func ServeArtifactFile(w http.ResponseWriter, r *http.Request, path string) bool {
	f, err := openRegularPathNoFollow(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return serveArtifactFileFD(w, r, f)
}

type rangeKind int

const (
	rangeWhole rangeKind = iota
	rangePart
	rangeUnsatisfiable
)

func parseArtifactRange(header string, size int64) (rangeKind, int64, int64) {
	trimmed := strings.TrimSpace(header)
	spec, ok := strings.CutPrefix(trimmed, "bytes=")
	if !ok || strings.Contains(spec, ",") {
		return rangeWhole, 0, 0
	}
	first, last, ok := strings.Cut(strings.TrimSpace(spec), "-")
	if !ok {
		return rangeWhole, 0, 0
	}
	parseNum := func(s string) (int64, bool) {
		if s == "" || len(s) > 18 {
			return 0, false
		}
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return 0, false
			}
		}
		v, err := strconv.ParseInt(s, 10, 64)
		return v, err == nil && v >= 0
	}
	if first == "" {
		suffix, ok := parseNum(last)
		if !ok {
			return rangeWhole, 0, 0
		}
		if suffix == 0 || size == 0 {
			return rangeUnsatisfiable, 0, 0
		}
		start := size - suffix
		if start < 0 {
			start = 0
		}
		return rangePart, start, size - 1
	}
	start, ok := parseNum(first)
	if !ok {
		return rangeWhole, 0, 0
	}
	var end int64
	if last == "" {
		end = size - 1
	} else {
		e, ok := parseNum(last)
		if !ok {
			return rangeWhole, 0, 0
		}
		end = e
		if end >= size {
			end = size - 1
		}
	}
	if start >= size {
		return rangeUnsatisfiable, 0, 0
	}
	if end < start {
		return rangeWhole, 0, 0
	}
	return rangePart, start, end
}

var (
	errManifestMissing = errors.New("registry manifest missing")
	errManifestInvalid = errors.New("registry manifest invalid")
)

// LoadRegistryManifest reads and validates `<artifactsDir>/registry-manifest.json`
// and stamps `v: 1` and `server_time_ms`.
func LoadRegistryManifest(artifactsDir string, nowMs uint64) ([]byte, error) {
	if artifactsDir == "" {
		return nil, errManifestMissing
	}
	dir, err := openPlainDirNoFollow(artifactsDir, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, cas.ErrNotPlain) {
			return nil, errManifestMissing
		}
		return nil, fmt.Errorf("%w: %v", errManifestInvalid, err)
	}
	defer dir.Close()
	f, err := openRootRegularNoFollow(dir, RegistryManifestFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, cas.ErrNotPlain) {
			return nil, errManifestMissing
		}
		return nil, fmt.Errorf("%w: %v", errManifestInvalid, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errManifestMissing
	}
	if fi.Size() > MaxManifestBytes {
		return nil, fmt.Errorf("%w: over 1 MiB", errManifestInvalid)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxManifestBytes+1))
	if err != nil || len(raw) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: over 1 MiB", errManifestInvalid)
	}
	if err := proto.ValidateJSON(raw); err != nil {
		return nil, fmt.Errorf("%w: %v", errManifestInvalid, err)
	}

	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, fmt.Errorf("%w: not an object", errManifestInvalid)
	}
	reg, _ := doc["registry"].(string)
	if !proto.IsLowerHex(reg, 64) {
		return nil, fmt.Errorf("%w: registry must be 64 lowercase hex", errManifestInvalid)
	}
	pack, _ := doc["pack"].(map[string]any)
	if pack == nil {
		return nil, fmt.Errorf("%w: missing pack", errManifestInvalid)
	}
	digestStr, _ := pack["digest"].(string)
	if _, ok := ParseArtifactDigest(digestStr); !ok {
		return nil, fmt.Errorf("%w: invalid pack.digest", errManifestInvalid)
	}
	sizeNum, ok := pack["size"].(json.Number)
	if !ok {
		return nil, fmt.Errorf("%w: missing pack.size", errManifestInvalid)
	}
	if _, err := proto.ParseDecimal(sizeNum.String()); err != nil {
		return nil, fmt.Errorf("%w: invalid pack.size", errManifestInvalid)
	}

	doc["v"] = 1
	doc["server_time_ms"] = nowMs
	return marshalCompactNoEscape(doc)
}

var (
	errCASUploadTooLarge = errors.New("cas upload exceeds cap")
	errCASDigestMismatch = errors.New("cas upload sha256 or length mismatch")
)

// WriteCASObject verifies streamed body bytes equal expectedLen and hash to hexStr,
// syncs a temporary file under `<casDir>/tmp`, and atomically publishes it (mode 0444)
// to `<casDir>/objects/sha256/<hex[:2]>/<hex>`.
func WriteCASObject(casDir, hexStr string, expectedLen, maxBytes uint64, body io.Reader) (int64, error) {
	if casDir == "" {
		return 0, errors.New("cas directory not configured")
	}
	store, err := cas.Open(casDir)
	if err != nil {
		return 0, err
	}
	return writeCASObject(store.Root, hexStr, expectedLen, maxBytes, body)
}

func writeCASObject(casRoot, hexStr string, expectedLen, maxBytes uint64, body io.Reader) (int64, error) {
	if casRoot == "" {
		return 0, errors.New("cas directory not configured")
	}
	if !proto.IsLowerHex(hexStr, 64) {
		return 0, errors.New("invalid sha256 digest hex")
	}
	if expectedLen > maxBytes {
		return 0, errCASUploadTooLarge
	}

	root, err := openPlainDirNoFollow(casRoot, false)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	tmpRoot, err := openPlainDirNoFollow(casRoot, true, "tmp")
	if err != nil {
		return 0, err
	}
	defer tmpRoot.Close()
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpName := fmt.Sprintf("gw-%s-%d-%x.part", hexStr[:12], os.Getpid(), rnd)
	f, err := tmpRoot.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return 0, err
	}
	cleanup := func() {
		_ = tmpRoot.Remove(tmpName)
	}
	h := sha256.New()
	buf := make([]byte, 64*1024)
	limited := io.LimitReader(body, int64(maxBytes)+1)
	var written uint64
	for {
		n, rerr := limited.Read(buf)
		if n > 0 {
			written += uint64(n)
			if written > maxBytes {
				_ = f.Close()
				cleanup()
				return 0, errCASUploadTooLarge
			}
			_, _ = h.Write(buf[:n])
			if _, werr := f.Write(buf[:n]); werr != nil {
				_ = f.Close()
				cleanup()
				return 0, werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			cleanup()
			return 0, rerr
		}
	}
	if written != expectedLen || hex.EncodeToString(h.Sum(nil)) != hexStr {
		_ = f.Close()
		cleanup()
		return 0, errCASDigestMismatch
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return 0, err
	}
	fStat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		cleanup()
		return 0, err
	}

	shard := hexStr[:2]
	shardRoot, err := openPlainDirNoFollow(casRoot, true, "objects", "sha256", shard)
	if err != nil {
		_ = f.Close()
		cleanup()
		return 0, err
	}
	defer shardRoot.Close()
	dst := filepath.Join(casRoot, "objects", "sha256", shard, hexStr)
	if lfi, lerr := shardRoot.Lstat(hexStr); lerr == nil {
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			_ = f.Close()
			cleanup()
			return 0, fmt.Errorf("%w: %s", cas.ErrNotPlain, dst)
		}
		// Verify the stored bytes match the expected digest before reporting
		// dedupe success; a same-size corrupt object falls through to the
		// atomic rename below, replacing it.
		if casObjectMatches(shardRoot, hexStr, hexStr, written) {
			_ = f.Close()
			cleanup()
			return int64(written), nil
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		_ = f.Close()
		cleanup()
		return 0, lerr
	}
	if err := f.Chmod(0o444); err != nil {
		_ = f.Close()
		cleanup()
		return 0, err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return 0, err
	}
	if lfi, lerr := tmpRoot.Lstat(tmpName); lerr != nil || lfi.Mode()&os.ModeSymlink != 0 ||
		!lfi.Mode().IsRegular() || !os.SameFile(fStat, lfi) {
		cleanup()
		if lerr != nil {
			return 0, lerr
		}
		return 0, fmt.Errorf("%w: %s", cas.ErrNotPlain, filepath.Join(casRoot, "tmp", tmpName))
	}
	if err := root.Rename(filepath.Join("tmp", tmpName), filepath.Join("objects", "sha256", shard, hexStr)); err != nil {
		cleanup()
		return 0, err
	}
	if df, derr := shardRoot.Open("."); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return int64(written), nil
}

// casObjectMatches reports whether the regular file at name in root has size
// bytes whose SHA-256 equals hexStr, opened without following symlinks and
// without blocking on a swapped-in FIFO.
func casObjectMatches(root *os.Root, name, hexStr string, size uint64) bool {
	f, err := openRootRegularNoFollow(root, name)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 0 || uint64(fi.Size()) != size {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, int64(size)+1))
	if err != nil || uint64(n) != size {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == hexStr
}

func marshalCompactNoEscape(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
