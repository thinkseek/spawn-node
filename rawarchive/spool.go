package rawarchive

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	// DefaultSegmentPlainBytes is the default plaintext slice size (4 MiB) before SRW1 sealing.
	DefaultSegmentPlainBytes = 4 * 1024 * 1024
	// DefaultSpoolCapBytes caps encrypted on-disk spool bytes (2 GiB).
	DefaultSpoolCapBytes = 2 << 30
	// DefaultScanInterval is the host-wide incremental session scan cadence.
	DefaultScanInterval = 60 * time.Second
	// DefaultMaxSegmentsPerScan paces host backfill smoothly.
	DefaultMaxSegmentsPerScan = 16
	// DefaultUploadTimeout bounds one segment upload stall.
	DefaultUploadTimeout = 60 * time.Second
	// spoolOrphanGrace is how old an unmatched .srw1 or interrupted .tmp.*
	// file must be before the spool reaper removes it.
	spoolOrphanGrace = time.Hour
)

// Signer makes envelope-signed requests using the node's monotonic boot seq.
type Signer interface {
	NewRequest(method, target string, body []byte) (*proto.SignedRequest, error)
}

// ExtraRoot configures an additional host directory to archive incrementally.
type ExtraRoot struct {
	Path       string `json:"path"`
	SourceKind string `json:"source_kind,omitempty"`
	Engine     string `json:"engine,omitempty"`
}

// Config configures source-encrypted raw session archival in spawn-node config.json.
type Config struct {
	// Disabled explicitly opts out of host/job raw session archival when true.
	Disabled bool `json:"disabled,omitempty"`
	// PublicKey optionally pins an SRW1 X25519 public key ("srw1pub_...");
	// when empty, the node adopts the signed gateway heartbeat Ack's raw_archive_pubkey.
	PublicKey string `json:"public_key,omitempty"`
	// ScanIntervalSec overrides the host incremental scan interval (default 60s).
	ScanIntervalSec int `json:"scan_interval_sec,omitempty"`
	// MaxSpoolMB overrides the encrypted spool disk cap in MiB (default 2048 MiB).
	MaxSpoolMB int64 `json:"max_spool_mb,omitempty"`
	// IncludeUserHomes enables scanning the real login user's interactive session dirs
	// (~/.claude, ~/.codex, ~/.gemini, ~/.t3). Defaults to true unless explicitly false.
	IncludeUserHomes *bool `json:"include_user_homes,omitempty"`
	// ExtraRoots adds explicit extra directories (e.g. custom PA state or bridge archives).
	ExtraRoots []ExtraRoot `json:"extra_roots,omitempty"`
}

// UploaderOptions constructs an Archiver combining encrypted spool, uploader, and collector.
type UploaderOptions struct {
	StateDir         string // e.g. <root>/raw-archive
	CellID           string
	NodeRoot         string
	Config           *Config
	EngineHomes      map[string]string
	GuardianWorkDir  string
	GuardianEngine   string
	Gateway          *transport.Gateway
	Signer           Signer
	Primary          ed25519.PublicKey
	OnBeatFirst      func()
	Logf             func(format string, a ...any)
	ScanInterval     time.Duration
	MaxSpoolBytes    int64
	SkipDefaultRoots bool // tests only: scan only ExtraRoots / explicit dirs
}

// SegmentInput describes one raw plaintext slice to seal and enqueue durably.
type SegmentInput struct {
	SourceKind      string
	Engine          string
	ArtifactKind    string
	SessionKey      string
	LogicalPath     string
	JobID           string
	LeaseEpoch      uint64
	SpawnSessionID  string
	NativeSessionID string
	Generation      uint64
	ByteOffset      uint64
	CapturedAtMs    uint64
}

// Archiver seals raw session bytes verbatim with SRW1 into a durable encrypted
// local spool and uploads them to POST /node/v1/raw-sessions/segments.
type Archiver struct {
	opts       UploaderOptions
	spoolDir   string
	cursorPath string

	mu            sync.RWMutex
	pinnedPub     *PublicKey
	gatewayPub    *PublicKey
	spoolCapBytes int64
	spoolBytes    atomic.Int64
	seq           atomic.Uint64

	wakeCh chan struct{}
	logf   func(format string, a ...any)

	cursorMu sync.Mutex
	cursors  map[string]fileCursor

	// scanMu guards the collector's scan configuration updated on daemon
	// reload (engine homes, Guardian workdir/engine).
	scanMu          sync.RWMutex
	engineHomes     map[string]string
	guardianWorkDir string
	guardianEngine  string
}

// NewArchiver initializes a durable SRW1 spool and incremental host collector.
func NewArchiver(opts UploaderOptions) (*Archiver, error) {
	if strings.TrimSpace(opts.StateDir) == "" {
		return nil, errors.New("rawarchive: StateDir is required")
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	capBytes := opts.MaxSpoolBytes
	if capBytes <= 0 {
		if opts.Config != nil && opts.Config.MaxSpoolMB > 0 {
			capBytes = opts.Config.MaxSpoolMB << 20
		} else {
			capBytes = DefaultSpoolCapBytes
		}
	}
	a := &Archiver{
		opts:          opts,
		spoolDir:      filepath.Join(opts.StateDir, "spool"),
		cursorPath:    filepath.Join(opts.StateDir, "cursors.json"),
		spoolCapBytes: capBytes,
		wakeCh:        make(chan struct{}, 1),
		logf:          logf,
		cursors:       map[string]fileCursor{},
	}
	a.SetScanConfig(opts.EngineHomes, opts.GuardianWorkDir, opts.GuardianEngine)
	if opts.Config != nil && strings.TrimSpace(opts.Config.PublicKey) != "" {
		pk, err := ParsePublicKey(opts.Config.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("raw_archive.public_key: %w", err)
		}
		a.pinnedPub = pk
	}
	if err := os.MkdirAll(a.spoolDir, 0o700); err != nil {
		return nil, err
	}
	a.spoolBytes.Store(a.scanSpoolUsedBytes())
	a.loadCursors()
	return a, nil
}

// SetScanConfig replaces the engine homes and Guardian workdir/engine the
// host collector scans. The daemon calls it at boot and after each config
// reload so new homes are scanned and retired ones stop being scanned; safe
// for concurrent use with ScanOnce.
func (a *Archiver) SetScanConfig(engineHomes map[string]string, guardianWorkDir, guardianEngine string) {
	if a == nil {
		return
	}
	homes := make(map[string]string, len(engineHomes))
	for k, v := range engineHomes {
		homes[k] = v
	}
	a.scanMu.Lock()
	a.engineHomes = homes
	a.guardianWorkDir = guardianWorkDir
	a.guardianEngine = guardianEngine
	a.scanMu.Unlock()
}

// Enabled reports whether archival is active (not disabled and has a recipient public key).
func (a *Archiver) Enabled() bool {
	if a == nil || (a.opts.Config != nil && a.opts.Config.Disabled) {
		return false
	}
	return a.activePubKey() != nil
}

// SetGatewayPublicKey adopts the non-secret SRW1 public key advertised in a signed heartbeat Ack.
func (a *Archiver) SetGatewayPublicKey(raw string) {
	if a == nil || strings.TrimSpace(raw) == "" {
		return
	}
	pk, err := ParsePublicKey(raw)
	if err != nil {
		a.logf("rawarchive: ignoring invalid gateway raw_archive_pubkey: %v", err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pinnedPub != nil {
		if a.pinnedPub.KeyID() != pk.KeyID() {
			a.logf("rawarchive: warning: gateway key_id %s differs from locally pinned %s; keeping local pin", pk.KeyID(), a.pinnedPub.KeyID())
		}
		return
	}
	changed := a.gatewayPub == nil || a.gatewayPub.KeyID() != pk.KeyID()
	a.gatewayPub = pk
	if changed {
		a.logf("rawarchive: adopted gateway recipient public key %s", pk.KeyID())
		a.notify()
	}
}

func (a *Archiver) activePubKey() *PublicKey {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.pinnedPub != nil {
		return a.pinnedPub
	}
	return a.gatewayPub
}

func (a *Archiver) notify() {
	select {
	case a.wakeCh <- struct{}{}:
	default:
	}
}

// EnqueuePlaintext synchronously seals plaintext with SRW1 and writes the encrypted
// segment + metadata atomically to the durable spool. Plaintext is never written to spool.
func (a *Archiver) EnqueuePlaintext(in SegmentInput, plaintext []byte) error {
	if a == nil || len(plaintext) == 0 {
		return nil
	}
	if a.opts.Config != nil && a.opts.Config.Disabled {
		return nil
	}
	pk := a.activePubKey()
	if pk == nil {
		return nil
	}
	if len(plaintext) > DefaultSegmentPlainBytes {
		return fmt.Errorf("rawarchive: segment %d bytes exceeds %d", len(plaintext), DefaultSegmentPlainBytes)
	}
	if a.spoolBytes.Load() >= a.spoolCapBytes {
		before := a.seq.Load()
		used := a.scanSpoolUsedBytes()
		if a.seq.Load() == before {
			a.spoolBytes.Store(used)
		}
		if used >= a.spoolCapBytes {
			return errors.New("rawarchive: encrypted spool at capacity")
		}
	}
	ct, err := Seal(pk, plaintext)
	if err != nil {
		return fmt.Errorf("rawarchive: seal: %w", err)
	}
	if len(ct) > proto.MaxRawSessionCiphertextBytes {
		return fmt.Errorf("rawarchive: ciphertext %d exceeds cap", len(ct))
	}
	plainSum := sha256.Sum256(plaintext)
	ctSum := sha256.Sum256(ct)
	capturedAt := in.CapturedAtMs
	if capturedAt == 0 {
		capturedAt = uint64(time.Now().UnixMilli())
	}
	cellID := a.opts.CellID
	if cellID == "" {
		cellID = "c0"
	}
	meta := proto.RawSessionSegmentMeta{
		V:                1,
		CellID:           cellID,
		SourceKind:       in.SourceKind,
		Engine:           sanitizeToken(in.Engine, "other"),
		ArtifactKind:     in.ArtifactKind,
		SessionKey:       clampKey(in.SessionKey, 256),
		LogicalPath:      sanitizeLogicalPath(in.LogicalPath),
		JobID:            in.JobID,
		LeaseEpoch:       in.LeaseEpoch,
		SpawnSessionID:   clampKey(in.SpawnSessionID, 128),
		NativeSessionID:  clampKey(in.NativeSessionID, 256),
		Generation:       in.Generation,
		ByteOffset:       in.ByteOffset,
		PlainBytes:       uint64(len(plaintext)),
		PlainSHA256:      hex.EncodeToString(plainSum[:]),
		CiphertextBytes:  uint64(len(ct)),
		CiphertextSHA256: hex.EncodeToString(ctSum[:]),
		RecipientKeyID:   pk.KeyID(),
		CapturedAtMs:     capturedAt,
	}
	metaLine, err := proto.MarshalRawSessionSegmentMeta(meta)
	if err != nil {
		return err
	}
	id := fmt.Sprintf("%020d-%06d-%s", capturedAt, a.seq.Add(1), meta.CiphertextSHA256[:12])
	ctPath := filepath.Join(a.spoolDir, id+".srw1")
	metaPath := filepath.Join(a.spoolDir, id+".meta.json")
	if err := writeFileAtomic0600(ctPath, ct); err != nil {
		return err
	}
	if err := writeFileAtomic0600(metaPath, metaLine); err != nil {
		_ = os.Remove(ctPath)
		return err
	}
	a.spoolBytes.Add(int64(len(ct)) + int64(len(metaLine)))
	a.notify()
	return nil
}

// EnqueueFile reads a regular non-symlink file in DefaultSegmentPlainBytes chunks,
// sealing and enqueueing every byte synchronously into the encrypted spool.
func (a *Archiver) EnqueueFile(in SegmentInput, filePath string) error {
	if !a.Enabled() {
		return nil
	}
	fi, err := os.Lstat(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return nil
	}
	f, _, err := openRegularAt(filePath, 0)
	if err != nil {
		if errors.Is(err, errNotRegular) || os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	buf := make([]byte, DefaultSegmentPlainBytes)
	var offset uint64
	for {
		n, rerr := io.ReadFull(f, buf)
		if n > 0 {
			seg := in
			seg.ByteOffset = offset
			if err := a.EnqueuePlaintext(seg, buf[:n]); err != nil {
				return err
			}
			offset += uint64(n)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return nil
}

// Run drives both periodic host-wide incremental session collection and encrypted spool upload.
func (a *Archiver) Run(ctx context.Context) {
	if a == nil {
		<-ctx.Done()
		return
	}
	scanInterval := a.opts.ScanInterval
	if scanInterval <= 0 {
		if a.opts.Config != nil && a.opts.Config.ScanIntervalSec > 0 {
			scanInterval = time.Duration(a.opts.Config.ScanIntervalSec) * time.Second
		} else {
			scanInterval = DefaultScanInterval
		}
	}
	scanTicker := time.NewTicker(scanInterval)
	drainTicker := time.NewTicker(5 * time.Second)
	defer scanTicker.Stop()
	defer drainTicker.Stop()

	// Kick one initial pass shortly after startup once a key is available.
	if a.Enabled() {
		a.ScanOnce(ctx)
		a.DrainSpoolOnce(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.wakeCh:
			if a.Enabled() {
				a.DrainSpoolOnce(ctx)
			}
		case <-drainTicker.C:
			if a.Enabled() {
				a.DrainSpoolOnce(ctx)
			}
		case <-scanTicker.C:
			if a.Enabled() {
				a.ScanOnce(ctx)
				a.DrainSpoolOnce(ctx)
			}
		}
	}
}

// DrainSpoolOnce uploads queued encrypted segments in FIFO order until empty,
// ctx cancels, or a transient failure requires backoff.
func (a *Archiver) DrainSpoolOnce(ctx context.Context) int {
	if a == nil {
		return 0
	}
	entries, err := os.ReadDir(a.spoolDir)
	if err != nil {
		return 0
	}
	a.reapSpool(time.Now(), entries)
	if a.opts.Gateway == nil || a.opts.Signer == nil || len(a.opts.Primary) == 0 {
		return 0
	}
	var ids []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".meta.json"); ok {
			ids = append(ids, name)
		}
	}
	sort.Strings(ids)
	uploaded := 0
	for _, id := range ids {
		if ctx.Err() != nil {
			return uploaded
		}
		metaPath := filepath.Join(a.spoolDir, id+".meta.json")
		ctPath := filepath.Join(a.spoolDir, id+".srw1")
		ok, stop := a.uploadSpoolItem(ctx, metaPath, ctPath)
		if ok {
			// Remove ciphertext before metadata: a crash between the two
			// leaves metadata that the next drain can clean up, never an
			// orphaned ciphertext file.
			a.removeSpoolFile(ctPath)
			a.removeSpoolFile(metaPath)
			uploaded++
		}
		if stop {
			break
		}
	}
	return uploaded
}

// reapSpool removes stale interrupted temp files and orphan .srw1 files
// (no matching .meta.json) older than spoolOrphanGrace.
func (a *Archiver) reapSpool(now time.Time, entries []os.DirEntry) {
	names := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		names[e.Name()] = struct{}{}
	}
	for _, e := range entries {
		name := e.Name()
		isTmp := strings.Contains(name, ".tmp.")
		isOrphan := false
		if !isTmp {
			if id, ok := strings.CutSuffix(name, ".srw1"); ok {
				_, hasMeta := names[id+".meta.json"]
				isOrphan = !hasMeta
			}
		}
		isMeta := false
		if !isTmp && !isOrphan {
			_, isMeta = strings.CutSuffix(name, ".meta.json")
		}
		if !isTmp && !isOrphan && !isMeta {
			continue
		}
		p := filepath.Join(a.spoolDir, name)
		fi, err := os.Lstat(p)
		if err != nil || now.Sub(fi.ModTime()) < spoolOrphanGrace {
			continue
		}
		if isMeta {
			// Regular live metadata pairs with ciphertext and must never be
			// reaped; only symlinked metadata entries are unsafe leftovers.
			if fi.Mode()&os.ModeSymlink == 0 {
				continue
			}
		} else if !fi.Mode().IsRegular() {
			continue
		}
		if os.Remove(p) == nil && fi.Mode().IsRegular() {
			a.subSpoolBytes(fi.Size())
		}
	}
}

func validateSpoolMeta(raw []byte) error {
	if len(raw) == 0 || len(raw) > proto.MaxRawSessionMetaBytes {
		return fmt.Errorf("metadata length %d out of range", len(raw))
	}
	var m proto.RawSessionSegmentMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if _, err := proto.MarshalRawSessionSegmentMeta(m); err != nil {
		return err
	}
	return nil
}

func (a *Archiver) uploadSpoolItem(ctx context.Context, metaPath, ctPath string) (remove bool, stop bool) {
	mf, _, merr := openRegularAt(metaPath, proto.MaxRawSessionMetaBytes)
	if merr != nil {
		if os.IsNotExist(merr) {
			return true, false
		}
		if errors.Is(merr, errNotRegular) {
			a.logf("rawarchive: unsafe spool metadata %s: %v; dropping", filepath.Base(metaPath), merr)
			return true, false
		}
		a.logf("rawarchive: unreadable spool metadata %s: %v; dropping", filepath.Base(metaPath), merr)
		return true, false
	}
	meta, rerr := io.ReadAll(io.LimitReader(mf, int64(proto.MaxRawSessionMetaBytes)+1))
	mf.Close()
	if rerr != nil {
		a.logf("rawarchive: unreadable spool metadata %s: %v; dropping", filepath.Base(metaPath), rerr)
		return true, false
	}
	meta = bytes.TrimSpace(meta)
	if err := validateSpoolMeta(meta); err != nil {
		a.logf("rawarchive: corrupt spool metadata %s: %v; dropping", filepath.Base(metaPath), err)
		return true, false
	}
	var parsed proto.RawSessionSegmentMeta
	if err := json.Unmarshal(meta, &parsed); err != nil {
		a.logf("rawarchive: corrupt spool metadata %s: %v; dropping", filepath.Base(metaPath), err)
		return true, false
	}
	f, fi, err := openRegularAt(ctPath, proto.MaxRawSessionCiphertextBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return true, false
		}
		if errors.Is(err, errNotRegular) {
			a.logf("rawarchive: unsafe spool ciphertext %s: %v; dropping", filepath.Base(ctPath), err)
			return true, false
		}
		return false, true
	}
	defer f.Close()
	if uint64(fi.Size()) != parsed.CiphertextBytes {
		a.logf("rawarchive: spool ciphertext %s size %d != metadata %d; dropping", filepath.Base(ctPath), fi.Size(), parsed.CiphertextBytes)
		return true, false
	}
	ct, err := io.ReadAll(io.LimitReader(f, int64(parsed.CiphertextBytes)+1))
	if err != nil {
		a.logf("rawarchive: reading spool ciphertext %s: %v; dropping", filepath.Base(ctPath), err)
		return true, false
	}
	if uint64(len(ct)) != parsed.CiphertextBytes {
		a.logf("rawarchive: spool ciphertext %s changed size; dropping", filepath.Base(ctPath))
		return true, false
	}
	sum := sha256.Sum256(ct)
	if hex.EncodeToString(sum[:]) != parsed.CiphertextSHA256 {
		a.logf("rawarchive: spool ciphertext %s digest mismatch; dropping", filepath.Base(ctPath))
		return true, false
	}
	signBytes := append(append([]byte(nil), meta...), '\n')
	req, err := a.opts.Signer.NewRequest("POST", proto.RawSessionSegmentsPath, signBytes)
	if err != nil {
		a.logf("rawarchive: sign request: %v", err)
		return false, true
	}
	body := io.MultiReader(bytes.NewReader(signBytes), bytes.NewReader(ct))
	totalLen := int64(len(signBytes)) + int64(len(ct))
	res, err := a.opts.Gateway.PostStream(ctx, req, body, totalLen, DefaultUploadTimeout, proto.MaxResponseBody)
	if err != nil {
		a.logf("rawarchive: upload transport error: %v", err)
		return false, true
	}
	if res.Truncated {
		return false, true
	}
	if _, err := proto.VerifyResponse(a.opts.Primary, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		a.logf("rawarchive: unsigned/invalid gateway answer (%d): %v", res.Status, err)
		return false, true
	}
	if res.Status == 200 {
		return true, false
	}
	var ans struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(res.Body, &ans)
	if res.Status == 409 && ans.Error == "beat_first" {
		if a.opts.OnBeatFirst != nil {
			a.opts.OnBeatFirst()
		}
		return false, true
	}
	if res.Status == 400 || res.Status == 413 {
		a.logf("rawarchive: permanently rejected segment (%d %s); dropping corrupt spool item", res.Status, ans.Error)
		return true, false
	}
	a.logf("rawarchive: gateway transient refusal (%d %s); will retry", res.Status, ans.Error)
	return false, true
}

func (a *Archiver) subSpoolBytes(n int64) {
	if n <= 0 {
		return
	}
	for {
		cur := a.spoolBytes.Load()
		next := cur - n
		if next < 0 {
			next = 0
		}
		if a.spoolBytes.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (a *Archiver) removeSpoolFile(path string) {
	fi, serr := os.Lstat(path)
	if os.Remove(path) == nil && serr == nil {
		a.subSpoolBytes(fi.Size())
	}
}

func (a *Archiver) scanSpoolUsedBytes() int64 {
	ents, err := os.ReadDir(a.spoolDir)
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range ents {
		if fi, err := e.Info(); err == nil {
			total += fi.Size()
		}
	}
	return total
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		_ = os.Remove(tmp)
		if werr != nil {
			return werr
		}
		if serr != nil {
			return serr
		}
		return cerr
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func sanitizeToken(raw, fallback string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= 32 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func clampKey(raw string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
			if b.Len() >= maxLen {
				break
			}
		}
	}
	return b.String()
}

func sanitizeLogicalPath(raw string) string {
	clean := filepath.ToSlash(strings.TrimSpace(raw))
	var segs []string
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		var sb strings.Builder
		for _, r := range seg {
			if r >= 0x20 && r != 0x7f && r != '\\' {
				sb.WriteRune(r)
			}
		}
		if sb.Len() > 0 {
			segs = append(segs, sb.String())
		}
	}
	out := strings.Join(segs, "/")
	if out == "" {
		out = "session.jsonl"
	}
	if len(out) > 512 {
		out = out[len(out)-512:]
		out = strings.TrimLeft(out, "/")
	}
	return out
}
