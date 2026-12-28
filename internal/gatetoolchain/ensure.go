package gatetoolchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/internal/untar"
)

type verifiedMarker struct {
	Version       string `json:"version"`
	SHA256        string `json:"sha256"`
	Seq           uint64 `json:"seq,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	ProbeSHA256   string `json:"probe_sha256"`
	VerifiedAt    string `json:"verified_at"`
}

// InvalidateVerifiedMarker removes the release's .verified-<sha256> marker
// (if present) so the next Ensure re-verifies or re-downloads the bundle.
func InvalidateVerifiedMarker(spec Spec, root string) error {
	dir := spec.ResolveDir(root)
	if dir == "" || spec.Version == "" || spec.SHA256 == "" {
		return nil
	}
	p := filepath.Join(dir, "releases", spec.Version, ".verified-"+spec.SHA256)
	err := os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Ensure guarantees spec is installed, verified, and atomically active at
// <dir>/current -> releases/<version>.
func Ensure(ctx context.Context, spec Spec, opt Options) (Status, error) {
	if err := spec.Validate(); err != nil {
		return Status{}, wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: %w", err))
	}
	dir := spec.ResolveDir(opt.Root)
	if dir == "" || !filepath.IsAbs(dir) || dir == "/" {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: resolved dir %q must be an absolute path below /", dir))
	}
	releasesDir := filepath.Join(dir, "releases")
	if err := os.MkdirAll(releasesDir, 0o755); err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: mkdir %s: %w", releasesDir, err))
	}
	unlock, err := lockFile(ctx, filepath.Join(dir, ".lock"))
	if err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: lock: %w", err))
	}
	defer unlock()
	sweepStaleTemps(dir, releasesDir, time.Now())

	probeFn := opt.Probe
	if probeFn == nil {
		probeFn = Probe
	}
	releaseDir := filepath.Join(releasesDir, spec.Version)
	curLink, wantRel := filepath.Join(dir, "current"), path.Join("releases", spec.Version)
	markerPath := filepath.Join(releaseDir, ".verified-"+spec.SHA256)
	activate := func(downloaded, adopted bool, probeSHA string) (Status, error) {
		if err := atomicSymlink(curLink, wantRel); err != nil {
			return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: activate %s: %w", spec.Version, err))
		}
		gcReleases(releasesDir, spec.Version, spec.EffectiveKeep(), opt.IsBusy)
		return Status{
			Ready: true, Version: spec.Version, Dir: dir, ActiveDir: curLink,
			ReleaseDir: releaseDir, Downloaded: downloaded, Adopted: adopted, ProbeSHA256: probeSHA,
		}, nil
	}

	if !opt.ForceRedownload {
		_, markerStatErr := os.Lstat(markerPath)
		// Fast path (zero network): verified marker present, matches requested
		// seq (when opt.Seq > 0), and matches the on-disk bundle content digest.
		if m, ok := readVerifiedMarker(markerPath, spec.Version, spec.SHA256); ok &&
			verifiedMarkerMatchesFastPath(releaseDir, m, opt.Seq) {
			if link, err := os.Readlink(curLink); err == nil && link == wantRel {
				return Status{
					Ready: true, Version: spec.Version, Dir: dir, ActiveDir: curLink,
					ReleaseDir: releaseDir, ProbeSHA256: m.ProbeSHA256,
				}, nil
			}
			return activate(false, false, m.ProbeSHA256)
		}

		// Adoption path: pre-existing un-marked release whose MANIFEST.json
		// explicitly declares both spec.Version and spec.SHA256, passing Probe.
		// Never adopt when any .verified-* marker already exists in releaseDir
		// (content drift, seq mismatch, or a prior SHA must redownload).
		if errors.Is(markerStatErr, os.ErrNotExist) &&
			!hasAnyVerifiedMarker(releaseDir) &&
			manifestMatchesSpec(filepath.Join(releaseDir, "MANIFEST.json"), spec.Version, spec.SHA256) {
			if pr, perr := probeFn(ctx, releaseDir); perr == nil {
				contentSHA, cerr := bundleContentSHA256(releaseDir)
				if cerr != nil {
					return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: hash release %s: %w", spec.Version, cerr))
				}
				if err := writeVerifiedMarker(markerPath, spec, opt.Seq, contentSHA, pr.ProbeSHA256); err != nil {
					return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: write marker: %w", err))
				}
				return activate(false, true, pr.ProbeSHA256)
			} else if opt.Logf != nil {
				opt.Logf("gate_toolchain: existing release %s failed probe (%v); re-downloading", spec.Version, perr)
			}
		}
	}

	// Download & verify before touching tar/gzip.
	dlFile, err := os.CreateTemp(dir, fmt.Sprintf(".download-%s-*.tar.gz", spec.Version))
	if err != nil {
		return Status{}, wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: temp download: %w", err))
	}
	dlPath := dlFile.Name()
	_ = dlFile.Close()
	defer os.Remove(dlPath)
	if err := downloadAndVerify(ctx, opt.HTTP, spec, dlPath); err != nil {
		return Status{}, err
	}

	stagingDir, err := os.MkdirTemp(dir, fmt.Sprintf(".staging-%s-", spec.Version))
	if err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: temp staging: %w", err))
	}
	defer func() {
		if stagingDir != "" {
			_ = removeTree(stagingDir)
		}
	}()
	if err := os.Chmod(stagingDir, 0o755); err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: chmod staging: %w", err))
	}
	if err := extractTarGz(dlPath, stagingDir); err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: extract: %w", err))
	}
	pr, err := probeFn(ctx, stagingDir)
	if err != nil {
		return Status{}, wrapErr(ReasonProbeFailed, fmt.Errorf("gatetoolchain: probe staged %s: %w", spec.Version, err))
	}
	contentSHA, err := bundleContentSHA256(stagingDir)
	if err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: hash staged %s: %w", spec.Version, err))
	}
	if err := writeVerifiedMarker(filepath.Join(stagingDir, ".verified-"+spec.SHA256), spec, opt.Seq, contentSHA, pr.ProbeSHA256); err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: write marker: %w", err))
	}
	if opt.IsBusy != nil && opt.IsBusy() && isActiveRelease(dir, spec.Version) {
		if err := waitIdle(ctx, opt.IsBusy); err != nil {
			return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: wait for active release %s idle: %w", spec.Version, err))
		}
	}
	if err := replaceReleaseDir(releasesDir, stagingDir, releaseDir, spec.Version); err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, err)
	}
	stagingDir = ""
	return activate(true, false, pr.ProbeSHA256)
}

func extractTarGz(srcPath, dst string) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	return untar.Extract(f, dst, untar.Options{
		MaxBytes:       MaxExtractBytes,
		MaxFiles:       MaxExtractFiles,
		AllowHardlinks: true,
	})
}

func replaceReleaseDir(releasesDir, stagingDir, releaseDir, version string) error {
	var replaced string
	if _, err := os.Lstat(releaseDir); err == nil {
		replaced = filepath.Join(releasesDir, fmt.Sprintf(".replaced-%s-%d", version, time.Now().UnixNano()))
		if err := os.Rename(releaseDir, replaced); err != nil {
			return fmt.Errorf("gatetoolchain: displace stale release: %w", err)
		}
	}
	if err := os.Rename(stagingDir, releaseDir); err != nil {
		if replaced != "" {
			_ = os.Rename(replaced, releaseDir)
		}
		return fmt.Errorf("gatetoolchain: place release: %w", err)
	}
	if replaced != "" {
		_ = removeTree(replaced)
	}
	return nil
}

// VerifyFastPath reports whether spec's installed release carries a valid
// .verified-<sha256> marker whose recorded seq (when wantSeq > 0) and on-disk
// bundle content digest match, with no forbidden llvmjit.so present.
func VerifyFastPath(spec Spec, root string, wantSeq uint64) bool {
	if err := spec.Validate(); err != nil {
		return false
	}
	dir := spec.ResolveDir(root)
	if dir == "" {
		return false
	}
	releaseDir := filepath.Join(dir, "releases", spec.Version)
	m, ok := readVerifiedMarker(filepath.Join(releaseDir, ".verified-"+spec.SHA256), spec.Version, spec.SHA256)
	if !ok {
		return false
	}
	return verifiedMarkerMatchesFastPath(releaseDir, m, wantSeq)
}

func verifiedMarkerMatchesFastPath(releaseDir string, m verifiedMarker, wantSeq uint64) bool {
	if wantSeq > 0 && m.Seq != wantSeq {
		return false
	}
	if m.ContentSHA256 == "" {
		return false
	}
	got, err := bundleContentSHA256(releaseDir)
	if err != nil || got != m.ContentSHA256 {
		return false
	}
	bad, err := findLLVMJIT(releaseDir)
	return err == nil && len(bad) == 0
}

func bundleContentSHA256(releaseDir string) (string, error) {
	paths := make([]string, 0, 1+len(requiredBins)+len(requiredPGBins))
	paths = append(paths, "MANIFEST.json")
	for _, b := range requiredBins {
		paths = append(paths, path.Join("bin", b))
	}
	for _, b := range requiredPGBins {
		paths = append(paths, path.Join("pg", "bin", b))
	}
	h := sha256.New()
	for _, rel := range paths {
		p := filepath.Join(releaseDir, filepath.FromSlash(rel))
		fi, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(h, "missing\x00%s\n", rel)
			continue
		}
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() {
			fmt.Fprintf(h, "nonreg\x00%s\n", rel)
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			return "", err
		}
		fh := sha256.New()
		_, copyErr := io.Copy(fh, f)
		if cerr := errors.Join(copyErr, f.Close()); cerr != nil {
			return "", cerr
		}
		execBit := 0
		if fi.Mode()&0o111 != 0 {
			execBit = 1
		}
		fmt.Fprintf(h, "file\x00%s\x00%d\x00%d\x00%s\n", rel, execBit, fi.Size(), hex.EncodeToString(fh.Sum(nil)))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readVerifiedMarker(p, version, sha string) (verifiedMarker, bool) {
	b, err := os.ReadFile(p)
	var m verifiedMarker
	if err != nil || json.Unmarshal(b, &m) != nil || m.Version != version || m.SHA256 != sha {
		return verifiedMarker{}, false
	}
	return m, true
}

func writeVerifiedMarker(dest string, spec Spec, seq uint64, contentSHA, probeSHA string) error {
	raw, err := json.Marshal(verifiedMarker{
		Version: spec.Version, SHA256: spec.SHA256, Seq: seq, ContentSHA256: contentSHA, ProbeSHA256: probeSHA,
		VerifiedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".verified.tmp-*")
	if err != nil {
		return err
	}
	tp := tmp.Name()
	defer func() {
		if tp != "" {
			_ = os.Remove(tp)
		}
	}()
	_, werr := tmp.Write(append(raw, '\n'))
	if err := errors.Join(werr, tmp.Close()); err != nil {
		return err
	}
	if err := os.Chmod(tp, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tp, dest); err != nil {
		return err
	}
	tp = ""
	return nil
}

func hasAnyVerifiedMarker(releaseDir string) bool {
	entries, err := os.ReadDir(releaseDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".verified-") {
			return true
		}
	}
	return false
}

func manifestMatchesSpec(p, wantVersion, wantSHA256 string) bool {
	if wantSHA256 == "" {
		return false
	}
	b, err := os.ReadFile(p)
	var doc struct {
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	}
	return err == nil && json.Unmarshal(b, &doc) == nil &&
		doc.Version == wantVersion && doc.SHA256 == wantSHA256
}

var downloadResponseHeaderTimeout, downloadIdleTimeout, downloadTotalTimeout = 30 * time.Second, 30 * time.Second, 30 * time.Minute

func downloadClientWithTimeouts(client *http.Client, headerTimeout time.Duration) *http.Client {
	rt := http.RoundTripper(http.DefaultTransport)
	if client != nil {
		rt = client.Transport
		if rt == nil {
			rt = http.DefaultTransport
		}
	}
	if tr, ok := rt.(*http.Transport); ok {
		cp := tr.Clone()
		if cp.ResponseHeaderTimeout == 0 || cp.ResponseHeaderTimeout > headerTimeout {
			cp.ResponseHeaderTimeout = headerTimeout
		}
		rt = cp
	}
	if client == nil {
		return &http.Client{Transport: rt}
	}
	cp := *client
	cp.Transport = rt
	return &cp
}

type idleReadWatchdog struct {
	timeout time.Duration
	timer   *time.Timer
	expired atomic.Bool
}

func newIdleReadWatchdog(timeout time.Duration, cancel context.CancelFunc) *idleReadWatchdog {
	w := &idleReadWatchdog{timeout: timeout}
	if timeout > 0 {
		w.timer = time.AfterFunc(timeout, func() { w.expired.Store(true); cancel() })
	}
	return w
}

func (w *idleReadWatchdog) touch() {
	if w.timer != nil {
		w.timer.Reset(w.timeout)
	}
}

func (w *idleReadWatchdog) stop() {
	if w.timer != nil {
		w.timer.Stop()
	}
}

type watchdogReader struct {
	r io.Reader
	w *idleReadWatchdog
}

func (r *watchdogReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.w.touch()
	}
	return n, err
}

func downloadAndVerify(ctx context.Context, client *http.Client, spec Spec, dstPath string) error {
	client = downloadClientWithTimeouts(client, downloadResponseHeaderTimeout)
	totalCtx, totalCancel := context.WithTimeout(ctx, downloadTotalTimeout)
	defer totalCancel()
	wd := newIdleReadWatchdog(downloadIdleTimeout, totalCancel)
	defer wd.stop()
	req, err := http.NewRequestWithContext(totalCtx, http.MethodGet, spec.URL, nil)
	if err != nil {
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: request: %w", err))
	}
	resp, err := client.Do(req)
	if err != nil {
		if wd.expired.Load() {
			return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: download stalled (no progress for %s): %w", downloadIdleTimeout, err))
		}
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: download: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: download HTTP %d", resp.StatusCode))
	}
	wd.touch()
	f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: open download: %w", err))
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(&watchdogReader{r: resp.Body, w: wd}, MaxDownloadBytes+1))
	if copyErr != nil && wd.expired.Load() {
		copyErr = fmt.Errorf("download stalled (no progress for %s): %w", downloadIdleTimeout, copyErr)
	}
	if err := errors.Join(copyErr, f.Close()); err != nil {
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: download io: %w", err))
	}
	if n > MaxDownloadBytes {
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: download exceeds %d byte cap", MaxDownloadBytes))
	}
	if spec.Size > 0 && n != spec.Size {
		return wrapErr(ReasonHashMismatch, fmt.Errorf("gatetoolchain: size mismatch (%d != %d)", n, spec.Size))
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != spec.SHA256 {
		return wrapErr(ReasonHashMismatch, fmt.Errorf("gatetoolchain: sha256 mismatch (%s != %s)", got, spec.SHA256))
	}
	return nil
}

func atomicSymlink(linkPath, target string) error {
	tmp := filepath.Join(filepath.Dir(linkPath), fmt.Sprintf(".current.tmp-%d-%d", os.Getpid(), time.Now().UnixNano()))
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, linkPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func gcReleases(releasesDir, activeVersion string, keep int, isBusy func() bool) {
	if isBusy != nil && isBusy() {
		return // releases may still be in use by in-flight gate jobs
	}
	protect := map[string]bool{activeVersion: true}
	if link, err := os.Readlink(filepath.Join(filepath.Dir(releasesDir), "current")); err == nil && strings.HasPrefix(link, "releases/") {
		protect[strings.TrimPrefix(link, "releases/")] = true
	}
	entries, err := os.ReadDir(releasesDir)
	if err != nil {
		return
	}
	type relEntry struct {
		name  string
		mtime time.Time
	}
	var others []relEntry
	for _, e := range entries {
		if protect[e.Name()] || strings.HasPrefix(e.Name(), ".") || !e.IsDir() {
			continue
		}
		if fi, err := e.Info(); err == nil {
			others = append(others, relEntry{e.Name(), fi.ModTime()})
		}
	}
	sort.Slice(others, func(i, j int) bool {
		if !others[i].mtime.Equal(others[j].mtime) {
			return others[i].mtime.After(others[j].mtime)
		}
		return others[i].name > others[j].name
	})
	for i := max(keep, 1) - 1; i < len(others); i++ {
		_ = removeTree(filepath.Join(releasesDir, others[i].name))
	}
}

func isActiveRelease(dir, version string) bool {
	link, err := os.Readlink(filepath.Join(dir, "current"))
	if err != nil {
		return false
	}
	if link == path.Join("releases", version) {
		return true
	}
	a, e1 := filepath.EvalSymlinks(filepath.Join(dir, "current"))
	b, e2 := filepath.EvalSymlinks(filepath.Join(dir, "releases", version))
	return e1 == nil && e2 == nil && a == b
}

func waitIdle(ctx context.Context, isBusy func() bool) error {
	for isBusy != nil && isBusy() {
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	return nil
}

func sweepStaleTemps(dir, releasesDir string, now time.Time) {
	cutoff := now.Add(-time.Hour)
	for _, root := range []string{dir, releasesDir} {
		entries, _ := os.ReadDir(root)
		for _, e := range entries {
			name := e.Name()
			if !strings.HasPrefix(name, ".download-") && !strings.HasPrefix(name, ".staging-") && !strings.HasPrefix(name, ".replaced-") {
				continue
			}
			if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
				_ = removeTree(filepath.Join(root, name))
			}
		}
	}
}

// removeTree deletes root safely without ever chmodding symlinks.
func removeTree(root string) error {
	fi, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return os.Remove(root)
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr == nil && d.Type().IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(root)
}
