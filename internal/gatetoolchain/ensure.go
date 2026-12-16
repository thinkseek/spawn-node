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
	"time"

	"github.com/thinkseek/spawn-node/internal/untar"
)

type verifiedMarker struct {
	Version     string `json:"version"`
	SHA256      string `json:"sha256"`
	ProbeSHA256 string `json:"probe_sha256"`
	VerifiedAt  string `json:"verified_at"`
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
	unlock, err := lockFile(filepath.Join(dir, ".lock"))
	if err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: lock: %w", err))
	}
	defer unlock()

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
		gcReleases(releasesDir, spec.Version, spec.EffectiveKeep())
		return Status{
			Ready: true, Version: spec.Version, Dir: dir, ActiveDir: curLink,
			ReleaseDir: releaseDir, Downloaded: downloaded, Adopted: adopted, ProbeSHA256: probeSHA,
		}, nil
	}

	if !opt.ForceRedownload {
		// Fast path (<1ms, zero network): verified marker present.
		if m, ok := readVerifiedMarker(markerPath, spec.Version, spec.SHA256); ok {
			if link, err := os.Readlink(curLink); err == nil && link == wantRel {
				return Status{
					Ready: true, Version: spec.Version, Dir: dir, ActiveDir: curLink,
					ReleaseDir: releaseDir, ProbeSHA256: m.ProbeSHA256,
				}, nil
			}
			return activate(false, false, m.ProbeSHA256)
		}

		// Adoption path: pre-existing release with matching MANIFEST.json passing Probe.
		if manifestMatchesVersion(filepath.Join(releaseDir, "MANIFEST.json"), spec.Version) {
			if pr, perr := probeFn(ctx, releaseDir); perr == nil {
				if err := writeVerifiedMarker(markerPath, spec, pr.ProbeSHA256); err != nil {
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
	if err := writeVerifiedMarker(filepath.Join(stagingDir, ".verified-"+spec.SHA256), spec, pr.ProbeSHA256); err != nil {
		return Status{}, wrapErr(ReasonExtractFailed, fmt.Errorf("gatetoolchain: write marker: %w", err))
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

func readVerifiedMarker(p, version, sha string) (verifiedMarker, bool) {
	b, err := os.ReadFile(p)
	var m verifiedMarker
	if err != nil || json.Unmarshal(b, &m) != nil || m.Version != version || m.SHA256 != sha {
		return verifiedMarker{}, false
	}
	return m, true
}

func writeVerifiedMarker(dest string, spec Spec, probeSHA string) error {
	raw, err := json.Marshal(verifiedMarker{
		Version: spec.Version, SHA256: spec.SHA256, ProbeSHA256: probeSHA,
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

func manifestMatchesVersion(p, want string) bool {
	b, err := os.ReadFile(p)
	var doc struct {
		Version string `json:"version"`
	}
	return err == nil && json.Unmarshal(b, &doc) == nil && doc.Version == want
}

func downloadAndVerify(ctx context.Context, client *http.Client, spec Spec, dstPath string) error {
	if client == nil {
		client = &http.Client{Transport: http.DefaultTransport}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: request: %w", err))
	}
	resp, err := client.Do(req)
	if err != nil {
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: download: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: download HTTP %d", resp.StatusCode))
	}
	f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return wrapErr(ReasonDownloadFailed, fmt.Errorf("gatetoolchain: open download: %w", err))
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, MaxDownloadBytes+1))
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

func gcReleases(releasesDir, activeVersion string, keep int) {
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
		if e.Name() == activeVersion || strings.HasPrefix(e.Name(), ".") || !e.IsDir() {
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
