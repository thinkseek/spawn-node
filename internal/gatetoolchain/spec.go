// Package gatetoolchain manages SHA-256-verified, relocatable Gate Toolchain
// bundles (download, safe extraction, bwrap health probe, atomic activation, GC).
package gatetoolchain

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
)

const (
	MaxDownloadBytes int64 = 4 << 30
	MaxExtractBytes  int64 = 8 << 30
	MaxExtractFiles        = 500_000
	DefaultKeep            = 2
	MaxKeep                = 16

	// Closed failure reason codes matching proto.GateToolchainReason*.
	ReasonDownloadFailed = "download_failed"
	ReasonHashMismatch   = "hash_mismatch"
	ReasonExtractFailed  = "extract_failed"
	ReasonProbeFailed    = "probe_failed"
	ReasonDriftDetected  = "drift_detected"
)

// Error classifies a Gate Toolchain failure into a closed wire reason.
type Error struct {
	Reason string
	Err    error
}

func (e *Error) Error() string {
	if e.Err == nil {
		return "gatetoolchain: " + e.Reason
	}
	return e.Err.Error()
}

func (e *Error) Unwrap() error { return e.Err }

func wrapErr(reason string, err error) error {
	if err == nil {
		return nil
	}
	return &Error{Reason: reason, Err: err}
}

// ReasonOf extracts the closed failure reason from err (defaulting to
// ReasonDownloadFailed when err is non-nil and untyped).
func ReasonOf(err error) string {
	if err == nil {
		return ""
	}
	var ge *Error
	if errors.As(err, &ge) && ge.Reason != "" {
		return ge.Reason
	}
	return ReasonDownloadFailed
}

// ErrUnsupportedPlatform is returned by Probe on non-Linux hosts.
var ErrUnsupportedPlatform = errors.New("gatetoolchain: live bwrap probe is only supported on Linux")

var (
	versionRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Spec pins one immutable Gate Toolchain bundle release.
type Spec struct {
	Version string `json:"version"`        // ^[A-Za-z0-9._-]{1,64}$, not "." or ".."
	URL     string `json:"url"`            // http:// or https:// with non-empty host
	SHA256  string `json:"sha256"`         // 64 lowercase hex chars
	Size    int64  `json:"size,omitempty"` // 0 (unchecked) or 1..4GiB exact compressed byte size
	Dir     string `json:"dir,omitempty"`  // install root (default <root>/gate-toolchains)
	Keep    int    `json:"keep,omitempty"` // versions to retain after GC (default 2, max 16)
}

type Paths struct{ GatePath, GatePGBin, RustupHome, Git string }

type Options struct {
	Root            string
	HTTP            *http.Client
	Probe           func(ctx context.Context, bundleDir string) (ProbeResult, error)
	Logf            func(format string, a ...any)
	ForceRedownload bool   // skip verified marker and manifest adoption (used on drift/probe repair)
	Seq             uint64 // optional control-plane offer seq bound to the .verified fast path
	// IsBusy reports whether gate jobs may be executing from the active
	// release right now. While true, Ensure never replaces the active release
	// directory or garbage-collects releases.
	IsBusy func() bool
}

type Status struct {
	Ready       bool   `json:"ready"`
	Version     string `json:"version"`
	Dir         string `json:"dir"`
	ActiveDir   string `json:"active_dir"`
	ReleaseDir  string `json:"release_dir"`
	Downloaded  bool   `json:"downloaded,omitempty"`
	Adopted     bool   `json:"adopted,omitempty"`
	ProbeSHA256 string `json:"probe_sha256,omitempty"`
}

type ProbeResult struct {
	ProbeSHA256 string   `json:"probe_sha256"`
	Output      []string `json:"output,omitempty"`
}

type InspectReport struct {
	Version     string   `json:"version"`
	Dir         string   `json:"dir"`
	ActiveDir   string   `json:"active_dir"`
	CurrentLink string   `json:"current_link,omitempty"`
	Verified    bool     `json:"verified"`
	ProbeSHA256 string   `json:"probe_sha256,omitempty"`
	Missing     []string `json:"missing,omitempty"`
	Ready       bool     `json:"ready"`
	Issues      []string `json:"issues,omitempty"`
}

func (s Spec) Validate() error {
	if s.Version == "." || s.Version == ".." || !versionRE.MatchString(s.Version) {
		return fmt.Errorf("version %q invalid", s.Version)
	}
	u, err := url.Parse(s.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("url %q must be http:// or https:// with host", s.URL)
	}
	if !sha256RE.MatchString(s.SHA256) {
		return errors.New("sha256 must be 64 lowercase hex characters")
	}
	if s.Size < 0 || s.Size > MaxDownloadBytes {
		return fmt.Errorf("size %d out of range 0..%d", s.Size, MaxDownloadBytes)
	}
	if s.Dir != "" && (!filepath.IsAbs(s.Dir) || filepath.Clean(s.Dir) != s.Dir || s.Dir == "/") {
		return fmt.Errorf("dir %q must be a clean absolute path below /", s.Dir)
	}
	if s.Keep < 0 || s.Keep > MaxKeep {
		return fmt.Errorf("keep %d out of range 0..%d", s.Keep, MaxKeep)
	}
	return nil
}

func (s Spec) EffectiveKeep() int {
	if s.Keep <= 0 {
		return DefaultKeep
	}
	return s.Keep
}

func (s Spec) ResolveDir(root string) string {
	if s.Dir != "" {
		return s.Dir
	}
	if root == "" {
		return ""
	}
	return filepath.Join(root, "gate-toolchains")
}

func (s Spec) ActiveDir(root string) string {
	if dir := s.ResolveDir(root); dir != "" {
		return filepath.Join(dir, "current")
	}
	return ""
}

func (s Spec) EffectivePaths(root string) Paths {
	cur := s.ActiveDir(root)
	if cur == "" {
		return Paths{}
	}
	return Paths{
		GatePath:   filepath.Join(cur, "bin") + ":/usr/local/bin:/usr/bin:/bin",
		GatePGBin:  filepath.Join(cur, "pg", "bin"),
		RustupHome: filepath.Join(cur, "rustup"),
		Git:        filepath.Join(cur, "bin", "git"),
	}
}
