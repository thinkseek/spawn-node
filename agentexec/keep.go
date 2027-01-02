package agentexec

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

const DefaultKeepLeaseTTL = 5 * time.Minute

var (
	keepOutcomeAliases = map[string]string{"ok": "ok", "rate_limited": "rate_limited", "quota_exhausted": "quota_exhausted", "auth_broken": "auth_broken", "endpoint_5xx": "endpoint_5xx", "429": "rate_limited", "401": "auth_broken", "5xx": "endpoint_5xx"}
	keepModelEnv       = map[string]string{"default": "ANTHROPIC_MODEL", "opus": "ANTHROPIC_DEFAULT_OPUS_MODEL", "sonnet": "ANTHROPIC_DEFAULT_SONNET_MODEL", "haiku": "ANTHROPIC_DEFAULT_HAIKU_MODEL"}
	keepRateLimitRE    = regexp.MustCompile(`(?i)(?:\b(?:http(?:/[12](?:\.[01])?)?\s+429|status(?:\s+code|_code)?[:=\s]+429|error[:\s]+429|429\s+(?:too\s+many\s+requests|rate[\s_-]?limit)|too\s+many\s+requests|resource_exhausted|error_code["\s:=]+429|rate_limit_error|rate_limit_exceeded|rate\s+limit\s+exceeded)\b|request\s+rejected\s*\(\s*429\s*\))`)
	keepAuthErrorRE    = regexp.MustCompile(`(?i)\b(?:http(?:/[12](?:\.[01])?)?\s+401|status(?:\s+code|_code)?[:=\s]+401|error[:\s]+401|401\s+(?:unauthorized|authentication)|invalid_api_key|invalid\s+api\s+key|invalid\s+x-api-key|authentication_error|unauthenticated|invalid_grant|please\s+sign\s+in)\b`)
	keepQuotaRE        = regexp.MustCompile(`(?i)\b(?:quota\s+reached|quota_exhausted|insufficient_quota|reached\s+your\b.{0,40}\bquota|quota\s+(?:usage\s+)?limit\s+(?:has\s+been\s+)?reached)\b`)
	keepResetsInRE     = regexp.MustCompile(`(?i)(?:\bresets\s+in\s+|\bavailable\s+again\b[^()\n]{0,40}\(\s*in\s+)(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?`)
	keepEndpoint5xxRE  = regexp.MustCompile(`(?i)\b(?:http(?:/[12](?:\.[01])?)?\s+5[0-9]{2}|status(?:\s+code|_code)?[:=\s]+5[0-9]{2}|error[:\s]+5[0-9]{2}|500\s+internal\s+server\s+error|502\s+bad\s+gateway|503\s+service\s+unavailable|504\s+gateway\s+timeout|529\s+(?:overloaded|service\s+overloaded))\b`)
	keepRetryAfterRE   = regexp.MustCompile(`(?i)\bretry[-_\s]?after["\s:=]+([0-9]{1,5})\b`)
	keepCoolingUntilRE = regexp.MustCompile(`(?i)\bcooling\s+until\s+([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2}))`)
	// keepExhaustedHints: a lease refusal saying no entry of the route can serve.
	keepExhaustedHints = []string{"no entry available", "cooling", "auth broken", "disabled"}
)

// KeepLease merges the POST /v1/lease envelope with the materialized lease.json.
type KeepLease struct {
	LeaseID string `json:"lease_id"`
	// EntryID names the credential behind the lease: a re-lease of the
	// same route returns another one only from another entry.
	EntryID     string            `json:"entry_id,omitempty"`
	Kind        string            `json:"kind,omitempty"`
	ExpiresAt   time.Time         `json:"expires_at,omitzero"`
	Home        string            `json:"home,omitempty"`
	Protocol    string            `json:"protocol,omitempty"`
	BaseURL     string            `json:"base_url,omitempty"`
	ModelMap    map[string]string `json:"model_map,omitempty"`
	EgressProxy string            `json:"egress_proxy,omitempty"`
	APIKeyFile  string            `json:"api_key_file,omitempty"`
	Dir         string            `json:"-"`
	LeaseFile   string            `json:"-"`
}
type KeepStatus struct {
	Mode  string            `json:"mode,omitempty"`
	Epoch uint64            `json:"epoch,omitempty"`
	Held  []json.RawMessage `json:"held,omitempty"`
}

func (s KeepStatus) CanonicalState() string {
	if m := strings.ToLower(strings.TrimSpace(s.Mode)); m == "connected" || m == "blind" {
		return m
	}
	return "down"
}

type KeepClient struct{ client *http.Client }

func NewKeepClient(socket string) *KeepClient {
	d := &net.Dialer{Timeout: 3 * time.Second}
	return &KeepClient{&http.Client{Transport: &http.Transport{
		DialContext:     func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", socket) },
		IdleConnTimeout: 30 * time.Second,
	}}}
}

func (c *KeepClient) Lease(ctx context.Context, route, session string, ttlS int64) (*KeepLease, error) {
	if route == "" {
		return nil, errors.New("keep-agent lease: empty route")
	}
	body := map[string]any{"route": route, "ttl_seconds": ttlS}
	if session != "" {
		body["session"] = session
	}
	var resp struct {
		Lease     KeepLease `json:"lease"`
		Dir       string    `json:"dir"`
		LeaseFile string    `json:"lease_file"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/lease", body, &resp); err != nil {
		return nil, err
	}
	lease, err := materializeLease(resp.Lease, resp.Dir, resp.LeaseFile)
	if err != nil {
		// The server granted a lease before the response failed validation:
		// release it (bounded, not tied to the caller's request context).
		if resp.Lease.LeaseID != "" {
			rctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = c.Release(rctx, resp.Lease.LeaseID)
			cancel()
		}
		return nil, err
	}
	return lease, nil
}

// materializeLease validates a granted lease response and reads its
// lease.json; every error after the server granted a lease leaves it to
// Lease's caller to release.
func materializeLease(granted KeepLease, dir, leaseFile string) (*KeepLease, error) {
	if granted.LeaseID == "" || leaseFile == "" {
		return nil, errors.New("keep-agent lease: missing lease_id or lease_file")
	}
	lease := granted
	if err := checkNoSymlinkAncestors(leaseFile); err != nil {
		return nil, fmt.Errorf("keep-agent lease: lease_file: %w", err)
	}
	raw, err := readRegularNoFollow(leaseFile, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("keep-agent lease: %w", err)
	}
	if err := json.Unmarshal(raw, &lease); err != nil {
		return nil, fmt.Errorf("keep-agent lease: %w", err)
	}
	if lease.LeaseID = cmp.Or(lease.LeaseID, granted.LeaseID); lease.LeaseID != granted.LeaseID {
		return nil, errors.New("keep-agent lease: lease_id mismatch")
	}
	leaseDir := dir
	if leaseDir == "" {
		leaseDir = filepath.Dir(leaseFile)
	}
	if leaseDir != "" && (!filepath.IsAbs(leaseDir) || filepath.Clean(leaseDir) != leaseDir || leaseDir == "/") {
		return nil, fmt.Errorf("keep-agent lease: dir %q must be a clean absolute path below /", leaseDir)
	}
	lease.Dir, lease.LeaseFile, lease.Kind = leaseDir, leaseFile, cmp.Or(lease.Kind, granted.Kind)
	if p := lease.APIKeyFile; p != "" {
		if leaseDir == "" {
			return nil, errors.New("keep-agent lease: api_key_file has no lease directory")
		}
		keyPath := p
		if !filepath.IsAbs(keyPath) {
			keyPath = filepath.Join(leaseDir, keyPath)
		}
		keyPath = filepath.Clean(keyPath)
		if !withinDir(leaseDir, keyPath) || keyPath == leaseDir {
			return nil, fmt.Errorf("keep-agent lease: api_key_file %q escapes lease directory %q", p, leaseDir)
		}
		if err := checkNoSymlinkAncestors(keyPath); err != nil {
			return nil, fmt.Errorf("keep-agent lease: api_key_file: %w", err)
		}
		if fi, err := os.Lstat(keyPath); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("keep-agent lease: api_key_file %s is not a regular file", keyPath)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("keep-agent lease: stat api_key_file: %w", err)
		}
		lease.APIKeyFile = keyPath
	} else {
		lease.APIKeyFile = ""
	}
	return &lease, nil
}

// checkNoSymlinkAncestors rejects path unless it is clean and absolute below
// / and every existing ancestor component up to its parent is a real
// directory (no symlink can redirect the final open outside).
func checkNoSymlinkAncestors(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return fmt.Errorf("path %q must be a clean absolute path below /", path)
	}
	dir := filepath.Dir(path)
	sep := string(filepath.Separator)
	cur := sep
	for _, part := range strings.Split(strings.TrimPrefix(dir, sep), sep) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return fmt.Errorf("stat ancestor %s: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path %s has symlink ancestor %s", path, cur)
		}
		if !fi.IsDir() {
			return fmt.Errorf("path %s has non-directory ancestor %s", path, cur)
		}
	}
	return nil
}
func (c *KeepClient) Renew(ctx context.Context, leaseID string, ttlS int64) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/renew", map[string]any{"lease_id": leaseID, "ttl_seconds": ttlS}, nil)
}
func (c *KeepClient) Release(ctx context.Context, leaseID string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/release", map[string]any{"lease_id": leaseID}, nil)
}
func (c *KeepClient) Status(ctx context.Context) (KeepStatus, error) {
	var st KeepStatus
	return st, c.doJSON(ctx, http.MethodGet, "/v1/state", nil, &st)
}
func (c *KeepClient) Report(ctx context.Context, leaseID, outcome string, retryAfterS int64) error {
	canonical, ok := keepOutcomeAliases[outcome]
	if leaseID == "" || !ok {
		return fmt.Errorf("keep-agent report: invalid lease_id or outcome %q", outcome)
	}
	body := map[string]any{"lease_id": leaseID, "outcome": canonical}
	if retryAfterS > 0 {
		body["retry_after_seconds"] = retryAfterS
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/report", body, nil)
}

func (c *KeepClient) doJSON(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://keep"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("keep-agent %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		return fmt.Errorf("keep-agent %s %s: read response: %v", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var e struct{ Error, Message, Reason, Code string }
		_ = json.Unmarshal(raw, &e)
		msg := firstLineLimited(strings.TrimSpace(cmp.Or(e.Error, e.Message, e.Reason, e.Code)), 512)
		return fmt.Errorf("keep-agent %s %s: status %d %s", method, path, resp.StatusCode, msg)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func readRegularNoFollow(path string, maxBytes int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("path %q must be a clean absolute path below /", path)
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	cur, err := os.OpenFile("/", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	prefix := "/"
	for _, part := range parts[:len(parts)-1] {
		if part == "" {
			continue
		}
		next, err := openDirAt(cur, part)
		cur.Close()
		prefix = filepath.Join(prefix, part)
		if err != nil {
			symlink := false
			if fi, lerr := os.Lstat(prefix); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				symlink = true
			}
			switch {
			case symlink:
				return nil, fmt.Errorf("path %s has symlink ancestor %s", path, prefix)
			case errors.Is(err, syscall.ENOTDIR):
				return nil, fmt.Errorf("path %s has non-directory ancestor %s", path, prefix)
			}
			return nil, fmt.Errorf("stat ancestor %s: %w", prefix, err)
		}
		cur = next
	}
	base := parts[len(parts)-1]
	if base == "" || base == "." || base == ".." {
		cur.Close()
		return nil, fmt.Errorf("path %q must be a clean absolute path below /", path)
	}
	f, err := openFileAt(cur, base)
	cur.Close()
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("path %s is a symlink", path)
		}
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxBytes {
		return nil, fmt.Errorf("%s: invalid or oversized file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		clear(b)
		return nil, fmt.Errorf("%s: read failed or exceeds %d bytes", path, maxBytes)
	}
	return b, nil
}

type keepRunState struct {
	client             *KeepClient
	lease              *KeepLease
	ephemeralHome, out string
	pin                HomePin
	ttl                time.Duration
	retryAfter         int64
	// retryTrusted: the source named the wait explicitly (a reset time, a
	// Retry-After or Keep's own cooling-until), never a default guess. Only
	// a trusted wait may be reported as a recovery time.
	retryTrusted bool
	renewCancel  context.CancelFunc
	renewWG      sync.WaitGroup
}

func (e *Executor) acquireKeepForJob(g *proto.Grant, in proto.AgentGrantInputs, route, jobDir string) (*keepRunState, string, error) {
	return e.acquireKeepForJobCtx(e.ctx, g, in, route, jobDir)
}

func (e *Executor) acquireKeepForJobCtx(parent context.Context, g *proto.Grant, in proto.AgentGrantInputs, route, jobDir string) (*keepRunState, string, error) {
	ttl := cmp.Or(e.cfg.KeepLeaseTTL, DefaultKeepLeaseTTL)
	if parent == nil {
		parent = context.TODO()
	}
	if sock := e.cfg.KeepAgentSocket; sock != "" {
		if err := verifySocketOwnerAndMode(sock, true); err != nil {
			return nil, "", fmt.Errorf("keep-agent socket %s: %w", sock, err)
		}
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	var nativeSess string
	if in.NativeResume != nil {
		nativeSess = in.NativeResume.SessionID
	}
	lease, err := e.keep.Lease(ctx, route, cmp.Or(nativeSess, in.ResumeNativeSessionID, g.JobID), max(int64(ttl/time.Second), 1))
	if err != nil {
		return nil, "", err
	}
	if err := e.validateKeepLeaseHome(lease); err != nil {
		releaseKeepLease(e.keep, lease.LeaseID, e.cfg.Logf)
		return nil, "", err
	}
	st := &keepRunState{client: e.keep, lease: lease, ttl: ttl}
	if lease.Kind == "claude_proxy" || lease.Kind == "codex_proxy" || lease.Kind == "http_proxy" || (lease.APIKeyFile != "" && lease.Home == "") {
		// The job directory may sit under an L1 root reached through a
		// symlink (e.g. a symlinked data mount): pin the canonical home,
		// never a symlink at or below the home leaf.
		canonJob, cerr := canonicalExistingDir(filepath.Clean(jobDir))
		if cerr != nil {
			releaseKeepLease(e.keep, lease.LeaseID, e.cfg.Logf)
			return nil, "", fmt.Errorf("keep lease %s: job dir %q: %w", lease.LeaseID, jobDir, cerr)
		}
		home := filepath.Join(canonJob, "home")
		st.ephemeralHome = home
		if fi, lerr := os.Lstat(home); lerr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				releaseKeepLease(e.keep, lease.LeaseID, e.cfg.Logf)
				return nil, "", fmt.Errorf("keep lease %s: ephemeral home %s is not a plain directory", lease.LeaseID, home)
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			releaseKeepLease(e.keep, lease.LeaseID, e.cfg.Logf)
			return nil, "", fmt.Errorf("keep lease %s: ephemeral home %s: %w", lease.LeaseID, home, lerr)
		}
		if lease.APIKeyFile != "" && strings.TrimSpace(lease.BaseURL) != "" && os.MkdirAll(home, 0o700) == nil {
			pin, err := PinHome(home)
			if err != nil {
				releaseKeepLease(e.keep, lease.LeaseID, e.cfg.Logf)
				return nil, "", fmt.Errorf("keep lease %s: pin home: %w", lease.LeaseID, err)
			}
			st.pin = pin
			return st, home, nil
		}
	} else if h := strings.TrimSpace(lease.Home); h != "" && filepath.IsAbs(h) && filepath.Clean(h) == h && h != "/" {
		if fi, err := os.Stat(h); err == nil && fi.IsDir() {
			// Resolve symlink ancestors (a symlinked KeepMaskDirs root or
			// XDG_RUNTIME_DIR) but reject a symlink at or below the lease
			// directory or the pinned home leaf.
			canonHome, cerr := canonicalKeepLeaseHome(lease.Dir, h)
			if cerr != nil {
				releaseKeepLease(e.keep, lease.LeaseID, e.cfg.Logf)
				return nil, "", fmt.Errorf("keep lease %s: home %q: %w", lease.LeaseID, h, cerr)
			}
			pin, perr := PinHome(canonHome)
			if perr != nil {
				releaseKeepLease(e.keep, lease.LeaseID, e.cfg.Logf)
				return nil, "", fmt.Errorf("keep lease %s: pin home: %w", lease.LeaseID, perr)
			}
			st.pin = pin
			return st, canonHome, nil
		}
	}
	releaseKeepLease(e.keep, lease.LeaseID, e.cfg.Logf)
	return nil, "", fmt.Errorf("keep lease %s (%s): invalid lease payload or home", lease.LeaseID, lease.Kind)
}

// canonicalExistingDir resolves p's existing symlink ancestors (and p
// itself when it exists) so a path reached through a symlinked root (an L1
// mount, XDG_RUNTIME_DIR) can be pinned as its canonical directory. Missing
// trailing components are joined below the resolved deepest ancestor.
func canonicalExistingDir(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", fmt.Errorf("path %q must be a clean absolute path below /", p)
	}
	dir, tail := p, ""
	for {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			if tail == "" {
				return real, nil
			}
			return filepath.Join(real, tail), nil
		} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return "", err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("resolve %s: no existing ancestor", p)
		}
		tail = filepath.Join(filepath.Base(dir), tail)
		dir = parent
	}
}

// canonicalKeepLeaseHome canonicalizes a Keep lease home while rejecting a
// symlink at or below its lease directory and at the home leaf itself.
func canonicalKeepLeaseHome(leaseDir, home string) (string, error) {
	home = strings.TrimSpace(home)
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" {
		return "", fmt.Errorf("lease home %q must be a clean absolute path below /", home)
	}
	if leaseDir == "" {
		leaseDir = filepath.Dir(home)
	}
	leaseDir = filepath.Clean(leaseDir)
	canon := func(leaseDir string) (string, error) {
		parent, leaf := filepath.Dir(leaseDir), filepath.Base(leaseDir)
		if parent == leaseDir || leaf == "" || leaf == "." || leaf == ".." || leaf == "/" {
			return "", fmt.Errorf("invalid lease directory %q", leaseDir)
		}
		canonParent, err := canonicalExistingDir(parent)
		if err != nil {
			return "", err
		}
		fi, err := os.Lstat(leaseDir)
		switch {
		case err == nil:
			if fi.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("lease directory %s is a symlink", leaseDir)
			}
			if !fi.IsDir() {
				return "", fmt.Errorf("lease directory %s is not a directory", leaseDir)
			}
		case errors.Is(err, os.ErrNotExist):
		default:
			return "", err
		}
		return filepath.Join(canonParent, leaf), nil
	}
	if withinDir(leaseDir, home) {
		rel, err := filepath.Rel(leaseDir, home)
		if err != nil {
			return "", err
		}
		cur := leaseDir
		if rel != "." {
			for _, part := range strings.Split(rel, string(filepath.Separator)) {
				if part == "" || part == "." {
					continue
				}
				cur = filepath.Join(cur, part)
				fi, err := os.Lstat(cur)
				if err != nil {
					return "", fmt.Errorf("lease home %s: %w", home, err)
				}
				if fi.Mode()&os.ModeSymlink != 0 {
					return "", fmt.Errorf("lease home %s has symlink %s", home, cur)
				}
				if !fi.IsDir() {
					return "", fmt.Errorf("lease home %s: %s is not a directory", home, cur)
				}
			}
		} else if fi, err := os.Lstat(home); err != nil {
			return "", fmt.Errorf("lease home %s: %w", home, err)
		} else if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("lease home %s is a symlink", home)
		} else if !fi.IsDir() {
			return "", fmt.Errorf("lease home %s is not a directory", home)
		}
		canonLease, err := canon(leaseDir)
		if err != nil {
			return "", err
		}
		if rel == "." {
			return canonLease, nil
		}
		return filepath.Join(canonLease, rel), nil
	}
	fi, err := os.Lstat(home)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("lease home %s is a symlink", home)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("lease home %s is not a directory", home)
	}
	canonParent, err := canonicalExistingDir(filepath.Dir(home))
	if err != nil {
		return "", err
	}
	return filepath.Join(canonParent, filepath.Base(home)), nil
}

// validateKeepLeaseHome refuses a lease home that is not a clean absolute
// path below / or that overlaps (as given or resolved, in either
// direction) a masked credential path or a node-protected root. A Keep
// lease directory may lie under a KeepMaskDirs root only for paths inside
// its own lease.Dir: a sibling lease directory is refused. Host bind mounts
// aliasing a protected root (same inode) are refused in both directions.
func (e *Executor) validateKeepLeaseHome(lease *KeepLease) error {
	paths := e.keepProtectedRoots()
	var keepRoots []string
	keepMaskForms := map[string]bool{}
	for _, q := range KeepMaskDirs(e.cfg.KeepAgentSocket, e.cfg.Home, os.Environ()) {
		if q == "" || !filepath.IsAbs(q) || filepath.Clean(q) == "/" {
			continue
		}
		q = filepath.Clean(q)
		if !slices.Contains(keepRoots, q) {
			keepRoots = append(keepRoots, q)
		}
		for _, qf := range pathForms(q) {
			keepMaskForms[qf] = true
		}
	}
	forms := func(p string) []string {
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
			return nil
		}
		return pathForms(p)
	}
	lexicallyUnderKeepRoot := func(pf string) bool {
		for _, q := range keepRoots {
			for _, qf := range forms(q) {
				if withinDir(qf, pf) {
					return true
				}
			}
		}
		return false
	}
	underKeepRoot := func(pf string) bool {
		if lexicallyUnderKeepRoot(pf) {
			return true
		}
		for _, q := range keepRoots {
			for _, qf := range forms(q) {
				if sameFileOrAncestor(qf, pf) {
					return true
				}
			}
		}
		return false
	}
	type keepRootInfo struct{ fi os.FileInfo }
	var keepRootInfos []keepRootInfo
	for _, q := range keepRoots {
		if fi, err := os.Stat(q); err == nil {
			keepRootInfos = append(keepRootInfos, keepRootInfo{fi: fi})
		}
	}
	// checkNoKeepRootAlias rejects a component whose inode equals a Keep
	// mask root inode, unless its path is that root itself: a bind mount
	// (or symlink) of the root inside the lease tree is never a real lease
	// directory, even when its lexical path sits below a keep root.
	checkNoKeepRootAlias := func(p string) error {
		p = filepath.Clean(p)
		if keepMaskForms[p] {
			return nil
		}
		fi, err := os.Stat(p)
		if err != nil {
			return nil
		}
		for _, kr := range keepRootInfos {
			if os.SameFile(fi, kr.fi) {
				return fmt.Errorf("path %s aliases a keep mask root", p)
			}
		}
		// A /proc-independent supplement: a bind mount of a Keep root's
		// ancestor at p has p's inode on an ancestor of a Keep root.
		for _, q := range keepRoots {
			for _, qf := range forms(q) {
				if sameFileOrAncestor(p, qf) {
					return fmt.Errorf("path %s aliases a keep mask root", p)
				}
			}
		}
		return nil
	}
	// Validate lease.Dir before building leaseForms: when it lies under a
	// KeepMaskDirs root, no symlink may sit below that root (canonical
	// lease.Dir must equal canonical(root) + lexical rel) and its canonical
	// form is the only resolved alias permitted; never an arbitrary
	// EvalSymlinks target of lease.Dir (a symlink to another lease dir).
	leaseDir := strings.TrimSpace(lease.Dir)
	var leaseForms []string
	if leaseDir != "" && filepath.IsAbs(leaseDir) && filepath.Clean(leaseDir) == leaseDir && leaseDir != "/" {
		leaseDir = filepath.Clean(leaseDir)
		leaseForms = append(leaseForms, leaseDir)
		matched := false
		for _, q := range keepRoots {
			if !withinDir(q, leaseDir) {
				continue
			}
			matched = true
			if leaseDir == q {
				return fmt.Errorf("keep lease %s: dir %q is a Keep mask root", lease.LeaseID, leaseDir)
			}
			rel, err := filepath.Rel(q, leaseDir)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				continue
			}
			if err := checkNoSymlinkBelowKeepRoot(q, rel); err != nil {
				return fmt.Errorf("keep lease %s: dir %q: %w", lease.LeaseID, leaseDir, err)
			}
			cur := q
			for _, part := range strings.Split(rel, string(filepath.Separator)) {
				if part == "" || part == "." {
					continue
				}
				cur = filepath.Join(cur, part)
				if err := checkNoKeepRootAlias(cur); err != nil {
					return fmt.Errorf("keep lease %s: dir %q: %w", lease.LeaseID, leaseDir, err)
				}
			}
			canonRoot := q
			if real, err := filepath.EvalSymlinks(q); err == nil {
				canonRoot = real
			}
			canon := filepath.Join(canonRoot, rel)
			if actual, err := filepath.EvalSymlinks(leaseDir); err == nil && actual != canon {
				return fmt.Errorf("keep lease %s: dir %q resolves to %q below keep mask root, want %q", lease.LeaseID, leaseDir, actual, canon)
			}
			if !slices.Contains(leaseForms, canon) {
				leaseForms = append(leaseForms, canon)
			}
			break
		}
		if !matched {
			for _, pf := range forms(leaseDir) {
				if pf != leaseDir && underKeepRoot(pf) {
					return fmt.Errorf("keep lease %s: dir %q resolves under a keep mask root", lease.LeaseID, leaseDir)
				}
			}
		}
		// lease.Dir itself is never checked by checkLeaseAliases (which
		// walks components strictly below it): a bind mount of a Keep root
		// or its ancestor at lease.Dir is refused here.
		if err := checkNoKeepRootAlias(leaseDir); err != nil {
			return fmt.Errorf("keep lease %s: dir %q: %w", lease.LeaseID, leaseDir, err)
		}
	}
	withinLeaseDir := func(pf string) bool {
		for _, ld := range leaseForms {
			if withinDir(ld, pf) {
				return true
			}
		}
		return false
	}
	isKeepMaskRoot := func(q string, qf string) bool {
		return keepMaskForms[filepath.Clean(qf)] || keepMaskForms[filepath.Clean(q)]
	}
	// checkLeaseAliases rejects any component below lease.Dir whose inode
	// equals a keep-root inode unless its path is that root itself.
	checkLeaseAliases := func(pForms []string) error {
		for _, pf := range pForms {
			for _, ld := range leaseForms {
				if !withinDir(ld, pf) {
					continue
				}
				rel, err := filepath.Rel(ld, pf)
				if err != nil || rel == "." {
					continue
				}
				cur := ld
				for _, part := range strings.Split(rel, string(filepath.Separator)) {
					if part == "" || part == "." {
						continue
					}
					cur = filepath.Join(cur, part)
					if err := checkNoKeepRootAlias(cur); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	overlaps := func(p string) (string, bool) {
		pForms := forms(p)
		if len(pForms) == 0 {
			return "", false
		}
		for _, q := range paths {
			if q == "" || !filepath.IsAbs(q) {
				continue
			}
			qForms := pathForms(q)
			if slices.ContainsFunc(qForms, func(qf string) bool { return isKeepMaskRoot(q, qf) }) {
				for _, pf := range pForms {
					// A path lexically under a KeepMaskDirs root form is
					// permitted only inside this lease's validated own
					// directory; the root itself, ancestors, sibling leases
					// and every inode alias (a bind mount at lease.Dir/home)
					// run the full symmetric checks below and are refused.
					if lexicallyUnderKeepRoot(pf) {
						if !withinLeaseDir(pf) {
							return q, true
						}
						continue
					}
					for _, qf := range qForms {
						if withinDir(pf, qf) || withinDir(qf, pf) ||
							sameFileOrAncestor(pf, qf) || sameFileOrAncestor(qf, pf) {
							return q, true
						}
					}
				}
				continue
			}
			for _, pf := range pForms {
				for _, qf := range qForms {
					if withinDir(pf, qf) || withinDir(qf, pf) ||
						sameFileOrAncestor(pf, qf) || sameFileOrAncestor(qf, pf) {
						return q, true
					}
				}
			}
		}
		return "", false
	}
	// Home, Dir and the resolved APIKeyFile are validated even when Home
	// is empty (proxy leases carry no home): the node's credentials and
	// private trees are never writable or readable through a lease path.
	for _, tc := range []struct{ field, path string }{
		{"home", lease.Home}, {"dir", lease.Dir}, {"api_key_file", lease.APIKeyFile},
	} {
		p := tc.path
		if tc.field != "api_key_file" {
			p = strings.TrimSpace(p)
		}
		if p == "" {
			continue
		}
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return fmt.Errorf("keep lease %s: %s %q must be a clean absolute path below /", lease.LeaseID, tc.field, p)
		}
		if q, bad := overlaps(p); bad {
			return fmt.Errorf("keep lease %s: %s %q overlaps %s", lease.LeaseID, tc.field, p, q)
		}
		if err := checkLeaseAliases(forms(p)); err != nil {
			return fmt.Errorf("keep lease %s: %s %q: %w", lease.LeaseID, tc.field, p, err)
		}
	}
	// On Linux, reject any component below lease.Dir on another mount
	// (nested bind mounts and overlayfs aliases of a Keep root) and
	// lease.Dir itself being a mount point.
	if leaseDir != "" && filepath.IsAbs(leaseDir) && filepath.Clean(leaseDir) == leaseDir && leaseDir != "/" {
		var leasePaths []string
		for _, p := range []string{strings.TrimSpace(lease.Home), lease.APIKeyFile} {
			if p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" {
				leasePaths = append(leasePaths, p)
			}
		}
		if err := checkKeepLeaseMounts(leaseDir, leaseForms, leasePaths); err != nil {
			return fmt.Errorf("keep lease %s: %w", lease.LeaseID, err)
		}
	}
	return nil
}

// xdgConfigHerdrDirs are the XDG config directory's herdr store(s), the
// same path MaskSet.Masks masks.
func xdgConfigHerdrDirs(home string, environ []string) []string {
	env := envMapOf(environ)
	home = strings.TrimSpace(home)
	if home == "" {
		home = env["HOME"]
	}
	cfg := env["XDG_CONFIG_HOME"]
	if cfg == "" && home != "" {
		cfg = filepath.Join(home, ".config")
	}
	if cfg == "" || !filepath.IsAbs(cfg) || filepath.Clean(cfg) == "/" {
		return nil
	}
	return []string{filepath.Join(filepath.Clean(cfg), "herdr")}
}

// keepProtectedRoots are the node-owned paths a Keep lease path may not
// overlap: the node's forbidden and forbid_readable roots, configured
// protected roots (the node root's private subtrees from the shared SSOT),
// work target/session/handover paths and gate slots, L1 job trees, the
// shared credential masks, spawn-hc/Keep/XDG paths, and every engine home
// (live, boot and any configured hook's retired ones).
func (e *Executor) keepProtectedRoots() []string {
	cfg := &e.cfg
	var out []string
	out = append(out, cfg.ForbiddenRoots...)
	out = append(out, cfg.ForbidReadablePaths...)
	out = append(out, cfg.ProtectedRoots...)
	for _, p := range []string{cfg.WorkRoot, cfg.TargetCache, cfg.NativeSessionDir, cfg.LaunchesPath, cfg.HandoverPath} {
		if p != "" {
			out = append(out, p)
		}
	}
	if cfg.WorkRoot != "" {
		out = append(out, filepath.Join(cfg.WorkRoot, "w"))
	}
	if cfg.Tiers != nil {
		if roots := cfg.Tiers.L1Roots(); len(roots) > 0 {
			gate, agent := tiers.JobDirPaths(roots)
			out = append(out, gate...)
			out = append(out, agent...)
			for _, r := range roots {
				out = append(out, filepath.Join(r, "spawn-node"))
			}
		}
	}
	env := os.Environ()
	out = append(out, CredentialMaskPaths(cfg.Home, env)...)
	out = append(out, HerdrMaskDirs(cfg.HerdrSocket, env)...)
	out = append(out, xdgConfigHerdrDirs(cfg.Home, env)...)
	out = append(out, SpawnConfigMaskDirs("", cfg.Home, "", env)...)
	out = append(out, KeepMaskDirs(cfg.KeepAgentSocket, cfg.Home, env)...)
	// Live engine homes (a reload replaces them) plus the boot config copy
	// (raw Executors in tests) and every home seen across reloads.
	for _, h := range e.EngineHomes() {
		if h != "" {
			out = append(out, h)
		}
	}
	for _, p := range cfg.EngineHomes {
		if p != "" {
			out = append(out, p)
		}
	}
	out = append(out, e.engineHomesSeenAll()...)
	if cfg.KeepProtected != nil {
		out = append(out, cfg.KeepProtected()...)
	}
	return out
}

func (j *Job) applyKeepEnv(env map[string]string) error {
	if j.r2 == nil || j.r2.keep == nil {
		return nil
	}
	lease := j.r2.keep.lease
	if lease.APIKeyFile != "" {
		raw, err := readRegularNoFollow(lease.APIKeyFile, 4<<10)
		if err != nil {
			return fmt.Errorf("keep lease: %w", err)
		}
		defer clear(raw)
		key, baseURL := string(bytes.TrimRight(raw, "\r\n")), strings.TrimSpace(lease.BaseURL)
		if key == "" {
			return errors.New("keep lease: empty api_key_file")
		}
		if lease.Kind == "claude_proxy" || (lease.Kind != "codex_proxy" && strings.EqualFold(strings.TrimSpace(lease.Protocol), "anthropic")) {
			env["ANTHROPIC_BASE_URL"], env["ANTHROPIC_AUTH_TOKEN"] = baseURL, key
			for k, ek := range keepModelEnv {
				if v := strings.TrimSpace(lease.ModelMap[k]); v != "" {
					env[ek] = v
				}
			}
		} else {
			env["OPENAI_BASE_URL"], env["OPENAI_API_KEY"] = baseURL, key
		}
	}
	if p := strings.TrimSpace(lease.EgressProxy); p != "" {
		env["HTTPS_PROXY"], env["HTTP_PROXY"] = p, p
	}
	return nil
}

func (j *Job) startKeepRenew() {
	if j.r2 == nil || j.r2.keep == nil {
		return
	}
	k, interval := j.r2.keep, j.r2.keep.ttl/2
	if rem := k.lease.ExpiresAt.Sub(j.e.cfg.Now()); !k.lease.ExpiresAt.IsZero() && rem > 0 {
		interval = min(interval, rem/2)
	}
	interval = min(max(interval, min(time.Second, max(k.ttl/2, 20*time.Millisecond))), 5*time.Minute)
	var rCtx context.Context
	rCtx, k.renewCancel = context.WithCancel(context.Background())
	k.renewWG.Add(1)
	go func() {
		defer k.renewWG.Done()
		for t := time.NewTicker(interval); ; {
			select {
			case <-rCtx.Done():
				t.Stop()
				return
			case <-t.C:
				reqCtx, reqCancel := context.WithTimeout(rCtx, 5*time.Second)
				if err := k.client.Renew(reqCtx, k.lease.LeaseID, max(int64(k.ttl/time.Second), 1)); err != nil && rCtx.Err() == nil {
					j.logf("keep renew %s: %v", k.lease.LeaseID, err)
				}
				reqCancel()
			}
		}
	}()
}

func (j *Job) noteKeepOutcome(exitCode *int, aborted bool, logText string) {
	if j.r2 == nil || j.r2.keep == nil || aborted || exitCode == nil {
		return
	}
	k := j.r2.keep
	if *exitCode == 0 {
		k.out = "ok"
		return
	}
	if j.r2.attemptLogTotal > 0 {
		j.mu.Lock()
		written := j.logBuf.totalBytes - j.r2.attemptLogTotal
		j.mu.Unlock()
		switch {
		case written <= 0:
			logText = ""
		case int64(len(logText)) > written:
			logText = logText[len(logText)-int(written):]
		}
	}
	k.out, k.retryAfter, k.retryTrusted = classifyKeepError(logText, j.e.cfg.Now)
}

// classifyKeepError maps a refused run's log tail to the Keep outcome it
// names. Precedence is auth > quota > rate-limit > endpoint-5xx; the retry
// wait is parsed with the same rules as noteKeepOutcome. A nil nowf uses the
// clock. It returns "" for text that names no refusal.
func classifyKeepError(logText string, nowf func() time.Time) (out string, retryAfter int64, retryTrusted bool) {
	if len(logText) > 16<<10 {
		logText = logText[len(logText)-(16<<10):]
	}
	switch {
	case keepAuthErrorRE.MatchString(logText):
		return "auth_broken", 0, false
	case keepQuotaRE.MatchString(logText) || hasQuotaAPIError(strings.ToLower(logText)):
		n, trusted := keepRetryWindowTrusted(logText, nowf, keepQuotaOutcomeDefault)
		return "quota_exhausted", n, trusted
	case keepRateLimitRE.MatchString(logText):
		if m := keepRetryAfterRE.FindStringSubmatch(logText); len(m) == 2 {
			if n, _ := strconv.ParseInt(m[1], 10, 64); n > 0 && n <= 86400 {
				return "rate_limited", n, true
			}
		}
		return "rate_limited", 0, false
	case keepEndpoint5xxRE.MatchString(logText):
		return "endpoint_5xx", 0, false
	}
	return "", 0, false
}

// keepFailoverWindow bounds a refused run's backup failover;
// keepQuotaRetryDefault is the wait (seconds) Keep names none.
const (
	keepFailoverWindow      = 60 * time.Second
	keepQuotaRetryDefault   = 1800
	keepQuotaOutcomeDefault = 3600
)

// keepRetryWindowTrusted is the wait text names ("Resets in 1h2m3s", a retry-after,
// else the earliest "cooling until" ahead of nowf), clamped to [60, 86400]s; def if none,
// naming whether the wait came from an explicit source (a reset time, a Retry-After or
// Keep's own cooling-until) rather than def. Only a trusted wait is a recovery time an
// event may report.
func keepRetryWindowTrusted(text string, nowf func() time.Time, def int64) (int64, bool) {
	now := time.Now()
	if nowf != nil {
		now = cmp.Or(nowf(), now)
	}
	var n int64
	if m := keepResetsInRE.FindStringSubmatch(text); len(m) == 4 {
		for i, unit := range []int64{3600, 60, 1} {
			v, _ := strconv.ParseInt(m[i+1], 10, 64)
			n += v * unit
		}
	}
	if m := keepRetryAfterRE.FindStringSubmatch(text); n == 0 && len(m) == 2 {
		n, _ = strconv.ParseInt(m[1], 10, 64)
	}
	if n == 0 { // every entry cooling: the earliest wait ahead, rounded up
		for _, m := range keepCoolingUntilRE.FindAllStringSubmatch(text, -1) {
			t, err := time.Parse(time.RFC3339, m[1])
			if s := int64((t.Sub(now) + time.Second - 1) / time.Second); err == nil && s > 0 && (n == 0 || s < n) {
				n = s
			}
		}
	}
	return min(max(cmp.Or(n, def), 60), 86400), n > 0
}

// isKeepExhaustedErr reports a Keep lease refusal naming no entry able to
// serve the route; a merely busy one (full, bound to other nodes) is healthy.
func isKeepExhaustedErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "full (") || strings.Contains(msg, "bound to ") {
		return false
	}
	return slices.ContainsFunc(keepExhaustedHints, func(hint string) bool { return strings.Contains(msg, hint) })
}

// ValidKeepRouteSkipPrefix reports whether prefix can stand in a
// KeepRouteSkipModelPrefixes entry: non-empty, with no whitespace (a model
// name has none), so an entry can never match every model by accident.
func ValidKeepRouteSkipPrefix(prefix string) bool {
	return prefix != "" && !strings.ContainsFunc(prefix, unicode.IsSpace)
}

// keepRouteFor is the Keep route leasing this job's credential: "" when
// the engine has none, or when in.Model starts with one of its configured
// skip prefixes (keep_route_skip_model_prefixes), in which case the job
// runs on the engine's pinned home instead. Both maps are fixed at New.
func (e *Executor) keepRouteFor(engine, model string) string {
	for _, prefix := range e.cfg.KeepRouteSkipModelPrefixes[engine] {
		if strings.HasPrefix(model, prefix) {
			return ""
		}
	}
	return e.cfg.KeepRoutes[engine]
}

// keepSkippedByModelPrefix reports whether engine has a configured Keep route
// that model intentionally bypasses via keep_route_skip_model_prefixes.
func (e *Executor) keepSkippedByModelPrefix(engine, model string) bool {
	return e != nil && e.cfg.KeepRoutes[engine] != "" && e.keepRouteFor(engine, model) == ""
}

// keepFailover re-runs once, inside the same job, a one-shot run a Keep entry
// refused for quota or broken auth: the entry is reported (fleet-wide
// cooldown) and released at once, a backup entry of the route leased. It
// reports whether the job is re-run; with no other entry, quotaS ends it.
func (j *Job) keepFailover(exitCode *int, wrapErr string, elapsed time.Duration) bool {
	st, route := j.r2, j.e.keepRouteFor(j.in.Engine, j.in.Model)
	// A backup credential must never inherit the previous entry's transcript.
	if st == nil || st.nativeActive || st.keep == nil || !st.unattended || route == "" || j.getReason() != "" ||
		wrapErr != "" || j.ctx.Err() != nil || exitCode == nil || *exitCode == 0 || elapsed > keepFailoverWindow {
		return false
	}
	j.mu.Lock()
	raw := string(j.logBuf.buf)
	j.mu.Unlock()
	k, prev := st.keep, st.keep.lease.EntryID
	j.noteKeepOutcome(exitCode, false, agentobs.RedactString(raw))
	if k.out != "quota_exhausted" && k.out != "auth_broken" {
		return false
	}
	// Only a run that handed no work back is re-run: a committed head is the
	// job's result.
	if b, err := readOut(st.dir, HandoffFile, MaxHandoffBytes); err == nil {
		var h Handoff
		if json.Unmarshal(b, &h) != nil || (h.Head != "" && h.Head != h.Base) {
			return false
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false
	}
	// Drain attempt-1 usage before releasing its Keep lease (which removes its home dir)
	// and resetting the tailer for the backup attempt.
	j.drainUsage()
	j.finishKeepLease() // report the outcome, release the entry's slot now
	st.keep = nil
	if st.keepRetried { // the backup entry refused too: no usable entry is left
		st.quotaS = strconv.FormatInt(cmp.Or(k.retryAfter, keepQuotaRetryDefault), 10)
		st.quotaTrusted = k.retryTrusted
		return false
	}
	st.keepRetried = true
	next, home, err := j.e.acquireKeepForJobCtx(j.ctx, j.g, j.in, route, st.dir)
	same := err == nil && (next.lease.EntryID == "" || next.lease.EntryID == prev)
	if same {
		next.pin.Close()
		next.pin = HomePin{}
		releaseKeepLease(next.client, next.lease.LeaseID, j.logf) // the same entry again: no other is left
		err = fmt.Errorf("keep route %s: no other entry (%s)", route, k.out)
	}
	if err != nil {
		j.logf("keep backup for %s (route %s): %v", j.in.Engine, route, err)
		if same || isKeepExhaustedErr(err) { // a transient failure leaves the run's own exit
			st.quotaS, st.quotaTrusted = func() (string, bool) {
				n, trusted := keepRetryWindowTrusted(err.Error(), j.e.cfg.Now, keepQuotaRetryDefault)
				return strconv.FormatInt(n, 10), trusted
			}()
		}
		return false
	}
	st.keep, st.pin = next, next.pin
	st.stageHome(j.in.Engine, home)
	if j.in.ResumeNativeSessionID == "" && (agyEngine(j.in.Engine) || codexEngine(j.in.Engine)) {
		st.session = ""
		j.mu.Lock()
		j.nativeSessID = ""
		j.mu.Unlock()
	}
	j.startKeepRenew()
	j.resetAttempt()
	j.appendLog("keep: entry refused (" + k.out + "); failed over")
	j.mu.Lock()
	st.attemptLogTotal = j.logBuf.totalBytes
	j.mu.Unlock()
	return true
}

func (j *Job) finishKeepLease() {
	if j.r2 == nil || j.r2.keep == nil {
		return
	}
	k := j.r2.keep
	k.pin.Close()
	k.pin = HomePin{}
	j.r2.pin = HomePin{}
	if k.renewCancel != nil {
		k.renewCancel()
		k.renewWG.Wait()
	}
	if k.out != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := k.client.Report(ctx, k.lease.LeaseID, k.out, k.retryAfter); err != nil {
			j.logf("keep report %s (%s): %v", k.lease.LeaseID, k.out, err)
		}
		cancel()
	}
	releaseKeepLease(k.client, k.lease.LeaseID, j.logf)
}

func releaseKeepLease(client *KeepClient, leaseID string, logf func(string, ...any)) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Release(ctx, leaseID); err != nil && logf != nil {
		logf("keep release %s: %v", leaseID, err)
	}
}
