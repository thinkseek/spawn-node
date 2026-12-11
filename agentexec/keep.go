package agentexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultKeepLeaseTTL is the default credential lease TTL requested from keep-agent.
	DefaultKeepLeaseTTL = 5 * time.Minute

	// Canonical keep v0.2.0-k2b POST /v1/report outcome strings.
	KeepOutcomeOK             = "ok"
	KeepOutcomeRateLimited    = "rate_limited"
	KeepOutcomeQuotaExhausted = "quota_exhausted"
	KeepOutcomeAuthBroken     = "auth_broken"
	KeepOutcomeEndpoint5xx    = "endpoint_5xx"

	keepAcquireTimeout = 10 * time.Second
	keepRenewTimeout   = 5 * time.Second
	keepReleaseTimeout = 5 * time.Second
	keepDialTimeout    = 3 * time.Second
	keepMaxRespBytes   = 64 << 10
	keepMaxKeyBytes    = 4 << 10
)

// KeepTimestamp accepts either an RFC3339 timestamp string or a Unix epoch
// number (seconds or milliseconds) from keep-agent JSON responses.
type KeepTimestamp struct {
	raw string
	t   time.Time
}

// Time returns the parsed timestamp (zero when absent or unparseable).
func (kt KeepTimestamp) Time() time.Time { return kt.t }

// String returns the raw timestamp representation.
func (kt KeepTimestamp) String() string { return kt.raw }

// MarshalJSON encodes the timestamp as a JSON string (or null when empty).
func (kt KeepTimestamp) MarshalJSON() ([]byte, error) {
	if kt.raw == "" && !kt.t.IsZero() {
		return json.Marshal(kt.t.UTC().Format(time.RFC3339Nano))
	}
	return json.Marshal(kt.raw)
}

// UnmarshalJSON parses a JSON string (RFC3339/RFC3339Nano) or JSON number.
func (kt *KeepTimestamp) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*kt = KeepTimestamp{}
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		kt.raw = s
		if s == "" {
			kt.t = time.Time{}
			return nil
		}
		if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
			kt.t = parsed
		} else if parsed, err := time.Parse(time.RFC3339, s); err == nil {
			kt.t = parsed
		}
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	kt.raw = strconv.FormatInt(n, 10)
	if n > 1e12 {
		kt.t = time.UnixMilli(n).UTC()
	} else if n > 0 {
		kt.t = time.Unix(n, 0).UTC()
	}
	return nil
}

// KeepLeaseRequest is the POST /v1/lease request payload.
type KeepLeaseRequest struct {
	Route      string `json:"route"`
	Pin        string `json:"pin,omitempty"`
	Session    string `json:"session,omitempty"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
}

// KeepLeaseMeta is the "lease" object returned by POST /v1/lease.
type KeepLeaseMeta struct {
	LeaseID    string        `json:"lease_id"`
	EntryID    string        `json:"entry_id"`
	Kind       string        `json:"kind"`
	Generation uint64        `json:"generation"`
	Route      string        `json:"route"`
	Node       string        `json:"node"`
	IssuedAt   KeepTimestamp `json:"issued_at"`
	ExpiresAt  KeepTimestamp `json:"expires_at"`
}

// KeepLeaseResponse is the response payload from POST /v1/lease.
type KeepLeaseResponse struct {
	Lease     KeepLeaseMeta `json:"lease"`
	Dir       string        `json:"dir"`
	LeaseFile string        `json:"lease_file"`
	Source    string        `json:"source"`
	Epoch     uint64        `json:"epoch"`
}

// KeepLeaseFile is the materialized lease.json written by keep-agent.
type KeepLeaseFile struct {
	LeaseID      string            `json:"lease_id"`
	EntryID      string            `json:"entry_id"`
	Kind         string            `json:"kind"`
	Generation   uint64            `json:"generation"`
	Fingerprint  string            `json:"fingerprint"`
	ExpiresAt    KeepTimestamp     `json:"expires_at"`
	Home         string            `json:"home"`
	Protocol     string            `json:"protocol"`
	BaseURL      string            `json:"base_url"`
	ModelMap     map[string]string `json:"model_map"`
	HeadersExtra map[string]string `json:"headers_extra"`
	EgressProxy  string            `json:"egress_proxy"`
	APIKeyFile   string            `json:"api_key_file"`
}

// KeepLease combines the POST /v1/lease response with the parsed lease.json.
type KeepLease struct {
	Meta      KeepLeaseMeta
	Dir       string
	LeaseFile string
	Source    string
	Epoch     uint64
	Data      KeepLeaseFile
}

// LeaseID returns the lease identifier.
func (l *KeepLease) LeaseID() string {
	if l == nil {
		return ""
	}
	if l.Meta.LeaseID != "" {
		return l.Meta.LeaseID
	}
	return l.Data.LeaseID
}

// Kind returns the credential kind (e.g. claude_proxy, codex_proxy, http_proxy, codex_cli, agy_cli).
func (l *KeepLease) Kind() string {
	if l == nil {
		return ""
	}
	if l.Data.Kind != "" {
		return l.Data.Kind
	}
	return l.Meta.Kind
}

// ExpiresAt returns the lease expiry timestamp (zero if unavailable).
func (l *KeepLease) ExpiresAt() time.Time {
	if l == nil {
		return time.Time{}
	}
	if t := l.Data.ExpiresAt.Time(); !t.IsZero() {
		return t
	}
	return l.Meta.ExpiresAt.Time()
}

// ResolvedAPIKeyFile returns the absolute clean path to api_key_file ("" when unset).
func (l *KeepLease) ResolvedAPIKeyFile() string {
	if l == nil || strings.TrimSpace(l.Data.APIKeyFile) == "" {
		return ""
	}
	p := strings.TrimSpace(l.Data.APIKeyFile)
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	base := l.Dir
	if base == "" && l.LeaseFile != "" {
		base = filepath.Dir(l.LeaseFile)
	}
	if base == "" {
		return ""
	}
	return filepath.Clean(filepath.Join(base, p))
}

// KeepReportRequest is the POST /v1/report request payload.
type KeepReportRequest struct {
	LeaseID           string `json:"lease_id"`
	Outcome           string `json:"outcome"`
	RetryAfterSeconds int64  `json:"retry_after_seconds,omitempty"`
}

// KeepStatus is the non-secret state returned by GET /v1/state.
type KeepStatus struct {
	Node          string            `json:"node,omitempty"`
	Mode          string            `json:"mode,omitempty"`
	GraceUntil    KeepTimestamp     `json:"grace_until,omitempty"`
	LastContact   KeepTimestamp     `json:"last_contact,omitempty"`
	Instance      string            `json:"instance,omitempty"`
	Epoch         uint64            `json:"epoch,omitempty"`
	Held          []json.RawMessage `json:"held,omitempty"`
	CachedSecrets int               `json:"cached_secrets,omitempty"`
	Outbox        int               `json:"outbox,omitempty"`
	StaticRoot    string            `json:"static_root,omitempty"`
}

// CanonicalState reduces a successful GET /v1/state response to "connected",
// "blind", or "down".
func (s KeepStatus) CanonicalState() string {
	switch strings.ToLower(strings.TrimSpace(s.Mode)) {
	case "connected":
		return "connected"
	case "blind":
		return "blind"
	case "down":
		return "down"
	default:
		return "down"
	}
}

// KeepClient is the local keep-agent credential lease client contract.
type KeepClient interface {
	Lease(ctx context.Context, req KeepLeaseRequest) (*KeepLease, error)
	Renew(ctx context.Context, leaseID string, ttlSeconds int64) error
	Report(ctx context.Context, req KeepReportRequest) error
	Release(ctx context.Context, leaseID string) error
	Status(ctx context.Context) (KeepStatus, error)
}

// KeepUDSClient talks to a local keep-agent over HTTP-over-Unix-domain-socket.
type KeepUDSClient struct {
	socket string
	client *http.Client
}

// NewKeepClient constructs a pure-stdlib HTTP-over-UDS client for keep-agent.
func NewKeepClient(socket string) *KeepUDSClient {
	dialer := &net.Dialer{Timeout: keepDialTimeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		IdleConnTimeout: 30 * time.Second,
	}
	return &KeepUDSClient{
		socket: socket,
		client: &http.Client{Transport: tr},
	}
}

// Lease acquires a credential lease from keep-agent and reads its lease.json.
func (c *KeepUDSClient) Lease(ctx context.Context, req KeepLeaseRequest) (*KeepLease, error) {
	if req.Route == "" {
		return nil, errors.New("keep-agent lease: empty route")
	}
	var resp KeepLeaseResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/lease", req, &resp); err != nil {
		return nil, err
	}
	if resp.Lease.LeaseID == "" {
		return nil, errors.New("keep-agent lease: response missing lease_id")
	}
	if resp.LeaseFile == "" {
		return nil, errors.New("keep-agent lease: response missing lease_file")
	}
	raw, err := readRegularNoFollow(resp.LeaseFile, keepMaxRespBytes)
	if err != nil {
		return nil, fmt.Errorf("keep-agent lease: read lease_file: %w", err)
	}
	var data KeepLeaseFile
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("keep-agent lease: decode lease_file: %w", err)
	}
	if data.LeaseID != "" && data.LeaseID != resp.Lease.LeaseID {
		return nil, errors.New("keep-agent lease: lease_file lease_id mismatch")
	}
	return &KeepLease{
		Meta:      resp.Lease,
		Dir:       resp.Dir,
		LeaseFile: resp.LeaseFile,
		Source:    resp.Source,
		Epoch:     resp.Epoch,
		Data:      data,
	}, nil
}

// Renew extends an active lease's TTL.
func (c *KeepUDSClient) Renew(ctx context.Context, leaseID string, ttlSeconds int64) error {
	if leaseID == "" {
		return errors.New("keep-agent renew: empty lease_id")
	}
	body := struct {
		LeaseID    string `json:"lease_id"`
		TTLSeconds int64  `json:"ttl_seconds,omitempty"`
	}{LeaseID: leaseID, TTLSeconds: ttlSeconds}
	return c.doJSON(ctx, http.MethodPost, "/v1/renew", body, nil)
}

func canonicalKeepOutcome(outcome string) (string, bool) {
	switch outcome {
	case KeepOutcomeOK, KeepOutcomeRateLimited, KeepOutcomeQuotaExhausted, KeepOutcomeAuthBroken, KeepOutcomeEndpoint5xx:
		return outcome, true
	case "429":
		return KeepOutcomeRateLimited, true
	case "401":
		return KeepOutcomeAuthBroken, true
	case "5xx":
		return KeepOutcomeEndpoint5xx, true
	default:
		return "", false
	}
}

// Report reports an explicit credential outcome using keep v0.2.0-k2b's wire
// vocabulary ("ok", "rate_limited", "quota_exhausted", "auth_broken",
// "endpoint_5xx"). Shorthand aliases ("429", "401", "5xx") are normalized to
// their canonical wire strings.
func (c *KeepUDSClient) Report(ctx context.Context, req KeepReportRequest) error {
	if req.LeaseID == "" {
		return errors.New("keep-agent report: empty lease_id")
	}
	canonical, ok := canonicalKeepOutcome(req.Outcome)
	if !ok {
		return fmt.Errorf("keep-agent report: unsupported outcome %q", req.Outcome)
	}
	req.Outcome = canonical
	return c.doJSON(ctx, http.MethodPost, "/v1/report", req, nil)
}

// Release releases an active lease so keep-agent wipes its tmpfs directory.
func (c *KeepUDSClient) Release(ctx context.Context, leaseID string) error {
	if leaseID == "" {
		return errors.New("keep-agent release: empty lease_id")
	}
	body := struct {
		LeaseID string `json:"lease_id"`
	}{LeaseID: leaseID}
	return c.doJSON(ctx, http.MethodPost, "/v1/release", body, nil)
}

// Status queries GET /v1/state for non-secret keep-agent health.
func (c *KeepUDSClient) Status(ctx context.Context) (KeepStatus, error) {
	var st KeepStatus
	if err := c.doJSON(ctx, http.MethodGet, "/v1/state", nil, &st); err != nil {
		return KeepStatus{}, err
	}
	return st, nil
}

func (c *KeepUDSClient) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	if c == nil || c.socket == "" {
		return errors.New("keep-agent: socket not configured")
	}
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("keep-agent %s %s: marshal: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://keep"+path, bodyReader)
	if err != nil {
		return fmt.Errorf("keep-agent %s %s: %w", method, path, err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("keep-agent %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, keepMaxRespBytes+1))
	if err != nil {
		return fmt.Errorf("keep-agent %s %s: read response: %w", method, path, err)
	}
	if len(raw) > keepMaxRespBytes {
		return fmt.Errorf("keep-agent %s %s: response over %d bytes", method, path, keepMaxRespBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := keepErrorDetail(raw)
		if detail != "" {
			return fmt.Errorf("keep-agent %s %s: status %d: %s", method, path, resp.StatusCode, detail)
		}
		return fmt.Errorf("keep-agent %s %s: status %d", method, path, resp.StatusCode)
	}
	if respOut != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, respOut); err != nil {
			return fmt.Errorf("keep-agent %s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

// keepErrorDetail extracts a short non-secret error message from an error JSON body.
func keepErrorDetail(raw []byte) string {
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Code    string `json:"code"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &e); err == nil {
		for _, s := range []string{e.Error, e.Message, e.Reason, e.Code} {
			if s = strings.TrimSpace(s); s != "" {
				return firstLineLimited(s, 160)
			}
		}
	}
	return ""
}

// readRegularNoFollow reads a bounded regular file without following symlinks.
func readRegularNoFollow(path string, maxBytes int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("path %q must be clean and absolute", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		clear(b)
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		clear(b)
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxBytes)
	}
	return b, nil
}
