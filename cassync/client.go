// Package cassync moves D6 snapshots between a node store and its gateway.
package cassync

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// maxHTTPErrorBody bounds the response body retained on an HTTPError so a
// verbose or hostile gateway cannot inflate error values and log lines.
const maxHTTPErrorBody = 2048

// HTTPError is a non-2xx answer from the gateway. Callers use errors.As to
// inspect StatusCode and distinguish lease fencing (409), staging limits
// (413), authentication failures (401/403) and transient failures (5xx).
// Body holds at most maxHTTPErrorBody bytes of the gateway's error payload.
type HTTPError struct {
	Method     string
	Target     string
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	body := strings.TrimSpace(e.Body)
	if body == "" {
		return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.Target, e.StatusCode)
	}
	if len(body) > maxHTTPErrorBody {
		body = body[:maxHTTPErrorBody]
	}
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Target, e.StatusCode, body)
}

func newHTTPError(method, target string, res *transport.Result) *HTTPError {
	body := string(res.Body)
	if len(body) > maxHTTPErrorBody {
		body = body[:maxHTTPErrorBody]
	}
	return &HTTPError{Method: method, Target: target, StatusCode: res.Status, Body: body}
}

// Signer supplies signed requests from the node's shared boot sequence.
// The heartbeat loop implements this interface.
type Signer interface {
	NewRequest(method, target string, body []byte) (*proto.SignedRequest, error)
}

type Config struct {
	Store   *cas.Store
	Gateway *transport.Gateway
	Signer  Signer
	// Primary, if set, requires signed JSON responses for have and checkpoint.
	// Raw objects are authenticated by their D6 content addresses.
	Primary        ed25519.PublicKey
	RequestTimeout time.Duration
	// Concurrency bounds the single-object fallback worker pool (and the
	// per-stage batch fan-out is fixed at proto.CASBatchParallelRequests).
	// Zero means "read SPAWN_NODE_CAS_CONCURRENCY, then default 16"; the
	// resolved value is clamped to 1..=64.
	Concurrency int
}

// DefaultConcurrency is the fallback worker-pool size when the environment
// and Config do not override it.
const DefaultConcurrency = 16

// MaxConcurrency is the hard clamp for SPAWN_NODE_CAS_CONCURRENCY.
const MaxConcurrency = 64

// resolveConcurrency applies Config -> SPAWN_NODE_CAS_CONCURRENCY ->
// DefaultConcurrency and clamps the result to 1..=MaxConcurrency. An
// explicitly set but out-of-range env value is clamped (0 -> 1, >64 -> 64);
// an unset or unparseable env falls back to the default 16.
func resolveConcurrency(cfg int) int {
	n := cfg
	if n <= 0 {
		if s := strings.TrimSpace(os.Getenv("SPAWN_NODE_CAS_CONCURRENCY")); s != "" {
			if parsed, err := strconv.Atoi(s); err == nil {
				n = parsed
			} else {
				n = DefaultConcurrency
			}
		} else {
			n = DefaultConcurrency
		}
	}
	if n < 1 {
		n = 1
	}
	if n > MaxConcurrency {
		n = MaxConcurrency
	}
	return n
}

type Client struct {
	store   *cas.Store
	gateway transport.Gateway
	signer  Signer
	primary ed25519.PublicKey
	timeout time.Duration
	// concurrency is the bounded single-object fallback pool size.
	concurrency int
	// batchUnsupported is latched when a SCB1 batch verb answers 400/404
	// (an older gateway without the batch routes). Once set, all sync
	// traffic uses the concurrent single-object worker pool.
	batchUnsupported atomic.Bool
}

func New(cfg Config) (*Client, error) {
	if cfg.Store == nil || cfg.Gateway == nil || cfg.Gateway.Client == nil || cfg.Signer == nil {
		return nil, errors.New("cassync: store, gateway and signer are required")
	}
	if len(cfg.Primary) != 0 && len(cfg.Primary) != ed25519.PublicKeySize {
		return nil, errors.New("cassync: invalid primary key")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 30 * time.Second
	}
	gw := *cfg.Gateway
	httpClient := *gw.Client
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	gw.Client = &httpClient
	return &Client{
		store:       cfg.Store,
		gateway:     gw,
		signer:      cfg.Signer,
		primary:     slices.Clone(cfg.Primary),
		timeout:     cfg.RequestTimeout,
		concurrency: resolveConcurrency(cfg.Concurrency),
	}, nil
}

// BatchUnsupported reports whether the client has latched the gateway as
// lacking the SCB1 batch routes (400/404 on a batch verb). It is exposed
// for tests and diagnostics.
func (c *Client) BatchUnsupported() bool { return c.batchUnsupported.Load() }

// noteBatchHTTPError latches the batch-fallback flag when a batch verb
// failed with 400/404. It returns true when the error should trigger the
// clean single-object fallback.
func (c *Client) noteBatchHTTPError(err error) bool {
	var he *HTTPError
	if errors.As(err, &he) && (he.StatusCode == http.StatusBadRequest || he.StatusCode == http.StatusNotFound) {
		c.batchUnsupported.Store(true)
		return true
	}
	return false
}

func (c *Client) do(ctx context.Context, method, target string, body []byte, limit int, signedResponse bool) ([]byte, error) {
	req, err := c.signer.NewRequest(method, target, body)
	if err != nil {
		return nil, err
	}
	res, err := c.gateway.Do(ctx, req, c.timeout, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, target, err)
	}
	if res.Status != http.StatusOK && (method == http.MethodGet || (res.Status != http.StatusCreated && res.Status != http.StatusNoContent)) {
		return nil, newHTTPError(method, target, res)
	}
	if res.Truncated {
		return nil, fmt.Errorf("%s %s: response exceeds %d bytes", method, target, limit)
	}
	if signedResponse && len(c.primary) != 0 {
		if _, err := proto.VerifyResponse(c.primary, req.Envelope, res.Status, res.Header, res.Body); err != nil {
			return nil, fmt.Errorf("%s %s: %w", method, target, err)
		}
	}
	return res.Body, nil
}

func (c *Client) missing(ctx context.Context, lease proto.JobEpoch, digests []cas.Digest) (map[cas.Digest]bool, error) {
	req := proto.CASHaveRequest{JobEpoch: lease, Digests: make([]string, 0, len(digests))}
	requested := make(map[string]cas.Digest, len(digests))
	for _, id := range digests {
		text := id.String()
		req.Digests = append(req.Digests, text)
		requested[text] = id
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	raw, err := c.do(ctx, http.MethodPost, proto.CASHavePath, body, proto.MaxCASHaveBody, true)
	if err != nil {
		return nil, err
	}
	var res proto.CASHaveResponse
	if err := proto.ValidateJSON(raw); err != nil {
		return nil, fmt.Errorf("cas have response: %w", err)
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("cas have response: %w", err)
	}
	if res.Missing == nil {
		return nil, errors.New("cas have response: missing digest list is required")
	}

	missing := make(map[cas.Digest]bool, len(res.Missing))
	for _, text := range res.Missing {
		id, ok := requested[text]
		if !ok {
			return nil, fmt.Errorf("cas have response: unexpected or duplicate digest %q", text)
		}
		delete(requested, text)
		missing[id] = true
	}
	// The upstream signed response can omit have and imply presence from missing.
	if res.Have == nil {
		return missing, nil
	}
	for _, text := range res.Have {
		if _, ok := requested[text]; !ok {
			return nil, fmt.Errorf("cas have response: unexpected or duplicate digest %q", text)
		}
		delete(requested, text)
	}
	if len(requested) != 0 {
		return nil, errors.New("cas have response: incomplete digest partition")
	}
	return missing, nil
}

func (c *Client) get(ctx context.Context, lease proto.JobEpoch, id cas.Digest, limit int) ([]byte, error) {
	target, err := proto.CASObjectTarget(id.String(), lease, "")
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodGet, target, nil, limit, false)
}
