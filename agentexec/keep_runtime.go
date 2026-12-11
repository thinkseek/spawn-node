package agentexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// keepRunState holds a runtime-2 job's active Keep credential lease and renew loop.
type keepRunState struct {
	client        KeepClient
	lease         *KeepLease
	ephemeralHome string
	ttl           time.Duration

	renewCancel context.CancelFunc
	renewWG     sync.WaitGroup

	mu         sync.Mutex
	outcomeSet bool
	exitCode   *int
	aborted    bool
	logTail    string
	finishOnce sync.Once
}

func (e *Executor) keepRoute(engine string) string {
	if e == nil || len(e.cfg.KeepRoutes) == 0 {
		return ""
	}
	return e.cfg.KeepRoutes[engine]
}

func (e *Executor) keepClient() KeepClient {
	if e == nil {
		return nil
	}
	if e.cfg.Keep != nil {
		return e.cfg.Keep
	}
	if e.keep != nil {
		return e.keep
	}
	return nil
}

func (e *Executor) keepLeaseTTL() time.Duration {
	if e != nil && e.cfg.KeepLeaseTTL > 0 {
		return e.cfg.KeepLeaseTTL
	}
	return DefaultKeepLeaseTTL
}

func keepSessionID(g *proto.Grant, in proto.AgentGrantInputs) string {
	if in.ResumeNativeSessionID != "" {
		return in.ResumeNativeSessionID
	}
	return g.JobID
}

func isKeepProxyLease(lease *KeepLease) bool {
	if lease == nil {
		return false
	}
	switch lease.Kind() {
	case "claude_proxy", "codex_proxy", "http_proxy":
		return true
	}
	return lease.Data.APIKeyFile != "" && lease.Data.Home == ""
}

// acquireKeepForJob acquires a Keep lease for route and selects the job's HOME:
// an isolated ephemeral per-job home for proxy kinds (especially claude_proxy,
// so no host .credentials.json is ever exposed) or lease.Data.Home for CLI kinds.
func (e *Executor) acquireKeepForJob(g *proto.Grant, in proto.AgentGrantInputs, route, jobDir string) (*keepRunState, string, error) {
	client := e.keepClient()
	if client == nil {
		return nil, "", fmt.Errorf("keep route %q configured for %s without keep_agent_socket", route, in.Engine)
	}
	ttl := e.keepLeaseTTL()
	ttlS := max(int64(ttl/time.Second), 1)

	ctx, cancel := context.WithTimeout(context.Background(), keepAcquireTimeout)
	defer cancel()
	lease, err := client.Lease(ctx, KeepLeaseRequest{
		Route:      route,
		Session:    keepSessionID(g, in),
		TTLSeconds: ttlS,
	})
	if err != nil {
		return nil, "", err
	}
	releaseOnErr := func(err error) (*keepRunState, string, error) {
		releaseKeepLease(client, lease.LeaseID(), e.cfg.Logf)
		return nil, "", err
	}

	var home, ephemeral string
	if isKeepProxyLease(lease) {
		if lease.ResolvedAPIKeyFile() == "" {
			return releaseOnErr(fmt.Errorf("keep lease %s (%s): missing api_key_file", lease.LeaseID(), lease.Kind()))
		}
		if strings.TrimSpace(lease.Data.BaseURL) == "" {
			return releaseOnErr(fmt.Errorf("keep lease %s (%s): missing base_url", lease.LeaseID(), lease.Kind()))
		}
		ephemeral = filepath.Join(jobDir, "home")
		if err := os.MkdirAll(ephemeral, 0o700); err != nil {
			return releaseOnErr(fmt.Errorf("keep lease %s: create ephemeral home: %w", lease.LeaseID(), err))
		}
		home = ephemeral
	} else {
		h := strings.TrimSpace(lease.Data.Home)
		if h == "" || !filepath.IsAbs(h) || filepath.Clean(h) != h || h == "/" {
			return releaseOnErr(fmt.Errorf("keep lease %s (%s): invalid home directory", lease.LeaseID(), lease.Kind()))
		}
		fi, err := os.Stat(h)
		if err != nil || !fi.IsDir() {
			return releaseOnErr(fmt.Errorf("keep lease %s (%s): home directory unavailable", lease.LeaseID(), lease.Kind()))
		}
		home = h
	}

	return &keepRunState{
		client:        client,
		lease:         lease,
		ephemeralHome: ephemeral,
		ttl:           ttl,
	}, home, nil
}

// applyKeepEnv injects proxy credentials and egress proxy env vars into envMap.
// The temporary API key byte slice is zeroed immediately before returning.
func (j *Job) applyKeepEnv(env map[string]string) error {
	if j.r2 == nil || j.r2.keep == nil || j.r2.keep.lease == nil {
		return nil
	}
	lease := j.r2.keep.lease
	if keyPath := lease.ResolvedAPIKeyFile(); keyPath != "" {
		raw, err := readRegularNoFollow(keyPath, keepMaxKeyBytes)
		if err != nil {
			return fmt.Errorf("keep lease: read api_key_file: %w", err)
		}
		defer clear(raw)

		trimmed := bytes.TrimRight(raw, "\r\n")
		if len(trimmed) == 0 {
			return errors.New("keep lease: api_key_file is empty")
		}
		apiKey := string(trimmed)
		baseURL := strings.TrimSpace(lease.Data.BaseURL)

		switch lease.Kind() {
		case "claude_proxy":
			env["ANTHROPIC_BASE_URL"] = baseURL
			env["ANTHROPIC_AUTH_TOKEN"] = apiKey
			applyKeepModelMap(env, lease.Data.ModelMap)
		case "codex_proxy":
			env["OPENAI_BASE_URL"] = baseURL
			env["OPENAI_API_KEY"] = apiKey
		default:
			if strings.EqualFold(strings.TrimSpace(lease.Data.Protocol), "anthropic") {
				env["ANTHROPIC_BASE_URL"] = baseURL
				env["ANTHROPIC_AUTH_TOKEN"] = apiKey
				applyKeepModelMap(env, lease.Data.ModelMap)
			} else {
				env["OPENAI_BASE_URL"] = baseURL
				env["OPENAI_API_KEY"] = apiKey
			}
		}
	}
	if proxy := strings.TrimSpace(lease.Data.EgressProxy); proxy != "" {
		env["HTTPS_PROXY"] = proxy
		env["HTTP_PROXY"] = proxy
	}
	return nil
}

func applyKeepModelMap(env map[string]string, mm map[string]string) {
	if len(mm) == 0 {
		return
	}
	if v := strings.TrimSpace(mm["default"]); v != "" {
		env["ANTHROPIC_MODEL"] = v
	}
	if v := strings.TrimSpace(mm["opus"]); v != "" {
		env["ANTHROPIC_DEFAULT_OPUS_MODEL"] = v
	}
	if v := strings.TrimSpace(mm["sonnet"]); v != "" {
		env["ANTHROPIC_DEFAULT_SONNET_MODEL"] = v
	}
	if v := strings.TrimSpace(mm["haiku"]); v != "" {
		env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = v
	}
}

func keepRenewInterval(ttl time.Duration, expiresAt, now time.Time) time.Duration {
	if ttl <= 0 {
		ttl = DefaultKeepLeaseTTL
	}
	interval := ttl / 2
	if !expiresAt.IsZero() {
		if rem := expiresAt.Sub(now); rem > 0 && rem/2 < interval {
			interval = rem / 2
		}
	}
	minInterval := time.Second
	if ttl < 2*time.Second {
		minInterval = 20 * time.Millisecond
	}
	if interval < minInterval {
		interval = minInterval
	}
	if maxInterval := 5 * time.Minute; interval > maxInterval {
		interval = maxInterval
	}
	return interval
}

// startKeepRenew starts periodic /v1/renew calls for the job's active lease.
func (j *Job) startKeepRenew() {
	if j.r2 == nil || j.r2.keep == nil || j.r2.keep.lease == nil {
		return
	}
	k := j.r2.keep
	leaseID := k.lease.LeaseID()
	if leaseID == "" || k.client == nil {
		return
	}
	ttlS := max(int64(k.ttl/time.Second), 1)
	interval := keepRenewInterval(k.ttl, k.lease.ExpiresAt(), j.e.cfg.Now())

	rCtx, cancel := context.WithCancel(context.Background())
	k.renewCancel = cancel
	k.renewWG.Add(1)
	go func() {
		defer k.renewWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-rCtx.Done():
				return
			case <-ticker.C:
				reqCtx, reqCancel := context.WithTimeout(rCtx, keepRenewTimeout)
				err := k.client.Renew(reqCtx, leaseID, ttlS)
				reqCancel()
				if err != nil && rCtx.Err() == nil {
					j.logf("keep renew %s: %v", leaseID, err)
				}
			}
		}
	}()
}

// noteKeepOutcome records the finalized job exit status and bounded log tail
// for conservative outcome classification when the lease finishes.
func (j *Job) noteKeepOutcome(exitCode *int, aborted bool, logText string) {
	if j.r2 == nil || j.r2.keep == nil {
		return
	}
	k := j.r2.keep
	k.mu.Lock()
	defer k.mu.Unlock()
	k.outcomeSet = true
	if exitCode != nil {
		c := *exitCode
		k.exitCode = &c
	} else {
		k.exitCode = nil
	}
	k.aborted = aborted
	if len(logText) > keepOutcomeTailBytes {
		logText = logText[len(logText)-keepOutcomeTailBytes:]
	}
	k.logTail = logText
}

// finishKeepLease stops the renew loop, conservatively reports credential
// outcome, and unconditionally calls POST /v1/release with a 5s detached timeout.
func (j *Job) finishKeepLease() {
	if j.r2 == nil || j.r2.keep == nil {
		return
	}
	k := j.r2.keep
	k.finishOnce.Do(func() {
		if k.renewCancel != nil {
			k.renewCancel()
			k.renewWG.Wait()
		}
		if k.client == nil || k.lease == nil {
			return
		}
		leaseID := k.lease.LeaseID()
		if leaseID == "" {
			return
		}

		k.mu.Lock()
		set := k.outcomeSet
		exitCode := k.exitCode
		aborted := k.aborted
		tail := k.logTail
		k.mu.Unlock()

		if set {
			if outcome, retryAfter, ok := classifyKeepOutcome(exitCode, aborted, tail); ok {
				repCtx, repCancel := context.WithTimeout(context.Background(), keepReleaseTimeout)
				if err := k.client.Report(repCtx, KeepReportRequest{
					LeaseID:           leaseID,
					Outcome:           outcome,
					RetryAfterSeconds: retryAfter,
				}); err != nil {
					j.logf("keep report %s (%s): %v", leaseID, outcome, err)
				}
				repCancel()
			}
		}
		releaseKeepLease(k.client, leaseID, j.logf)
	})
}

func releaseKeepLease(client KeepClient, leaseID string, logf func(string, ...any)) {
	if client == nil || leaseID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), keepReleaseTimeout)
	defer cancel()
	if err := client.Release(ctx, leaseID); err != nil && logf != nil {
		logf("keep release %s: %v", leaseID, err)
	}
}

const keepOutcomeTailBytes = 16 << 10

var (
	keepRateLimitRE   = regexp.MustCompile(`(?i)\b(?:http(?:/[12](?:\.[01])?)?\s+429|status(?:\s+code|_code)?[:=\s]+429|error[:\s]+429|429\s+(?:too\s+many\s+requests|rate[\s_-]?limit)|too\s+many\s+requests|rate_limit_error|rate_limit_exceeded|rate\s+limit\s+exceeded)\b`)
	keepAuthErrorRE   = regexp.MustCompile(`(?i)\b(?:http(?:/[12](?:\.[01])?)?\s+401|status(?:\s+code|_code)?[:=\s]+401|error[:\s]+401|401\s+(?:unauthorized|authentication)|invalid_api_key|invalid\s+api\s+key|invalid\s+x-api-key|authentication_error)\b`)
	keepEndpoint5xxRE = regexp.MustCompile(`(?i)\b(?:http(?:/[12](?:\.[01])?)?\s+5[0-9]{2}|status(?:\s+code|_code)?[:=\s]+5[0-9]{2}|error[:\s]+5[0-9]{2}|500\s+internal\s+server\s+error|502\s+bad\s+gateway|503\s+service\s+unavailable|504\s+gateway\s+timeout|529\s+(?:overloaded|service\s+overloaded))\b`)
	keepRetryAfterRE  = regexp.MustCompile(`(?i)\bretry[-_\s]?after[:=\s]+([0-9]{1,5})\b`)
)

// classifyKeepOutcome conservatively maps a job's exit status and bounded log
// tail to a canonical keep-agent report outcome:
//   - Exit 0 (not aborted) -> "ok"
//   - Non-zero with clear HTTP 401/auth error -> "auth_broken"
//   - Non-zero with clear HTTP 429/rate-limit error -> "rate_limited"
//   - Non-zero with clear upstream 5xx error -> "endpoint_5xx"
//   - Ordinary non-zero exit or killed/cancelled job -> skip report (ok=false)
func classifyKeepOutcome(exitCode *int, aborted bool, logTail string) (outcome string, retryAfterSeconds int64, ok bool) {
	if aborted || exitCode == nil {
		return "", 0, false
	}
	if *exitCode == 0 {
		return KeepOutcomeOK, 0, true
	}
	if len(logTail) > keepOutcomeTailBytes {
		logTail = logTail[len(logTail)-keepOutcomeTailBytes:]
	}
	if keepAuthErrorRE.MatchString(logTail) {
		return KeepOutcomeAuthBroken, 0, true
	}
	if keepRateLimitRE.MatchString(logTail) {
		var retry int64
		if m := keepRetryAfterRE.FindStringSubmatch(logTail); len(m) == 2 {
			if n, err := strconv.ParseInt(m[1], 10, 64); err == nil && n > 0 && n <= 86400 {
				retry = n
			}
		}
		return KeepOutcomeRateLimited, retry, true
	}
	if keepEndpoint5xxRE.MatchString(logTail) {
		return KeepOutcomeEndpoint5xx, 0, true
	}
	return "", 0, false
}
