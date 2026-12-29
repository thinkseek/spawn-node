package proto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Size caps (sections 3 and 3.5).
const (
	MaxHeartbeatBody = 4 * 1024
	MaxSpecBody      = 64 * 1024
	MaxEnrollBody    = MaxSpecBody + 1024 // the spec plus token, key and framing
	// MaxGrantBytes bounds one signed grant's exact JSON bytes. Raised from
	// 8 KiB to 32 KiB (2026-12-05): the Spawn control plane auto-assigns
	// rsi/backlog objective briefs (e.g. Objective 4 at ~6.4 KiB) plus the
	// impacted-crates env list, and whole grants were rejected over 8 KiB,
	// leaving tasks permanently task_undelivered. The sibling long-brief
	// governance keeps the underlying briefs bounded separately.
	MaxGrantBytes = 32 * 1024
	MaxResultMeta = 256 * 1024
	MaxResultLog  = 32 * 1024 * 1024
	// MaxResultBundle bounds an agent result's git bundle (Limit::ResultBundle).
	MaxResultBundle = 64 * 1024 * 1024
	// MaxAgentReport bounds an agent result's report (.spawn/report.md).
	MaxAgentReport            = 64 * 1024
	MaxResponseBody           = 256 * 1024 // what the node reads of any signed answer
	MaxAgentEventsBody        = 256 * 1024
	MaxAgentEventsBatch       = 200
	MaxEventKeyBytes          = 256
	MaxNodeLocalTerminalBytes = 128
	AgentEventsPath           = "/node/v1/agent-events"
	TerminalBridgePath        = "/node/v1/terminal-bridge"
)

var targetRE = regexp.MustCompile(`^/node/v1/[A-Za-z0-9._:/-]{1,220}(\?[A-Za-z0-9._=&-]{1,200})?$`)

// ValidateTarget applies rule 3 of section 2.2 to a request target (path
// and query exactly as sent).
func ValidateTarget(target string) error {
	if strings.Contains(target, "%") {
		return errors.New("target: '%' is not allowed")
	}
	if !targetRE.MatchString(target) {
		return fmt.Errorf("target %q does not match the v1 pattern", target)
	}
	path := target
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if strings.Contains(path, "//") {
		return errors.New("target: empty segment ('//')")
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return errors.New("target: '.' or '..' segment")
		}
	}
	return nil
}

// ParseDecimal parses seq or ts_ms: ASCII digits only, no sign, no leading
// zero (except "0" itself), no spaces, below 2^53.
func ParseDecimal(s string) (uint64, error) {
	if s == "" || len(s) > 16 {
		return 0, fmt.Errorf("decimal %q: empty or too long", s)
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("decimal %q: leading zero", s)
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("decimal %q: not a digit", s)
		}
		n = n*10 + uint64(c-'0')
	}
	if n >= maxSafeInteger {
		return 0, fmt.Errorf("decimal %q: not below 2^53", s)
	}
	return n, nil
}

// IsLowerHex reports whether s is exactly n lowercase hex digits.
func IsLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Build identity bounds for the optional heartbeat build_sha/node_version.
const (
	MinBuildSHALen    = 7
	MaxBuildSHALen    = 64
	MaxNodeVersionLen = 64
)

// ValidBuildSHA reports whether s is a commit id of 7 to 64 lowercase hex
// digits (an abbreviated or full SHA-1 or SHA-256 object name).
func ValidBuildSHA(s string) bool {
	return len(s) >= MinBuildSHALen && len(s) <= MaxBuildSHALen && IsLowerHex(s, len(s))
}

// ValidNodeVersion reports whether s is at most MaxNodeVersionLen bytes of
// printable ASCII (0x20-0x7e). The empty string is valid (field omitted).
func ValidNodeVersion(s string) bool {
	if len(s) > MaxNodeVersionLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

var b64u = base64.RawURLEncoding.Strict()

// B64U encodes as URL-safe base64 without padding.
func B64U(b []byte) string { return b64u.EncodeToString(b) }

// DecodeB64U decodes URL-safe base64 without padding; padding, the standard
// alphabet, whitespace and non-canonical trailing bits are refused.
func DecodeB64U(s string) ([]byte, error) {
	if strings.ContainsAny(s, "=+/ \t\r\n") {
		return nil, errors.New("base64url: padding, standard alphabet or whitespace")
	}
	return b64u.DecodeString(s)
}

// ValidateJSON applies rule 6 of section 2.2 to a body: one JSON value,
// UTF-8 without a BOM, no duplicate keys, every number an integer whose
// magnitude is below 2^53 (no fraction, no exponent).
func ValidateJSON(b []byte) error {
	if bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		return errors.New("json: byte order mark")
	}
	if !utf8.Valid(b) {
		return errors.New("json: not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := walkValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("json: trailing data after the value")
	}
	return nil
}

const maxJSONDepth = 64

func walkValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("json: nested too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("json: %w", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := map[string]struct{}{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return fmt.Errorf("json: %w", err)
				}
				k, ok := kt.(string)
				if !ok {
					return errors.New("json: object key is not a string")
				}
				if _, dup := seen[k]; dup {
					return fmt.Errorf("json: duplicate key %q", k)
				}
				seen[k] = struct{}{}
				if err := walkValue(dec, depth+1); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil { // '}'
				return fmt.Errorf("json: %w", err)
			}
		case '[':
			for dec.More() {
				if err := walkValue(dec, depth+1); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil { // ']'
				return fmt.Errorf("json: %w", err)
			}
		default:
			return fmt.Errorf("json: unexpected %v", t)
		}
	case json.Number:
		return checkInteger(string(t))
	case string, bool, nil:
	default:
		return fmt.Errorf("json: unexpected token %T", tok)
	}
	return nil
}

func checkInteger(s string) error {
	digits := strings.TrimPrefix(s, "-")
	if strings.ContainsAny(digits, ".eE+-") {
		return fmt.Errorf("json: number %s is not an integer (no floats)", s)
	}
	if len(digits) > 1 && digits[0] == '0' {
		return fmt.Errorf("json: number %s has a leading zero", s)
	}
	if _, err := ParseDecimal(digits); err != nil {
		return fmt.Errorf("json: number %s: magnitude must be below 2^53", s)
	}
	return nil
}

// CapFor is the request body cap of the verb a target names, and whether
// the target names a known verb at all.
func CapFor(method, target string) (int, bool) {
	path, query, _ := strings.Cut(target, "?")
	if digest, ok := strings.CutPrefix(path, CASObjectsPath); ok &&
		validCASDigest(digest) && ValidateTarget(target) == nil && validCASObjectQuery(method, query) {
		switch method {
		case "GET":
			return 0, true
		case "PUT":
			return MaxCASObjectBytes, true
		}
	}
	switch {
	case method == "POST" && path == "/node/v1/heartbeat":
		return MaxHeartbeatBody, true
	case method == "POST" && path == "/node/v1/spec":
		return MaxSpecBody, true
	case method == "POST" && path == "/node/v1/enroll":
		return MaxEnrollBody, true
	case method == "POST" && path == AgentEventsPath:
		return MaxAgentEventsBody, true
	case method == "POST" && path == NodeUsagePath:
		return MaxAgentEventsBody, true
	case method == "POST" && path == CASHavePath:
		return MaxCASHaveBody, true
	case method == "POST" && path == CASBatchGetPath && query == "":
		// The SCB1 batch-get request is the signed strict-JSON lease/digest
		// envelope; its response is the framed SCB1 body (read with
		// MaxCASBatchBody by the client).
		return MaxCASBatchGetBody, true
	case method == "PUT" && path == CASBatchPutPath && validCASBatchPutQuery(query):
		// The SCB1 batch-put body is binary framing, so signedBodyOf skips
		// ValidateJSON for PUT; the cap is the full framed body.
		return MaxCASBatchBody, true
	case method == "POST" && isCheckpointPath(path):
		return MaxCheckpointBody, true
	case method == "POST" && strings.HasPrefix(path, "/node/v1/jobs/") && strings.HasSuffix(path, "/result"):
		return MaxResultMeta, true // the signed metadata line
	case method == "POST" && path == RawSessionSegmentsPath && query == "":
		return MaxRawSessionMetaBytes, true // the signed metadata line
	case method == "GET" && path == "/node/v1/registry-manifest":
		return 0, true
	case method == "GET" && path == TerminalBridgePath:
		return 0, true
	case method == "GET" && validArtifactGetPath(path):
		return 0, true
	}
	return 0, false
}

func validArtifactGetPath(path string) bool {
	digest, ok := strings.CutPrefix(path, "/node/v1/artifacts/")
	return ok && validCASDigest(digest)
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// ValidNodeLocalTerminal enforces PR #296 R2's strict ASCII node-local terminal
// grammar `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (`1..=128` bytes, never
// federated `<node>/<term>` or Unicode/control/path-separator chars).
func ValidNodeLocalTerminal(raw string) bool {
	if len(raw) == 0 || len(raw) > MaxNodeLocalTerminalBytes {
		return false
	}
	if !isASCIIAlnum(raw[0]) {
		return false
	}
	for i := 1; i < len(raw); i++ {
		b := raw[i]
		if !isASCIIAlnum(b) && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

// ValidEventKey validates `source_event_id` and `latest_key` bounds:
// 1..=256 UTF-8 bytes with zero control characters and no leading or
// trailing Unicode whitespace (matching the gateway's trimmed token rule).
func ValidEventKey(s string) bool {
	if len(s) == 0 || len(s) > MaxEventKeyBytes || !utf8.ValidString(s) {
		return false
	}
	if strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ValidFidelity reports whether s is one of the three agent observation fidelity tiers.
func ValidFidelity(s string) bool {
	switch s {
	case "screen_only", "control_only", "session_enriched":
		return true
	}
	return false
}

// ValidatePower enforces bounds on optional PowerTelemetry (`battery_pct <= 100`,
// `remaining_mins <= 999_999_999`).
func ValidatePower(p *PowerTelemetry) error {
	if p == nil {
		return nil
	}
	if p.BatteryPct != nil && *p.BatteryPct > MaxBatteryPct {
		return fmt.Errorf("power.battery_pct %d exceeds %d", *p.BatteryPct, MaxBatteryPct)
	}
	if p.RemainingMins != nil && *p.RemainingMins > MaxRemainingMins {
		return fmt.Errorf("power.remaining_mins %d exceeds %d", *p.RemainingMins, MaxRemainingMins)
	}
	return nil
}

// MaxTmpfsBudgetMB bounds a tmpfs budget or charge in MB so that its size
// in bytes (mb << 20) fits int64: 2^43-1 MB, under MaxWireSize.
const MaxTmpfsBudgetMB = math.MaxInt64 >> 20

// Guardian wire bounds (1:1 lockstep with spawn-node-proto).
const (
	MaxGuardianActivityChars  = 120
	MaxGuardianErrorLen       = 256
	MaxGuardianCandidates     = 16
	MaxGuardianBeatCandidates = 8
	MaxGuardianCandidateLen   = 128
)

// ValidGuardianMode reports whether m is a closed Guardian mode value.
func ValidGuardianMode(m string) bool { return m == GuardianModeResident || m == GuardianModeOnDemand }

// ValidGuardianFallbackReason reports whether r is a closed fallback reason token.
func ValidGuardianFallbackReason(r string) bool {
	switch r {
	case GuardianFallbackReasonAPIError, GuardianFallbackReasonRateLimited, GuardianFallbackReasonQuotaExhausted,
		GuardianFallbackReasonAuthError, GuardianFallbackReasonLaunchFailed, GuardianFallbackReasonProcessCrashed:
		return true
	}
	return false
}

func isPrintableASCII(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ValidateGuardian enforces closed state/mode/reason vocabularies and bounds on GuardianBeat.
func ValidateGuardian(g *GuardianBeat) error {
	if g == nil {
		return nil
	}
	switch g.State {
	case GuardianStateLive, GuardianStateStarting, GuardianStateRestarting, GuardianStateDegraded, GuardianStateDisabled, GuardianStateStandby:
	default:
		return fmt.Errorf("guardian.state %q invalid", g.State)
	}
	switch {
	case g.Mode != "" && !ValidGuardianMode(g.Mode):
		return fmt.Errorf("guardian.mode %q invalid", g.Mode)
	case g.TerminalLocal != "" && !IsSafeLocalTerminal(g.TerminalLocal):
		return fmt.Errorf("guardian.terminal_local %q invalid", g.TerminalLocal)
	case len(g.PrimaryEngine) > 64 || strings.ContainsRune(g.PrimaryEngine, 0):
		return errors.New("guardian.primary_engine invalid or too long")
	case len(g.PrimaryModel) > MaxGuardianCandidateLen || strings.ContainsRune(g.PrimaryModel, 0):
		return errors.New("guardian.primary_model invalid or too long")
	case g.FallbackReason != "" && !ValidGuardianFallbackReason(g.FallbackReason):
		return fmt.Errorf("guardian.fallback_reason %q invalid", g.FallbackReason)
	case g.FallbackReason != "" && !g.Fallback && g.State != GuardianStateDegraded:
		return errors.New("guardian.fallback_reason requires fallback=true or state=degraded")
	case g.PoolSize > MaxGuardianCandidates:
		return fmt.Errorf("guardian.pool_size %d exceeds %d", g.PoolSize, MaxGuardianCandidates)
	case g.HealthyCandidates > g.PoolSize:
		return errors.New("guardian.healthy_candidates exceeds pool_size")
	case len(g.Candidates) > MaxGuardianBeatCandidates:
		return fmt.Errorf("guardian.candidates has %d entries, max %d", len(g.Candidates), MaxGuardianBeatCandidates)
	case g.UpdatedAtMs < 0:
		return errors.New("guardian.updated_at_ms must be non-negative")
	case strings.ContainsRune(g.Activity, 0) || utf8.RuneCountInString(g.Activity) > MaxGuardianActivityChars:
		return errors.New("guardian.activity invalid or too long")
	case strings.ContainsRune(g.LastError, 0) || len(g.LastError) > MaxGuardianErrorLen:
		return errors.New("guardian.last_error invalid or too long")
	case g.ScreenPreview != nil && len(*g.ScreenPreview) > MaxScreenPreviewLines:
		return fmt.Errorf("guardian.screen_preview has %d lines, max %d", len(*g.ScreenPreview), MaxScreenPreviewLines)
	}
	if g.ScreenPreview != nil {
		for i, line := range *g.ScreenPreview {
			if strings.ContainsRune(line, 0) || utf8.RuneCountInString(line) > MaxScreenPreviewLineChars {
				return fmt.Errorf("guardian.screen_preview[%d] invalid", i)
			}
		}
	}
	for i, c := range g.Candidates {
		if !isPrintableASCII(c, MaxGuardianCandidateLen) {
			return fmt.Errorf("guardian.candidates[%d] invalid", i)
		}
	}
	return nil
}

// ValidateHeartbeat validates required fields, digests, job IDs, power
// bounds, the optional build_sha/node_version, and the optional readiness
// and storage telemetry.
func ValidateHeartbeat(hb Heartbeat) error {
	if hb.V != 1 || hb.CellID == "" || !IsLowerHex(hb.SpecSHA256, 64) {
		return errors.New("heartbeat: invalid v, cell_id, or spec_sha256")
	}
	switch hb.State {
	case "idle", "active", "draining":
	default:
		return fmt.Errorf("heartbeat: invalid state %q", hb.State)
	}
	if !ValidEdge(hb.Edge) {
		return fmt.Errorf("heartbeat: invalid edge %q", hb.Edge)
	}
	if len(hb.WarmBases) > 4 {
		return errors.New("heartbeat: warm_bases exceeds 4")
	}
	for _, base := range hb.WarmBases {
		if !IsLowerHex(base, 40) {
			return errors.New("heartbeat: invalid warm_base digest")
		}
	}
	for _, l := range hb.Leases {
		if !ValidJobID(l.JobID) {
			return errors.New("heartbeat: invalid lease job_id")
		}
	}
	for _, p := range hb.LeaseResultsPending {
		if !ValidJobID(p.JobID) {
			return errors.New("heartbeat: invalid pending job_id")
		}
	}
	if hb.BuildSHA != "" && !ValidBuildSHA(hb.BuildSHA) {
		return errors.New("heartbeat: build_sha must be 7-64 lowercase hex digits")
	}
	if !ValidNodeVersion(hb.NodeVersion) {
		return fmt.Errorf("heartbeat: node_version must be printable ASCII of at most %d bytes", MaxNodeVersionLen)
	}
	if err := ValidateUpgrade(hb.Upgrade); err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	if err := ValidateHotReload(hb.HotReload); err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	if err := ValidateGuardian(hb.Guardian); err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	if err := ValidateGateToolchainBeat(hb.GateToolchain); err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	if err := ValidateLocalQuotas(hb.LocalQuotas); err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	if err := ValidateUnready(hb.State, hb.UnreadyReasons); err != nil {
		return err
	}
	if err := ValidateMemory(hb.Memory); err != nil {
		return err
	}
	if err := ValidateDisks(hb.Disks); err != nil {
		return err
	}
	if err := ValidateRootDiskMisuse(hb.RootDiskMisuse); err != nil {
		return err
	}
	if hb.Load1Milli != nil && (*hb.Load1Milli < 0 || *hb.Load1Milli > MaxWireSize) {
		return fmt.Errorf("heartbeat: load1_milli %d out of bounds", *hb.Load1Milli)
	}
	if hb.CPUPctTenths != nil && (*hb.CPUPctTenths < 0 || *hb.CPUPctTenths > MaxCPUPctTenths) {
		return fmt.Errorf("heartbeat: cpu_pct_tenths %d out of bounds", *hb.CPUPctTenths)
	}
	for _, p := range hb.Capacities {
		if p.Free < 0 || p.Total < 0 || p.Free > p.Total {
			return fmt.Errorf("heartbeat: capacity %q free %d / total %d out of bounds", p.Name, p.Free, p.Total)
		}
	}
	if t := hb.ScratchBudgetMB; t != nil && (t.Free < 0 || t.Free > t.Total || t.Total > MaxTmpfsBudgetMB) {
		return fmt.Errorf("heartbeat: scratch_budget_mb free %d / total %d out of bounds", t.Free, t.Total)
	}
	if t := hb.TmpfsBudgetMB; t.Free < 0 || t.Free > t.Total || t.Total > MaxTmpfsBudgetMB {
		return fmt.Errorf("heartbeat: tmpfs_budget_mb free %d / total %d out of bounds (want 0 <= free <= total <= %d)", t.Free, t.Total, int64(MaxTmpfsBudgetMB))
	}
	return ValidatePower(hb.Power)
}

// ParseHeartbeat enforces size, strict integer JSON rules, and field validation.
func ParseHeartbeat(body []byte) (Heartbeat, error) {
	var hb Heartbeat
	if len(body) > MaxHeartbeatBody {
		return hb, fmt.Errorf("heartbeat: body of %d bytes exceeds %d", len(body), MaxHeartbeatBody)
	}
	if err := ValidateJSON(body); err != nil {
		return hb, err
	}
	if err := json.Unmarshal(body, &hb); err != nil {
		return hb, err
	}
	if err := ValidateHeartbeat(hb); err != nil {
		return Heartbeat{}, err
	}
	return hb, nil
}
