package proto

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// UsageReportEventKind is the `agent.observed` event kind an execution's
// usage report carries. It is an extension event beside the six-member
// `model_usage` event: a reader that knows only `model_usage` skips it
// (and a node sends it only after the gateway advertises
// UsageReportCapability in its heartbeat answer), so the original cost
// message keeps its exact shape and old parsers never see extra fields.
const UsageReportEventKind = "usage_report"

// UsageReportCapability and UsageReportVersion are the `versions` key and
// value a node advertises in its spec once it emits usage reports.
const (
	UsageReportCapability = "usage-report"
	UsageReportVersion    = "1"
)

// Usage report sources.
const (
	// UsageReportNativeSession: the engine's own session was read and its
	// usage events (message ids, counts) were sent.
	UsageReportNativeSession = "native_session"
	// UsageReportUnavailable: no native usage was read; Reason says why.
	UsageReportUnavailable = "unavailable"
)

// Usage report missing-usage reasons (with Source unavailable).
const (
	// UsageReportNoNativeUsage: the engine has no native usage this node
	// can read (agy today).
	UsageReportNoNativeUsage = "no_native_usage"
	// UsageReportTranscriptUnreadable: a Claude transcript was expected
	// but could not be read to its end.
	UsageReportTranscriptUnreadable = "transcript_unreadable"
	// UsageReportTranscriptEmpty: the transcript was read, but held no
	// assistant usage line.
	UsageReportTranscriptEmpty = "transcript_empty"
	// UsageReportNotDelivered: usage was read but the gateway never
	// acknowledged it.
	UsageReportNotDelivered = "not_delivered"
	// UsageReportNoEngine: no engine ran (the Keep route was empty).
	UsageReportNoEngine = "no_engine"
)

// Usage report fault categories. Only a category the node's source
// supports is reported; "" means no fault was classified.
const (
	// FaultRateLimited: an ordinary rate limit (a retryable 429), not an
	// exhausted account.
	FaultRateLimited = "rate_limited"
	// FaultQuotaExhausted: the engine/account explicitly reported its quota
	// exhausted.
	FaultQuotaExhausted = "quota_exhausted"
	// FaultAuthFailure: the engine's credential was refused.
	FaultAuthFailure = "auth_failure"
	// FaultUnknownExit: the engine exited non-zero with no known cause.
	FaultUnknownExit = "unknown_exit"
)

// MaxUsageReportString bounds every free-form report string (models and
// the account-pool entry name): a key-sized value, no longer.
const MaxUsageReportString = 256

// usageAccountRE is the shape of a redacted account-pool identity: the
// digest of the Keep entry the job ran on ("keep:<16 hex>"). The entry id
// itself is never sent, so no credential, path or plaintext account can
// reach an event; the digest still correlates one pool slot across calls.
var usageAccountRE = regexp.MustCompile(`^keep:[0-9a-f]{16}$`)

// UsageReport is one execution attempt's usage-source report. It never
// carries a credential, a raw conversation or an account's plaintext: the
// account is the opaque Keep entry id (a pool slot), and the models are
// names the grant and the engine's own transcript give.
type UsageReport struct {
	// Attempt is the grant's attempt counter, associating the report with
	// that execution attempt.
	Attempt int64 `json:"attempt,omitempty"`
	// Source is UsageReportNativeSession or UsageReportUnavailable.
	Source string `json:"source"`
	// Reason says why no native usage was sent (empty for native_session).
	Reason string `json:"reason,omitempty"`
	// RequestedModel is the model the grant asked for ("" unknown).
	RequestedModel string `json:"requested_model,omitempty"`
	// ReportedModel is the model the engine's own usage named ("" unknown).
	ReportedModel string `json:"reported_model,omitempty"`
	// Account is the redacted pool identity the job ran on
	// ("keep:<16 hex>", a digest of the Keep entry id; "" no pool). The
	// entry id itself, a credential or the account's plaintext never
	// leaves the node.
	Account string `json:"account,omitempty"`
	// Fault is a closed category (see Fault*), "" when none was classified.
	Fault string `json:"fault,omitempty"`
	// QuotaResetAtMs is the recovery time in Unix ms, reported only when
	// the source named it explicitly (never a default wait). Zero when
	// unknown or untrusted.
	QuotaResetAtMs int64 `json:"quota_reset_at_ms,omitempty"`
	// SampledAtMs is when the node observed the state above.
	SampledAtMs int64 `json:"sampled_at_ms"`
}

// ValidUsageReportReason reports whether reason is in the closed set.
func ValidUsageReportReason(reason string) bool {
	switch reason {
	case "", UsageReportNoNativeUsage, UsageReportTranscriptUnreadable,
		UsageReportTranscriptEmpty, UsageReportNotDelivered, UsageReportNoEngine:
		return true
	}
	return false
}

// ValidUsageReportFault reports whether fault is in the closed set.
func ValidUsageReportFault(fault string) bool {
	switch fault {
	case "", FaultRateLimited, FaultQuotaExhausted, FaultAuthFailure, FaultUnknownExit:
		return true
	}
	return false
}

func validReportString(s string) bool {
	if len(s) > MaxUsageReportString {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Validate checks the report's closed values and bounds. A field outside
// them is refused, never silently sent: the caller builds the report.
func (r UsageReport) Validate() error {
	if r.Source != UsageReportNativeSession && r.Source != UsageReportUnavailable {
		return fmt.Errorf("usage_report: invalid source %q", r.Source)
	}
	if !ValidUsageReportReason(r.Reason) {
		return fmt.Errorf("usage_report: invalid reason %q", r.Reason)
	}
	if !ValidUsageReportFault(r.Fault) {
		return fmt.Errorf("usage_report: invalid fault %q", r.Fault)
	}
	if r.Source == UsageReportNativeSession && r.Reason != "" {
		return errors.New("usage_report: a native_session report names no missing reason")
	}
	if r.Source == UsageReportUnavailable && r.Reason == "" {
		return errors.New("usage_report: an unavailable report needs a reason")
	}
	for name, v := range map[string]string{
		"requested_model": r.RequestedModel,
		"reported_model":  r.ReportedModel,
	} {
		if !validReportString(v) {
			return fmt.Errorf("usage_report: %s out of bounds", name)
		}
	}
	if r.Account != "" && !usageAccountRE.MatchString(r.Account) {
		return errors.New("usage_report: account is not a pool entry id")
	}
	if r.QuotaResetAtMs != 0 {
		if r.Fault != FaultQuotaExhausted {
			return errors.New("usage_report: a reset time without quota_exhausted")
		}
		if r.QuotaResetAtMs <= r.SampledAtMs {
			return errors.New("usage_report: a reset time not after its sample")
		}
	}
	if r.SampledAtMs <= 0 {
		return errors.New("usage_report: sampled_at_ms required")
	}
	if r.Attempt < 0 {
		return errors.New("usage_report: negative attempt")
	}
	return nil
}

// UsageReportKey is the report entry's source_event_id:
// n:<boot8>:<terminal>:usage-report:<attempt>. It names no clock, so a
// duplicate delivery or a re-send deduplicates, and a retried attempt (a
// new grant attempt) is a new, stable key.
func UsageReportKey(bootID, terminal string, attempt int64) string {
	boot8 := bootID
	if len(boot8) > 8 {
		boot8 = boot8[:8]
	}
	if boot8 == "" {
		boot8 = "00000000"
	}
	if attempt < 0 {
		attempt = 0
	}
	return "n:" + boot8 + ":" + terminal + ":usage-report:" + fmt.Sprintf("%d", attempt)
}

// BuildUsageReportEvent wraps r as a redacted `agent.observed` entry of
// event kind usage_report, controlled by the node itself (never the
// engine's screen): control fidelity, and no summary that could carry raw
// output.
func BuildUsageReportEvent(bootID, terminal, engine, nativeSession string, r UsageReport) (AgentEventEntry, error) {
	if err := r.Validate(); err != nil {
		return AgentEventEntry{}, err
	}
	if !ValidNodeLocalTerminal(terminal) {
		return AgentEventEntry{}, fmt.Errorf("usage_report: invalid node-local terminal %q", terminal)
	}
	key := UsageReportKey(bootID, terminal, r.Attempt)
	if len(key) > MaxEventKeyBytes || !ValidEventKey(key) {
		return AgentEventEntry{}, errors.New("usage_report: invalid event key")
	}
	meta, err := json.Marshal(r)
	if err != nil {
		return AgentEventEntry{}, err
	}
	var enginePtr, nativePtr *string
	if engine != "" {
		enginePtr = &engine
	}
	if nativeSession != "" {
		nativePtr = &nativeSession
	}
	at := r.SampledAtMs
	return AgentEventEntry{
		SourceEventID: key,
		Kind: AgentObservedKind{
			Name: AgentEventObservedKind,
			Detail: AgentObservedDetail{
				TerminalAddress: terminal,
				Engine:          enginePtr,
				NativeSessionID: nativePtr,
				Fidelity:        "control_only",
				Origins:         []string{"spawn_control"},
				EventKind:       UsageReportEventKind,
				ObservedAtMs:    &at,
				Metadata:        meta,
			},
		},
	}, nil
}
