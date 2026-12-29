package agentbackend

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	MaxActivityRunes = 120
	MaxClockSkew     = 5 * time.Second
)

// AgentPhase is the closed 7-state lifecycle sum type for an agent session.
type AgentPhase string

const (
	PhaseWorking, PhaseWaitingInput, PhaseWaitingApproval AgentPhase = "working", "waiting_input", "waiting_approval"
	PhaseRateLimited, PhaseIdle, PhaseError, PhaseUnknown AgentPhase = "rate_limited", "idle", "error", "unknown"
)

var allPhases = []AgentPhase{
	PhaseWorking, PhaseWaitingInput, PhaseWaitingApproval, PhaseRateLimited, PhaseIdle, PhaseError, PhaseUnknown,
}

func AllPhases() []AgentPhase    { return slices.Clone(allPhases) }
func (p AgentPhase) Valid() bool { return slices.Contains(allPhases, p) }
func ParseAgentPhase(s string) (AgentPhase, bool) {
	if p := AgentPhase(s); p.Valid() {
		return p, true
	}
	return PhaseUnknown, false
}
func (p AgentPhase) MarshalJSON() ([]byte, error) {
	if !p.Valid() {
		return nil, fmt.Errorf("agentbackend: invalid agent phase %q", string(p))
	}
	return json.Marshal(string(p))
}
func (p *AgentPhase) UnmarshalJSON(b []byte) error {
	return unmarshalEnum(b, p, AgentPhase.Valid, "agent phase")
}

// CompatLegacyStatus maps the 7-state phase into working | blocked | idle | unknown.
func (p AgentPhase) CompatLegacyStatus() string {
	switch p {
	case PhaseWorking:
		return "working"
	case PhaseWaitingInput, PhaseWaitingApproval, PhaseRateLimited, PhaseError:
		return "blocked"
	case PhaseIdle:
		return "idle"
	default:
		return "unknown"
	}
}

// EvidenceSource enforces strict precedence: Protocol > BoundLog > ProcessScreen.
type EvidenceSource string

const (
	EvidenceProtocol, EvidenceBoundLog, EvidenceProcessScreen EvidenceSource = "protocol", "bound_log", "process_screen"
)

var evidencePriority = map[EvidenceSource]int{
	EvidenceProtocol: 3, EvidenceBoundLog: 2, EvidenceProcessScreen: 1,
}

func (s EvidenceSource) Priority() int { return evidencePriority[s] }
func (s EvidenceSource) Valid() bool   { return s.Priority() > 0 }
func (s *EvidenceSource) UnmarshalJSON(b []byte) error {
	return unmarshalEnum(b, s, EvidenceSource.Valid, "evidence source")
}

type Evidence struct {
	Source       EvidenceSource `json:"source"`
	ObservedAt   time.Time      `json:"observed_at"`
	FreshnessTTL time.Duration  `json:"freshness_ttl"`
	Confidence   float64        `json:"confidence"`
	Disconnected bool           `json:"disconnected,omitempty"`
	Truncated    bool           `json:"truncated,omitempty"`
	Detail       string         `json:"detail,omitempty"`
}

func (e Evidence) UnhealthyReason(now time.Time) string {
	switch {
	case !e.Source.Valid():
		return "invalid_source"
	case e.Disconnected:
		return "disconnected"
	case e.Truncated:
		return "truncated"
	case e.ObservedAt.IsZero():
		return "missing_observed_at"
	case e.FreshnessTTL <= 0:
		return "invalid_ttl"
	case !(e.Confidence >= 0 && e.Confidence <= 1):
		return "invalid_confidence"
	case now.Sub(e.ObservedAt) < -MaxClockSkew:
		return "clock_skew"
	case now.Sub(e.ObservedAt) > e.FreshnessTTL:
		return "stale"
	default:
		return ""
	}
}
func (e Evidence) IsFresh(now time.Time) bool { return e.UnhealthyReason(now) == "" }

type Observation struct {
	Phase           AgentPhase `json:"phase"`
	CurrentActivity string     `json:"current_activity,omitempty"`
	Evidence        Evidence   `json:"evidence"`
	Reason          string     `json:"reason,omitempty"`
}

var ansiEscapeRE = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)

// SanitizeActivity strips ANSI escapes/control runes and bounds output to <= 120 runes.
func SanitizeActivity(raw string) string {
	clean := ansiEscapeRE.ReplaceAllString(raw, "")
	var b strings.Builder
	lastSpace, runes := true, 0
	for _, r := range clean {
		if r == '\x1b' {
			continue
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if !lastSpace && runes < MaxActivityRunes {
				b.WriteByte(' ')
				runes++
				lastSpace = true
			}
			continue
		}
		if runes >= MaxActivityRunes {
			break
		}
		b.WriteRune(r)
		runes++
		lastSpace = false
	}
	return strings.TrimRight(b.String(), " ")
}

// ResolveObservation enforces Protocol > BoundLog > ProcessScreen.
// Stale, disconnected, truncated, or clock-skewed top-priority evidence yields
// PhaseUnknown and NEVER silently degrades to PhaseIdle.
func ResolveObservation(now time.Time, candidates ...Observation) Observation {
	topPrio := 0
	for _, c := range candidates {
		topPrio = max(topPrio, c.Evidence.Source.Priority())
	}
	if topPrio == 0 {
		return Observation{Phase: PhaseUnknown, Reason: "no_evidence"}
	}
	var bestFresh, bestBad *Observation
	badReason := ""
	for i := range candidates {
		c := candidates[i]
		if c.Evidence.Source.Priority() != topPrio {
			continue
		}
		if r := c.Evidence.UnhealthyReason(now); r == "" && c.Phase.Valid() {
			if bestFresh == nil || c.Evidence.Confidence > bestFresh.Evidence.Confidence ||
				(c.Evidence.Confidence == bestFresh.Evidence.Confidence && c.Evidence.ObservedAt.After(bestFresh.Evidence.ObservedAt)) {
				bestFresh = &c
			}
		} else if bestBad == nil || c.Evidence.ObservedAt.After(bestBad.Evidence.ObservedAt) {
			bestBad = &c
			if r == "" {
				r = "invalid_phase"
			}
			badReason = r
		}
	}
	if bestFresh != nil {
		bestFresh.CurrentActivity = SanitizeActivity(bestFresh.CurrentActivity)
		return *bestFresh
	}
	return Observation{Phase: PhaseUnknown, Evidence: bestBad.Evidence, Reason: "unhealthy_evidence:" + badReason}
}
