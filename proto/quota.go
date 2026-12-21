package proto

import (
	"errors"
	"fmt"
)

// MaxLocalQuotas bounds the number of per-profile/family local subscription
// quota summaries carried on a single Heartbeat.
const MaxLocalQuotas = 8

// LocalQuotaBeat reports zero-secret remaining quota telemetry for one
// locally signed-in CLI subscription profile and model family (e.g. from
// official `agy usage --json`). Never carries emails, tokens, or file paths.
type LocalQuotaBeat struct {
	Engine       string `json:"engine"`
	Profile      string `json:"profile"`
	Family       string `json:"family"`
	RemainingPct *int   `json:"remaining_pct,omitempty"`
	FiveHourPct  *int   `json:"five_hour_pct,omitempty"`
	WeeklyPct    *int   `json:"weekly_pct,omitempty"`
	Disabled     bool   `json:"disabled,omitempty"`
	ResetAtMs    *int64 `json:"reset_at_ms,omitempty"`
	ProbedAtMs   int64  `json:"probed_at_ms"`
}

// ValidLocalQuotaEngine reports whether e is a supported local quota engine.
func ValidLocalQuotaEngine(e string) bool {
	switch e {
	case "agy", "codex":
		return true
	}
	return false
}

// ValidLocalQuotaFamily reports whether f is a closed model family token.
func ValidLocalQuotaFamily(f string) bool {
	switch f {
	case "gemini", "claude_gpt", "codex":
		return true
	}
	return false
}

// ValidateLocalQuotas enforces bounds and closed vocabularies on beat.local_quotas.
func ValidateLocalQuotas(items []LocalQuotaBeat) error {
	if len(items) > MaxLocalQuotas {
		return fmt.Errorf("local_quotas has %d entries, max %d", len(items), MaxLocalQuotas)
	}
	for i, q := range items {
		if !ValidLocalQuotaEngine(q.Engine) {
			return fmt.Errorf("local_quotas[%d].engine %q invalid", i, q.Engine)
		}
		if q.Profile != "default" && !ValidExecutionProfile(q.Profile) {
			return fmt.Errorf("local_quotas[%d].profile %q invalid", i, q.Profile)
		}
		if !ValidLocalQuotaFamily(q.Family) {
			return fmt.Errorf("local_quotas[%d].family %q invalid", i, q.Family)
		}
		for name, pct := range map[string]*int{
			"remaining_pct": q.RemainingPct,
			"five_hour_pct": q.FiveHourPct,
			"weekly_pct":    q.WeeklyPct,
		} {
			if pct != nil && (*pct < 0 || *pct > 100) {
				return fmt.Errorf("local_quotas[%d].%s %d out of 0..100", i, name, *pct)
			}
		}
		if q.ResetAtMs != nil && (*q.ResetAtMs < 0 || *q.ResetAtMs > MaxWireSize) {
			return fmt.Errorf("local_quotas[%d].reset_at_ms out of bounds", i)
		}
		if q.ProbedAtMs <= 0 || q.ProbedAtMs > MaxWireSize {
			return errors.New("local_quotas probed_at_ms out of bounds")
		}
	}
	return nil
}
