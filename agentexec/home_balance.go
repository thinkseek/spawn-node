package agentexec

import (
	"math"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

const (
	homeLowFiveHourPct       = 15
	homeExpiringMinWeeklyPct = 20
	homeQuotaCooldownMin     = 10 * time.Minute
	homeQuotaCooldownMax     = 6 * time.Hour
	homeRateCooldownMin      = 2 * time.Minute
	homeRateCooldownMax      = 30 * time.Minute
	homeAuthCooldown         = 10 * time.Minute
)

func localQuotaFamilyFor(engine, model string) string {
	switch {
	case agyEngine(engine):
		lo := strings.ToLower(model)
		if strings.Contains(lo, "gemini") {
			return "gemini"
		}
		if strings.Contains(lo, "claude") || strings.Contains(lo, "gpt") {
			return "claude_gpt"
		}
	case codexEngine(engine):
		return "codex"
	}
	return ""
}

func homeProfileName(engine, homeKey string) string {
	if homeKey == engine {
		return "default"
	}
	if eng, prof, ok := proto.SplitEngineHomeKey(homeKey); ok && eng == engine && prof != "" {
		return prof
	}
	return ""
}

func homeCooldownKey(homeKey, family string) string {
	if family == "" {
		return homeKey
	}
	return homeKey + "|" + family
}

type homeCandidate struct {
	key           string
	profile       string
	home          string
	unhealthy     int
	lowHeadroom   int
	active        int
	weeklyResetMs int64
	fiveHourPct   int
}

// selectEngineHome picks the engine home, pin, and jail for (engine, model, profile).
// Named profiles pin strictly via resolveEngineHome (fail-closed). When profile is empty
// and multiple distinct homes exist for engine, it balances across all healthy accounts
// using live active job counts, per-family quota beats, in-memory refusal cooldowns, and
// soonest-expiring weekly subscription windows.
func (e *Executor) selectEngineHome(engine, model, profile string) (string, string, HomePin, *Jail) {
	var quotas []proto.LocalQuotaBeat
	if profile == "" && e.cfg.LocalQuotas != nil {
		quotas = e.cfg.LocalQuotas()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	jail := e.jail
	if profile != "" {
		hk, h, p := resolveEngineHome(e.homes, e.pins, engine, profile)
		return hk, h, p, jail
	}
	keys := make([]string, 0, len(e.homes))
	for k, v := range e.homes {
		if strings.TrimSpace(v) == "" {
			continue
		}
		if k == engine {
			keys = append(keys, k)
			continue
		}
		if eng, prof, ok := proto.SplitEngineHomeKey(k); ok && eng == engine && prof != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) <= 1 {
		hk, h, p := resolveEngineHome(e.homes, e.pins, engine, "")
		return hk, h, p, jail
	}
	// Put bare engine key first, then sorted profile keys, deduping identical cleaned paths.
	slices.SortFunc(keys, func(a, b string) int {
		if a == engine && b != engine {
			return -1
		}
		if b == engine && a != engine {
			return 1
		}
		return strings.Compare(a, b)
	})
	seenPath := make(map[string]bool, len(keys))
	unique := make([]homeCandidate, 0, len(keys))
	for _, k := range keys {
		h := strings.TrimSpace(e.homes[k])
		clean := filepath.Clean(h)
		if seenPath[clean] {
			continue
		}
		seenPath[clean] = true
		unique = append(unique, homeCandidate{
			key:           k,
			profile:       homeProfileName(engine, k),
			home:          h,
			weeklyResetMs: math.MaxInt64,
			fiveHourPct:   100,
		})
	}
	if len(unique) <= 1 {
		hk, h, p := resolveEngineHome(e.homes, e.pins, engine, "")
		return hk, h, p, jail
	}

	now := e.cfg.Now()
	nowMs := now.UnixMilli()
	family := localQuotaFamilyFor(engine, model)

	// Prune expired cooldowns and count live active jobs per homeKey.
	for ck, until := range e.homeCooldown {
		if !now.Before(until) {
			delete(e.homeCooldown, ck)
		}
	}
	active := make(map[string]int, len(unique))
	for _, j := range e.live {
		if j != nil && j.r2 != nil && j.r2.homeKey != "" {
			active[j.r2.homeKey]++
		}
	}

	for i := range unique {
		c := &unique[i]
		c.active = active[c.key]
		ck := homeCooldownKey(c.key, family)
		cooling := false
		if until, ok := e.homeCooldown[ck]; ok && now.Before(until) {
			cooling = true
		}
		exhausted := false
		if family != "" && len(quotas) > 0 {
			exhausted, _ = quotaExhaustedForCandidate(
				resolvedGuardianCandidate{engine: engine, model: model, profile: c.profile},
				quotas,
				now,
			)
			for _, q := range quotas {
				if q.Engine != engine || q.Profile != c.profile || q.Family != family {
					continue
				}
				switch {
				case q.FiveHourPct != nil:
					c.fiveHourPct = *q.FiveHourPct
				case q.RemainingPct != nil:
					c.fiveHourPct = *q.RemainingPct
				}
				weeklyPct := 100
				switch {
				case q.WeeklyPct != nil:
					weeklyPct = *q.WeeklyPct
				case q.RemainingPct != nil:
					weeklyPct = *q.RemainingPct
				}
				if c.fiveHourPct < homeLowFiveHourPct {
					c.lowHeadroom = 1
				}
				if q.WeeklyResetAtMs != nil && *q.WeeklyResetAtMs > nowMs && weeklyPct >= homeExpiringMinWeeklyPct {
					c.weeklyResetMs = *q.WeeklyResetAtMs
				}
				break
			}
		}
		if cooling || exhausted {
			c.unhealthy = 1
		}
	}

	slices.SortFunc(unique, compareHomeCandidates)
	picked := unique[0]
	if e.cfg.Logf != nil {
		e.cfg.Logf("agent home-select: home=%s engine=%s model=%s family=%s candidates=%d active=%d five_hour_pct=%d",
			picked.key, engine, model, family, len(unique), picked.active, picked.fiveHourPct)
	}
	return picked.key, picked.home, e.pins[picked.key], jail
}

func compareHomeCandidates(a, b homeCandidate) int {
	if a.unhealthy != b.unhealthy {
		return a.unhealthy - b.unhealthy
	}
	if a.lowHeadroom != b.lowHeadroom {
		return a.lowHeadroom - b.lowHeadroom
	}
	if a.active != b.active {
		return a.active - b.active
	}
	if a.weeklyResetMs != b.weeklyResetMs {
		if a.weeklyResetMs < b.weeklyResetMs {
			return -1
		}
		return 1
	}
	if a.fiveHourPct != b.fiveHourPct {
		return b.fiveHourPct - a.fiveHourPct
	}
	return strings.Compare(a.key, b.key)
}

// noteHomeFault records a short in-memory cooldown for (homeKey, family) after
// a direct non-Keep engine refusal so the next admitted job shifts immediately
// to another healthy local subscription account without waiting for the 5-minute
// quota probe cycle.
func (e *Executor) noteHomeFault(homeKey, engine, model, fault string, retryAfterS int64) {
	if homeKey == "" || fault == "" {
		return
	}
	var dur time.Duration
	switch fault {
	case "quota_exhausted":
		dur = time.Duration(retryAfterS) * time.Second
		if dur < homeQuotaCooldownMin {
			dur = homeQuotaCooldownMin
		}
		if dur > homeQuotaCooldownMax {
			dur = homeQuotaCooldownMax
		}
	case "rate_limited":
		dur = time.Duration(retryAfterS) * time.Second
		if dur < homeRateCooldownMin {
			dur = homeRateCooldownMin
		}
		if dur > homeRateCooldownMax {
			dur = homeRateCooldownMax
		}
	case "auth_broken":
		dur = homeAuthCooldown
	default:
		return
	}
	until := e.cfg.Now().Add(dur)
	ck := homeCooldownKey(homeKey, localQuotaFamilyFor(engine, model))
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.homeCooldown == nil {
		e.homeCooldown = map[string]time.Time{}
	}
	if prev, ok := e.homeCooldown[ck]; !ok || until.After(prev) {
		e.homeCooldown[ck] = until
	}
}
