package daemon

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

const (
	localQuotaProbeInterval = 5 * time.Minute
	localQuotaProbeTimeout  = 8 * time.Second
)

// AgyUsageProbe runs official `HOME=<homeDir> <agyBin> usage --json` and
// returns raw stdout. Implementations must never log or persist credentials.
type AgyUsageProbe func(ctx context.Context, agyBin, homeDir string) ([]byte, error)

func defaultAgyUsageProbe(ctx context.Context, agyBin, homeDir string) ([]byte, error) {
	bin := strings.TrimSpace(agyBin)
	if bin == "" {
		bin = "agy"
	}
	pctx, cancel := context.WithTimeout(ctx, localQuotaProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(pctx, bin, "usage", "--json")
	cmd.Env = []string{
		"HOME=" + homeDir,
		"PATH=" + os.Getenv("PATH"),
	}
	return cmd.Output()
}

type localQuotaProber struct {
	sources  func() (agyBin string, homes map[string]string)
	probe    AgyUsageProbe
	interval time.Duration
	now      func() time.Time
	onChange func()

	mu     sync.RWMutex
	cached []proto.LocalQuotaBeat
}

func newLocalQuotaProber(
	sources func() (string, map[string]string),
	probe AgyUsageProbe,
	onChange func(),
) *localQuotaProber {
	return &localQuotaProber{
		sources:  sources,
		probe:    probe,
		interval: localQuotaProbeInterval,
		now:      time.Now,
		onChange: onChange,
	}
}

func (p *localQuotaProber) Beat() []proto.LocalQuotaBeat {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.cached) == 0 {
		return nil
	}
	out := make([]proto.LocalQuotaBeat, len(p.cached))
	copy(out, p.cached)
	return out
}

func (p *localQuotaProber) Run(ctx context.Context) {
	if p == nil || p.probe == nil || p.sources == nil {
		return
	}
	p.refresh(ctx)
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.refresh(ctx)
		}
	}
}

func (p *localQuotaProber) refresh(ctx context.Context) {
	agyBin, homes := p.sources()
	if len(homes) == 0 {
		return
	}
	nowMs := p.now().UnixMilli()
	var next []proto.LocalQuotaBeat
	for _, key := range slices.Sorted(maps.Keys(homes)) {
		if ctx.Err() != nil {
			return
		}
		profile, ok := agyProfileFromHomeKey(key)
		if !ok {
			continue
		}
		dir := strings.TrimSpace(homes[key])
		if dir == "" {
			continue
		}
		raw, err := p.probe(ctx, agyBin, dir)
		if err != nil || len(raw) == 0 {
			continue
		}
		for _, item := range parseAgyUsageOutput(raw, profile, nowMs) {
			if len(next) >= proto.MaxLocalQuotas {
				break
			}
			next = append(next, item)
		}
	}
	if len(next) == 0 || proto.ValidateLocalQuotas(next) != nil {
		return
	}
	p.mu.Lock()
	changed := !equalLocalQuotas(p.cached, next)
	p.cached = next
	p.mu.Unlock()
	if changed && p.onChange != nil {
		p.onChange()
	}
}

func agyProfileFromHomeKey(key string) (string, bool) {
	if key == "agy" {
		return "default", true
	}
	if prof, ok := strings.CutPrefix(key, "agy:"); ok && proto.ValidExecutionProfile(prof) {
		return prof, true
	}
	return "", false
}

// parseAgyUsageOutput decodes official `agy usage --json` tab-separated lines
// into zero-secret per-family quota beats.
func parseAgyUsageOutput(raw []byte, profile string, probedAtMs int64) []proto.LocalQuotaBeat {
	var payload struct {
		Status   string `json:"status"`
		Response string `json:"response"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil
	}
	if strings.TrimSpace(payload.Response) == "" {
		return nil
	}
	type acc struct {
		fiveHour *int
		weekly   *int
		disabled bool
		resetMs  *int64
	}
	byFamily := map[string]*acc{}
	for _, line := range strings.Split(payload.Response, "\n") {
		cols := strings.Split(strings.TrimSpace(line), "\t")
		if len(cols) < 3 {
			continue
		}
		family := classifyAgyFamily(cols[0])
		if family == "" {
			continue
		}
		a := byFamily[family]
		if a == nil {
			a = &acc{}
			byFamily[family] = a
		}
		window := strings.ToLower(strings.TrimSpace(cols[1]))
		val := strings.ToLower(strings.TrimSpace(cols[2]))
		if val == "disabled" {
			a.disabled = true
		} else if pct, ok := parsePercent(val); ok {
			if strings.Contains(window, "five hour") || strings.Contains(window, "5h") {
				a.fiveHour = &pct
			} else if strings.Contains(window, "weekly") {
				a.weekly = &pct
			}
		}
		if len(cols) >= 4 {
			if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(cols[3])); err == nil {
				ms := ts.UnixMilli()
				if ms > 0 && (a.resetMs == nil || ms < *a.resetMs) {
					a.resetMs = &ms
				}
			}
		}
	}
	var out []proto.LocalQuotaBeat
	for _, family := range []string{"gemini", "claude_gpt"} {
		a := byFamily[family]
		if a == nil {
			continue
		}
		var rem *int
		if a.fiveHour != nil && a.weekly != nil {
			m := min(*a.fiveHour, *a.weekly)
			rem = &m
		} else if a.fiveHour != nil {
			v := *a.fiveHour
			rem = &v
		} else if a.weekly != nil {
			v := *a.weekly
			rem = &v
		}
		if a.disabled {
			zero := 0
			rem = &zero
		}
		out = append(out, proto.LocalQuotaBeat{
			Engine:       "agy",
			Profile:      profile,
			Family:       family,
			RemainingPct: rem,
			FiveHourPct:  a.fiveHour,
			WeeklyPct:    a.weekly,
			Disabled:     a.disabled,
			ResetAtMs:    a.resetMs,
			ProbedAtMs:   probedAtMs,
		})
	}
	return out
}

func classifyAgyFamily(label string) string {
	lower := strings.ToLower(strings.TrimSpace(label))
	switch {
	case strings.Contains(lower, "gemini"):
		return "gemini"
	case strings.Contains(lower, "claude") || strings.Contains(lower, "gpt"):
		return "claude_gpt"
	default:
		return ""
	}
}

func parsePercent(s string) (int, bool) {
	trimmed := strings.TrimSpace(strings.TrimSuffix(s, "%"))
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 0 || n > 100 {
		return 0, false
	}
	return n, true
}

func equalLocalQuotas(a, b []proto.LocalQuotaBeat) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.Engine != y.Engine || x.Profile != y.Profile || x.Family != y.Family || x.Disabled != y.Disabled {
			return false
		}
		if !sameIntPtr(x.RemainingPct, y.RemainingPct) ||
			!sameIntPtr(x.FiveHourPct, y.FiveHourPct) ||
			!sameIntPtr(x.WeeklyPct, y.WeeklyPct) ||
			!sameInt64Ptr(x.ResetAtMs, y.ResetAtMs) {
			return false
		}
	}
	return true
}

func sameIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func sameInt64Ptr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
