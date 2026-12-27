package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	localQuotaProbeInterval  = 5 * time.Minute
	localQuotaProbeTimeout   = 8 * time.Second
	localQuotaAccountTimeout = 5 * time.Second
)

// AgyAccountProbe runs official `HOME=<homeDir> <agyBin> login --status` and
// returns a zero-secret 16-hex account fingerprint plus pre-masked label.
// Implementations must never read credential files or log emails/tokens.
type AgyAccountProbe func(ctx context.Context, agyBin, homeDir string) (fp, label string)

func defaultAgyAccountProbe(ctx context.Context, agyBin, homeDir string) (string, string) {
	bin := strings.TrimSpace(agyBin)
	if bin == "" {
		bin = "agy"
	}
	pctx, cancel := context.WithTimeout(ctx, localQuotaAccountTimeout)
	defer cancel()
	cmd := exec.CommandContext(pctx, bin, "login", "--status")
	cmd.Env = []string{
		"HOME=" + homeDir,
		"PATH=" + os.Getenv("PATH"),
	}
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return "", ""
	}
	return parseAgyLoginStatusAccount(out)
}

func parseAgyLoginStatusAccount(raw []byte) (string, string) {
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		idx := strings.Index(strings.ToLower(trimmed), "signed in as ")
		if idx < 0 {
			continue
		}
		fields := strings.Fields(trimmed[idx+len("signed in as "):])
		if len(fields) == 0 {
			continue
		}
		tok := strings.TrimRight(fields[0], ".,;:)")
		at := strings.IndexByte(tok, '@')
		if at <= 0 || at >= len(tok)-1 {
			continue
		}
		norm := strings.ToLower(strings.TrimSpace(tok))
		sum := sha256.Sum256([]byte("spawn-acct-fp-v1:agy:" + norm))
		return hex.EncodeToString(sum[:8]), maskAgyAccountLabel(norm[:at])
	}
	return "", ""
}

func maskAgyAccountLabel(localPart string) string {
	var b strings.Builder
	for i := 0; i < len(localPart); i++ {
		c := localPart[i]
		alnum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if alnum || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	clean := b.String()
	if clean == "" {
		return ""
	}
	cl := strings.ToLower(clean)
	if strings.HasPrefix(cl, "sk-") || strings.HasPrefix(cl, "ya29") || strings.HasPrefix(cl, "bearer") {
		return ""
	}
	return clean[:min(2, len(clean))] + "***"
}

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
	sources      func() (agyBin string, homes map[string]string)
	probe        AgyUsageProbe
	accountProbe AgyAccountProbe
	interval     time.Duration
	now          func() time.Time
	onChange     func()

	mu     sync.RWMutex
	cached []proto.LocalQuotaBeat
}

func newLocalQuotaProber(
	sources func() (string, map[string]string),
	probe AgyUsageProbe,
	onChange func(),
) *localQuotaProber {
	var accountProbe AgyAccountProbe
	if probe != nil {
		accountProbe = defaultAgyAccountProbe
	}
	return &localQuotaProber{
		sources:      sources,
		probe:        probe,
		accountProbe: accountProbe,
		interval:     localQuotaProbeInterval,
		now:          time.Now,
		onChange:     onChange,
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
		items := parseAgyUsageOutput(raw, profile, nowMs)
		if len(items) > 0 && p.accountProbe != nil {
			fp, label := p.accountProbe(ctx, agyBin, dir)
			for i := range items {
				items[i].AccountFP = fp
				items[i].AccountLabel = label
			}
		}
		for _, item := range items {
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
// (with fallback to `command.data.groups[].buckets[]`) into zero-secret
// per-family quota beats carrying split 5h/weekly reset timestamps.
func parseAgyUsageOutput(raw []byte, profile string, probedAtMs int64) []proto.LocalQuotaBeat {
	var payload struct {
		Status   string `json:"status"`
		Response string `json:"response"`
		Command  *struct {
			Data *struct {
				Groups []struct {
					Name    string `json:"name"`
					Buckets []struct {
						Window            string   `json:"window"`
						RemainingFraction *float64 `json:"remaining_fraction"`
						Disabled          bool     `json:"disabled"`
						ResetTime         string   `json:"reset_time"`
					} `json:"buckets"`
				} `json:"groups"`
			} `json:"data"`
		} `json:"command"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil
	}
	type acc struct {
		fiveHour        *int
		weekly          *int
		disabled        bool
		fiveHourResetMs *int64
		weeklyResetMs   *int64
	}
	byFamily := map[string]*acc{}
	ensure := func(family string) *acc {
		a := byFamily[family]
		if a == nil {
			a = &acc{}
			byFamily[family] = a
		}
		return a
	}
	recordReset := func(dst **int64, rawTS string) {
		if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(rawTS)); err == nil {
			ms := ts.UnixMilli()
			if ms > 0 && (*dst == nil || ms < **dst) {
				*dst = &ms
			}
		}
	}
	if strings.TrimSpace(payload.Response) != "" {
		for _, line := range strings.Split(payload.Response, "\n") {
			cols := strings.Split(strings.TrimSpace(line), "\t")
			if len(cols) < 3 {
				continue
			}
			family := classifyAgyFamily(cols[0])
			if family == "" {
				continue
			}
			a := ensure(family)
			window := strings.ToLower(strings.TrimSpace(cols[1]))
			val := strings.ToLower(strings.TrimSpace(cols[2]))
			isFiveHour := strings.Contains(window, "five hour") || strings.Contains(window, "5h")
			isWeekly := strings.Contains(window, "weekly")
			if val == "disabled" {
				a.disabled = true
			} else if pct, ok := parsePercent(val); ok {
				if isFiveHour {
					a.fiveHour = &pct
				} else if isWeekly {
					a.weekly = &pct
				}
			}
			if len(cols) >= 4 {
				if isFiveHour {
					recordReset(&a.fiveHourResetMs, cols[3])
				} else if isWeekly {
					recordReset(&a.weeklyResetMs, cols[3])
				}
			}
		}
	}
	if payload.Command != nil && payload.Command.Data != nil {
		for _, g := range payload.Command.Data.Groups {
			family := classifyAgyFamily(g.Name)
			if family == "" {
				continue
			}
			a := ensure(family)
			for _, b := range g.Buckets {
				w := strings.ToLower(strings.TrimSpace(b.Window))
				isFiveHour := w == "5h" || strings.Contains(w, "five")
				isWeekly := strings.Contains(w, "week")
				if b.Disabled {
					a.disabled = true
				} else if b.RemainingFraction != nil && *b.RemainingFraction >= 0 && *b.RemainingFraction <= 1 {
					pct := int(*b.RemainingFraction*100 + 0.5)
					if isFiveHour && a.fiveHour == nil {
						a.fiveHour = &pct
					} else if isWeekly && a.weekly == nil {
						a.weekly = &pct
					}
				}
				if b.ResetTime != "" {
					if isFiveHour && a.fiveHourResetMs == nil {
						recordReset(&a.fiveHourResetMs, b.ResetTime)
					} else if isWeekly && a.weeklyResetMs == nil {
						recordReset(&a.weeklyResetMs, b.ResetTime)
					}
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
		var earliest *int64
		if a.fiveHourResetMs != nil && a.weeklyResetMs != nil {
			m := min(*a.fiveHourResetMs, *a.weeklyResetMs)
			earliest = &m
		} else if a.fiveHourResetMs != nil {
			v := *a.fiveHourResetMs
			earliest = &v
		} else if a.weeklyResetMs != nil {
			v := *a.weeklyResetMs
			earliest = &v
		}
		out = append(out, proto.LocalQuotaBeat{
			Engine:            "agy",
			Profile:           profile,
			Family:            family,
			RemainingPct:      rem,
			FiveHourPct:       a.fiveHour,
			WeeklyPct:         a.weekly,
			Disabled:          a.disabled,
			ResetAtMs:         earliest,
			FiveHourResetAtMs: a.fiveHourResetMs,
			WeeklyResetAtMs:   a.weeklyResetMs,
			ProbedAtMs:        probedAtMs,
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
			!sameInt64Ptr(x.ResetAtMs, y.ResetAtMs) ||
			!sameInt64Ptr(x.FiveHourResetAtMs, y.FiveHourResetAtMs) ||
			!sameInt64Ptr(x.WeeklyResetAtMs, y.WeeklyResetAtMs) ||
			x.AccountFP != y.AccountFP ||
			x.AccountLabel != y.AccountLabel {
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
