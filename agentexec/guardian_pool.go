package agentexec

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	DefaultGuardianCooldownMin = 60 * time.Second
	DefaultGuardianCooldownMax = 30 * time.Minute
	maxGuardianHandoffBytes    = 8 * 1024
)

var (
	// Stripped via `env -u` on auto-pooled/zero-Keep launches (herdr-core overlays params.env).
	guardianStripEnvVars       = []string{"SPAWN_KEEP_AGENT_SOCKET", "KEEP_AGENT_SOCKET", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_BASE_URL", "OPENAI_API_KEY"}
	guardianKeepEnvVars        = map[string]bool{"SPAWN_KEEP_AGENT_SOCKET": true, "KEEP_AGENT_SOCKET": true}
	guardianVendorPrefixes     = []string{"passthrough/", "ark/", "opensource/", "deepseek/", "google/", "anthropic/", "openai/", "volc-"}
	defaultGuardianEngineOrder = []string{"claude", "agy", "codex"}
	claudeOnboardingMu         sync.Mutex
)

type GuardianCandidate struct {
	Engine  string            `json:"engine"`
	Model   string            `json:"model,omitempty"`
	Profile string            `json:"profile,omitempty"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

type GuardianPoolReport struct {
	Enabled         bool     `json:"enabled"`
	Mode            string   `json:"mode"`
	ZeroKeep        bool     `json:"zero_keep"`
	Primary         string   `json:"primary,omitempty"`
	Candidates      []string `json:"candidates,omitempty"`
	FilteredBanned  []string `json:"filtered_banned,omitempty"`
	RunnableEngines []string `json:"runnable_engines,omitempty"`
}

type resolvedGuardianCandidate struct {
	engine, model, profile, command string
	args                            []string
	env                             map[string]string
	home, claudeConfigDir, codexDir string
	autoPooled, primary             bool
}

func (c resolvedGuardianCandidate) effectiveProfile() string { return cmp.Or(c.profile, "default") }
func (c resolvedGuardianCandidate) key() string {
	return c.engine + "\x00" + c.model + "\x00" + c.effectiveProfile()
}
func (c resolvedGuardianCandidate) label() string {
	lbl := c.engine
	if c.model != "" {
		lbl += "/" + c.model
	}
	if lbl == "" {
		lbl = "custom"
		if trimmed := strings.TrimSpace(c.command); trimmed != "" {
			if base := filepath.Base(trimmed); validGuardianModel(base) {
				lbl = base
			}
		}
	}
	if len(lbl) > proto.MaxGuardianCandidateLen {
		return lbl[:proto.MaxGuardianCandidateLen]
	}
	return lbl
}

type GuardianPoolSnapshot struct {
	Candidates                      []resolvedGuardianCandidate
	FilteredBanned, RunnableEngines []string
}

func validGuardianModel(model string) bool {
	if len(model) == 0 || len(model) > proto.MaxGuardianCandidateLen || strings.HasPrefix(model, "-") {
		return false
	}
	for i := 0; i < len(model); i++ {
		if model[i] < 0x21 || model[i] > 0x7e {
			return false
		}
	}
	return true
}

func isBannedGuardianModel(model string) bool {
	raw := strings.ToLower(strings.TrimSpace(model))
	if raw == "" {
		return false
	}
	if strings.HasPrefix(raw, "cursor/") {
		return true
	}
	norm := raw
	for stripped := true; stripped; {
		stripped = false
		for _, p := range guardianVendorPrefixes {
			if strings.HasPrefix(norm, p) {
				norm, stripped = strings.TrimPrefix(norm, p), true
			}
		}
	}
	norm = strings.NewReplacer(".", "-", "_", "-").Replace(norm)
	if strings.HasPrefix(raw, "opensource/") && (strings.Contains(norm, "deepseek-v4-1-flash") || strings.Contains(norm, "deepseek-v4p1-flash")) {
		return true
	}
	return strings.Contains(norm, "kimi") || strings.HasPrefix(norm, "glm-5-4") || strings.HasPrefix(norm, "glm-5p4") || strings.HasPrefix(norm, "grok-4-7") ||
		norm == "gemini-4-carbon-high" || norm == "seed-evolving" || norm == "deepseek-v4-1-flash-261017" || norm == "deepseek-v4-pro"
}

func validateGuardianEntry(pfx, engine, model, profile, cmd string, env map[string]string, reqEngine, zeroKeep bool) error {
	switch {
	case (reqEngine && engine == "") || (engine != "" && !proto.ValidEngine(engine)):
		return fmt.Errorf("%s.engine %q is invalid", pfx, engine)
	case model != "" && !validGuardianModel(model):
		return fmt.Errorf("%s.model %q is invalid", pfx, model)
	case profile != "" && profile != "default" && !proto.ValidExecutionProfile(profile):
		return fmt.Errorf("%s.profile %q is invalid", pfx, profile)
	case cmd != "" && (strings.ContainsRune(cmd, 0) || (strings.Contains(cmd, "/") && (!filepath.IsAbs(cmd) || filepath.Clean(cmd) != cmd || cmd == "/"))):
		return fmt.Errorf("%s.command %q is invalid", pfx, cmd)
	}
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return fmt.Errorf("%s.env contains invalid key or value", pfx)
		}
		if u := strings.ToUpper(k); strings.Contains(u, "DATABASE_URL") || u == "PGPASSWORD" || u == "PGPASSFILE" {
			return fmt.Errorf("%s.env forbids database variable %s", pfx, k)
		} else if zeroKeep && guardianKeepEnvVars[u] {
			return fmt.Errorf("%s.env forbids Keep variable %s on zero-Keep node", pfx, k)
		}
	}
	return nil
}

// ValidateGuardianConfigForNode validates Guardian config and enforces zero-Keep env rules.
func ValidateGuardianConfigForNode(g *GuardianConfig, zeroKeep bool) error {
	if g == nil {
		return nil
	}
	cleanAbs := func(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }
	switch {
	case g.Mode != "" && !proto.ValidGuardianMode(g.Mode):
		return fmt.Errorf("guardian.mode %q is invalid", g.Mode)
	case g.Enabled && g.Engine == "" && g.Command == "" && g.AdoptSessionID == "":
		return errors.New("guardian.engine is required when guardian is enabled")
	case (g.Workdir != "" && !cleanAbs(g.Workdir)) || (g.CharterFile != "" && !cleanAbs(g.CharterFile)):
		return errors.New("guardian path must be a clean absolute path below /")
	case g.BackoffMinMs < 0 || g.BackoffMaxMs < 0 || (g.BackoffMinMs > 0 && g.BackoffMaxMs > 0 && g.BackoffMaxMs < g.BackoffMinMs):
		return errors.New("guardian backoff bounds invalid")
	case g.FailoverCooldownMinMs < 0 || g.FailoverCooldownMaxMs < 0 || (g.FailoverCooldownMinMs > 0 && g.FailoverCooldownMaxMs > 0 && g.FailoverCooldownMaxMs < g.FailoverCooldownMinMs):
		return errors.New("guardian failover cooldown bounds invalid")
	case len(g.Fallbacks) > proto.MaxGuardianCandidates:
		return fmt.Errorf("guardian.fallbacks exceeds %d entries", proto.MaxGuardianCandidates)
	}
	if err := validateGuardianEntry("guardian", g.Engine, g.Model, g.Profile, g.Command, g.Env, false, zeroKeep); err != nil {
		return err
	}
	for i, eng := range g.EngineOrder {
		if !proto.ValidEngine(eng) {
			return fmt.Errorf("guardian.engine_order[%d] %q is invalid", i, eng)
		}
	}
	for i, fb := range g.Fallbacks {
		if err := validateGuardianEntry(fmt.Sprintf("guardian.fallbacks[%d]", i), fb.Engine, fb.Model, fb.Profile, fb.Command, fb.Env, true, zeroKeep); err != nil {
			return err
		}
	}
	return nil
}

func guardianModeOf(cfg *GuardianConfig) string {
	if cfg != nil && cfg.Mode != "" {
		return cfg.Mode
	}
	return proto.GuardianModeResident
}

func resolveGuardianEngineHome(engine, profile string, homes map[string]string) (home, claudeCfg, codexDir string) {
	if len(homes) == 0 {
		return "", "", ""
	}
	key := engine
	if profile != "" && profile != "default" {
		key = engine + ":" + profile
	}
	if home = strings.TrimSpace(homes[key]); home == "" {
		return "", "", ""
	}
	if claudeEngine(engine) {
		claudeCfg, _ = ClaudeConfigDir(home)
	} else if codexEngine(engine) {
		if fi, err := os.Stat(filepath.Join(home, "sessions")); err == nil && fi.IsDir() {
			codexDir = home
		} else {
			codexDir = filepath.Join(home, ".codex")
		}
	}
	return home, claudeCfg, codexDir
}

func orderedGuardianEngines(cfg *GuardianConfig, models map[string][]string) []string {
	seen, out := map[string]bool{}, []string(nil)
	add := func(e string) {
		if e != "" && !seen[e] && len(models[e]) > 0 {
			seen[e], out = true, append(out, e)
		}
	}
	if cfg != nil && len(cfg.EngineOrder) > 0 {
		for _, e := range cfg.EngineOrder {
			add(e)
		}
	} else {
		if cfg != nil {
			add(cfg.Engine)
		}
		for _, e := range defaultGuardianEngineOrder {
			add(e)
		}
	}
	rest := make([]string, 0, len(models))
	for e := range models {
		if !seen[e] && len(models[e]) > 0 {
			rest = append(rest, e)
		}
	}
	sort.Strings(rest)
	for _, e := range rest {
		add(e)
	}
	return out
}

// ResolveGuardianCandidates builds the deterministic local candidate pool:
// primary -> explicit fallbacks -> auto-pooled node models in slice order.
func ResolveGuardianCandidates(cfg *GuardianConfig, agentEngines map[string]string, agentEngineModels map[string][]string, agentEngineHomes map[string]string, gatePath string, zeroKeep bool) GuardianPoolSnapshot {
	var snap GuardianPoolSnapshot
	if cfg == nil {
		return snap
	}
	wp, seen, banned, runSeen := WorkerPath(gatePath), map[string]bool{}, map[string]bool{}, map[string]bool{}
	add := func(c resolvedGuardianCandidate) {
		if c.model != "" && isBannedGuardianModel(c.model) {
			if lbl := c.engine + "/" + c.model; !banned[lbl] {
				banned[lbl], snap.FilteredBanned = true, append(snap.FilteredBanned, lbl)
			}
			return
		}
		if len(snap.Candidates) >= proto.MaxGuardianCandidates || seen[c.key()] {
			return
		}
		home, claudeCfg, codexDir := resolveGuardianEngineHome(c.engine, c.profile, agentEngineHomes)
		if zeroKeep && len(agentEngineHomes) > 0 && c.autoPooled && home == "" {
			return
		}
		c.home, c.claudeConfigDir, c.codexDir = home, claudeCfg, codexDir
		seen[c.key()], snap.Candidates = true, append(snap.Candidates, c)
		if c.engine != "" && !runSeen[c.engine] {
			runSeen[c.engine], snap.RunnableEngines = true, append(snap.RunnableEngines, c.engine)
		}
	}
	if cfg.Engine != "" || cfg.Command != "" {
		add(resolvedGuardianCandidate{engine: cfg.Engine, model: cfg.Model, profile: cfg.Profile, command: cfg.Command, args: slices.Clone(cfg.Args), env: maps.Clone(cfg.Env), primary: true})
	}
	for _, fb := range cfg.Fallbacks {
		add(resolvedGuardianCandidate{engine: fb.Engine, model: fb.Model, profile: fb.Profile, command: fb.Command, args: slices.Clone(fb.Args), env: maps.Clone(fb.Env)})
	}
	if cfg.AutoPool == nil || *cfg.AutoPool {
		for _, eng := range orderedGuardianEngines(cfg, agentEngineModels) {
			if _, err := ResolveEngine(eng, strings.TrimSpace(agentEngines[eng]), wp); err != nil {
				continue
			}
			for _, model := range agentEngineModels[eng] {
				if validGuardianModel(model) {
					add(resolvedGuardianCandidate{engine: eng, model: model, autoPooled: true})
				}
			}
		}
	}
	sort.Strings(snap.RunnableEngines)
	return snap
}

// BuildGuardianPoolReport returns the read-only doctor summary for cfg.
func BuildGuardianPoolReport(cfg *GuardianConfig, agentEngines map[string]string, agentEngineModels map[string][]string, agentEngineHomes map[string]string, gatePath string, zeroKeep bool) *GuardianPoolReport {
	if cfg == nil {
		return nil
	}
	snap := ResolveGuardianCandidates(cfg, agentEngines, agentEngineModels, agentEngineHomes, gatePath, zeroKeep)
	labels := make([]string, len(snap.Candidates))
	for i, c := range snap.Candidates {
		labels[i] = c.label()
	}
	primary := cfg.Engine
	if cfg.Engine != "" && cfg.Model != "" {
		primary += "/" + cfg.Model
	}
	return &GuardianPoolReport{Enabled: cfg.Enabled, Mode: guardianModeOf(cfg), ZeroKeep: zeroKeep, Primary: primary, Candidates: labels, FilteredBanned: snap.FilteredBanned, RunnableEngines: snap.RunnableEngines}
}

func replaceOrInjectModelArg(base []string, model string) []string {
	out, skip := make([]string, 0, len(base)+2), false
	for _, a := range base {
		if skip {
			skip = false
			continue
		}
		if a == "--model" || a == "-m" {
			skip = true
			continue
		}
		if !strings.HasPrefix(a, "--model=") {
			out = append(out, a)
		}
	}
	if model != "" {
		return append([]string{"--model", model}, out...)
	}
	return out
}

func buildGuardianLaunch(cfg *GuardianConfig, cand resolvedGuardianCandidate, agentEngines map[string]string, gatePath string, zeroKeep bool, node, charterPath, handoffPath, agentID, sessionID string, logf func(string, ...any)) ([]string, map[string]string, error) {
	wp, bin, err := WorkerPath(gatePath), "", error(nil)
	if cand.command != "" {
		bin, err = ResolveEngine(cmp.Or(cand.engine, "guardian"), cand.command, wp)
	} else if cand.engine == "" {
		err = errors.New("guardian: engine not configured")
	} else {
		bin, err = ResolveEngine(cand.engine, strings.TrimSpace(agentEngines[cand.engine]), wp)
	}
	if err != nil {
		return nil, nil, err
	}
	var args []string
	switch {
	case cand.primary && cfg.Command != "" && len(cfg.Args) > 0 && !slices.ContainsFunc(cfg.Args, func(a string) bool { return a == "--model" || a == "-m" || strings.HasPrefix(a, "--model=") }):
		args = slices.Clone(cfg.Args)
	case len(cand.args) > 0:
		args = replaceOrInjectModelArg(cand.args, cand.model)
	case cand.engine == cfg.Engine && len(cfg.Args) > 0:
		args = replaceOrInjectModelArg(cfg.Args, cand.model)
	default:
		if cand.model != "" {
			args = append(args, "--model", cand.model)
		}
		if claudeEngine(cand.engine) {
			args = append(args, "--allow-dangerously-skip-permissions", "--settings", `{"skipDangerousModePermissionPrompt":true}`)
		} else if agyEngine(cand.engine) {
			args = append(args, "--dangerously-skip-permissions")
		}
	}
	if codexEngine(cand.engine) && !slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, "check_for_update_on_startup") }) {
		args = append([]string{"-c", "check_for_update_on_startup=false"}, args...)
	}
	env, stripEnv := map[string]string{}, cand.autoPooled || zeroKeep
	if !cand.autoPooled {
		maps.Copy(env, cand.env)
	}
	if stripEnv {
		for _, k := range guardianStripEnvVars {
			delete(env, k)
		}
	}
	if cand.home != "" && (cand.autoPooled || !cand.primary || zeroKeep || cand.profile != "") {
		env["HOME"] = cand.home
		for k, rel := range map[string]string{"XDG_CONFIG_HOME": ".config", "XDG_CACHE_HOME": ".cache", "XDG_DATA_HOME": ".local/share"} {
			if _, ok := env[k]; !ok {
				env[k] = filepath.Join(cand.home, rel)
			}
		}
		if cand.claudeConfigDir != "" {
			env["CLAUDE_CONFIG_DIR"] = cand.claudeConfigDir
		}
		if cand.codexDir != "" {
			env["CODEX_HOME"] = cand.codexDir
		}
	}
	applyClaudeEnvDefaults(env, cand.engine, bin)
	if cfgDir := cmp.Or(env["CLAUDE_CONFIG_DIR"], env["HOME"]); claudeEngine(cand.engine) && cfgDir != "" {
		if err := ensureClaudeGuardianOnboarding(cfgDir); err != nil && logf != nil {
			logf("guardian: claude onboarding update failed: %s", agentobs.RedactString(err.Error()))
		}
	}
	env["SPAWN_NODE_NAME"], env["SPAWN_GUARDIAN_CHARTER"], env["SPAWN_AGENT_ID"], env["SPAWN_SESSION_ID"] = node, charterPath, agentID, sessionID
	if cand.model != "" {
		env["SPAWN_GUARDIAN_MODEL"] = cand.model
	}
	if handoffPath != "" {
		env["SPAWN_GUARDIAN_HANDOFF"] = handoffPath
	}
	argv := append([]string{bin}, args...)
	if stripEnv {
		envBin := "/usr/bin/env"
		if p, lerr := lookEngine("env", wp); lerr == nil && p != "" {
			envBin = p
		}
		prefix := make([]string, 0, 2+len(guardianStripEnvVars)*2)
		prefix = append(prefix, envBin)
		for _, k := range guardianStripEnvVars {
			prefix = append(prefix, "-u", k)
		}
		argv = append(append(prefix, "--"), argv...)
	}
	return argv, env, nil
}

// ensureClaudeGuardianOnboarding marks Claude onboarding/theme complete in
// <dir>/.claude.json (atomic write preserving existing keys, raw JSON number
// precision, and file mode; mutex-guarded against concurrent launches).
func ensureClaudeGuardianOnboarding(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	claudeOnboardingMu.Lock()
	defer claudeOnboardingMu.Unlock()
	target := filepath.Join(dir, ".claude.json")
	data := map[string]json.RawMessage{}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(target); err == nil {
		mode = st.Mode().Perm()
		raw, rerr := os.ReadFile(target)
		if rerr != nil {
			return fmt.Errorf("read %s: %w", target, rerr)
		}
		if err := json.Unmarshal(raw, &data); err != nil || data == nil {
			return fmt.Errorf("parse %s: %w", target, cmp.Or(err, errors.New("not a JSON object")))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", target, err)
	}
	changed := false
	var done bool
	if raw, ok := data["hasCompletedOnboarding"]; !ok || json.Unmarshal(raw, &done) != nil || !done {
		data["hasCompletedOnboarding"] = json.RawMessage("true")
		changed = true
	}
	var theme string
	if raw, ok := data["theme"]; !ok || json.Unmarshal(raw, &theme) != nil || strings.TrimSpace(theme) == "" {
		data["theme"] = json.RawMessage(`"dark"`)
		changed = true
	}
	if !changed {
		return nil
	}
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", target, err)
	}
	encoded = append(encoded, '\n')
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".claude.json.*.tmp")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmp := f.Name()
	if err := os.Chmod(tmp, mode); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod %s: %w", tmp, err)
	}
	_, werr := f.Write(encoded)
	if err := cmp.Or(werr, f.Close()); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s -> %s: %w", tmp, target, err)
	}
	return nil
}

// quotaExhaustedForCandidate checks exact (engine, profile, family) windows;
// missing entries (incl. codex) fail open and dual 0% windows wait for max reset.
func quotaExhaustedForCandidate(c resolvedGuardianCandidate, quotas []proto.LocalQuotaBeat, now time.Time) (bool, time.Time) {
	family := ""
	if agyEngine(c.engine) {
		if lo := strings.ToLower(c.model); strings.Contains(lo, "gemini") {
			family = "gemini"
		} else if strings.Contains(lo, "claude") || strings.Contains(lo, "gpt") {
			family = "claude_gpt"
		}
	} else if codexEngine(c.engine) {
		family = "codex"
	}
	if family == "" || len(quotas) == 0 {
		return false, time.Time{}
	}
	nowMs, prof := now.UnixMilli(), c.effectiveProfile()
	fut := func(p *int64) int64 {
		if p != nil && *p > nowMs {
			return *p
		}
		return 0
	}
	for _, q := range quotas {
		if q.Engine != c.engine || q.Profile != prof || q.Family != family {
			continue
		}
		if q.Disabled {
			if r := max(fut(q.FiveHourResetAtMs), fut(q.WeeklyResetAtMs), fut(q.ResetAtMs)); r > 0 {
				return true, time.UnixMilli(r)
			}
			return true, now.Add(DefaultGuardianCooldownMin)
		}
		z5, zw, zr := q.FiveHourPct != nil && *q.FiveHourPct == 0, q.WeeklyPct != nil && *q.WeeklyPct == 0, q.RemainingPct != nil && *q.RemainingPct == 0
		if !z5 && !zw && !zr {
			return false, time.Time{}
		}
		r5, rw := cmp.Or(fut(q.FiveHourResetAtMs), fut(q.ResetAtMs)), cmp.Or(fut(q.WeeklyResetAtMs), fut(q.ResetAtMs))
		var untilMs int64
		switch {
		case z5 && zw:
			untilMs = max(r5, rw)
		case z5:
			untilMs = r5
		case zw:
			untilMs = rw
		default:
			untilMs = max(fut(q.ResetAtMs), fut(q.FiveHourResetAtMs), fut(q.WeeklyResetAtMs))
		}
		if untilMs > nowMs {
			return true, time.UnixMilli(untilMs)
		}
	}
	return false, time.Time{}
}
