package agentexec

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

const (
	// DefaultGuardianCooldownMin / Max bound per-candidate failover cooldowns.
	DefaultGuardianCooldownMin = 60 * time.Second
	DefaultGuardianCooldownMax = 30 * time.Minute
	maxGuardianHandoffBytes    = 8 * 1024
)

var (
	// guardianStripEnvVars are removed from candidate env maps and actively
	// unset via `env -u` when launching auto-pooled or zero-Keep guardians,
	// because herdr-core overlays params.env onto spawn-hc's own environment.
	guardianStripEnvVars = []string{
		"SPAWN_KEEP_AGENT_SOCKET",
		"KEEP_AGENT_SOCKET",
		"ANTHROPIC_BASE_URL",
		"ANTHROPIC_AUTH_TOKEN",
		"ANTHROPIC_API_KEY",
		"OPENAI_BASE_URL",
		"OPENAI_API_KEY",
	}
	guardianKeepEnvVars = map[string]bool{
		"SPAWN_KEEP_AGENT_SOCKET": true,
		"KEEP_AGENT_SOCKET":       true,
	}
	guardianVendorPrefixes = []string{
		"passthrough/", "ark/", "opensource/", "deepseek/", "google/", "anthropic/", "openai/", "volc-",
	}
	defaultGuardianEngineOrder = []string{"claude", "agy", "codex"}
)

// GuardianCandidate configures one explicit fallback engine/model entry.
type GuardianCandidate struct {
	Engine  string            `json:"engine"`
	Model   string            `json:"model,omitempty"`
	Profile string            `json:"profile,omitempty"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// GuardianPoolReport is the read-only summary emitted by `doctor --json`.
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
	engine          string
	model           string
	profile         string
	command         string
	args            []string
	env             map[string]string
	home            string
	claudeConfigDir string
	codexDir        string
	autoPooled      bool
	primary         bool
}

func (c resolvedGuardianCandidate) key() string {
	return c.engine + "\x00" + c.model + "\x00" + c.effectiveProfile()
}

func (c resolvedGuardianCandidate) label() string {
	lbl := c.engine
	if c.model != "" {
		lbl = c.engine + "/" + c.model
	}
	if len(lbl) > proto.MaxGuardianCandidateLen {
		return lbl[:proto.MaxGuardianCandidateLen]
	}
	return lbl
}

func (c resolvedGuardianCandidate) effectiveProfile() string {
	if c.profile != "" {
		return c.profile
	}
	return "default"
}

// GuardianPoolSnapshot holds the resolved candidate pool and diagnostics.
type GuardianPoolSnapshot struct {
	Candidates      []resolvedGuardianCandidate
	FilteredBanned  []string
	RunnableEngines []string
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

// isBannedGuardianModel enforces the centralized normalized denylist for
// permanently retired/broken model channels while keeping active models usable.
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
				norm = strings.TrimPrefix(norm, p)
				stripped = true
			}
		}
	}
	norm = strings.NewReplacer(".", "-", "_", "-").Replace(norm)
	if strings.HasPrefix(raw, "opensource/") && (strings.Contains(norm, "deepseek-v4-1-flash") || strings.Contains(norm, "deepseek-v4p1-flash")) {
		return true
	}
	switch {
	case strings.Contains(norm, "kimi"):
		return true
	case strings.HasPrefix(norm, "glm-5-4"), strings.HasPrefix(norm, "glm-5p4"):
		return true
	case norm == "gemini-4-carbon-high":
		return true
	case norm == "seed-evolving":
		return true
	case norm == "deepseek-v4-1-flash-261017":
		return true
	case norm == "deepseek-v4-pro":
		return true
	case strings.HasPrefix(norm, "grok-4-7"):
		return true
	}
	return false
}

func validateGuardianEnv(prefix string, env map[string]string, zeroKeep bool) error {
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return fmt.Errorf("%s.env contains invalid key or value", prefix)
		}
		u := strings.ToUpper(k)
		if strings.Contains(u, "DATABASE_URL") || u == "PGPASSWORD" || u == "PGPASSFILE" {
			return fmt.Errorf("%s.env forbids database variable %s", prefix, k)
		}
		if zeroKeep && guardianKeepEnvVars[u] {
			return fmt.Errorf("%s.env forbids Keep variable %s on zero-Keep node", prefix, k)
		}
	}
	return nil
}

func validateGuardianCommand(prefix, cmd string) error {
	cleanAbs := func(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }
	if cmd != "" && (strings.ContainsRune(cmd, 0) || (strings.Contains(cmd, "/") && !cleanAbs(cmd))) {
		return fmt.Errorf("%s.command %q is invalid", prefix, cmd)
	}
	return nil
}

// ValidateGuardianConfigForNode validates Guardian syntax, paths, fallback entries,
// backoff/cooldown bounds, zero-DB env, and (when zeroKeep is true) zero-Keep env.
func ValidateGuardianConfigForNode(g *GuardianConfig, zeroKeep bool) error {
	if g == nil {
		return nil
	}
	cleanAbs := func(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }
	switch {
	case g.Mode != "" && !proto.ValidGuardianMode(g.Mode):
		return fmt.Errorf("guardian.mode %q is invalid", g.Mode)
	case g.Engine != "" && !proto.ValidEngine(g.Engine):
		return fmt.Errorf("guardian.engine %q is invalid", g.Engine)
	case g.Profile != "" && g.Profile != "default" && !proto.ValidExecutionProfile(g.Profile):
		return fmt.Errorf("guardian.profile %q is invalid", g.Profile)
	case g.Model != "" && !validGuardianModel(g.Model):
		return fmt.Errorf("guardian.model %q is invalid", g.Model)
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
	if err := validateGuardianCommand("guardian", g.Command); err != nil {
		return err
	}
	if err := validateGuardianEnv("guardian", g.Env, zeroKeep); err != nil {
		return err
	}
	for i, eng := range g.EngineOrder {
		if !proto.ValidEngine(eng) {
			return fmt.Errorf("guardian.engine_order[%d] %q is invalid", i, eng)
		}
	}
	for i, fb := range g.Fallbacks {
		pfx := fmt.Sprintf("guardian.fallbacks[%d]", i)
		if !proto.ValidEngine(fb.Engine) {
			return fmt.Errorf("%s.engine %q is invalid", pfx, fb.Engine)
		}
		if fb.Model != "" && !validGuardianModel(fb.Model) {
			return fmt.Errorf("%s.model %q is invalid", pfx, fb.Model)
		}
		if fb.Profile != "" && fb.Profile != "default" && !proto.ValidExecutionProfile(fb.Profile) {
			return fmt.Errorf("%s.profile %q is invalid", pfx, fb.Profile)
		}
		if err := validateGuardianCommand(pfx, fb.Command); err != nil {
			return err
		}
		if err := validateGuardianEnv(pfx, fb.Env, zeroKeep); err != nil {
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

func guardianAutoPoolEnabled(cfg *GuardianConfig) bool {
	return cfg == nil || cfg.AutoPool == nil || *cfg.AutoPool
}

func resolveGuardianEngineHome(engine, profile string, homes map[string]string) (home, claudeCfg, codexDir string) {
	if len(homes) == 0 {
		return "", "", ""
	}
	if profile != "" && profile != "default" {
		home = strings.TrimSpace(homes[engine+":"+profile])
	} else {
		home = strings.TrimSpace(homes[engine])
	}
	if home == "" {
		return "", "", ""
	}
	switch {
	case claudeEngine(engine):
		claudeCfg, _ = ClaudeConfigDir(home)
	case codexEngine(engine):
		if fi, err := os.Stat(filepath.Join(home, "sessions")); err == nil && fi.IsDir() {
			codexDir = home
		} else {
			codexDir = filepath.Join(home, ".codex")
		}
	}
	return home, claudeCfg, codexDir
}

func orderedGuardianEngines(cfg *GuardianConfig, models map[string][]string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(eng string) {
		if eng != "" && !seen[eng] && len(models[eng]) > 0 {
			seen[eng] = true
			out = append(out, eng)
		}
	}
	if cfg != nil && len(cfg.EngineOrder) > 0 {
		for _, eng := range cfg.EngineOrder {
			add(eng)
		}
	} else {
		if cfg != nil && cfg.Engine != "" {
			add(cfg.Engine)
		}
		for _, eng := range defaultGuardianEngineOrder {
			add(eng)
		}
	}
	rest := make([]string, 0, len(models))
	for eng := range models {
		if !seen[eng] && len(models[eng]) > 0 {
			rest = append(rest, eng)
		}
	}
	sort.Strings(rest)
	for _, eng := range rest {
		add(eng)
	}
	return out
}

// ResolveGuardianCandidates deterministically builds the node-local Guardian
// candidate pool: primary -> explicit fallbacks -> auto-pooled local models in
// exact configured slice order, deduplicated by (engine, model, profile) and
// capped at proto.MaxGuardianCandidates (16).
func ResolveGuardianCandidates(
	cfg *GuardianConfig,
	agentEngines map[string]string,
	agentEngineModels map[string][]string,
	agentEngineHomes map[string]string,
	gatePath string,
	zeroKeep bool,
) GuardianPoolSnapshot {
	var snap GuardianPoolSnapshot
	if cfg == nil {
		return snap
	}
	wp := WorkerPath(gatePath)
	seen := map[string]bool{}
	bannedSeen := map[string]bool{}
	runnableSeen := map[string]bool{}
	recordBanned := func(eng, model string) {
		lbl := eng + "/" + model
		if !bannedSeen[lbl] {
			bannedSeen[lbl] = true
			snap.FilteredBanned = append(snap.FilteredBanned, lbl)
		}
	}
	addCand := func(c resolvedGuardianCandidate) {
		if len(snap.Candidates) >= proto.MaxGuardianCandidates {
			return
		}
		k := c.key()
		if seen[k] {
			return
		}
		home, claudeCfg, codexDir := resolveGuardianEngineHome(c.engine, c.profile, agentEngineHomes)
		if zeroKeep && len(agentEngineHomes) > 0 && c.autoPooled && home == "" {
			return
		}
		c.home, c.claudeConfigDir, c.codexDir = home, claudeCfg, codexDir
		seen[k] = true
		snap.Candidates = append(snap.Candidates, c)
		if c.engine != "" && !runnableSeen[c.engine] {
			runnableSeen[c.engine] = true
			snap.RunnableEngines = append(snap.RunnableEngines, c.engine)
		}
	}
	if cfg.Engine != "" || cfg.Command != "" {
		if cfg.Model != "" && isBannedGuardianModel(cfg.Model) {
			recordBanned(cfg.Engine, cfg.Model)
		} else {
			addCand(resolvedGuardianCandidate{
				engine:  cfg.Engine,
				model:   cfg.Model,
				profile: cfg.Profile,
				command: cfg.Command,
				args:    slices.Clone(cfg.Args),
				env:     maps.Clone(cfg.Env),
				primary: true,
			})
		}
	}
	for _, fb := range cfg.Fallbacks {
		if fb.Model != "" && isBannedGuardianModel(fb.Model) {
			recordBanned(fb.Engine, fb.Model)
			continue
		}
		addCand(resolvedGuardianCandidate{
			engine:  fb.Engine,
			model:   fb.Model,
			profile: fb.Profile,
			command: fb.Command,
			args:    slices.Clone(fb.Args),
			env:     maps.Clone(fb.Env),
		})
	}
	if guardianAutoPoolEnabled(cfg) {
		for _, eng := range orderedGuardianEngines(cfg, agentEngineModels) {
			if _, err := ResolveEngine(eng, strings.TrimSpace(agentEngines[eng]), wp); err != nil {
				continue
			}
			for _, model := range agentEngineModels[eng] {
				if !validGuardianModel(model) {
					continue
				}
				if isBannedGuardianModel(model) {
					recordBanned(eng, model)
					continue
				}
				addCand(resolvedGuardianCandidate{
					engine:     eng,
					model:      model,
					autoPooled: true,
				})
			}
		}
	}
	sort.Strings(snap.RunnableEngines)
	return snap
}

// BuildGuardianPoolReport returns the read-only doctor summary for cfg.
func BuildGuardianPoolReport(
	cfg *GuardianConfig,
	agentEngines map[string]string,
	agentEngineModels map[string][]string,
	agentEngineHomes map[string]string,
	gatePath string,
	zeroKeep bool,
) *GuardianPoolReport {
	if cfg == nil {
		return nil
	}
	snap := ResolveGuardianCandidates(cfg, agentEngines, agentEngineModels, agentEngineHomes, gatePath, zeroKeep)
	labels := make([]string, 0, len(snap.Candidates))
	for _, c := range snap.Candidates {
		labels = append(labels, c.label())
	}
	primary := ""
	if cfg.Engine != "" {
		primary = cfg.Engine
		if cfg.Model != "" {
			primary += "/" + cfg.Model
		}
	}
	return &GuardianPoolReport{
		Enabled:         cfg.Enabled,
		Mode:            guardianModeOf(cfg),
		ZeroKeep:        zeroKeep,
		Primary:         primary,
		Candidates:      labels,
		FilteredBanned:  snap.FilteredBanned,
		RunnableEngines: snap.RunnableEngines,
	}
}

func argsContainModelFlag(args []string) bool {
	for _, a := range args {
		if a == "--model" || a == "-m" || strings.HasPrefix(a, "--model=") {
			return true
		}
	}
	return false
}

func replaceOrInjectModelArg(base []string, model string) []string {
	out := make([]string, 0, len(base)+2)
	skipNext := false
	for _, a := range base {
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--model" || a == "-m" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(a, "--model=") {
			continue
		}
		out = append(out, a)
	}
	if model != "" {
		return append([]string{"--model", model}, out...)
	}
	return out
}

func defaultArgsForEngine(engine, model string) []string {
	var args []string
	if model != "" {
		args = append(args, "--model", model)
	}
	switch {
	case claudeEngine(engine):
		args = append(args, "--allow-dangerously-skip-permissions", "--settings", `{"skipDangerousModePermissionPrompt":true}`)
	case agyEngine(engine):
		args = append(args, "--dangerously-skip-permissions")
	}
	return args
}

func resolveEnvUnsetBinary(gatePath string) string {
	if p, err := lookEngine("env", WorkerPath(gatePath)); err == nil && p != "" {
		return p
	}
	return "/usr/bin/env"
}

func buildGuardianLaunch(
	cfg *GuardianConfig,
	cand resolvedGuardianCandidate,
	agentEngines map[string]string,
	gatePath string,
	zeroKeep bool,
	node, charterPath, handoffPath, agentID, sessionID string,
) (argv []string, env map[string]string, err error) {
	wp := WorkerPath(gatePath)
	var bin string
	switch {
	case cand.command != "":
		bin, err = ResolveEngine(cmp.Or(cand.engine, "guardian"), cand.command, wp)
	case cand.engine == "":
		err = errors.New("guardian: engine not configured")
	default:
		bin, err = ResolveEngine(cand.engine, strings.TrimSpace(agentEngines[cand.engine]), wp)
	}
	if err != nil {
		return nil, nil, err
	}
	var args []string
	switch {
	case cand.primary && cfg.Command != "" && len(cfg.Args) > 0 && !argsContainModelFlag(cfg.Args):
		args = slices.Clone(cfg.Args)
	case len(cand.args) > 0:
		args = replaceOrInjectModelArg(cand.args, cand.model)
	case cand.engine == cfg.Engine && len(cfg.Args) > 0:
		args = replaceOrInjectModelArg(cfg.Args, cand.model)
	default:
		args = defaultArgsForEngine(cand.engine, cand.model)
	}
	env = map[string]string{}
	if !cand.autoPooled {
		maps.Copy(env, cand.env)
	}
	stripEnv := cand.autoPooled || zeroKeep
	if stripEnv {
		for _, k := range guardianStripEnvVars {
			delete(env, k)
		}
	}
	if cand.home != "" && (cand.autoPooled || !cand.primary || zeroKeep) {
		env["HOME"] = cand.home
		if _, ok := env["XDG_CONFIG_HOME"]; !ok {
			env["XDG_CONFIG_HOME"] = filepath.Join(cand.home, ".config")
		}
		if _, ok := env["XDG_CACHE_HOME"]; !ok {
			env["XDG_CACHE_HOME"] = filepath.Join(cand.home, ".cache")
		}
		if _, ok := env["XDG_DATA_HOME"]; !ok {
			env["XDG_DATA_HOME"] = filepath.Join(cand.home, ".local", "share")
		}
		if cand.claudeConfigDir != "" {
			env["CLAUDE_CONFIG_DIR"] = cand.claudeConfigDir
		}
		if cand.codexDir != "" {
			env["CODEX_HOME"] = cand.codexDir
		}
	}
	applyClaudeEnvDefaults(env, cand.engine, bin)
	env["SPAWN_NODE_NAME"] = node
	env["SPAWN_GUARDIAN_CHARTER"] = charterPath
	env["SPAWN_AGENT_ID"] = agentID
	env["SPAWN_SESSION_ID"] = sessionID
	if cand.model != "" {
		env["SPAWN_GUARDIAN_MODEL"] = cand.model
	}
	if handoffPath != "" {
		env["SPAWN_GUARDIAN_HANDOFF"] = handoffPath
	}
	argv = append([]string{bin}, args...)
	if stripEnv {
		prefix := make([]string, 0, 2+len(guardianStripEnvVars)*2)
		prefix = append(prefix, resolveEnvUnsetBinary(gatePath))
		for _, k := range guardianStripEnvVars {
			prefix = append(prefix, "-u", k)
		}
		prefix = append(prefix, "--")
		argv = append(prefix, argv...)
	}
	return argv, env, nil
}

func guardianQuotaFamily(engine, model string) string {
	switch {
	case agyEngine(engine):
		lo := strings.ToLower(model)
		switch {
		case strings.Contains(lo, "gemini"):
			return "gemini"
		case strings.Contains(lo, "claude"), strings.Contains(lo, "gpt"):
			return "claude_gpt"
		}
	case codexEngine(engine):
		return "codex"
	}
	return ""
}

// quotaExhaustedForCandidate checks LocalQuotaBeat for exact (engine, profile, family).
// Missing entries (including codex, which currently has no local collector) fail open.
// When both 5h and weekly windows hit 0%, the cooldown waits until max(fiveHourReset, weeklyReset).
// LocalQuotaBeat.ResetAtMs itself retains its existing earliest-reset semantics untouched.
func quotaExhaustedForCandidate(c resolvedGuardianCandidate, quotas []proto.LocalQuotaBeat, now time.Time) (bool, time.Time) {
	family := guardianQuotaFamily(c.engine, c.model)
	if family == "" || len(quotas) == 0 {
		return false, time.Time{}
	}
	nowMs := now.UnixMilli()
	prof := c.effectiveProfile()
	pickFuture := func(p *int64) int64 {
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
			reset := max(pickFuture(q.FiveHourResetAtMs), pickFuture(q.WeeklyResetAtMs), pickFuture(q.ResetAtMs))
			if reset > 0 {
				return true, time.UnixMilli(reset)
			}
			return true, now.Add(DefaultGuardianCooldownMin)
		}
		fiveZero := q.FiveHourPct != nil && *q.FiveHourPct == 0
		weekZero := q.WeeklyPct != nil && *q.WeeklyPct == 0
		remZero := q.RemainingPct != nil && *q.RemainingPct == 0
		if !fiveZero && !weekZero && !remZero {
			return false, time.Time{}
		}
		var untilMs int64
		switch {
		case fiveZero && weekZero:
			r5 := cmp.Or(pickFuture(q.FiveHourResetAtMs), pickFuture(q.ResetAtMs))
			rw := cmp.Or(pickFuture(q.WeeklyResetAtMs), pickFuture(q.ResetAtMs))
			untilMs = max(r5, rw)
		case fiveZero:
			untilMs = cmp.Or(pickFuture(q.FiveHourResetAtMs), pickFuture(q.ResetAtMs))
		case weekZero:
			untilMs = cmp.Or(pickFuture(q.WeeklyResetAtMs), pickFuture(q.ResetAtMs))
		default:
			untilMs = max(pickFuture(q.ResetAtMs), pickFuture(q.FiveHourResetAtMs), pickFuture(q.WeeklyResetAtMs))
		}
		if untilMs > nowMs {
			return true, time.UnixMilli(untilMs)
		}
	}
	return false, time.Time{}
}
