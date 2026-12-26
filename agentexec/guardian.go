package agentexec

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

// ErrGuardianDisabled is returned by EnsureNow when the node guardian is not enabled.
var ErrGuardianDisabled = errors.New("node guardian is disabled")

// TerminalSender is an optional HerdrAPI extension used to deliver a single
// post-failover handoff prompt without trailing newline (matching wrapup.go).
type TerminalSender interface {
	SendText(ctx context.Context, addr, text string) error
}

const (
	DefaultGuardianBackoffMin = 10 * time.Second
	DefaultGuardianBackoffMax = 300 * time.Second
	DefaultGuardianPoll       = 10 * time.Second
	guardianCols              = 200
	guardianRows              = 50
	claudePromptSuggestionEnv = "CLAUDE_CODE_ENABLE_PROMPT_SUGGESTION"

	guardianEnsureBudget     = 8 * time.Second
	guardianLaunchTimeout    = 2500 * time.Millisecond
	guardianMaxEnsureTries   = 3
	guardianEarlyCrashWindow = 30 * time.Second
	guardianFastRecheckDelay = 3 * time.Second
	guardianDefaultKillWait  = 2 * time.Second
	guardianDefaultSettle    = 2 * time.Second
)

func isClaudeLaunch(engine, bin string) bool {
	if claudeEngine(engine) {
		return true
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(bin)))
	return base == "claude" || base == "claude.exe"
}

func applyClaudeEnvDefaults(env map[string]string, engine, bin string) {
	if !isClaudeLaunch(engine, bin) {
		return
	}
	if _, set := env[claudePromptSuggestionEnv]; !set {
		env[claudePromptSuggestionEnv] = "false"
	}
}

// GuardianConfig configures the optional per-node Guardian agent lifecycle.
type GuardianConfig struct {
	Enabled               bool                `json:"enabled"`
	Mode                  string              `json:"mode,omitempty"`
	Engine                string              `json:"engine"`
	Profile               string              `json:"profile,omitempty"`
	Command               string              `json:"command,omitempty"`
	Args                  []string            `json:"args,omitempty"`
	Model                 string              `json:"model,omitempty"`
	Workdir               string              `json:"workdir,omitempty"`
	CharterFile           string              `json:"charter_file,omitempty"`
	Env                   map[string]string   `json:"env,omitempty"`
	AdoptSessionID        string              `json:"adopt_session_id,omitempty"`
	Fallbacks             []GuardianCandidate `json:"fallbacks,omitempty"`
	AutoPool              *bool               `json:"auto_pool,omitempty"`
	EngineOrder           []string            `json:"engine_order,omitempty"`
	BackoffMinMs          int64               `json:"backoff_min_ms,omitempty"`
	BackoffMaxMs          int64               `json:"backoff_max_ms,omitempty"`
	FailoverCooldownMinMs int64               `json:"failover_cooldown_min_ms,omitempty"`
	FailoverCooldownMaxMs int64               `json:"failover_cooldown_max_ms,omitempty"`
}

// ValidateGuardianConfig validates syntax, paths, backoff/cooldown bounds, and rejects DB env vars.
func ValidateGuardianConfig(g *GuardianConfig) error {
	return ValidateGuardianConfigForNode(g, false)
}

// GuardianOptions configures a GuardianManager.
type GuardianOptions struct {
	NodeName, Root, HerdrSocket, GatePath string
	Config                                *GuardianConfig
	Herdr                                 HerdrAPI
	AgentEngines                          map[string]string
	AgentEngineModels                     map[string][]string
	AgentEngineHomes                      map[string]string
	ZeroKeep                              bool
	LocalQuotas                           func() []proto.LocalQuotaBeat
	PollInterval                          time.Duration
	KillWaitMax                           time.Duration
	HandoffSettleDelay                    time.Duration
	HandoffSettleSet                      bool
	Now                                   func() time.Time
	OnChange                              func()
	Logf                                  func(format string, a ...any)
	ReadAgentTail                         func(agent, cwd string) string
}

type candidateCooldown struct {
	failures uint32
	until    time.Time
	reason   string
	lastErr  string
}

// GuardianManager supervises the per-node Guardian agent inside herdr-core with
// adopt-on-restart, multi-model automatic failover, per-candidate cooldowns,
// context handoff continuity, on-demand EnsureNow, and SIGHUP hot reload.
type GuardianManager struct {
	opts                                           GuardianOptions
	wakeCh                                         chan struct{}
	reconcileMu, mu                                sync.Mutex
	cfg                                            *GuardianConfig
	agentEngines                                   map[string]string
	agentEngineModels                              map[string][]string
	agentEngineHomes                               map[string]string
	beat                                           *proto.GuardianBeat
	terminalLocal                                  string
	activeEngine, activeModel, activeProfile       string
	activeHome, activeClaudeCfgDir, activeCodexDir string
	activeFallback                                 bool
	activeReason                                   string
	activeLaunchedAt                               time.Time
	activeSwitchGen                                uint64
	wakeActive, hadLive, fastRecheck               bool
	restarts, switches, failures                   uint32
	nextRetry                                      time.Time
	cooldowns                                      map[string]*candidateCooldown
}

func NewGuardianManager(opts GuardianOptions) *GuardianManager {
	if opts.NodeName = strings.TrimSpace(opts.NodeName); opts.NodeName == "" {
		h, _ := os.Hostname()
		opts.NodeName = cmp.Or(strings.SplitN(h, ".", 2)[0], "node")
	}
	opts.PollInterval = cmp.Or(opts.PollInterval, DefaultGuardianPoll)
	opts.KillWaitMax = cmp.Or(opts.KillWaitMax, guardianDefaultKillWait)
	if !opts.HandoffSettleSet && opts.HandoffSettleDelay == 0 {
		opts.HandoffSettleDelay = guardianDefaultSettle
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	m := &GuardianManager{
		opts:              opts,
		wakeCh:            make(chan struct{}, 1),
		agentEngines:      maps.Clone(opts.AgentEngines),
		agentEngineModels: cloneStringSliceMap(opts.AgentEngineModels),
		agentEngineHomes:  maps.Clone(opts.AgentEngineHomes),
		cooldowns:         map[string]*candidateCooldown{},
	}
	m.applyConfigLocked(opts.Config)
	return m
}

func cloneStringSliceMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = slices.Clone(v)
	}
	return out
}

func (m *GuardianManager) Beat() *proto.GuardianBeat {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.beat == nil {
		return nil
	}
	cp := *m.beat
	if cp.PID != nil {
		p := *cp.PID
		cp.PID = &p
	}
	cp.Candidates = slices.Clone(cp.Candidates)
	return &cp
}

func (m *GuardianManager) UpdateConfig(
	cfg *GuardianConfig,
	agentEngines map[string]string,
	agentEngineModels map[string][]string,
	agentEngineHomes map[string]string,
) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.agentEngines = maps.Clone(agentEngines)
	if agentEngineModels != nil {
		m.agentEngineModels = cloneStringSliceMap(agentEngineModels)
	}
	if agentEngineHomes != nil {
		m.agentEngineHomes = maps.Clone(agentEngineHomes)
	}
	m.applyConfigLocked(cfg)
	m.mu.Unlock()
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func cloneGuardianCfg(g *GuardianConfig) *GuardianConfig {
	if g == nil {
		return nil
	}
	cp := *g
	cp.Args, cp.Env = slices.Clone(g.Args), maps.Clone(g.Env)
	cp.EngineOrder = slices.Clone(g.EngineOrder)
	if g.AutoPool != nil {
		b := *g.AutoPool
		cp.AutoPool = &b
	}
	if len(g.Fallbacks) > 0 {
		cp.Fallbacks = make([]GuardianCandidate, len(g.Fallbacks))
		for i, fb := range g.Fallbacks {
			fb.Args, fb.Env = slices.Clone(fb.Args), maps.Clone(fb.Env)
			cp.Fallbacks[i] = fb
		}
	}
	return &cp
}

func (m *GuardianManager) poolLocked() GuardianPoolSnapshot {
	return ResolveGuardianCandidates(
		m.cfg, m.agentEngines, m.agentEngineModels, m.agentEngineHomes, m.opts.GatePath, m.opts.ZeroKeep,
	)
}

func (m *GuardianManager) poolStatsLocked(snap GuardianPoolSnapshot, now time.Time) (poolSize, healthy uint16, preview []string) {
	var quotas []proto.LocalQuotaBeat
	if m.opts.LocalQuotas != nil {
		quotas = m.opts.LocalQuotas()
	}
	poolSize = uint16(min(len(snap.Candidates), proto.MaxGuardianCandidates))
	for i, c := range snap.Candidates {
		if i < proto.MaxGuardianBeatCandidates {
			preview = append(preview, c.label())
		}
		if m.isCandidateCoolingLocked(c.key(), now) {
			continue
		}
		if ex, _ := quotaExhaustedForCandidate(c, quotas, now); ex {
			continue
		}
		healthy++
	}
	return poolSize, healthy, preview
}

func (m *GuardianManager) applyConfigLocked(cfg *GuardianConfig) {
	c := cloneGuardianCfg(cfg)
	m.cfg = c
	if c == nil {
		m.beat, m.failures, m.nextRetry, m.wakeActive = nil, 0, time.Time{}, false
		return
	}
	now := m.opts.Now()
	nowMs := now.UnixMilli()
	mode := guardianModeOf(c)
	snap := m.poolLocked()
	poolSize, healthy, preview := m.poolStatsLocked(snap, now)
	if m.beat != nil && c.Enabled && m.beat.State == proto.GuardianStateLive && m.terminalLocal != "" {
		m.beat.Enabled = true
		m.beat.Mode = mode
		m.beat.PrimaryEngine = c.Engine
		m.beat.PrimaryModel = c.Model
		if !m.activeFallback {
			m.activeEngine = cmp.Or(c.Engine, m.activeEngine)
			m.activeModel = cmp.Or(c.Model, m.activeModel)
			m.beat.Engine = m.activeEngine
			m.beat.Model = m.activeModel
		}
		m.beat.Switches = m.switches
		m.beat.PoolSize = poolSize
		m.beat.HealthyCandidates = healthy
		m.beat.Candidates = preview
		m.beat.UpdatedAtMs = nowMs
		return
	}
	m.failures, m.nextRetry = 0, time.Time{}
	initState := proto.GuardianStateDisabled
	if c.Enabled {
		if mode == proto.GuardianModeOnDemand && !m.wakeActive {
			initState = proto.GuardianStateStandby
		} else {
			initState = proto.GuardianStateStarting
		}
	}
	m.beat = &proto.GuardianBeat{
		Enabled:           c.Enabled,
		State:             initState,
		Mode:              mode,
		Engine:            c.Engine,
		Model:             c.Model,
		PrimaryEngine:     c.Engine,
		PrimaryModel:      c.Model,
		Switches:          m.switches,
		PoolSize:          poolSize,
		HealthyCandidates: healthy,
		Candidates:        preview,
		Restarts:          m.restarts,
		UpdatedAtMs:       nowMs,
	}
	if c.Enabled {
		m.beat.AgentID = "agent_guardian_" + m.opts.NodeName
		m.beat.SessionID = "session_guardian_" + m.opts.NodeName
	}
}

func (m *GuardianManager) Run(ctx context.Context) {
	for m != nil && ctx.Err() == nil {
		m.mu.Lock()
		enabled, wait := m.cfg != nil && m.cfg.Enabled, m.opts.PollInterval
		if m.fastRecheck && guardianFastRecheckDelay < wait {
			wait = guardianFastRecheckDelay
			m.fastRecheck = false
		}
		if rem := m.nextRetry.Sub(m.opts.Now()); !m.nextRetry.IsZero() && rem > 0 && rem < wait {
			wait = rem
		}
		m.mu.Unlock()
		if !enabled {
			select {
			case <-ctx.Done():
				return
			case <-m.wakeCh:
			}
			continue
		}
		_, _ = m.reconcile(ctx, false)
		t := time.NewTimer(max(wait, 20*time.Millisecond))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-m.wakeCh:
			t.Stop()
		case <-t.C:
		}
	}
}

func (m *GuardianManager) EnsureNow(ctx context.Context) (proto.GuardianBeat, error) {
	if m == nil {
		return proto.GuardianBeat{Enabled: false, State: proto.GuardianStateDisabled}, ErrGuardianDisabled
	}
	rctx, cancel := context.WithTimeout(ctx, guardianEnsureBudget)
	defer cancel()
	return m.reconcile(rctx, true)
}

func (m *GuardianManager) activeKeyLocked() string {
	prof := m.activeProfile
	if prof == "" {
		prof = "default"
	}
	return m.activeEngine + "\x00" + m.activeModel + "\x00" + prof
}

func (m *GuardianManager) isCandidateCoolingLocked(key string, now time.Time) bool {
	cd := m.cooldowns[key]
	return cd != nil && now.Before(cd.until)
}

func (m *GuardianManager) recordCooldownLocked(cfg *GuardianConfig, key, reason, errMsg string, retryAfter time.Duration, retryTrusted bool, now time.Time) time.Duration {
	cd := m.cooldowns[key]
	if cd == nil {
		cd = &candidateCooldown{}
		m.cooldowns[key] = cd
	}
	cd.failures++
	cd.reason = reason
	cd.lastErr = truncateGuardianErr(errMsg)
	minD := cmp.Or(time.Duration(cfg.FailoverCooldownMinMs)*time.Millisecond, DefaultGuardianCooldownMin)
	maxD := cmp.Or(time.Duration(cfg.FailoverCooldownMaxMs)*time.Millisecond, DefaultGuardianCooldownMax)
	var delay time.Duration
	if retryTrusted && retryAfter > 0 {
		delay = min(max(retryAfter, 5*time.Second), max(maxD, minD))
	} else {
		delay = min(max(minD<<min(cd.failures-1, 16), minD), max(maxD, minD))
	}
	cd.until = now.Add(delay)
	return delay
}

func (m *GuardianManager) clearCooldownLocked(key string) {
	delete(m.cooldowns, key)
}

func (m *GuardianManager) earliestCooldownLocked(snap GuardianPoolSnapshot, now time.Time) time.Time {
	var best time.Time
	var quotas []proto.LocalQuotaBeat
	if m.opts.LocalQuotas != nil {
		quotas = m.opts.LocalQuotas()
	}
	for _, c := range snap.Candidates {
		if cd := m.cooldowns[c.key()]; cd != nil && cd.until.After(now) {
			if best.IsZero() || cd.until.Before(best) {
				best = cd.until
			}
		}
		if ex, until := quotaExhaustedForCandidate(c, quotas, now); ex && until.After(now) {
			if best.IsZero() || until.Before(best) {
				best = until
			}
		}
	}
	return best
}

func (m *GuardianManager) nextHealthyCandidateLocked(snap GuardianPoolSnapshot, excludeKey string, quotas []proto.LocalQuotaBeat, now time.Time) (resolvedGuardianCandidate, bool) {
	for _, c := range snap.Candidates {
		if excludeKey != "" && c.key() == excludeKey {
			continue
		}
		if m.isCandidateCoolingLocked(c.key(), now) {
			continue
		}
		if ex, _ := quotaExhaustedForCandidate(c, quotas, now); ex {
			continue
		}
		return c, true
	}
	return resolvedGuardianCandidate{}, false
}

func (m *GuardianManager) selectLaunchCandidatesLocked(snap GuardianPoolSnapshot, force bool, quotas []proto.LocalQuotaBeat, now time.Time) []resolvedGuardianCandidate {
	var healthy, cooling []resolvedGuardianCandidate
	for _, c := range snap.Candidates {
		if ex, _ := quotaExhaustedForCandidate(c, quotas, now); ex {
			continue
		}
		if m.isCandidateCoolingLocked(c.key(), now) {
			cooling = append(cooling, c)
			continue
		}
		healthy = append(healthy, c)
	}
	if len(healthy) > 0 || !force {
		return healthy
	}
	slices.SortFunc(cooling, func(a, b resolvedGuardianCandidate) int {
		ua, ub := m.cooldowns[a.key()].until, m.cooldowns[b.key()].until
		return ua.Compare(ub)
	})
	return cooling
}

func (m *GuardianManager) reconcile(ctx context.Context, force bool) (proto.GuardianBeat, error) {
	m.reconcileMu.Lock()
	defer m.reconcileMu.Unlock()
	m.mu.Lock()
	if force && m.cfg != nil && m.cfg.Enabled {
		m.failures, m.nextRetry, m.wakeActive = 0, time.Time{}, true
	}
	cfg := cloneGuardianCfg(m.cfg)
	engines := maps.Clone(m.agentEngines)
	models := cloneStringSliceMap(m.agentEngineModels)
	homes := maps.Clone(m.agentEngineHomes)
	curTerm, nextRetry, wakeActive := m.terminalLocal, m.nextRetry, m.wakeActive
	m.mu.Unlock()
	if cfg == nil || !cfg.Enabled {
		return proto.GuardianBeat{Enabled: false, State: proto.GuardianStateDisabled}, ErrGuardianDisabled
	}
	snap := ResolveGuardianCandidates(cfg, engines, models, homes, m.opts.GatePath, m.opts.ZeroKeep)
	var quotas []proto.LocalQuotaBeat
	if m.opts.LocalQuotas != nil {
		quotas = m.opts.LocalQuotas()
	}
	degrade := func(err error, reason string) (proto.GuardianBeat, error) {
		return m.commitBeatFull(cfg, snap, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", reason, err, false), err
	}
	client := m.herdrClient()
	if client == nil {
		return degrade(fmt.Errorf("%w: no herdr-core socket found", ErrHerdrUnavailable), proto.GuardianFallbackReasonLaunchFailed)
	}
	now := m.opts.Now()
	var prevExitCause string
	if curTerm != "" {
		info, gerr := client.GetTerminal(ctx, curTerm)
		if gerr == nil && info.Alive {
			return m.assessOrFailoverPane(ctx, client, cfg, snap, quotas, engines, curTerm, nil, info), nil
		}
		if gerr != nil && !IsNotFound(gerr) {
			return degrade(gerr, "")
		}
		prevExitCause = m.handleExitedPaneLocked(cfg, snap, info, now)
	}
	if lister, ok := client.(LabeledLister); ok {
		panes, lerr := lister.ListTerminalLabels(ctx)
		if lerr != nil {
			return degrade(lerr, "")
		}
		if addr, labels, info, ok := m.findLiveGuardianPane(ctx, client, panes, cfg.AdoptSessionID); ok {
			m.adoptPaneState(cfg, labels, homes, now)
			return m.assessOrFailoverPane(ctx, client, cfg, snap, quotas, engines, addr, labels, info), nil
		}
	}
	if guardianModeOf(cfg) == proto.GuardianModeOnDemand && !wakeActive && !force && prevExitCause == "" {
		return m.commitStandbyBeat(cfg, snap, now), nil
	}
	if prevExitCause == "" && !force && !nextRetry.IsZero() && now.Before(nextRetry) {
		if b := m.Beat(); b != nil {
			return *b, nil
		}
		return proto.GuardianBeat{Enabled: true, State: proto.GuardianStateDegraded, Mode: guardianModeOf(cfg)}, nil
	}
	if guardianModeOf(cfg) == proto.GuardianModeOnDemand && !m.isWakeActive() && prevExitCause == "clean_standby" {
		return m.commitStandbyBeat(cfg, snap, now), nil
	}
	return m.launchFromPool(ctx, client, cfg, snap, quotas, engines, force, "", "", "", "", prevExitCause == proto.GuardianFallbackReasonProcessCrashed)
}

func (m *GuardianManager) herdrClient() HerdrAPI {
	if m.opts.Herdr != nil {
		return m.opts.Herdr
	}
	sock := m.opts.HerdrSocket
	if cands := DiscoverHerdrSockets(os.Environ()); sock == "" && len(cands) > 0 {
		sock = cands[0]
	}
	if sock == "" {
		return nil
	}
	return NewHerdrClient(sock)
}

func (m *GuardianManager) isWakeActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wakeActive
}

func (m *GuardianManager) handleExitedPaneLocked(cfg *GuardianConfig, snap GuardianPoolSnapshot, info agentobs.HerdrTerminalInfo, now time.Time) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	uptime := time.Duration(0)
	if !m.activeLaunchedAt.IsZero() {
		uptime = now.Sub(m.activeLaunchedAt)
	}
	cleanOnDemandExit := guardianModeOf(cfg) == proto.GuardianModeOnDemand &&
		uptime >= guardianEarlyCrashWindow &&
		info.Exit != nil && *info.Exit == 0 && info.Signal == nil
	m.terminalLocal, m.hadLive = "", true
	if cleanOnDemandExit {
		m.wakeActive = false
		return "clean_standby"
	}
	reason := proto.GuardianFallbackReasonProcessCrashed
	// Record per-candidate failover cooldown only when backup candidates exist;
	// a single-candidate guardian relies on the regular restart backoff so its
	// first self-heal respawn is immediate instead of stalling for 60s.
	if len(snap.Candidates) > 1 && uptime < guardianEarlyCrashWindow && m.activeEngine != "" {
		m.recordCooldownLocked(cfg, m.activeKeyLocked(), reason, fmt.Sprintf("guardian exited after %s", uptime.Round(time.Millisecond)), 0, false, now)
	}
	if m.beat != nil {
		m.beat.State, m.beat.PID, m.beat.TerminalLocal, m.beat.UpdatedAtMs = proto.GuardianStateRestarting, nil, "", now.UnixMilli()
	}
	return reason
}

func (m *GuardianManager) adoptPaneState(cfg *GuardianConfig, labels map[string]string, homes map[string]string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	eng := cmp.Or(labels["spawn_engine"], m.activeEngine, cfg.Engine)
	model := cmp.Or(labels["spawn_model"], m.activeModel, cfg.Model)
	home, claudeCfg, codexDir := resolveGuardianEngineHome(eng, cfg.Profile, homes)
	m.activeEngine, m.activeModel = eng, model
	m.activeHome, m.activeClaudeCfgDir, m.activeCodexDir = home, claudeCfg, codexDir
	if fb, ok := labels["spawn_guardian_fallback"]; ok {
		m.activeFallback = fb == "true"
	} else {
		m.activeFallback = (cfg.Engine != "" && eng != cfg.Engine) || (cfg.Model != "" && model != cfg.Model)
	}
	if r := labels["spawn_guardian_reason"]; r != "" && proto.ValidGuardianFallbackReason(r) {
		m.activeReason = r
	} else if !m.activeFallback {
		m.activeReason = ""
	}
	if m.activeLaunchedAt.IsZero() {
		m.activeLaunchedAt = now
	}
	m.wakeActive = true
}

func (m *GuardianManager) findLiveGuardianPane(ctx context.Context, client HerdrAPI, panes []LabeledTerminal, adoptID string) (string, map[string]string, agentobs.HerdrTerminalInfo, bool) {
	sorted := slices.Clone(panes)
	slices.SortFunc(sorted, func(a, b LabeledTerminal) int { return cmp.Compare(a.Address, b.Address) })
	check := func(match func(map[string]string) bool) (string, map[string]string, agentobs.HerdrTerminalInfo, bool) {
		for _, p := range sorted {
			if isLocalTerminalAddr(p.Address) && match(p.Labels) {
				if info, err := client.GetTerminal(ctx, p.Address); err == nil && info.Alive {
					return p.Address, p.Labels, info, true
				}
			}
		}
		return "", nil, agentobs.HerdrTerminalInfo{}, false
	}
	if adoptID != "" {
		if a, l, info, ok := check(func(l map[string]string) bool {
			ws := l[herdrWorkspaceLabel]
			return ws == adoptID || strings.HasPrefix(ws, adoptID+":") || l["spawn_session_id"] == adoptID || l["spawn_agent_id"] == adoptID
		}); ok {
			return a, l, info, true
		}
	}
	return check(func(l map[string]string) bool {
		return l["spawn_role"] == "node_guardian" && l["spawn_node"] == m.opts.NodeName
	})
}

func (m *GuardianManager) readPaneTail(agent, cwd, home, claudeCfg, codexDir string, minMod time.Time) string {
	if m.opts.ReadAgentTail != nil {
		return m.opts.ReadAgentTail(agent, cwd)
	}
	return readAgentTailScoped(agent, cwd, home, claudeCfg, codexDir, minMod)
}

func (m *GuardianManager) assessOrFailoverPane(
	ctx context.Context,
	client HerdrAPI,
	cfg *GuardianConfig,
	snap GuardianPoolSnapshot,
	quotas []proto.LocalQuotaBeat,
	engines map[string]string,
	addr string,
	labels map[string]string,
	info agentobs.HerdrTerminalInfo,
) proto.GuardianBeat {
	// Always pass lines=0 to ReadTerminal so herdr-core reads only the visible
	// viewport and never triggers alt-screen scroll stitch input locks.
	screen := ""
	if client != nil {
		readCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		if raw, err := client.ReadTerminal(readCtx, addr, 0); err == nil {
			screen = raw
		}
		cancel()
	}
	m.mu.Lock()
	eng := cmp.Or(m.activeEngine, cfg.Engine)
	model := cmp.Or(m.activeModel, cfg.Model)
	home, claudeCfg, codexDir := m.activeHome, m.activeClaudeCfgDir, m.activeCodexDir
	minMod := m.activeLaunchedAt
	activeKey := m.activeKeyLocked()
	activeCand := resolvedGuardianCandidate{engine: eng, model: model, profile: m.activeProfile}
	m.mu.Unlock()
	if eng == "" && len(snap.Candidates) > 0 {
		eng, model = snap.Candidates[0].engine, snap.Candidates[0].model
		activeCand = snap.Candidates[0]
		activeKey = activeCand.key()
	}
	workdir := cmp.Or(cfg.Workdir, filepath.Join(m.opts.Root, "guardian"))
	rawTail := m.readPaneTail(eng, workdir, home, claudeCfg, codexDir, minMod)
	_, st, actPtr := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: uint32(max(info.PID, 0)), Cwd: workdir, Title: info.Title,
		KnownAgent: eng, ScreenText: screen,
		ReadAgentTail: func(string, string) string { return rawTail },
	})
	act := ""
	if actPtr != nil {
		act = *actPtr
	}
	now := m.opts.Now()
	quotaEx, quotaUntil := quotaExhaustedForCandidate(activeCand, quotas, now)
	apiFault := st == "blocked" && strings.HasPrefix(act, "API 故障")
	if !apiFault && !quotaEx {
		m.mu.Lock()
		m.clearCooldownLocked(activeKey)
		m.mu.Unlock()
		return m.commitBeatFull(cfg, snap, proto.GuardianStateLive, addr, labels, info, act, "", nil, false)
	}
	reason, retryAfter, retryTrusted := proto.GuardianFallbackReasonQuotaExhausted, time.Until(quotaUntil), quotaUntil.After(now)
	faultDesc := "local quota exhausted"
	if apiFault {
		reason, retryAfter, retryTrusted = classifyGuardianAPIFault(screen, rawTail, m.opts.Now)
		faultDesc = "guardian api blocked: " + act
	}
	m.mu.Lock()
	m.recordCooldownLocked(cfg, activeKey, reason, faultDesc, retryAfter, retryTrusted, now)
	nextCand, hasNext := m.nextHealthyCandidateLocked(snap, activeKey, quotas, now)
	m.mu.Unlock()
	if !hasNext {
		// Single candidate or all backups exhausted: keep the live pane intact
		// and report degraded honestly (no kill/respawn storm).
		return m.commitBeatFull(cfg, snap, proto.GuardianStateDegraded, addr, labels, info, act, reason, errors.New(faultDesc), false)
	}
	prevLabel := activeCand.label()
	handoffPath, herr := writeGuardianHandoff(workdir, m.opts.NodeName, prevLabel, nextCand.label(), reason, faultDesc, act, screen, rawTail, now)
	if herr != nil {
		m.opts.Logf("guardian: handoff write failed: %v", herr)
		handoffPath = ""
	}
	if err := m.stopPaneAndConfirm(ctx, client, addr); err != nil {
		return m.commitBeatFull(cfg, snap, proto.GuardianStateDegraded, addr, labels, info, act, reason, err, false)
	}
	m.mu.Lock()
	m.terminalLocal, m.hadLive = "", true
	m.mu.Unlock()
	beat, _ := m.launchFromPool(ctx, client, cfg, snap, quotas, engines, false, reason, prevLabel, handoffPath, nextCand.key(), true)
	return beat
}

func (m *GuardianManager) stopPaneAndConfirm(ctx context.Context, client HerdrAPI, addr string) error {
	if err := client.KillTerminal(ctx, addr); err != nil && !IsNotFound(err) {
		return fmt.Errorf("kill guardian %s: %w", addr, err)
	}
	deadline := time.Now().Add(m.opts.KillWaitMax)
	wait := 15 * time.Millisecond
	for {
		info, err := client.GetTerminal(ctx, addr)
		if IsNotFound(err) || (err == nil && !info.Alive) {
			if rm, ok := client.(TerminalRemover); ok {
				_ = rm.RemoveTerminal(ctx, addr)
			}
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("previous guardian pane %s did not exit after kill", addr)
		}
		t := time.NewTimer(min(wait, time.Until(deadline)))
		select {
		case <-ctx.Done():
			t.Stop()
			return fmt.Errorf("previous guardian pane %s exit wait canceled", addr)
		case <-t.C:
		}
		wait = min(wait*2, 200*time.Millisecond)
	}
}

func (m *GuardianManager) launchFromPool(
	ctx context.Context,
	client HerdrAPI,
	cfg *GuardianConfig,
	snap GuardianPoolSnapshot,
	quotas []proto.LocalQuotaBeat,
	engines map[string]string,
	force bool,
	switchReason, prevLabel, handoffPath, preferKey string,
	isSwitch bool,
) (proto.GuardianBeat, error) {
	if err := ValidateGuardianConfigForNode(cfg, m.opts.ZeroKeep); err != nil {
		return m.commitBeatFull(cfg, snap, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", proto.GuardianFallbackReasonLaunchFailed, err, false), err
	}
	now := m.opts.Now()
	m.mu.Lock()
	cands := m.selectLaunchCandidatesLocked(snap, force, quotas, now)
	m.mu.Unlock()
	if preferKey != "" {
		if idx := slices.IndexFunc(cands, func(c resolvedGuardianCandidate) bool { return c.key() == preferKey }); idx > 0 {
			pref := cands[idx]
			cands = append([]resolvedGuardianCandidate{pref}, slices.Delete(cands, idx, idx+1)...)
		}
	}
	if len(cands) == 0 {
		err := errors.New("all guardian model candidates are cooling or quota-exhausted")
		allQuota := len(snap.Candidates) > 0
		m.mu.Lock()
		fallbackReason := cmp.Or(switchReason, proto.GuardianFallbackReasonQuotaExhausted)
		for _, c := range snap.Candidates {
			if ex, _ := quotaExhaustedForCandidate(c, quotas, now); !ex {
				allQuota = false
				if cd := m.cooldowns[c.key()]; cd != nil && cd.reason != "" {
					fallbackReason = cmp.Or(switchReason, cd.reason)
					break
				}
			}
		}
		if allQuota && switchReason == "" {
			fallbackReason = proto.GuardianFallbackReasonQuotaExhausted
		}
		earliest := m.earliestCooldownLocked(snap, now)
		if !earliest.IsZero() {
			m.nextRetry = earliest
		}
		m.mu.Unlock()
		return m.commitBeatFull(cfg, snap, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", fallbackReason, err, false), err
	}
	node := m.opts.NodeName
	workdir := cmp.Or(cfg.Workdir, filepath.Join(m.opts.Root, "guardian"))
	charterPath, err := ensureGuardianCharter(workdir, cfg.CharterFile, node)
	if err != nil {
		return m.commitBeatFull(cfg, snap, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", proto.GuardianFallbackReasonLaunchFailed, err, false), err
	}
	agentID, sessionID := "agent_guardian_"+node, "session_guardian_"+node
	maxTries := len(cands)
	if force && maxTries > guardianMaxEnsureTries {
		maxTries = guardianMaxEnsureTries
	}
	var lastErr error
	lastReason := cmp.Or(switchReason, proto.GuardianFallbackReasonLaunchFailed)
	for i := 0; i < maxTries; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		cand := cands[i]
		fallback := !cand.primary || isSwitch && i > 0 || (cfg.Engine != "" && cand.engine != cfg.Engine) || (cfg.Model != "" && cand.model != cfg.Model)
		reason := ""
		if fallback {
			reason = cmp.Or(switchReason, lastReason)
		}
		argv, env, berr := buildGuardianLaunch(cfg, cand, engines, m.opts.GatePath, m.opts.ZeroKeep, node, charterPath, handoffPath, agentID, sessionID)
		if berr != nil {
			lastErr, lastReason = berr, proto.GuardianFallbackReasonLaunchFailed
			m.mu.Lock()
			m.recordCooldownLocked(cfg, cand.key(), lastReason, berr.Error(), 0, false, m.opts.Now())
			m.mu.Unlock()
			continue
		}
		labels := map[string]string{
			"spawn_owner": "spawn", "spawn_role": "node_guardian", "spawn_node": node,
			"spawn_agent_id": agentID, "spawn_session_id": sessionID,
			"spawn_terminal": "guardian-" + sanitizeLocal(node), "spawn_workspace": agentID + ":" + workdir,
			"spawn_engine": cand.engine, "spawn_model": cand.model,
			"spawn_guardian_fallback": fmt.Sprintf("%t", fallback),
		}
		if reason != "" {
			labels["spawn_guardian_reason"] = reason
		}
		runCtx, runCancel := context.WithTimeout(ctx, guardianLaunchTimeout)
		addr, rerr := client.RunTerminal(runCtx, RunTerminalReq{Argv: argv, Cwd: workdir, Cols: guardianCols, Rows: guardianRows, Labels: labels, Env: env})
		runCancel()
		if rerr != nil {
			lastErr, lastReason = rerr, proto.GuardianFallbackReasonLaunchFailed
			m.mu.Lock()
			m.recordCooldownLocked(cfg, cand.key(), lastReason, rerr.Error(), 0, false, m.opts.Now())
			m.mu.Unlock()
			continue
		}
		state, info, gerr := proto.GuardianStateStarting, agentobs.HerdrTerminalInfo{}, error(nil)
		if info, gerr = client.GetTerminal(ctx, addr); gerr == nil && info.Alive {
			state = proto.GuardianStateLive
		}
		m.mu.Lock()
		switched := (isSwitch || (m.hadLive && prevLabel != "" && prevLabel != cand.label()) || fallback) && (m.activeEngine != cand.engine || m.activeModel != cand.model)
		if switched && prevLabel != "" {
			m.switches++
		}
		m.activeSwitchGen++
		gen := m.activeSwitchGen
		m.activeEngine, m.activeModel, m.activeProfile = cand.engine, cand.model, cand.profile
		m.activeHome, m.activeClaudeCfgDir, m.activeCodexDir = cand.home, cand.claudeConfigDir, cand.codexDir
		m.activeFallback, m.activeReason = fallback, reason
		m.activeLaunchedAt = m.opts.Now()
		m.fastRecheck = true
		m.wakeActive = true
		m.clearCooldownLocked(cand.key())
		m.mu.Unlock()
		res := m.commitBeatFull(cfg, snap, state, addr, labels, info, "", reason, nil, true)
		m.opts.Logf("guardian: launched %s on %s (engine=%s model=%s fallback=%v state=%s restarts=%d switches=%d)",
			addr, node, cand.engine, cand.model, fallback, state, res.Restarts, res.Switches)
		if handoffPath != "" {
			m.scheduleHandoffPrompt(client, addr, gen, charterPath, handoffPath)
		}
		return res, nil
	}
	if lastErr == nil {
		lastErr = errors.New("failed to launch any guardian candidate")
	}
	return m.commitBeatFull(cfg, snap, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", lastReason, lastErr, false), lastErr
}

func (m *GuardianManager) scheduleHandoffPrompt(client HerdrAPI, addr string, gen uint64, charterPath, handoffPath string) {
	sender, ok := client.(TerminalSender)
	if !ok {
		return
	}
	// herdr terminal.send appends the submit key itself; omit trailing newline (wrapup.go).
	prompt := fmt.Sprintf("Read %s and %s to continue as the node guardian with full context, then stand by.", charterPath, handoffPath)
	delay := m.opts.HandoffSettleDelay
	go func() {
		if delay > 0 {
			t := time.NewTimer(delay)
			<-t.C
		}
		m.mu.Lock()
		stillSame := m.terminalLocal == addr && m.activeSwitchGen == gen
		m.mu.Unlock()
		if !stillSame {
			return
		}
		hctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if info, err := client.GetTerminal(hctx, addr); err != nil || !info.Alive {
			return
		}
		if err := sender.SendText(hctx, addr, prompt); err != nil {
			m.opts.Logf("guardian: handoff prompt send to %s failed: %v", addr, err)
		}
	}()
}

func (m *GuardianManager) commitStandbyBeat(cfg *GuardianConfig, snap GuardianPoolSnapshot, now time.Time) proto.GuardianBeat {
	m.mu.Lock()
	node := m.opts.NodeName
	prevState, agentID, sessionID := "", "agent_guardian_"+node, "session_guardian_"+node
	if m.beat != nil {
		prevState = m.beat.State
		agentID = cmp.Or(m.beat.AgentID, agentID)
		sessionID = cmp.Or(m.beat.SessionID, sessionID)
	}
	poolSize, healthy, preview := m.poolStatsLocked(snap, now)
	m.beat = &proto.GuardianBeat{
		Enabled: true, State: proto.GuardianStateStandby, Mode: guardianModeOf(cfg),
		AgentID: agentID, SessionID: sessionID, Engine: cfg.Engine, Model: cfg.Model,
		PrimaryEngine: cfg.Engine, PrimaryModel: cfg.Model,
		Switches: m.switches, PoolSize: poolSize, HealthyCandidates: healthy, Candidates: preview,
		Restarts: m.restarts, Activity: "待命", UpdatedAtMs: now.UnixMilli(),
	}
	res := *m.beat
	res.Candidates = slices.Clone(res.Candidates)
	m.mu.Unlock()
	if prevState != proto.GuardianStateStandby && m.opts.OnChange != nil {
		m.opts.OnChange()
	}
	return res
}

func truncateGuardianErr(s string) string {
	return agentobs.TruncateUTF8(agentobs.RedactString(s), proto.MaxGuardianErrorLen-16)
}

func (m *GuardianManager) commitBeatFull(
	cfg *GuardianConfig,
	snap GuardianPoolSnapshot,
	state, addr string,
	labels map[string]string,
	info agentobs.HerdrTerminalInfo,
	derivedAct, fallbackReason string,
	cause error,
	spawned bool,
) proto.GuardianBeat {
	var pidPtr *uint32
	act, errMsg := "", ""
	if info.Alive && info.PID > 0 {
		u := uint32(info.PID)
		pidPtr = &u
	}
	if cause != nil {
		errMsg = truncateGuardianErr(cause.Error())
		if derivedAct != "" {
			act = sanitizeActivity(derivedAct)
		}
	} else {
		if derivedAct == "" {
			_, _, a := deriveTerminalStatusAndActivity(statusInput{Alive: true, Title: info.Title, KnownAgent: cmp.Or(m.activeEngine, cfg.Engine)})
			if a != nil {
				derivedAct = *a
			}
		}
		act = sanitizeActivity(cmp.Or(derivedAct, "待命"))
	}
	m.mu.Lock()
	node, now, delay := m.opts.NodeName, m.opts.Now(), time.Duration(0)
	prevState, prevAddr, prevErr, prevModel, agentID, sessionID := "", "", "", "", "agent_guardian_"+node, "session_guardian_"+node
	if m.beat != nil {
		prevState, prevAddr, prevErr, prevModel = m.beat.State, m.beat.TerminalLocal, m.beat.LastError, m.beat.Model
		agentID, sessionID = cmp.Or(m.beat.AgentID, agentID), cmp.Or(m.beat.SessionID, sessionID)
	}
	if state == proto.GuardianStateDegraded && !info.Alive {
		m.failures++
		minD := cmp.Or(time.Duration(cfg.BackoffMinMs)*time.Millisecond, DefaultGuardianBackoffMin)
		maxD := cmp.Or(time.Duration(cfg.BackoffMaxMs)*time.Millisecond, DefaultGuardianBackoffMax)
		delay = min(max(minD<<min(m.failures-1, 20), minD), max(maxD, minD))
		earliest := m.earliestCooldownLocked(snap, now)
		next := now.Add(delay)
		if !earliest.IsZero() && earliest.After(now) && earliest.Before(next) {
			next = earliest
		}
		m.nextRetry, addr, sessionID = next, m.terminalLocal, cmp.Or(cfg.AdoptSessionID, sessionID)
	} else {
		if spawned && m.hadLive {
			m.restarts++
		}
		if labels != nil {
			agentID = cmp.Or(labels["spawn_agent_id"], "agent_guardian_"+node)
			sessionID = cmp.Or(labels["spawn_session_id"], cfg.AdoptSessionID, "session_guardian_"+node)
		}
		m.terminalLocal, m.hadLive, m.failures, m.nextRetry = addr, true, 0, time.Time{}
	}
	curEng := cmp.Or(m.activeEngine, cfg.Engine)
	curModel := cmp.Or(m.activeModel, cfg.Model)
	fb := m.activeFallback
	reason := m.activeReason
	if fallbackReason != "" && (fb || state == proto.GuardianStateDegraded) {
		reason = fallbackReason
	} else if !fb && state != proto.GuardianStateDegraded {
		reason = ""
	}
	poolSize, healthy, preview := m.poolStatsLocked(snap, now)
	m.beat = &proto.GuardianBeat{
		Enabled: true, State: state, Mode: guardianModeOf(cfg),
		AgentID: agentID, SessionID: sessionID, TerminalLocal: addr,
		Engine: curEng, Model: curModel,
		PrimaryEngine: cfg.Engine, PrimaryModel: cfg.Model,
		Fallback: fb, FallbackReason: reason,
		Switches: m.switches, PoolSize: poolSize, HealthyCandidates: healthy, Candidates: preview,
		PID: pidPtr, Restarts: m.restarts, LastError: errMsg, Activity: act, UpdatedAtMs: now.UnixMilli(),
	}
	res := *m.beat
	res.Candidates = slices.Clone(res.Candidates)
	m.mu.Unlock()
	if state == proto.GuardianStateDegraded && (prevState != state || prevErr != errMsg) {
		if delay > 0 {
			m.opts.Logf("guardian: degraded (%s); retry in %s", errMsg, delay.Round(time.Millisecond))
		} else {
			m.opts.Logf("guardian: degraded (%s)", errMsg)
		}
	}
	if (spawned || prevState != state || prevAddr != addr || prevErr != errMsg || prevModel != curModel) && m.opts.OnChange != nil {
		m.opts.OnChange()
	}
	return res
}

func ensureGuardianCharter(workdir, charterFile, nodeName string) (string, error) {
	if err := os.MkdirAll(workdir, 0o700); err != nil {
		return "", fmt.Errorf("guardian workdir: %w", err)
	}
	target := filepath.Join(workdir, "CHARTER.md")
	if _, err := os.Stat(target); err == nil || !errors.Is(err, os.ErrNotExist) {
		return target, err
	}
	content := []byte(fmt.Sprintf("# Node Guardian Charter (%s)\n\n- Node: %s (%s/%s)\n- Duties: check disk, memory, systemd, spawn-node, spawn-hc, and local workers; diagnose and repair node issues on demand.\n- Rules: zero destructive recursive deletes (never rm -rf); zero plaintext secrets or DB credentials.\n", nodeName, nodeName, runtime.GOOS, runtime.GOARCH))
	if charterFile != "" && filepath.Clean(charterFile) != filepath.Clean(target) {
		var err error
		if content, err = os.ReadFile(charterFile); err != nil {
			return "", fmt.Errorf("guardian charter_file: %w", err)
		}
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return target, nil
	} else if err != nil {
		return "", err
	}
	_, werr := f.Write(content)
	return target, cmp.Or(werr, f.Close())
}

func writeGuardianHandoff(workdir, nodeName, prevModel, nextModel, reason, faultDesc, act, screen, rawTail string, now time.Time) (string, error) {
	if err := os.MkdirAll(workdir, 0o700); err != nil {
		return "", err
	}
	var tailLines []string
	for _, src := range []string{screen, rawTail} {
		for _, ln := range strings.Split(stripANSI(src), "\n") {
			if t := strings.TrimSpace(agentobs.RedactString(ln)); t != "" {
				tailLines = append(tailLines, t)
			}
		}
	}
	if len(tailLines) > 24 {
		tailLines = tailLines[len(tailLines)-24:]
	}
	body := fmt.Sprintf("# Guardian Failover Handoff (%s)\n\n- Timestamp: %s\n- Continuity: EngineOrModelChanged\n- Previous: %s\n- Active: %s\n- Reason: %s\n- Diagnostic: %s\n- Last activity: %s\n- Charter: %s\n\n## Recent Redacted Context\n```\n%s\n```\n",
		nodeName, now.UTC().Format(time.RFC3339),
		prevModel, nextModel, reason,
		agentobs.TruncateUTF8(agentobs.RedactString(faultDesc), 240),
		agentobs.TruncateUTF8(agentobs.RedactString(act), 120),
		filepath.Join(workdir, "CHARTER.md"),
		strings.Join(tailLines, "\n"),
	)
	if len(body) > maxGuardianHandoffBytes {
		body = agentobs.TruncateUTF8(body, maxGuardianHandoffBytes)
	}
	target := filepath.Join(workdir, "HANDOFF.md")
	tmp := target + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	_, werr := f.WriteString(body)
	if err = cmp.Or(werr, f.Close()); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return target, nil
}
