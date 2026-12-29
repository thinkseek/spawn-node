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

var ErrGuardianDisabled = errors.New("node guardian is disabled")

type TerminalSender interface {
	SendText(ctx context.Context, addr, text string) error
}

const (
	DefaultGuardianBackoffMin  = 10 * time.Second
	DefaultGuardianBackoffMax  = 300 * time.Second
	DefaultGuardianPoll        = 10 * time.Second
	guardianCols, guardianRows = 200, 50
	claudePromptSuggestionEnv  = "CLAUDE_CODE_ENABLE_PROMPT_SUGGESTION"
	guardianEnsureBudget       = 8 * time.Second
	guardianLaunchTimeout      = 2500 * time.Millisecond
	guardianMaxEnsureTries     = 3
	guardianEarlyCrashWindow   = 30 * time.Second
	guardianFastRecheckDelay   = 3 * time.Second
	guardianDefaultKillWait    = 2 * time.Second
	guardianDefaultSettle      = 2 * time.Second
)

func applyClaudeEnvDefaults(env map[string]string, engine, bin string) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(bin)))
	if claudeEngine(engine) || base == "claude" || base == "claude.exe" {
		if _, set := env[claudePromptSuggestionEnv]; !set {
			env[claudePromptSuggestionEnv] = "false"
		}
	}
}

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

func ValidateGuardianConfig(g *GuardianConfig) error { return ValidateGuardianConfigForNode(g, false) }

type GuardianOptions struct {
	NodeName, Root, HerdrSocket, GatePath string
	Config                                *GuardianConfig
	Herdr                                 HerdrAPI
	AgentEngines                          map[string]string
	AgentEngineModels                     map[string][]string
	AgentEngineHomes                      map[string]string
	ZeroKeep                              bool
	LocalQuotas                           func() []proto.LocalQuotaBeat
	PollInterval, KillWaitMax             time.Duration
	HandoffSettleDelay                    time.Duration
	HandoffSettleSet                      bool
	Now                                   func() time.Time
	OnChange                              func()
	Logf                                  func(format string, a ...any)
	ReadAgentTail                         func(agent, cwd string) string
}

type candidateCooldown struct {
	failures        uint32
	until           time.Time
	reason, lastErr string
}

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
	opts.PollInterval, opts.KillWaitMax = cmp.Or(opts.PollInterval, DefaultGuardianPoll), cmp.Or(opts.KillWaitMax, guardianDefaultKillWait)
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if !opts.HandoffSettleSet && opts.HandoffSettleDelay == 0 {
		opts.HandoffSettleDelay = guardianDefaultSettle
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	m := &GuardianManager{opts: opts, wakeCh: make(chan struct{}, 1), agentEngines: maps.Clone(opts.AgentEngines), agentEngineModels: cloneStringSliceMap(opts.AgentEngineModels), agentEngineHomes: maps.Clone(opts.AgentEngineHomes), cooldowns: map[string]*candidateCooldown{}}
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

func cloneGuardianCfg(g *GuardianConfig) *GuardianConfig {
	if g == nil {
		return nil
	}
	cp := *g
	cp.Args, cp.Env, cp.EngineOrder = slices.Clone(g.Args), maps.Clone(g.Env), slices.Clone(g.EngineOrder)
	if g.AutoPool != nil {
		b := *g.AutoPool
		cp.AutoPool = &b
	}
	if len(g.Fallbacks) > 0 {
		cp.Fallbacks = slices.Clone(g.Fallbacks)
		for i := range cp.Fallbacks {
			cp.Fallbacks[i].Args, cp.Fallbacks[i].Env = slices.Clone(cp.Fallbacks[i].Args), maps.Clone(cp.Fallbacks[i].Env)
		}
	}
	return &cp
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
	cp.ScreenPreview = cloneScreenPreview(cp.ScreenPreview)
	return &cp
}

func cloneScreenPreview(p *[]string) *[]string {
	if p == nil {
		return nil
	}
	cp := make([]string, len(*p))
	copy(cp, *p)
	return &cp
}

func (m *GuardianManager) UpdateConfig(cfg *GuardianConfig, agentEngines map[string]string, agentEngineModels map[string][]string, agentEngineHomes map[string]string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.agentEngines, m.agentEngineModels, m.agentEngineHomes = maps.Clone(agentEngines), cloneStringSliceMap(agentEngineModels), maps.Clone(agentEngineHomes)
	m.applyConfigLocked(cfg)
	m.mu.Unlock()
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *GuardianManager) quotasNow() []proto.LocalQuotaBeat {
	if m.opts.LocalQuotas == nil {
		return nil
	}
	return m.opts.LocalQuotas()
}

func (m *GuardianManager) poolStatsLocked(snap GuardianPoolSnapshot, quotas []proto.LocalQuotaBeat, now time.Time) (poolSize, healthy uint16, preview []string) {
	poolSize = uint16(min(len(snap.Candidates), proto.MaxGuardianCandidates))
	for _, c := range snap.Candidates {
		if lbl := c.label(); lbl != "" && len(preview) < proto.MaxGuardianBeatCandidates {
			preview = append(preview, lbl)
		}
		if cd := m.cooldowns[c.key()]; cd != nil && now.Before(cd.until) {
			continue
		}
		if ex, _ := quotaExhaustedForCandidate(c, quotas, now); !ex {
			healthy++
		}
	}
	return poolSize, healthy, preview
}

func (m *GuardianManager) buildBeatLocked(cfg *GuardianConfig, snap GuardianPoolSnapshot, quotas []proto.LocalQuotaBeat, state, addr, agentID, sessionID, eng, model, reason, errMsg, act string, preview *[]string, fb bool, pid *uint32, now time.Time) proto.GuardianBeat {
	ps, hc, prev := m.poolStatsLocked(snap, quotas, now)
	m.beat = &proto.GuardianBeat{
		Enabled: cfg.Enabled, State: state, Mode: guardianModeOf(cfg), AgentID: agentID, SessionID: sessionID, TerminalLocal: addr,
		Engine: eng, Model: model, PrimaryEngine: cfg.Engine, PrimaryModel: cfg.Model, Fallback: fb, FallbackReason: reason,
		Switches: m.switches, PoolSize: ps, HealthyCandidates: hc, Candidates: prev, PID: pid, Restarts: m.restarts, LastError: errMsg, Activity: act, ScreenPreview: cloneScreenPreview(preview), UpdatedAtMs: now.UnixMilli(),
	}
	res := *m.beat
	res.Candidates = slices.Clone(res.Candidates)
	res.ScreenPreview = cloneScreenPreview(res.ScreenPreview)
	return res
}

func (m *GuardianManager) applyConfigLocked(cfg *GuardianConfig) {
	c := cloneGuardianCfg(cfg)
	m.cfg = c
	if c == nil {
		m.beat, m.failures, m.nextRetry, m.wakeActive = nil, 0, time.Time{}, false
		return
	}
	now := m.opts.Now()
	snap, quotas := ResolveGuardianCandidates(c, m.agentEngines, m.agentEngineModels, m.agentEngineHomes, m.opts.GatePath, m.opts.ZeroKeep), m.quotasNow()
	if m.beat != nil && c.Enabled && m.beat.State == proto.GuardianStateLive && m.terminalLocal != "" {
		m.beat.Enabled, m.beat.Mode, m.beat.PrimaryEngine, m.beat.PrimaryModel = true, guardianModeOf(c), c.Engine, c.Model
		if !m.activeFallback {
			m.activeEngine, m.activeModel = cmp.Or(c.Engine, m.activeEngine), cmp.Or(c.Model, m.activeModel)
			m.beat.Engine, m.beat.Model = m.activeEngine, m.activeModel
		}
		m.beat.Switches, m.beat.PoolSize, m.beat.HealthyCandidates, m.beat.Candidates, m.beat.UpdatedAtMs = m.switches, 0, 0, nil, now.UnixMilli()
		m.beat.PoolSize, m.beat.HealthyCandidates, m.beat.Candidates = m.poolStatsLocked(snap, quotas, now)
		return
	}
	m.failures, m.nextRetry = 0, time.Time{}
	initState, aID, sID := proto.GuardianStateDisabled, "", ""
	if !c.Enabled {
		m.wakeActive = false
	} else {
		initState, aID, sID = proto.GuardianStateStarting, "agent_guardian_"+m.opts.NodeName, "session_guardian_"+m.opts.NodeName
		if guardianModeOf(c) == proto.GuardianModeOnDemand && !m.wakeActive {
			initState = proto.GuardianStateStandby
		}
	}
	m.buildBeatLocked(c, snap, quotas, initState, "", aID, sID, c.Engine, c.Model, "", "", "", nil, false, nil, now)
}

func (m *GuardianManager) Run(ctx context.Context) {
	for m != nil && ctx.Err() == nil {
		m.mu.Lock()
		enabled := m.cfg != nil && m.cfg.Enabled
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
		m.mu.Lock()
		wait := m.opts.PollInterval
		if m.fastRecheck && guardianFastRecheckDelay < wait {
			wait, m.fastRecheck = guardianFastRecheckDelay, false
		}
		if rem := m.nextRetry.Sub(m.opts.Now()); !m.nextRetry.IsZero() && rem > 0 && rem < wait {
			wait = rem
		}
		m.mu.Unlock()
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
	return m.activeEngine + "\x00" + m.activeModel + "\x00" + cmp.Or(m.activeProfile, "default")
}

func (m *GuardianManager) recordCooldownLocked(cfg *GuardianConfig, key, reason, errMsg string, retryAfter time.Duration, retryTrusted bool, now time.Time) {
	cd := m.cooldowns[key]
	if cd == nil {
		cd = &candidateCooldown{}
		m.cooldowns[key] = cd
	}
	cd.failures, cd.reason, cd.lastErr = cd.failures+1, reason, truncateGuardianErr(errMsg)
	minD := cmp.Or(time.Duration(cfg.FailoverCooldownMinMs)*time.Millisecond, DefaultGuardianCooldownMin)
	maxD := max(cmp.Or(time.Duration(cfg.FailoverCooldownMaxMs)*time.Millisecond, DefaultGuardianCooldownMax), minD)
	delay := min(max(minD<<min(cd.failures-1, 16), minD), maxD)
	if retryTrusted && retryAfter > 0 {
		delay = min(max(retryAfter, 5*time.Second), maxD)
	}
	cd.until = now.Add(delay)
}

func (m *GuardianManager) earliestCooldownLocked(snap GuardianPoolSnapshot, quotas []proto.LocalQuotaBeat, now time.Time) time.Time {
	var best time.Time
	for _, c := range snap.Candidates {
		if cd := m.cooldowns[c.key()]; cd != nil && cd.until.After(now) && (best.IsZero() || cd.until.Before(best)) {
			best = cd.until
		}
		if ex, until := quotaExhaustedForCandidate(c, quotas, now); ex && until.After(now) && (best.IsZero() || until.Before(best)) {
			best = until
		}
	}
	return best
}

func (m *GuardianManager) selectCandidatesLocked(snap GuardianPoolSnapshot, excludeKey string, force bool, quotas []proto.LocalQuotaBeat, now time.Time) []resolvedGuardianCandidate {
	var healthy, cooling []resolvedGuardianCandidate
	for _, c := range snap.Candidates {
		if excludeKey != "" && c.key() == excludeKey {
			continue
		}
		if ex, _ := quotaExhaustedForCandidate(c, quotas, now); ex {
			continue
		}
		if cd := m.cooldowns[c.key()]; cd != nil && now.Before(cd.until) {
			cooling = append(cooling, c)
		} else {
			healthy = append(healthy, c)
		}
	}
	if len(healthy) > 0 || !force {
		return healthy
	}
	slices.SortFunc(cooling, func(a, b resolvedGuardianCandidate) int {
		return m.cooldowns[a.key()].until.Compare(m.cooldowns[b.key()].until)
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
	cfg, engines, models, homes := cloneGuardianCfg(m.cfg), maps.Clone(m.agentEngines), cloneStringSliceMap(m.agentEngineModels), maps.Clone(m.agentEngineHomes)
	curTerm, nextRetry, wakeActive := m.terminalLocal, m.nextRetry, m.wakeActive
	m.mu.Unlock()
	if cfg == nil || !cfg.Enabled {
		return proto.GuardianBeat{Enabled: false, State: proto.GuardianStateDisabled}, ErrGuardianDisabled
	}
	snap, quotas := ResolveGuardianCandidates(cfg, engines, models, homes, m.opts.GatePath, m.opts.ZeroKeep), m.quotasNow()
	degrade := func(err error, reason string) (proto.GuardianBeat, error) {
		return m.commitBeatFull(cfg, snap, quotas, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", nil, reason, err, false), err
	}
	client := m.opts.Herdr
	if client == nil {
		if sock := m.opts.HerdrSocket; sock != "" {
			client = NewHerdrClient(sock)
		} else if cands := DiscoverHerdrSockets(os.Environ()); len(cands) > 0 {
			client = NewHerdrClient(cands[0])
		}
	}
	if client == nil {
		return degrade(fmt.Errorf("%w: no herdr-core socket found", ErrHerdrUnavailable), proto.GuardianFallbackReasonLaunchFailed)
	}
	now, prevExitCause, prevExitLabel := m.opts.Now(), "", ""
	if curTerm != "" {
		info, gerr := client.GetTerminal(ctx, curTerm)
		if gerr == nil && info.Alive {
			return m.assessOrFailoverPane(ctx, client, cfg, snap, quotas, engines, curTerm, nil, info), nil
		}
		if gerr != nil && !IsNotFound(gerr) {
			return degrade(gerr, "")
		}
		prevExitCause, prevExitLabel = m.handleExitedPane(cfg, snap, info, now)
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
	if guardianModeOf(cfg) == proto.GuardianModeOnDemand && !force && ((prevExitCause == "" && !wakeActive) || prevExitCause == "clean_standby") {
		return m.commitStandbyBeat(cfg, snap, quotas, now), nil
	}
	if prevExitCause == "" && !force && !nextRetry.IsZero() && now.Before(nextRetry) {
		if b := m.Beat(); b != nil {
			return *b, nil
		}
		return proto.GuardianBeat{Enabled: true, State: proto.GuardianStateDegraded, Mode: guardianModeOf(cfg)}, nil
	}
	swReason, prevLabel, isSwitch := "", "", false
	if prevExitCause == proto.GuardianFallbackReasonProcessCrashed {
		swReason, prevLabel, isSwitch = prevExitCause, prevExitLabel, true
	}
	return m.launchFromPool(ctx, client, cfg, snap, quotas, engines, force, swReason, prevLabel, "", "", isSwitch)
}

func (m *GuardianManager) handleExitedPane(cfg *GuardianConfig, snap GuardianPoolSnapshot, info agentobs.HerdrTerminalInfo, now time.Time) (string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uptime, prevLabel := time.Duration(0), ""
	if !m.activeLaunchedAt.IsZero() {
		uptime = now.Sub(m.activeLaunchedAt)
	}
	if m.activeEngine != "" {
		prevLabel = (resolvedGuardianCandidate{engine: m.activeEngine, model: m.activeModel, profile: m.activeProfile}).label()
	}
	m.terminalLocal, m.hadLive = "", true
	if guardianModeOf(cfg) == proto.GuardianModeOnDemand && uptime >= guardianEarlyCrashWindow && info.Exit != nil && *info.Exit == 0 && info.Signal == nil {
		m.wakeActive = false
		return "clean_standby", prevLabel
	}
	reason := proto.GuardianFallbackReasonProcessCrashed
	if len(snap.Candidates) > 1 && uptime < guardianEarlyCrashWindow && m.activeEngine != "" {
		m.recordCooldownLocked(cfg, m.activeKeyLocked(), reason, fmt.Sprintf("guardian exited after %s", uptime.Round(time.Millisecond)), 0, false, now)
	}
	if m.beat != nil {
		m.beat.State, m.beat.PID, m.beat.TerminalLocal, m.beat.UpdatedAtMs = proto.GuardianStateRestarting, nil, "", now.UnixMilli()
		if !m.beat.Fallback {
			m.beat.FallbackReason = ""
		}
	}
	return reason, prevLabel
}

func (m *GuardianManager) adoptPaneState(cfg *GuardianConfig, labels, homes map[string]string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	eng, model := cmp.Or(labels["spawn_engine"], m.activeEngine, cfg.Engine), cmp.Or(labels["spawn_model"], m.activeModel, cfg.Model)
	if fb, ok := labels["spawn_guardian_fallback"]; ok {
		m.activeFallback = fb == "true"
	} else {
		m.activeFallback = (cfg.Engine != "" && eng != cfg.Engine) || (cfg.Model != "" && model != cfg.Model)
	}
	prof := strings.TrimSpace(labels["spawn_profile"])
	if prof == "" && !m.activeFallback {
		prof = cfg.Profile
	}
	m.activeEngine, m.activeModel, m.activeProfile = eng, model, prof
	m.activeHome, m.activeClaudeCfgDir, m.activeCodexDir = resolveGuardianEngineHome(eng, prof, homes)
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

func (m *GuardianManager) assessOrFailoverPane(ctx context.Context, client HerdrAPI, cfg *GuardianConfig, snap GuardianPoolSnapshot, quotas []proto.LocalQuotaBeat, engines map[string]string, addr string, labels map[string]string, info agentobs.HerdrTerminalInfo) proto.GuardianBeat {
	screen, screenOK := "", false
	readCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	if raw, err := client.ReadTerminal(readCtx, addr, 0); err == nil { // lines=0 avoids alt-screen scroll lock
		screen, screenOK = raw, true
	}
	cancel()
	m.mu.Lock()
	eng, model := cmp.Or(m.activeEngine, cfg.Engine), cmp.Or(m.activeModel, cfg.Model)
	home, claudeCfg, codexDir, minMod, activeKey := m.activeHome, m.activeClaudeCfgDir, m.activeCodexDir, m.activeLaunchedAt, m.activeKeyLocked()
	activeCand := resolvedGuardianCandidate{engine: eng, model: model, profile: m.activeProfile}
	m.mu.Unlock()
	if eng == "" && len(snap.Candidates) > 0 {
		activeCand = snap.Candidates[0]
		eng, model, activeKey = activeCand.engine, activeCand.model, activeCand.key()
	}
	workdir := cmp.Or(cfg.Workdir, filepath.Join(m.opts.Root, "guardian"))
	rawTail := readAgentTailScoped(eng, workdir, home, claudeCfg, codexDir, minMod)
	if m.opts.ReadAgentTail != nil {
		rawTail = m.opts.ReadAgentTail(eng, workdir)
	}
	_, st, actPtr := deriveTerminalStatusAndActivity(statusInput{Alive: true, PID: uint32(max(info.PID, 0)), Cwd: workdir, Title: info.Title, KnownAgent: eng, ScreenText: screen, ReadAgentTail: func(string, string) string { return rawTail }})
	act := ""
	if actPtr != nil {
		act = *actPtr
	}
	now := m.opts.Now()
	var preview *[]string
	if screenOK {
		lines := proto.SanitizeScreenPreview(agentobs.RedactString(stripANSI(screen)))
		if lines == nil {
			lines = []string{}
		}
		preview = &lines
	}
	quotaEx, quotaUntil := quotaExhaustedForCandidate(activeCand, quotas, now)
	apiFault := st == "blocked" && strings.HasPrefix(act, "API 故障")
	if !apiFault && !quotaEx {
		m.mu.Lock()
		delete(m.cooldowns, activeKey)
		m.mu.Unlock()
		return m.commitBeatFull(cfg, snap, quotas, proto.GuardianStateLive, addr, labels, info, act, preview, "", nil, false)
	}
	reason, retryAfter, retryTrusted, faultDesc := proto.GuardianFallbackReasonQuotaExhausted, quotaUntil.Sub(now), quotaUntil.After(now), "local quota exhausted"
	if apiFault {
		reason, retryAfter, retryTrusted = classifyGuardianAPIFault(screen, rawTail, m.opts.Now)
		faultDesc = "guardian api blocked: " + act
	}
	m.mu.Lock()
	m.recordCooldownLocked(cfg, activeKey, reason, faultDesc, retryAfter, retryTrusted, now)
	nexts := m.selectCandidatesLocked(snap, activeKey, false, quotas, now)
	m.mu.Unlock()
	if len(nexts) == 0 {
		return m.commitBeatFull(cfg, snap, quotas, proto.GuardianStateDegraded, addr, labels, info, act, preview, reason, errors.New(faultDesc), false)
	}
	prevLabel, nextCand := activeCand.label(), nexts[0]
	handoffPath, herr := writeGuardianHandoff(workdir, m.opts.NodeName, prevLabel, nextCand.label(), reason, faultDesc, act, screen, rawTail, now)
	if herr != nil {
		m.opts.Logf("guardian: handoff write failed: %v", herr)
		handoffPath = ""
	}
	if err := m.stopPaneAndConfirm(ctx, client, addr); err != nil {
		return m.commitBeatFull(cfg, snap, quotas, proto.GuardianStateDegraded, addr, labels, info, act, preview, reason, err, false)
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
	for deadline, wait := time.Now().Add(m.opts.KillWaitMax), 15*time.Millisecond; ; wait = min(wait*2, 200*time.Millisecond) {
		if info, err := client.GetTerminal(ctx, addr); IsNotFound(err) || (err == nil && !info.Alive) {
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
	}
}

func (m *GuardianManager) launchFromPool(ctx context.Context, client HerdrAPI, cfg *GuardianConfig, snap GuardianPoolSnapshot, quotas []proto.LocalQuotaBeat, engines map[string]string, force bool, switchReason, prevLabel, handoffPath, preferKey string, isSwitch bool) (proto.GuardianBeat, error) {
	if err := ValidateGuardianConfigForNode(cfg, m.opts.ZeroKeep); err != nil {
		return m.commitBeatFull(cfg, snap, quotas, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", nil, proto.GuardianFallbackReasonLaunchFailed, err, false), err
	}
	now := m.opts.Now()
	m.mu.Lock()
	cands := m.selectCandidatesLocked(snap, "", force, quotas, now)
	m.mu.Unlock()
	if idx := slices.IndexFunc(cands, func(c resolvedGuardianCandidate) bool { return preferKey != "" && c.key() == preferKey }); idx > 0 {
		cands = append([]resolvedGuardianCandidate{cands[idx]}, slices.Delete(cands, idx, idx+1)...)
	}
	if len(cands) == 0 {
		err, fallbackReason, allQuota := errors.New("all guardian model candidates are cooling or quota-exhausted"), cmp.Or(switchReason, proto.GuardianFallbackReasonQuotaExhausted), len(snap.Candidates) > 0
		m.mu.Lock()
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
		if earliest := m.earliestCooldownLocked(snap, quotas, now); !earliest.IsZero() {
			m.nextRetry = earliest
		}
		m.mu.Unlock()
		return m.commitBeatFull(cfg, snap, quotas, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", nil, fallbackReason, err, false), err
	}
	node, workdir := m.opts.NodeName, cmp.Or(cfg.Workdir, filepath.Join(m.opts.Root, "guardian"))
	charterPath, err := ensureGuardianCharter(workdir, cfg.CharterFile, node)
	if err != nil {
		return m.commitBeatFull(cfg, snap, quotas, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", nil, proto.GuardianFallbackReasonLaunchFailed, err, false), err
	}
	agentID, sessionID, maxTries := "agent_guardian_"+node, "session_guardian_"+node, len(cands)
	if force && maxTries > guardianMaxEnsureTries {
		maxTries = guardianMaxEnsureTries
	}
	lastErr, lastReason := error(nil), cmp.Or(switchReason, proto.GuardianFallbackReasonLaunchFailed)
	for i := 0; i < maxTries && ctx.Err() == nil; i++ {
		cand := cands[i]
		fallback := !cand.primary || isSwitch && i > 0 || (cfg.Engine != "" && cand.engine != cfg.Engine) || (cfg.Model != "" && cand.model != cfg.Model)
		reason := ""
		if fallback {
			reason = cmp.Or(switchReason, lastReason)
		}
		argv, env, berr := buildGuardianLaunch(cfg, cand, engines, m.opts.GatePath, m.opts.ZeroKeep, node, charterPath, handoffPath, agentID, sessionID, m.opts.Logf)
		if berr != nil {
			lastErr, lastReason = berr, proto.GuardianFallbackReasonLaunchFailed
			m.mu.Lock()
			m.recordCooldownLocked(cfg, cand.key(), lastReason, berr.Error(), 0, false, m.opts.Now())
			m.mu.Unlock()
			continue
		}
		labels := map[string]string{
			"spawn_owner": "spawn", "spawn_role": "node_guardian", "spawn_node": node, "spawn_agent_id": agentID, "spawn_session_id": sessionID,
			"spawn_terminal": "guardian-" + sanitizeLocal(node), "spawn_workspace": agentID + ":" + workdir,
			"spawn_engine": cand.engine, "spawn_model": cand.model, "spawn_guardian_fallback": fmt.Sprintf("%t", fallback),
		}
		if cand.profile != "" {
			labels["spawn_profile"] = cand.profile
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
		if (isSwitch || (m.hadLive && prevLabel != "" && prevLabel != cand.label()) || fallback) && (m.activeEngine != cand.engine || m.activeModel != cand.model) && prevLabel != "" {
			m.switches++
		}
		m.activeSwitchGen++
		gen := m.activeSwitchGen
		m.activeEngine, m.activeModel, m.activeProfile = cand.engine, cand.model, cand.profile
		m.activeHome, m.activeClaudeCfgDir, m.activeCodexDir = cand.home, cand.claudeConfigDir, cand.codexDir
		m.activeFallback, m.activeReason, m.activeLaunchedAt, m.fastRecheck, m.wakeActive = fallback, reason, m.opts.Now(), true, true
		delete(m.cooldowns, cand.key())
		m.mu.Unlock()
		res := m.commitBeatFull(cfg, snap, quotas, state, addr, labels, info, "", nil, reason, nil, true)
		m.opts.Logf("guardian: launched %s on %s (engine=%s model=%s fallback=%v state=%s restarts=%d switches=%d)", addr, node, cand.engine, cand.model, fallback, state, res.Restarts, res.Switches)
		if handoffPath != "" {
			m.scheduleHandoffPrompt(client, addr, gen, charterPath, handoffPath)
		}
		return res, nil
	}
	if lastErr == nil {
		lastErr = cmp.Or(ctx.Err(), errors.New("failed to launch any guardian candidate"))
	}
	return m.commitBeatFull(cfg, snap, quotas, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, "", nil, lastReason, lastErr, false), lastErr
}

func (m *GuardianManager) scheduleHandoffPrompt(client HerdrAPI, addr string, gen uint64, charterPath, handoffPath string) {
	sender, ok := client.(TerminalSender)
	if !ok {
		return
	}
	prompt, delay := fmt.Sprintf("Read %s and %s to continue as the node guardian with full context, then stand by.", charterPath, handoffPath), m.opts.HandoffSettleDelay
	go func() {
		if delay > 0 {
			<-time.NewTimer(delay).C
		}
		m.mu.Lock()
		stillSame := m.terminalLocal == addr && m.activeSwitchGen == gen
		m.mu.Unlock()
		if !stillSame {
			return
		}
		hctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if info, err := client.GetTerminal(hctx, addr); err == nil && info.Alive {
			if err := sender.SendText(hctx, addr, prompt); err != nil {
				m.opts.Logf("guardian: handoff prompt send to %s failed: %v", addr, err)
			}
		}
	}()
}

func (m *GuardianManager) commitStandbyBeat(cfg *GuardianConfig, snap GuardianPoolSnapshot, quotas []proto.LocalQuotaBeat, now time.Time) proto.GuardianBeat {
	m.mu.Lock()
	prevState, aID, sID := "", "agent_guardian_"+m.opts.NodeName, "session_guardian_"+m.opts.NodeName
	if m.beat != nil {
		prevState, aID, sID = m.beat.State, cmp.Or(m.beat.AgentID, aID), cmp.Or(m.beat.SessionID, sID)
	}
	res := m.buildBeatLocked(cfg, snap, quotas, proto.GuardianStateStandby, "", aID, sID, cfg.Engine, cfg.Model, "", "", "待命", nil, false, nil, now)
	m.mu.Unlock()
	if prevState != proto.GuardianStateStandby && m.opts.OnChange != nil {
		m.opts.OnChange()
	}
	return res
}

func truncateGuardianErr(s string) string {
	return agentobs.TruncateUTF8(agentobs.RedactString(s), proto.MaxGuardianErrorLen-16)
}

func (m *GuardianManager) commitBeatFull(cfg *GuardianConfig, snap GuardianPoolSnapshot, quotas []proto.LocalQuotaBeat, state, addr string, labels map[string]string, info agentobs.HerdrTerminalInfo, derivedAct string, preview *[]string, fallbackReason string, cause error, spawned bool) proto.GuardianBeat {
	var pidPtr *uint32
	act, errMsg := "", ""
	if info.Alive && info.PID > 0 {
		u := uint32(info.PID)
		pidPtr = &u
	}
	m.mu.Lock()
	knownEng := cmp.Or(m.activeEngine, cfg.Engine)
	m.mu.Unlock()
	if cause != nil {
		errMsg, act = truncateGuardianErr(cause.Error()), sanitizeActivity(derivedAct)
	} else {
		if derivedAct == "" {
			if _, _, a := deriveTerminalStatusAndActivity(statusInput{Alive: true, Title: info.Title, KnownAgent: knownEng}); a != nil {
				derivedAct = *a
			}
		}
		act = sanitizeActivity(cmp.Or(derivedAct, "待命"))
	}
	m.mu.Lock()
	node, now, delay := m.opts.NodeName, m.opts.Now(), time.Duration(0)
	prevState, prevAddr, prevErr, prevModel, aID, sID := "", "", "", "", "agent_guardian_"+node, "session_guardian_"+node
	if m.beat != nil {
		prevState, prevAddr, prevErr, prevModel = m.beat.State, m.beat.TerminalLocal, m.beat.LastError, m.beat.Model
		aID, sID = cmp.Or(m.beat.AgentID, aID), cmp.Or(m.beat.SessionID, sID)
	}
	if state == proto.GuardianStateDegraded && !info.Alive {
		m.failures++
		minD := cmp.Or(time.Duration(cfg.BackoffMinMs)*time.Millisecond, DefaultGuardianBackoffMin)
		maxD := max(cmp.Or(time.Duration(cfg.BackoffMaxMs)*time.Millisecond, DefaultGuardianBackoffMax), minD)
		delay = min(max(minD<<min(m.failures-1, 20), minD), maxD)
		next := now.Add(delay)
		if earliest := m.earliestCooldownLocked(snap, quotas, now); !earliest.IsZero() && earliest.After(now) && earliest.Before(next) {
			next = earliest
		}
		m.nextRetry, addr, sID = next, m.terminalLocal, cmp.Or(cfg.AdoptSessionID, sID)
	} else {
		if spawned && m.hadLive {
			m.restarts++
		}
		if labels != nil {
			aID, sID = cmp.Or(labels["spawn_agent_id"], aID), cmp.Or(labels["spawn_session_id"], cfg.AdoptSessionID, sID)
		}
		m.terminalLocal, m.hadLive, m.failures, m.nextRetry = addr, true, 0, time.Time{}
	}
	curEng, curModel, fb, reason := cmp.Or(m.activeEngine, cfg.Engine), cmp.Or(m.activeModel, cfg.Model), m.activeFallback, m.activeReason
	if fallbackReason != "" && (fb || state == proto.GuardianStateDegraded) {
		reason = fallbackReason
	} else if !fb && state != proto.GuardianStateDegraded {
		reason = ""
	}
	res := m.buildBeatLocked(cfg, snap, quotas, state, addr, aID, sID, curEng, curModel, reason, errMsg, act, preview, fb, pidPtr, now)
	m.mu.Unlock()
	if state == proto.GuardianStateDegraded && (prevState != state || prevErr != errMsg) {
		m.opts.Logf("guardian: degraded (%s) retry=%s", errMsg, delay.Round(time.Millisecond))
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
	for _, ln := range strings.Split(stripANSI(screen+"\n"+rawTail), "\n") {
		if t := strings.TrimSpace(agentobs.RedactString(ln)); t != "" {
			tailLines = append(tailLines, t)
		}
	}
	if len(tailLines) > 24 {
		tailLines = tailLines[len(tailLines)-24:]
	}
	body := fmt.Sprintf("# Guardian Failover Handoff (%s)\n\n- Timestamp: %s\n- Continuity: EngineOrModelChanged\n- Previous: %s\n- Active: %s\n- Reason: %s\n- Diagnostic: %s\n- Last activity: %s\n- Charter: %s\n\n## Recent Redacted Context\n```\n%s\n```\n",
		nodeName, now.UTC().Format(time.RFC3339), prevModel, nextModel, reason,
		agentobs.TruncateUTF8(agentobs.RedactString(faultDesc), 240), agentobs.TruncateUTF8(agentobs.RedactString(act), 120),
		filepath.Join(workdir, "CHARTER.md"), strings.Join(tailLines, "\n"))
	target := filepath.Join(workdir, "HANDOFF.md")
	f, err := os.CreateTemp(workdir, ".HANDOFF-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", err
	}
	if _, err := f.WriteString(agentobs.TruncateUTF8(body, maxGuardianHandoffBytes)); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := cmp.Or(f.Sync(), f.Close()); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		return "", err
	}
	cleanup = false
	if err := syncParentDir(workdir); err != nil {
		return "", err
	}
	return target, nil
}
