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

const (
	DefaultGuardianBackoffMin, DefaultGuardianBackoffMax, DefaultGuardianPoll = 10 * time.Second, 300 * time.Second, 10 * time.Second
	guardianCols, guardianRows                                                = 200, 50
	claudePromptSuggestionEnv                                                 = "CLAUDE_CODE_ENABLE_PROMPT_SUGGESTION"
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
	Enabled        bool              `json:"enabled"`
	Engine         string            `json:"engine"`
	Command        string            `json:"command,omitempty"`
	Args           []string          `json:"args,omitempty"`
	Model          string            `json:"model,omitempty"`
	Workdir        string            `json:"workdir,omitempty"`
	CharterFile    string            `json:"charter_file,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	AdoptSessionID string            `json:"adopt_session_id,omitempty"`
	BackoffMinMs   int64             `json:"backoff_min_ms,omitempty"`
	BackoffMaxMs   int64             `json:"backoff_max_ms,omitempty"`
}

// ValidateGuardianConfig validates syntax, paths, backoff bounds, and rejects DB env vars.
func ValidateGuardianConfig(g *GuardianConfig) error {
	if g == nil {
		return nil
	}
	cleanAbs := func(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }
	switch {
	case g.Engine != "" && !proto.ValidEngine(g.Engine):
		return fmt.Errorf("guardian.engine %q is invalid", g.Engine)
	case g.Enabled && g.Engine == "" && g.Command == "" && g.AdoptSessionID == "":
		return errors.New("guardian.engine is required when guardian is enabled")
	case g.Command != "" && (strings.ContainsRune(g.Command, 0) || (strings.Contains(g.Command, "/") && !cleanAbs(g.Command))):
		return fmt.Errorf("guardian.command %q is invalid", g.Command)
	case (g.Workdir != "" && !cleanAbs(g.Workdir)) || (g.CharterFile != "" && !cleanAbs(g.CharterFile)):
		return errors.New("guardian path must be a clean absolute path below /")
	case g.BackoffMinMs < 0 || g.BackoffMaxMs < 0 || (g.BackoffMinMs > 0 && g.BackoffMaxMs > 0 && g.BackoffMaxMs < g.BackoffMinMs):
		return errors.New("guardian backoff bounds invalid")
	}
	for k, v := range g.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return errors.New("guardian.env contains invalid key or value")
		}
		if u := strings.ToUpper(k); strings.Contains(u, "DATABASE_URL") || u == "PGPASSWORD" || u == "PGPASSFILE" {
			return fmt.Errorf("guardian.env forbids database variable %s", k)
		}
	}
	return nil
}

// GuardianOptions configures a GuardianManager.
type GuardianOptions struct {
	NodeName, Root, HerdrSocket, GatePath string
	Config                                *GuardianConfig
	Herdr                                 HerdrAPI
	AgentEngines                          map[string]string
	PollInterval                          time.Duration
	Now                                   func() time.Time
	OnChange                              func()
	Logf                                  func(format string, a ...any)
	ReadAgentTail                         func(agent, cwd string) string
}

// GuardianManager supervises the per-node Guardian agent inside herdr-core with
// adopt-on-restart, exponential backoff, on-demand EnsureNow, and hot reload.
type GuardianManager struct {
	opts               GuardianOptions
	wakeCh             chan struct{}
	reconcileMu, mu    sync.Mutex
	cfg                *GuardianConfig
	agentEngines       map[string]string
	beat               *proto.GuardianBeat
	terminalLocal      string
	hadLive            bool
	restarts, failures uint32
	nextRetry          time.Time
}

func NewGuardianManager(opts GuardianOptions) *GuardianManager {
	if opts.NodeName = strings.TrimSpace(opts.NodeName); opts.NodeName == "" {
		h, _ := os.Hostname()
		opts.NodeName = cmp.Or(strings.SplitN(h, ".", 2)[0], "node")
	}
	opts.PollInterval = cmp.Or(opts.PollInterval, DefaultGuardianPoll)
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	if opts.ReadAgentTail == nil {
		opts.ReadAgentTail = defaultReadAgentTail(nil)
	}
	m := &GuardianManager{opts: opts, wakeCh: make(chan struct{}, 1), agentEngines: maps.Clone(opts.AgentEngines)}
	m.applyConfigLocked(opts.Config)
	return m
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
	return &cp
}

func (m *GuardianManager) UpdateConfig(cfg *GuardianConfig, agentEngines map[string]string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.agentEngines = maps.Clone(agentEngines)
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
	return &cp
}

func (m *GuardianManager) applyConfigLocked(cfg *GuardianConfig) {
	c := cloneGuardianCfg(cfg)
	m.cfg = c
	if c == nil {
		m.beat, m.failures, m.nextRetry = nil, 0, time.Time{}
		return
	}
	nowMs := m.opts.Now().UnixMilli()
	if m.beat != nil && c.Enabled && m.beat.State == proto.GuardianStateLive && m.terminalLocal != "" {
		m.beat.Enabled, m.beat.Engine, m.beat.Model, m.beat.UpdatedAtMs = true, cmp.Or(c.Engine, m.beat.Engine), cmp.Or(c.Model, m.beat.Model), nowMs
		return
	}
	m.failures, m.nextRetry = 0, time.Time{}
	m.beat = &proto.GuardianBeat{Enabled: c.Enabled, State: proto.GuardianStateDisabled, Engine: c.Engine, Model: c.Model, Restarts: m.restarts, UpdatedAtMs: nowMs}
	if c.Enabled {
		m.beat.State, m.beat.AgentID, m.beat.SessionID = proto.GuardianStateStarting, "agent_guardian_"+m.opts.NodeName, "session_guardian_"+m.opts.NodeName
	}
}

func (m *GuardianManager) Run(ctx context.Context) {
	for m != nil && ctx.Err() == nil {
		m.mu.Lock()
		enabled, wait := m.cfg != nil && m.cfg.Enabled, m.opts.PollInterval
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
	return m.reconcile(ctx, true)
}

func (m *GuardianManager) reconcile(ctx context.Context, force bool) (proto.GuardianBeat, error) {
	m.reconcileMu.Lock()
	defer m.reconcileMu.Unlock()
	m.mu.Lock()
	if force && m.cfg != nil && m.cfg.Enabled {
		m.failures, m.nextRetry = 0, time.Time{}
	}
	cfg, engines, curTerm, nextRetry := cloneGuardianCfg(m.cfg), maps.Clone(m.agentEngines), m.terminalLocal, m.nextRetry
	m.mu.Unlock()
	if cfg == nil || !cfg.Enabled {
		return proto.GuardianBeat{Enabled: false, State: proto.GuardianStateDisabled}, ErrGuardianDisabled
	}
	degrade := func(err error) (proto.GuardianBeat, error) {
		return m.commitBeat(cfg, proto.GuardianStateDegraded, "", nil, agentobs.HerdrTerminalInfo{}, err, false), err
	}
	client := m.opts.Herdr
	if client == nil {
		sock := m.opts.HerdrSocket
		if cands := DiscoverHerdrSockets(os.Environ()); sock == "" && len(cands) > 0 {
			sock = cands[0]
		}
		if sock == "" {
			return degrade(fmt.Errorf("%w: no herdr-core socket found", ErrHerdrUnavailable))
		}
		client = NewHerdrClient(sock)
	}
	if curTerm != "" {
		if info, gerr := client.GetTerminal(ctx, curTerm); gerr == nil && info.Alive {
			return m.assessAlivePane(ctx, client, cfg, curTerm, nil, info, false), nil
		} else if gerr != nil && !IsNotFound(gerr) {
			return degrade(gerr)
		}
		m.mu.Lock()
		m.terminalLocal, m.hadLive = "", true
		if m.beat != nil {
			m.beat.State, m.beat.PID, m.beat.TerminalLocal, m.beat.UpdatedAtMs = proto.GuardianStateRestarting, nil, "", m.opts.Now().UnixMilli()
		}
		m.mu.Unlock()
	}
	if lister, ok := client.(LabeledLister); ok {
		panes, lerr := lister.ListTerminalLabels(ctx)
		if lerr != nil {
			return degrade(lerr)
		}
		if addr, labels, info, ok := m.findLiveGuardianPane(ctx, client, panes, cfg.AdoptSessionID); ok {
			return m.assessAlivePane(ctx, client, cfg, addr, labels, info, false), nil
		}
	}
	if !force && !nextRetry.IsZero() && m.opts.Now().Before(nextRetry) {
		if b := m.Beat(); b != nil {
			return *b, nil
		}
		return proto.GuardianBeat{Enabled: true, State: proto.GuardianStateDegraded}, nil
	}
	if err := ValidateGuardianConfig(cfg); err != nil {
		return degrade(err)
	}
	node, workdir := m.opts.NodeName, cmp.Or(cfg.Workdir, filepath.Join(m.opts.Root, "guardian"))
	charterPath, err := ensureGuardianCharter(workdir, cfg.CharterFile, node)
	wp, bin, berr := WorkerPath(m.opts.GatePath), "", error(nil)
	if cfg.Command != "" {
		bin, berr = ResolveEngine(cmp.Or(cfg.Engine, "guardian"), cfg.Command, wp)
	} else if cfg.Engine == "" {
		berr = errors.New("guardian: engine not configured")
	} else {
		bin, berr = ResolveEngine(cfg.Engine, strings.TrimSpace(engines[cfg.Engine]), wp)
	}
	if err = cmp.Or(err, berr); err != nil {
		return degrade(err)
	}
	agentID, sessionID, env := "agent_guardian_"+node, "session_guardian_"+node, maps.Clone(cfg.Env)
	if env == nil {
		env = map[string]string{}
	}
	applyClaudeEnvDefaults(env, cfg.Engine, bin)
	env["SPAWN_NODE_NAME"], env["SPAWN_GUARDIAN_CHARTER"], env["SPAWN_AGENT_ID"], env["SPAWN_SESSION_ID"] = node, charterPath, agentID, sessionID
	if cfg.Model != "" {
		env["SPAWN_GUARDIAN_MODEL"] = cfg.Model
	}
	labels := map[string]string{
		"spawn_owner": "spawn", "spawn_role": "node_guardian", "spawn_node": node,
		"spawn_agent_id": agentID, "spawn_session_id": sessionID,
		"spawn_terminal": "guardian-" + sanitizeLocal(node), "spawn_workspace": agentID + ":" + workdir,
	}
	addr, err := client.RunTerminal(ctx, RunTerminalReq{Argv: append([]string{bin}, cfg.Args...), Cwd: workdir, Cols: guardianCols, Rows: guardianRows, Labels: labels, Env: env})
	if err != nil {
		return degrade(err)
	}
	state, info, gerr := proto.GuardianStateStarting, agentobs.HerdrTerminalInfo{}, error(nil)
	if info, gerr = client.GetTerminal(ctx, addr); gerr == nil && info.Alive {
		state = proto.GuardianStateLive
	}
	res := m.commitBeat(cfg, state, addr, labels, info, nil, true)
	m.opts.Logf("guardian: launched %s on %s (state=%s restarts=%d)", addr, node, state, res.Restarts)
	return res, nil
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

func (m *GuardianManager) assessAlivePane(ctx context.Context, client HerdrAPI, cfg *GuardianConfig, addr string, labels map[string]string, info agentobs.HerdrTerminalInfo, spawned bool) proto.GuardianBeat {
	screen := ""
	if client != nil {
		readCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		if raw, err := client.ReadTerminal(readCtx, addr, 40); err == nil {
			screen = raw
		}
		cancel()
	}
	workdir := cmp.Or(cfg.Workdir, filepath.Join(m.opts.Root, "guardian"))
	_, st, actPtr := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: uint32(max(info.PID, 0)), Cwd: workdir, Title: info.Title,
		KnownAgent: cfg.Engine, ScreenText: screen, ReadAgentTail: m.opts.ReadAgentTail,
	})
	act := ""
	if actPtr != nil {
		act = *actPtr
	}
	if st == "blocked" && strings.HasPrefix(act, "API 故障") {
		return m.commitBeatWithActivity(cfg, proto.GuardianStateDegraded, addr, labels, info, act, errors.New("guardian api blocked: "+act), spawned)
	}
	return m.commitBeatWithActivity(cfg, proto.GuardianStateLive, addr, labels, info, act, nil, spawned)
}

func (m *GuardianManager) commitBeat(cfg *GuardianConfig, state, addr string, labels map[string]string, info agentobs.HerdrTerminalInfo, cause error, spawned bool) proto.GuardianBeat {
	return m.commitBeatWithActivity(cfg, state, addr, labels, info, "", cause, spawned)
}

func (m *GuardianManager) commitBeatWithActivity(cfg *GuardianConfig, state, addr string, labels map[string]string, info agentobs.HerdrTerminalInfo, derivedAct string, cause error, spawned bool) proto.GuardianBeat {
	var pidPtr *uint32
	act, errMsg := "", ""
	if info.Alive && info.PID > 0 {
		u := uint32(info.PID)
		pidPtr = &u
	}
	if cause != nil {
		errMsg = agentobs.TruncateUTF8(agentobs.RedactString(cause.Error()), 240)
		if derivedAct != "" {
			act = sanitizeActivity(derivedAct)
		}
	} else {
		if derivedAct == "" {
			_, _, a := deriveTerminalStatusAndActivity(statusInput{Alive: true, Title: info.Title, KnownAgent: cfg.Engine})
			if a != nil {
				derivedAct = *a
			}
		}
		act = sanitizeActivity(cmp.Or(derivedAct, "待命"))
	}
	m.mu.Lock()
	node, now, delay := m.opts.NodeName, m.opts.Now(), time.Duration(0)
	prevState, prevAddr, prevErr, agentID, sessionID := "", "", "", "agent_guardian_"+node, "session_guardian_"+node
	if m.beat != nil {
		prevState, prevAddr, prevErr, agentID, sessionID = m.beat.State, m.beat.TerminalLocal, m.beat.LastError, cmp.Or(m.beat.AgentID, agentID), cmp.Or(m.beat.SessionID, sessionID)
	}
	if state == proto.GuardianStateDegraded && !info.Alive {
		m.failures++
		minD, maxD := cmp.Or(time.Duration(cfg.BackoffMinMs)*time.Millisecond, DefaultGuardianBackoffMin), cmp.Or(time.Duration(cfg.BackoffMaxMs)*time.Millisecond, DefaultGuardianBackoffMax)
		delay = min(max(minD<<min(m.failures-1, 20), minD), max(maxD, minD))
		m.nextRetry, addr, sessionID = now.Add(delay), m.terminalLocal, cmp.Or(cfg.AdoptSessionID, sessionID)
	} else {
		if spawned && m.hadLive {
			m.restarts++
		}
		if labels != nil {
			agentID, sessionID = cmp.Or(labels["spawn_agent_id"], "agent_guardian_"+node), cmp.Or(labels["spawn_session_id"], cfg.AdoptSessionID, "session_guardian_"+node)
		}
		m.terminalLocal, m.hadLive, m.failures, m.nextRetry = addr, true, 0, time.Time{}
	}
	m.beat = &proto.GuardianBeat{Enabled: true, State: state, AgentID: agentID, SessionID: sessionID, TerminalLocal: addr, Engine: cfg.Engine, Model: cfg.Model, PID: pidPtr, Restarts: m.restarts, LastError: errMsg, Activity: act, UpdatedAtMs: now.UnixMilli()}
	res := *m.beat
	m.mu.Unlock()
	if state == proto.GuardianStateDegraded && (prevState != state || prevErr != errMsg) {
		if delay > 0 {
			m.opts.Logf("guardian: degraded (%s); retry in %s", errMsg, delay.Round(time.Millisecond))
		} else {
			m.opts.Logf("guardian: degraded (%s)", errMsg)
		}
	}
	if (spawned || prevState != state || prevAddr != addr || prevErr != errMsg) && m.opts.OnChange != nil {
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
