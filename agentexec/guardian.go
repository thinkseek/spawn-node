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
	"sort"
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
)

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
}

// GuardianManager supervises the per-node Guardian agent inside herdr-core with
// adopt-on-restart, exponential backoff, on-demand EnsureNow, and hot reload.
type GuardianManager struct {
	nodeName, root, herdrSocket, gatePath string
	herdr                                 HerdrAPI
	pollInterval                          time.Duration
	now                                   func() time.Time
	onChange                              func()
	logf                                  func(format string, a ...any)
	wakeCh                                chan struct{}
	reconcileMu, mu                       sync.Mutex
	cfg                                   *GuardianConfig
	agentEngines                          map[string]string
	beat                                  *proto.GuardianBeat
	terminalLocal                         string
	hadLive                               bool
	restarts, failures                    uint32
	nextRetry                             time.Time
}

// NewGuardianManager builds a GuardianManager for one node.
func NewGuardianManager(opts GuardianOptions) *GuardianManager {
	nodeName := strings.TrimSpace(opts.NodeName)
	if nodeName == "" {
		h, _ := os.Hostname()
		nodeName = cmp.Or(strings.SplitN(h, ".", 2)[0], "node")
	}
	nowFn, logf := opts.Now, opts.Logf
	if nowFn == nil {
		nowFn = time.Now
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	m := &GuardianManager{nodeName: nodeName, root: opts.Root, herdrSocket: opts.HerdrSocket, herdr: opts.Herdr, gatePath: opts.GatePath, pollInterval: cmp.Or(opts.PollInterval, DefaultGuardianPoll), now: nowFn, onChange: opts.OnChange, logf: logf, wakeCh: make(chan struct{}, 1), agentEngines: maps.Clone(opts.AgentEngines)}
	m.applyConfigLocked(opts.Config)
	return m
}

// Beat returns a snapshot copy of the current GuardianBeat, or nil when unconfigured.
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
	if m.beat.PID != nil {
		p := *m.beat.PID
		cp.PID = &p
	}
	return &cp
}

// UpdateConfig hot-reloads GuardianConfig without killing a healthy running pane.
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
	nowMs := m.now().UnixMilli()
	if m.beat != nil && c.Enabled && m.beat.State == proto.GuardianStateLive && m.terminalLocal != "" {
		m.beat.Enabled, m.beat.Engine, m.beat.Model, m.beat.UpdatedAtMs = true, cmp.Or(c.Engine, m.beat.Engine), cmp.Or(c.Model, m.beat.Model), nowMs
		return
	}
	m.failures, m.nextRetry = 0, time.Time{}
	b := &proto.GuardianBeat{Enabled: c.Enabled, State: proto.GuardianStateDisabled, Engine: c.Engine, Model: c.Model, Restarts: m.restarts, UpdatedAtMs: nowMs}
	if c.Enabled {
		b.State, b.AgentID, b.SessionID = proto.GuardianStateStarting, "agent_guardian_"+m.nodeName, "session_guardian_"+m.nodeName
	}
	m.beat = b
}

// Run supervises the guardian until ctx ends (sleeps without touching herdr when disabled).
func (m *GuardianManager) Run(ctx context.Context) {
	for m != nil && ctx.Err() == nil {
		m.mu.Lock()
		enabled, wait := m.cfg != nil && m.cfg.Enabled, m.pollInterval
		if rem := m.nextRetry.Sub(m.now()); !m.nextRetry.IsZero() && rem > 0 && rem < wait {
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

// EnsureNow resets backoff and ensures the guardian pane is live immediately.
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
	client := m.herdr
	if client == nil {
		sock := m.herdrSocket
		if sock == "" {
			if cands := DiscoverHerdrSockets(os.Environ()); len(cands) > 0 {
				sock = cands[0]
			}
		}
		if sock == "" {
			err := fmt.Errorf("%w: no herdr-core socket found", ErrHerdrUnavailable)
			return m.setDegraded(cfg, err), err
		}
		client = NewHerdrClient(sock)
	}
	if curTerm != "" {
		if info, gerr := client.GetTerminal(ctx, curTerm); gerr == nil && info.Alive {
			return m.setActive(cfg, proto.GuardianStateLive, curTerm, nil, info, false), nil
		} else if gerr != nil && !IsNotFound(gerr) {
			return m.setDegraded(cfg, gerr), gerr
		}
		m.mu.Lock()
		m.terminalLocal, m.hadLive = "", true
		if m.beat != nil {
			m.beat.State, m.beat.PID, m.beat.TerminalLocal, m.beat.UpdatedAtMs = proto.GuardianStateRestarting, nil, "", m.now().UnixMilli()
		}
		m.mu.Unlock()
	}
	if lister, ok := client.(LabeledLister); ok {
		panes, lerr := lister.ListTerminalLabels(ctx)
		if lerr != nil {
			return m.setDegraded(cfg, lerr), lerr
		}
		if addr, labels, info, ok := m.findLiveGuardianPane(ctx, client, panes, cfg.AdoptSessionID); ok {
			return m.setActive(cfg, proto.GuardianStateLive, addr, labels, info, false), nil
		}
	}
	if !force && !nextRetry.IsZero() && m.now().Before(nextRetry) {
		if b := m.Beat(); b != nil {
			return *b, nil
		}
		return proto.GuardianBeat{Enabled: true, State: proto.GuardianStateDegraded}, nil
	}

	workdir := cmp.Or(cfg.Workdir, filepath.Join(m.root, "guardian"))
	charterPath, err := ensureGuardianCharter(workdir, cfg.CharterFile, m.nodeName)
	var bin string
	if err == nil {
		err = ValidateGuardianConfig(cfg)
	}
	if err == nil {
		wp := WorkerPath(m.gatePath)
		if cfg.Command != "" {
			bin, err = ResolveEngine(cmp.Or(cfg.Engine, "guardian"), cfg.Command, wp)
		} else if cfg.Engine == "" {
			err = errors.New("guardian: engine not configured")
		} else {
			bin, err = ResolveEngine(cfg.Engine, strings.TrimSpace(engines[cfg.Engine]), wp)
		}
	}
	if err != nil {
		return m.setDegraded(cfg, err), err
	}
	agentID, sessionID := "agent_guardian_"+m.nodeName, "session_guardian_"+m.nodeName
	env := maps.Clone(cfg.Env)
	if env == nil {
		env = make(map[string]string, 5)
	}
	env["SPAWN_NODE_NAME"], env["SPAWN_GUARDIAN_CHARTER"], env["SPAWN_AGENT_ID"], env["SPAWN_SESSION_ID"] = m.nodeName, charterPath, agentID, sessionID
	if cfg.Model != "" {
		env["SPAWN_GUARDIAN_MODEL"] = cfg.Model
	}
	labels := map[string]string{
		"spawn_owner": "spawn", "spawn_role": "node_guardian", "spawn_node": m.nodeName,
		"spawn_agent_id": agentID, "spawn_session_id": sessionID,
		"spawn_terminal": "guardian-" + sanitizeLocal(m.nodeName), "spawn_workspace": agentID + ":" + workdir,
	}
	addr, err := client.RunTerminal(ctx, RunTerminalReq{Argv: append([]string{bin}, cfg.Args...), Cwd: workdir, Cols: guardianCols, Rows: guardianRows, Labels: labels, Env: env})
	if err != nil {
		return m.setDegraded(cfg, err), err
	}
	state := proto.GuardianStateStarting
	info, gerr := client.GetTerminal(ctx, addr)
	if gerr == nil && info.Alive {
		state = proto.GuardianStateLive
	}
	res := m.setActive(cfg, state, addr, labels, info, true)
	m.logf("guardian: launched %s on %s (state=%s restarts=%d)", addr, m.nodeName, state, res.Restarts)
	return res, nil
}

func (m *GuardianManager) findLiveGuardianPane(ctx context.Context, client HerdrAPI, panes []LabeledTerminal, adoptID string) (string, map[string]string, agentobs.HerdrTerminalInfo, bool) {
	sorted := slices.Clone(panes)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Address < sorted[j].Address })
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
		return l["spawn_role"] == "node_guardian" && l["spawn_node"] == m.nodeName
	})
}

func (m *GuardianManager) setActive(cfg *GuardianConfig, state, addr string, labels map[string]string, info agentobs.HerdrTerminalInfo, spawned bool) proto.GuardianBeat {
	var pidPtr *uint32
	if info.PID > 0 {
		u := uint32(info.PID)
		pidPtr = &u
	}
	act := "待命"
	if _, _, a := deriveTerminalStatusAndActivity(statusInput{Alive: true, Title: info.Title, KnownAgent: cfg.Engine}); a != nil {
		act = *a
	}
	return m.commitBeat(cfg, state, addr, labels, pidPtr, sanitizeActivity(act), "", spawned)
}

func (m *GuardianManager) setDegraded(cfg *GuardianConfig, err error) proto.GuardianBeat {
	return m.commitBeat(cfg, proto.GuardianStateDegraded, "", nil, nil, "", agentobs.TruncateUTF8(agentobs.RedactString(err.Error()), 240), false)
}

func (m *GuardianManager) commitBeat(cfg *GuardianConfig, state, addr string, labels map[string]string, pidPtr *uint32, act, errMsg string, spawned bool) proto.GuardianBeat {
	m.mu.Lock()
	prevState, prevAddr, agentID, sessionID := "", "", "agent_guardian_"+m.nodeName, "session_guardian_"+m.nodeName
	if m.beat != nil {
		prevState, prevAddr, agentID, sessionID = m.beat.State, m.beat.TerminalLocal, cmp.Or(m.beat.AgentID, agentID), cmp.Or(m.beat.SessionID, sessionID)
	}
	now := m.now()
	var delay time.Duration
	if state == proto.GuardianStateDegraded {
		m.failures++
		minD, maxD := cmp.Or(time.Duration(cfg.BackoffMinMs)*time.Millisecond, DefaultGuardianBackoffMin), cmp.Or(time.Duration(cfg.BackoffMaxMs)*time.Millisecond, DefaultGuardianBackoffMax)
		delay = min(max(minD<<min(m.failures-1, 20), minD), max(maxD, minD))
		if m.failures <= 1 || delay <= 0 {
			delay = minD
		}
		m.nextRetry, addr, sessionID = now.Add(delay), m.terminalLocal, cmp.Or(cfg.AdoptSessionID, sessionID)
	} else {
		if spawned && m.hadLive {
			m.restarts++
		}
		if labels != nil {
			agentID, sessionID = cmp.Or(labels["spawn_agent_id"], "agent_guardian_"+m.nodeName), cmp.Or(labels["spawn_session_id"], cfg.AdoptSessionID, "session_guardian_"+m.nodeName)
		}
		m.terminalLocal, m.hadLive, m.failures, m.nextRetry = addr, true, 0, time.Time{}
	}
	m.beat = &proto.GuardianBeat{Enabled: true, State: state, AgentID: agentID, SessionID: sessionID, TerminalLocal: addr, Engine: cfg.Engine, Model: cfg.Model, PID: pidPtr, Restarts: m.restarts, LastError: errMsg, Activity: act, UpdatedAtMs: now.UnixMilli()}
	res := *m.beat
	m.mu.Unlock()
	if state == proto.GuardianStateDegraded {
		m.logf("guardian: degraded (%s); retry in %s", errMsg, delay.Round(time.Millisecond))
	}
	if (spawned || prevState != state || prevAddr != addr) && m.onChange != nil {
		m.onChange()
	}
	return res
}

func ensureGuardianCharter(workdir, charterFile, nodeName string) (string, error) {
	if err := os.MkdirAll(workdir, 0o700); err != nil {
		return "", fmt.Errorf("guardian workdir: %w", err)
	}
	target := filepath.Join(workdir, "CHARTER.md")
	if _, err := os.Stat(target); err == nil {
		return target, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	content := []byte(fmt.Sprintf("# Node Guardian Charter (%s)\n\n- Node: %s (%s/%s)\n- Duties: check disk, memory, systemd, spawn-node, spawn-hc, and local workers; diagnose and repair node issues on demand.\n- Rules: zero destructive recursive deletes (never rm -rf); zero plaintext secrets or DB credentials.\n", nodeName, nodeName, runtime.GOOS, runtime.GOARCH))
	if charterFile != "" && filepath.Clean(charterFile) != filepath.Clean(target) {
		b, err := os.ReadFile(charterFile)
		if err != nil {
			return "", fmt.Errorf("guardian charter_file: %w", err)
		}
		content = b
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return target, nil
		}
		return "", err
	}
	_, werr := f.Write(content)
	return target, cmp.Or(werr, f.Close())
}
