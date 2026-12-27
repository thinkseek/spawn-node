package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/gatetoolchain"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/rawarchive"
	"github.com/thinkseek/spawn-node/spec"
)

// GuardianConfig configures the optional per-node Guardian agent lifecycle.
type GuardianConfig = agentexec.GuardianConfig

// Config is the node's configuration file (JSON). Every field is optional:
// without one, the enrolled spec says what the node is.
type Config struct {
	// Spec facts (section 3.3); empty fields come from the enrolled spec.
	Name       string              `json:"name"`
	CellID     string              `json:"cell_id"`
	Labels     []string            `json:"labels"`
	Resources  *spec.Resources     `json:"resources_total"`
	Capacities spec.Ordered[int64] `json:"capacities_total"`
	// TmpfsBudgetMB: nil (omitted) keeps the enrolled spec's budget; a
	// value, 0 included, replaces it. Reloadable.
	TmpfsBudgetMB *int64               `json:"tmpfs_budget_mb"`
	Holds         map[string]string    `json:"holds"` // fixed at setup: pg (and toolchain)
	Versions      spec.Ordered[string] `json:"versions"`

	// Execution.
	WorkRoot            string              `json:"work_root"`             // slots at <work_root>/w/<slot>
	ForbidReadablePaths []string            `json:"forbid_readable_paths"` // N252: /data00/spawn-postgres
	GatePGBin           string              `json:"gate_pg_bin"`           // N252: /data00/spawn-toolchain/bin (F18)
	GatePath            string              `json:"gate_path"`
	RustupHome          string              `json:"rustup_home"`
	GateToolchainDir    string              `json:"gate_toolchain_dir,omitempty"`
	GateToolchain       *gatetoolchain.Spec `json:"gate_toolchain,omitempty"`
	GateCapMB           int64               `json:"gate_cap_mb"`
	MinFreeGB           int64               `json:"min_free_gb"`
	Tier                string              `json:"tier"`
	// Sandbox: "namespace" (default, Linux) or "direct-unsafe" (no
	// isolation at all: tests and development only).
	Sandbox    string   `json:"sandbox"`
	WebInstall []string `json:"web_install"`
	// PnpmWebInstall overrides the pnpm argv for pnpm-lock.yaml web locks;
	// empty/nil selects nodesync.DefaultPnpmWebInstall. WebInstall stays
	// the npm package-lock.json argv and is unchanged.
	PnpmWebInstall   []string          `json:"pnpm_web_install,omitempty"`
	ToolchainInstall []string          `json:"toolchain_install"`
	Git              string            `json:"git"`
	DrainTimeout     string            `json:"drain_timeout,omitempty"`
	HerdrSocket      string            `json:"herdr_socket,omitempty"`
	AgentEngines     map[string]string `json:"agent_engines,omitempty"`
	AgentWorkRoot    string            `json:"agent_work_root,omitempty"`
	RootMinFreeGB    int64             `json:"root_min_free_gb,omitempty"` // readiness floors: see Floors
	WorkMinFreeGB    int64             `json:"work_min_free_gb,omitempty"`
	MemMinFreeGB     int64             `json:"mem_min_free_gb,omitempty"`
	// GCQuotas override the store's per-namespace byte quotas
	// (cas.DefaultQuotas: artifacts, base-cache); reloadable.
	GCQuotas map[string]int64 `json:"gc_quotas,omitempty"`
	// PeerMirrors are optional HTTP(S) mirror base URLs tried in order on CAS
	// cache miss before falling back to the primary URL. Reloadable.
	PeerMirrors []string `json:"peer_mirrors,omitempty"`

	// Storage tiers (AR-5C §1). L0 is RAM: its cap is tmpfs_budget_mb.
	// L1 is l1_roots, NVMe data mounts in preference order, holding job
	// directories <root>/spawn-node/{gate,agent}/<job>.<epoch> up to
	// l1_cap_mb MiB in all. Fixed at boot (restart to change).
	L1CapMB int64    `json:"l1_cap_mb,omitempty"`
	L1Roots []string `json:"l1_roots,omitempty"`
	// AgentEngineHomes maps "<engine>" or "<engine>:<execution_profile>" to a
	// local engine HOME (a login made on this machine). Reloadable.
	AgentEngineHomes map[string]string `json:"agent_engine_homes,omitempty"`
	// AutoDiscoverLocalProfiles probes local already-signed-in AGY subscription
	// homes on this machine (default HOME, ~/.t3/userdata/providers/antigravity/*/usage-home,
	// and ~/.spawn-node/agy-homes/*) via official `agy login --status` without
	// reading secret files or copying credentials across hosts.
	AutoDiscoverLocalProfiles bool `json:"auto_discover_local_profiles,omitempty"`
	// KeepAgentSocket is the optional local keep-agent Unix domain socket
	// path (also overridable via SPAWN_KEEP_AGENT_SOCKET or CLI flag).
	KeepAgentSocket string `json:"keep_agent_socket,omitempty"`
	// KeepRoutes maps agent engine name (e.g. "claude", "codex", "agy") to a
	// Keep route name for per-job credential leasing.
	KeepRoutes map[string]string `json:"keep_routes,omitempty"`
	// KeepRouteSkipModelPrefixes lists per-engine model prefixes (e.g. "model_api/", "ark/")
	// that bypass KeepRoutes and instead run with the engine's pinned AgentEngineHomes directory.
	// Fixed at boot like keep_routes (restart to change).
	KeepRouteSkipModelPrefixes map[string][]string `json:"keep_route_skip_model_prefixes,omitempty"`
	// AgentEngineModels: the models each engine accepts here (the spec's
	// engine_models). Reloadable.
	AgentEngineModels map[string][]string `json:"agent_engine_models,omitempty"`
	// Guardian configures the optional per-node Guardian agent lifecycle. Reloadable.
	Guardian *GuardianConfig `json:"guardian,omitempty"`
	// AgentWrapUpGraceS is the lead before a long agent job's hard timeout
	// at which one wrap-up prompt (commit, checkpoint/handoff, residual
	// gaps) is injected. nil uses agentexec.DefaultWrapUpGraceS; an explicit
	// 0 disables it. Applies to jobs started after a SIGHUP reload. Reloadable.
	AgentWrapUpGraceS *int64 `json:"agent_wrap_up_grace_s,omitempty"`
	// RawArchive configures source-encrypted (SRW1) verbatim raw session archival.
	RawArchive *rawarchive.Config `json:"raw_archive,omitempty"`
	// UsageScanHomes opts in additional local user HOME directories to scan
	// read-only for token usage buckets (excluding this node's own work/engine
	// roots). When empty, defaults to os.UserHomeDir(). Never reads credentials.
	UsageScanHomes     []string      `json:"usage_scan_homes,omitempty"`
	parsedDrainTimeout time.Duration // populated by LoadConfig
	// configuredHomes is the engine homes as configured when
	// AgentEngineHomes holds them as resolved (withHomes).
	configuredHomes map[string]string
}

// maxFloorGB bounds a readiness floor (1 PiB).
const maxFloorGB = 1 << 20

// Floors are the readiness floors in bytes: root_min_free_gb for "/",
// work_min_free_gb for each filesystem holding node data, mem_min_free_gb
// for available memory (0: the defaults, 4, 16 and max(2, RAM/16) GiB).
// Under its floor a resource makes the node unready, taking no grant; at
// 5/4 of it the node is ready again; under twice it the GC reclaims first.
func (c *Config) Floors() readiness.Floors {
	gib := func(v int64) uint64 { return uint64(max(v, 0)) << 30 }
	return readiness.Floors{Root: gib(c.RootMinFreeGB), Work: gib(c.WorkMinFreeGB), Mem: gib(c.MemMinFreeGB)}
}

// WorkRoots are the gate executor's work_root (default: the state root)
// and the agent executor's agent_work_root (default: <work_root>/agent-work).
func (c *Config) WorkRoots(root string) (work, agent string) {
	work = c.WorkRoot
	if work == "" {
		work = root
	}
	agent = c.AgentWorkRoot
	if agent == "" {
		agent = filepath.Join(work, "agent-work")
	}
	return work, agent
}

// ResolveGateToolchainDir returns the install directory for managed Gate
// Toolchain bundles: gate_toolchain.dir > gate_toolchain_dir > <root>/gate-toolchains.
func (c *Config) ResolveGateToolchainDir(root string) string {
	if c != nil && c.GateToolchain != nil && c.GateToolchain.Dir != "" {
		return c.GateToolchain.Dir
	}
	if c != nil && c.GateToolchainDir != "" {
		return c.GateToolchainDir
	}
	if root == "" {
		return ""
	}
	return filepath.Join(root, "gate-toolchains")
}

// GateToolchainSpec returns a copy of c.GateToolchain with Dir filled from
// GateToolchainDir when unset, or nil if GateToolchain is absent.
func (c *Config) GateToolchainSpec() *gatetoolchain.Spec {
	if c == nil || c.GateToolchain == nil {
		return nil
	}
	sp := *c.GateToolchain
	if sp.Dir == "" {
		sp.Dir = c.GateToolchainDir
	}
	return &sp
}

// ApplyGateToolchainPaths resolves gate_path, gate_pg_bin, rustup_home, and git
// from p while preserving any explicit non-empty manual overrides in c.
func (c *Config) ApplyGateToolchainPaths(p gatetoolchain.Paths) (gatePath, gatePGBin, rustupHome, git string) {
	if c != nil {
		gatePath, gatePGBin, rustupHome, git = c.GatePath, c.GatePGBin, c.RustupHome, c.Git
	}
	if gatePath == "" {
		gatePath = p.GatePath
	}
	if gatePGBin == "" {
		gatePGBin = p.GatePGBin
	}
	if rustupHome == "" {
		rustupHome = p.RustupHome
	}
	if git == "" {
		git = p.Git
	}
	return gatePath, gatePGBin, rustupHome, git
}

// EffectiveGatePaths resolves gate_path, gate_pg_bin, rustup_home, and git,
// letting explicit non-empty config fields override paths derived from gate_toolchain.
func (c *Config) EffectiveGatePaths(root string) (gatePath, gatePGBin, rustupHome, git string) {
	if c == nil {
		return "", "", "", ""
	}
	sp := c.GateToolchainSpec()
	if sp == nil {
		return c.GatePath, c.GatePGBin, c.RustupHome, c.Git
	}
	return c.ApplyGateToolchainPaths(sp.EffectivePaths(root))
}

// ErrInvalidConfig marks a semantically invalid configuration field (mapped to exit code 2 by CLI).
var ErrInvalidConfig = errors.New("invalid config")

// FieldError is one invalid configuration field. Key names it and is safe
// to log anywhere; Msg may quote the value and is never logged by a reload.
type FieldError struct{ Key, Msg string }

func (e *FieldError) Error() string { return ErrInvalidConfig.Error() + ": " + e.Msg }

// Unwrap makes errors.Is(err, ErrInvalidConfig) hold.
func (e *FieldError) Unwrap() error { return ErrInvalidConfig }

func invalidField(key, format string, a ...any) error {
	return &FieldError{Key: key, Msg: fmt.Sprintf(format, a...)}
}

// ParsedDrainTimeout returns the validated drain timeout from LoadConfig (defaulting to heartbeat.DefaultDrainTimeout).
func (c *Config) ParsedDrainTimeout() time.Duration {
	if c != nil && c.parsedDrainTimeout > 0 {
		return c.parsedDrainTimeout
	}
	return heartbeat.DefaultDrainTimeout
}

// WrapUpGrace resolves the agent wrap-up lead: omitted uses the node default
// (agentexec.DefaultWrapUpGraceS), an explicit 0 disables the feature.
func (c *Config) WrapUpGrace() time.Duration {
	if c == nil || c.AgentWrapUpGraceS == nil {
		return time.Duration(agentexec.DefaultWrapUpGraceS) * time.Second
	}
	return time.Duration(*c.AgentWrapUpGraceS) * time.Second
}

// maxQuotaBytes bounds one gc_quotas entry (1 PiB).
const maxQuotaBytes = 1 << 50

// Quotas are base (the store's per-namespace byte quotas) with gc_quotas
// laid over it.
func (c *Config) Quotas(base map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(base))
	for ns, q := range base {
		out[ns] = q
	}
	for ns, q := range c.GCQuotas {
		out[ns] = q
	}
	return out
}

// LoadConfig reads a configuration file ("" is the empty configuration).
func LoadConfig(path string) (*Config, error) {
	c, unknown, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("config %s: %w", path, &UnknownKeysError{Keys: unknown})
	}
	return c, nil
}

// readConfig reads, decodes and validates path, and lists separately the
// keys the file has but Config does not (sorted, logging-safe; see
// decodeConfig).
func readConfig(path string) (*Config, []string, error) {
	if path == "" {
		return &Config{parsedDrainTimeout: heartbeat.DefaultDrainTimeout}, nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	c, unknown, err := decodeConfig(b)
	if err == nil {
		err = c.validate()
	}
	if err != nil {
		return nil, nil, fmt.Errorf("config %s: %w", path, err)
	}
	return c, unknown, nil
}

// ErrNotOneObject: the file is not exactly one JSON object (null, an
// array, a scalar, or anything after the object).
var ErrNotOneObject = errors.New("the configuration must be exactly one JSON object")

// UnknownKeysError names keys the file has but Config does not.
type UnknownKeysError struct{ Keys []string }

func (e *UnknownKeysError) Error() string {
	return ErrInvalidConfig.Error() + ": unknown keys " + strings.Join(e.Keys, ",")
}

// Unwrap makes errors.Is(err, ErrInvalidConfig) hold.
func (e *UnknownKeysError) Unwrap() error { return ErrInvalidConfig }

// decodeConfig decodes exactly one JSON object. Top-level keys Config
// does not have do not fail it: they are returned, sorted (a name that is
// not a plain key prints as "?"), and the known keys are decoded strictly
// (an unknown key nested inside one is an error).
func decodeConfig(b []byte) (*Config, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return nil, nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, ErrNotOneObject
	}
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || raw[0] != '{' {
		return nil, nil, ErrNotOneObject
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, nil, err
	}
	unknown := map[string]bool{}
	for k := range top {
		if !configKeys[k] {
			unknown[k] = true
			delete(top, k)
		}
	}
	if len(unknown) > 0 {
		var err error
		if raw, err = json.Marshal(top); err != nil {
			return nil, nil, err
		}
	}
	c := &Config{parsedDrainTimeout: heartbeat.DefaultDrainTimeout}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if err := strict.Decode(c); err != nil {
		return nil, nil, err
	}
	return c, sortedKeys(unknown), nil
}

// configKeys are Config's JSON keys.
var configKeys = func() map[string]bool {
	m := map[string]bool{}
	t := reflect.TypeOf(Config{})
	for i := range t.NumField() {
		if f := t.Field(i); f.IsExported() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			m[name] = true
		}
	}
	return m
}()

var safeKeyRE = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if !safeKeyRE.MatchString(k) {
			k = "?"
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// EffectiveGateCapMB returns c.GateCapMB when positive, or auto-derives it
// from tmpfsBudgetMB when 0.
func (c *Config) EffectiveGateCapMB(tmpfsBudgetMB int64) int64 {
	if c.GateCapMB > 0 {
		return c.GateCapMB
	}
	return executor.AutoGateCapMB(tmpfsBudgetMB)
}

// CheckGateFloor reports a min_free_gb (the gate's default free-space
// floor) over gate_cap_mb, both with their defaults: every grant without
// its own floor would fail. A reload refuses such a pair before anything
// is applied; boot leaves it to doctor and the per-grant check.
func (c *Config) CheckGateFloor() error {
	var budget int64
	if c.TmpfsBudgetMB != nil {
		budget = *c.TmpfsBudgetMB
	}
	return c.CheckGateFloorFor(budget)
}

// CheckGateFloorFor checks min_free_gb against EffectiveGateCapMB(tmpfsBudgetMB).
func (c *Config) CheckGateFloorFor(tmpfsBudgetMB int64) error {
	capMB := c.EffectiveGateCapMB(tmpfsBudgetMB)
	floorGB := c.MinFreeGB
	if floorGB == 0 {
		floorGB = executor.DefaultMinFreeGB
	}
	if executor.FloorOverCap(floorGB, capMB) {
		return invalidField("min_free_gb", "min_free_gb %d GiB over gate_cap_mb %d MiB", floorGB, capMB)
	}
	return nil
}

// validate checks every field LoadConfig cannot leave to the type system,
// and fills in the parsed drain timeout.
func (c *Config) validate() error {
	d, err := ParseDrainTimeout(c.DrainTimeout)
	if err != nil {
		return err
	}
	c.parsedDrainTimeout = d
	for _, f := range []struct {
		name string
		gb   int64
	}{{"root_min_free_gb", c.RootMinFreeGB}, {"work_min_free_gb", c.WorkMinFreeGB}, {"mem_min_free_gb", c.MemMinFreeGB}} {
		if f.gb < 0 || f.gb > maxFloorGB {
			return invalidField(f.name, "%s %d must be 0 (the default) to %d GiB", f.name, f.gb, maxFloorGB)
		}
	}
	if c.TmpfsBudgetMB != nil {
		if err := CheckTmpfsBudget(*c.TmpfsBudgetMB); err != nil {
			return err
		}
	}
	if c.GateCapMB < 0 {
		return invalidField("gate_cap_mb", "gate_cap_mb %d must be 0 (the default) or positive", c.GateCapMB)
	}
	if c.MinFreeGB < 0 {
		return invalidField("min_free_gb", "min_free_gb %d must be 0 (the default) or positive", c.MinFreeGB)
	}
	if c.L1CapMB < 0 || c.L1CapMB > proto.MaxTmpfsBudgetMB {
		return invalidField("l1_cap_mb", "l1_cap_mb %d must be 0 to %d", c.L1CapMB, int64(proto.MaxTmpfsBudgetMB))
	}
	for _, r := range c.L1Roots {
		if !filepath.IsAbs(r) || filepath.Clean(r) != r || r == "/" {
			return invalidField("l1_roots", "l1_roots: %q is not a clean absolute path below /", r)
		}
	}
	for eng, home := range c.AgentEngineHomes {
		if !proto.ValidEngineHomeKey(eng) {
			return invalidField("agent_engine_homes", "agent_engine_homes: engine %q", eng)
		}
		if !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" {
			return invalidField("agent_engine_homes", "agent_engine_homes[%s]: %q is not a clean absolute path below /", eng, home)
		}
	}
	for ns, q := range c.GCQuotas {
		if _, ok := cas.DefaultQuotas[ns]; !ok {
			return invalidField("gc_quotas", "gc_quotas: unknown namespace %q", ns)
		}
		if q <= 0 || q > maxQuotaBytes {
			return invalidField("gc_quotas", "gc_quotas[%q] %d must be 1 to %d bytes", ns, q, int64(maxQuotaBytes))
		}
	}
	if len(c.PeerMirrors) > artifacts.MaxPeerMirrors {
		return invalidField("peer_mirrors", "peer_mirrors has %d entries, max %d", len(c.PeerMirrors), artifacts.MaxPeerMirrors)
	}
	if len(c.PeerMirrors) == 0 {
		c.PeerMirrors = nil
	} else {
		norm := make([]string, len(c.PeerMirrors))
		for i, raw := range c.PeerMirrors {
			u, err := artifacts.NormalizePeerMirror(raw)
			if err != nil {
				return invalidField("peer_mirrors", "peer_mirrors[%d]: %v", i, err)
			}
			norm[i] = u
		}
		c.PeerMirrors = norm
	}
	if c.KeepAgentSocket != "" {
		if !filepath.IsAbs(c.KeepAgentSocket) || filepath.Clean(c.KeepAgentSocket) != c.KeepAgentSocket || c.KeepAgentSocket == "/" {
			return invalidField("keep_agent_socket", "keep_agent_socket %q must be a clean absolute path below /", c.KeepAgentSocket)
		}
	}
	for eng, route := range c.KeepRoutes {
		if !proto.ValidEngine(eng) {
			return invalidField("keep_routes", "keep_routes: engine %q", eng)
		}
		if !spec.ValidKeepRoute(route) {
			return invalidField("keep_routes", "keep_routes[%s]: route %q", eng, route)
		}
	}
	for eng, prefixes := range c.KeepRouteSkipModelPrefixes {
		if !proto.ValidEngine(eng) {
			return invalidField("keep_route_skip_model_prefixes", "keep_route_skip_model_prefixes: engine %q", eng)
		}
		for _, prefix := range prefixes {
			if !agentexec.ValidKeepRouteSkipPrefix(prefix) {
				return invalidField("keep_route_skip_model_prefixes", "keep_route_skip_model_prefixes[%s]: prefix %q", eng, prefix)
			}
		}
	}
	if err := spec.ValidateEngineModels(c.AgentEngineModels); err != nil {
		return invalidField("agent_engine_models", "%v", err)
	}
	if err := agentexec.ValidateGuardianConfig(c.Guardian); err != nil {
		return invalidField("guardian", "%v", err)
	}
	if c.AgentWrapUpGraceS != nil {
		graceS := *c.AgentWrapUpGraceS
		if graceS < 0 || graceS > agentexec.MaxWrapUpGraceS {
			return invalidField("agent_wrap_up_grace_s",
				"agent_wrap_up_grace_s %d must be 0 (disabled) to %d seconds", graceS, agentexec.MaxWrapUpGraceS)
		}
	}
	if c.GateToolchainDir != "" {
		if !filepath.IsAbs(c.GateToolchainDir) || filepath.Clean(c.GateToolchainDir) != c.GateToolchainDir || c.GateToolchainDir == "/" {
			return invalidField("gate_toolchain_dir", "gate_toolchain_dir %q must be a clean absolute path below /", c.GateToolchainDir)
		}
	}
	if c.GateToolchain != nil {
		if err := c.GateToolchain.Validate(); err != nil {
			return invalidField("gate_toolchain", "%v", err)
		}
	}
	return nil
}

// EffectiveKeep resolves the active keep-agent socket, routes, and zero-Keep
// boundary with precedence flagSock > envSock > cfg.KeepAgentSocket > base.KeepAgentSocket
// and cfg.KeepRoutes over base.KeepRoutes.
func EffectiveKeep(flagSock, envSock string, cfg *Config, base *spec.Spec) (sock string, routes map[string]string, zeroKeep bool) {
	sock = strings.TrimSpace(flagSock)
	if sock == "" {
		sock = strings.TrimSpace(envSock)
	}
	if sock == "" && cfg != nil {
		sock = cfg.KeepAgentSocket
	}
	if sock == "" && base != nil {
		sock = base.KeepAgentSocket
	}
	if cfg != nil && len(cfg.KeepRoutes) > 0 {
		routes = cfg.KeepRoutes
	} else if base != nil && len(base.KeepRoutes) > 0 {
		routes = base.KeepRoutes
	}
	return sock, routes, sock == "" && len(routes) == 0
}

// ValidateKeep checks keep_agent_socket and keep_routes together (after any
// CLI flag or SPAWN_KEEP_AGENT_SOCKET env override has been applied).
func (c *Config) ValidateKeep() error {
	if c == nil {
		return nil
	}
	if err := spec.ValidateKeepConfig(c.KeepAgentSocket, c.KeepRoutes); err != nil {
		key := "keep_routes"
		if strings.HasPrefix(err.Error(), "keep_agent_socket") {
			key = "keep_agent_socket"
		}
		return invalidField(key, "%s", err.Error())
	}
	return nil
}

// CheckTmpfsBudget bounds a tmpfs_budget_mb (from the file or the enrolled
// spec) to what a heartbeat can carry: 0 (no tmpfs reservation fits, so no
// tmpfs-backed gate runs) to proto.MaxTmpfsBudgetMB MB (its bytes fit int64).
func CheckTmpfsBudget(mb int64) error {
	if mb < 0 || mb > proto.MaxTmpfsBudgetMB {
		return invalidField("tmpfs_budget_mb", "tmpfs_budget_mb %d must be 0 to %d", mb, int64(proto.MaxTmpfsBudgetMB))
	}
	return nil
}

// ParseDrainTimeout validates a duration string from config ("" means use default).
func ParseDrainTimeout(raw string) (time.Duration, error) {
	if raw == "" {
		return heartbeat.DefaultDrainTimeout, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, invalidField("drain_timeout", "drain_timeout %q must be a positive duration", raw)
	}
	return d, nil
}

// BaseSpec merges the configuration over the enrolled spec.
func BaseSpec(enrolled []byte, c *Config) (*spec.Spec, error) {
	s, err := spec.Parse(enrolled)
	if err != nil {
		return nil, err
	}
	if c.Name != "" {
		s.Name = c.Name
	}
	if c.CellID != "" {
		s.CellID = c.CellID
	}
	if c.Labels != nil {
		s.Labels = c.Labels
	}
	if c.Resources != nil {
		s.ResourcesTotal = *c.Resources
	}
	if c.Capacities != nil {
		s.CapacitiesTotal = c.Capacities
	}
	if c.TmpfsBudgetMB != nil {
		s.TmpfsBudgetMB = *c.TmpfsBudgetMB
	}
	if s.TmpfsBudgetMB > 0 {
		s.GateCapMB, s.L0HeadroomMB = c.EffectiveGateCapMB(s.TmpfsBudgetMB), executor.HeadroomMB
	} else {
		s.GateCapMB, s.L0HeadroomMB = 0, 0
	}
	if c.Versions != nil {
		s.Versions = c.Versions
	}
	if c.Holds != nil {
		s.Holds = spec.CanonicalHolds(c.Holds)
	}
	if len(c.AgentEngineModels) > 0 {
		s.EngineModels = c.AgentEngineModels
	}
	if s.CellID == "" {
		s.CellID = "c0"
	}
	return s, nil
}
