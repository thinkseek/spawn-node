package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/spec"
)

// Config reload events (logged with key names only, never values).
const (
	EventReloaded      = "config.reloaded"
	EventReloadRefused = "config.reload_refused"
	EventReloadFailed  = "config.reload_failed"
)

// reloadableKeys are the configuration keys a reload applies to the
// running daemon. Every other key, including any added later, is
// immutable: changing it refuses the whole reload (restart to apply).
// The node's identity (node_id, keys) and the gateway URL are not in the
// file at all: they come from the enrolled state and --gateway.
var reloadableKeys = map[string]bool{
	"labels": true, "resources_total": true, "capacities_total": true, "versions": true,
	"agent_engines": true, "gate_cap_mb": true, "min_free_gb": true,
	"root_min_free_gb": true, "work_min_free_gb": true, "mem_min_free_gb": true,
	"gc_quotas": true, "tmpfs_budget_mb": true, "agent_engine_homes": true,
	"peer_mirrors": true, "agent_engine_models": true, "guardian": true,
	"agent_wrap_up_grace_s": true,
}

// specKeys rebuild the advertised spec (BaseSpec, agent probes) and are
// sent before the next beat (SetSpecPools).
var specKeys = map[string]bool{
	"labels": true, "resources_total": true, "capacities_total": true, "versions": true, "agent_engines": true,
	"tmpfs_budget_mb": true, "gate_cap_mb": true, "agent_engine_homes": true, // the homes decide the engine pools and the jail
	"agent_engine_models": true, // advertised so admission matches the models the node runs
}

// ReloadResult is what one reload did. Keys are configuration key names.
type ReloadResult struct {
	Event      string
	Generation uint64 // the configuration generation now in force (boot: 0)
	Keys       []string
	Reason     string // config.reload_failed: a summary free of values
}

// ReloadStats count reloads by outcome.
type ReloadStats struct {
	Generation, Reloaded, Refused, Failed uint64
}

type reloadCounters struct {
	generation, reloaded, refused, failed atomic.Uint64
}

// ReloadStats returns the reload counters.
func (n *Node) ReloadStats() ReloadStats {
	return ReloadStats{
		Generation: n.reloads.generation.Load(), Reloaded: n.reloads.reloaded.Load(),
		Refused: n.reloads.refused.Load(), Failed: n.reloads.failed.Load(),
	}
}

// Config is the configuration in force (callers must not modify it).
func (n *Node) Config() *Config {
	n.reloadMu.Lock()
	defer n.reloadMu.Unlock()
	return n.cfg
}

// reloadLoop applies a reload of path each time reload fires (SIGHUP).
func (n *Node) reloadLoop(ctx context.Context, reload <-chan struct{}, path string) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-reload:
			if !ok {
				return
			}
			n.Reload(ctx, path)
		}
	}
}

// Reload re-reads the configuration file at path as one transaction:
// parse and validate everything, refuse if any immutable or unknown key
// changed, build the new spec, and only then apply it all at once between
// two beats (Loop.Between), so no beat, spec post or grant ever sees part
// of one generation and part of another. On any failure nothing changes
// and the daemon keeps running on the configuration it had. Grants already
// running keep the limits they started with.
func (n *Node) Reload(ctx context.Context, path string) ReloadResult {
	n.reloadOpMu.Lock()
	defer n.reloadOpMu.Unlock()

	// Snapshot the in-memory generation under reloadMu and release it before
	// any blocking I/O or probe: Config() (and other readers) must stay
	// non-blocking while a reload reads the file, stages the jail, probes
	// engines or waits for Loop.Between.
	n.reloadMu.Lock()
	curCfg := n.cfg
	curCanon := maps.Clone(n.canonHomes)
	curJailVersion := n.jailVersion
	n.reloadMu.Unlock()

	next, unknown, err := readConfig(path)
	if err == nil {
		var effBudget int64
		if next.TmpfsBudgetMB != nil {
			effBudget = *next.TmpfsBudgetMB
		} else if s, serr := spec.Parse(n.enrolled); serr == nil {
			effBudget = s.TmpfsBudgetMB
		}
		err = next.CheckGateFloorFor(effBudget)
	}
	if err == nil {
		err = agentexec.ValidateGuardianConfigForNode(next.Guardian, n.zeroKeep)
	}
	if err != nil {
		return n.reloadFailed(safeReloadError(err))
	}
	keys := changedKeys(curCfg, next)
	refused := slices.Clone(unknown)
	needSpec := false
	for _, k := range keys {
		if !reloadableKeys[k] {
			refused = append(refused, k)
		}
		needSpec = needSpec || specKeys[k]
	}
	var base *spec.Spec
	if needSpec {
		if base, err = BaseSpec(n.enrolled, next); err != nil {
			return n.reloadFailed("enrolled spec unreadable")
		}
		if tierOf(base, next) != n.tier { // the tier: label is fixed in the executors' result env
			refused = append(refused, "tier")
		}
	}
	if len(refused) > 0 {
		sort.Strings(refused)
		refused = slices.Compact(refused)
		n.reloads.refused.Add(1)
		gen := n.reloads.generation.Load()
		n.logf("%s generation=%d keys=%s: immutable or unknown settings changed, whole reload refused; running configuration kept (restart to apply)",
			EventReloadRefused, gen, joinKeys(refused))
		return ReloadResult{Event: EventReloadRefused, Generation: gen, Keys: refused}
	}
	st := &stagedReload{next: next, jailVersion: curJailVersion}
	st.homes, st.pins = pinHomes(canonicalHomes(next.AgentEngineHomes))
	committed := false
	defer func() {
		if !committed {
			closePins(st.pins) // never in force
		}
	}()
	// Zero writes to "/" (§1.5) holds for every generation: a reload that
	// offers unattended capacity (gates turned on through
	// capacities_total, agent homes, ...) is checked as boot is.
	if n.unattended != nil && n.rootPaths != nil {
		b := base
		if b == nil {
			n.baseMu.Lock()
			b = n.base
			n.baseMu.Unlock()
		}
		if n.unattended(b, next) && RootWritesErr(n.disks, append(n.rootPaths(next), n.rootPaths(withHomes(next, st.homes))...)) != nil {
			return n.reloadFailed(reasonDataOnRoot)
		}
	}
	// The jail is staged again whenever there are engine homes (or a jail
	// in force): a symlinked home may resolve elsewhere with the map
	// unchanged; the new jail masks its new target's parent.
	if len(next.AgentEngineHomes) > 0 || len(next.KeepRoutes) > 0 || (n.AgentExecutor != nil && n.AgentExecutor.Jail() != nil) {
		if reason := n.stageJail(ctx, st); reason != "" {
			return n.reloadFailed(reason)
		}
	}
	// A jail repaired or lost, or homes resolving otherwise, with the
	// configuration's map unchanged (bwrap fixed, a home now on disk)
	// change what the spec advertises (versions["agent-jail"], the agent
	// capacities): published again.
	if !needSpec && (st.jailVersion != curJailVersion || !maps.Equal(st.homes, curCanon)) {
		if base, err = BaseSpec(n.enrolled, next); err != nil {
			return n.reloadFailed("enrolled spec unreadable")
		}
		needSpec = true
	}
	if needSpec {
		st.eff, st.engines = n.reprobe(ctx, base, withHomes(next, specHomes(next.AgentEngineHomes, st.homes)), st.jailVersion)
		if _, err := st.eff.WithHolds(n.Syncer.Holds()).Marshal(); err != nil {
			return n.reloadFailed("new spec does not encode (labels, capacities or versions invalid)")
		}
	}
	// Validated: commit between two beats. The commit re-checks the spec
	// against the holds then in force (a sync may have changed them since)
	// before it changes anything; reloadMu is reacquired only around the
	// commit so readers stay unblocked through the staging above.
	var refusal string
	n.Loop.Between(func() {
		n.reloadMu.Lock()
		defer n.reloadMu.Unlock()
		if refusal = n.applyReload(st); refusal == "" {
			n.cfg = st.next
		}
	})
	if refusal != "" {
		return n.reloadFailed(refusal)
	}
	committed = true
	gen := n.reloads.generation.Add(1)
	n.reloads.reloaded.Add(1)
	n.logf("%s generation=%d keys=%s", EventReloaded, gen, joinKeys(keys))
	return ReloadResult{Event: EventReloaded, Generation: gen, Keys: keys}
}

// stagedReload is one validated generation: the configuration and, when
// a spec key changed, the re-probed spec.
type stagedReload struct {
	next    *Config
	eff     *spec.Spec
	engines map[string]string // with eff: each engine's resolved binary
	// swapJail: the engine homes changed; jail (nil: none) is built and
	// probed for them, and jailVersion is its versions["agent-jail"].
	swapJail    bool
	jail        *agentexec.Jail
	jailVersion string
	// homes is next's engine homes resolved once (canonicalHomes) and
	// pinned (pinHomes): what is checked, jailed and committed.
	homes map[string]string
	pins  map[string]agentexec.HomePin
}

// stageJail validates new engine homes before anything is applied: clear
// of every protected path (engineHomeConflict), and a jail rebuilt over
// them (their parents masked) that passes the probe again. A jail in
// force is never lost to a reload: one that does not probe fails it.
func (n *Node) stageJail(ctx context.Context, st *stagedReload) (reason string) {
	// Checked and jailed: the homes as resolved once (st.homes), so an
	// alias retargeted meanwhile changes nothing of what is committed.
	next := withHomes(st.next, st.homes)
	if n.homeConflict != nil && n.homeConflict(next) != nil {
		return reasonHomesOverlap
	}
	if n.buildJail == nil {
		return ""
	}
	jail, version := n.buildJail(ctx, next)
	if jail == nil && len(next.AgentEngineHomes) > 0 && n.AgentExecutor != nil && n.AgentExecutor.Jail() != nil {
		return reasonJailProbe
	}
	st.swapJail, st.jail, st.jailVersion = true, jail, version
	return ""
}

// Commit-time failures of a reload (fixed text: never a value).
const (
	reasonSpecTooBig           = "new spec does not encode with the holds now in force; nothing applied"
	reasonBeatTooBig           = "the next heartbeat would not fit 4 KiB with the new configuration; nothing applied"
	reasonTmpfsBad             = "the tmpfs budget would be out of bounds; nothing applied"
	reasonDataOnRoot           = "the reloaded configuration offers unattended capacity with node data on the root device; nothing applied"
	reasonJailProbe            = "the agent jail does not probe with the new agent_engine_homes; nothing applied"
	reasonHomesInUse           = "agent_engine_homes changed while a job runs or settles; nothing applied (reload once none runs)"
	reasonHomesOverlap         = "agent_engine_homes overlap node data, a spawn-hc socket, a masked path or each other; nothing applied"
	reasonGuardianWorkdirInUse = "guardian.workdir changed while a job runs or settles; nothing applied (reload once none runs)"
)

// applyReload commits st as a whole; it runs inside Loop.Between. It first
// builds and encodes the exact spec and pools to publish, against the holds
// in force now, and checks that the next heartbeat fits its budget with
// them and with the readiness verdict the new floors and node data would
// give (previewed: the live verdicts do not move); if either fails it
// returns why, having changed nothing. A new tmpfs_budget_mb total moves
// the local budget and the beat's advertised total together; reservations
// of running jobs are kept whole even when they exceed a lower total (no
// job is refunded or killed; new grants fit once enough are released).
func (n *Node) applyReload(st *stagedReload) (refusal string) {
	next := st.next
	n.baseMu.Lock()
	defer n.baseMu.Unlock()
	base := n.base
	body, pools := n.Loop.SpecPools()
	if st.eff != nil {
		sp := st.eff.WithHolds(n.Syncer.Holds())
		b, err := sp.Marshal()
		if err != nil {
			return reasonSpecTooBig
		}
		base, body, pools = st.eff, b, sp.Pools()
	}
	agentCaps := agentCapacitiesFromSpec(base)
	gateCap, _ := base.CapacitiesTotal.Get("gate_sandbox")
	var workDirs []string // nil: the node data stays as it is
	routeAgent := !n.agentRouted && (len(agentCaps) > 0 || len(next.AgentEngines) > 0)
	if routeAgent {
		workDirs = append(slices.Clone(n.dataDirs), n.agentWork)
	}
	previewDirs := workDirs
	if previewDirs == nil {
		previewDirs = n.Readiness.WorkDirs()
	}
	var missing []string
	if gateCap > 0 {
		missing = n.probeGate()
	}
	tmpfsTotal := base.TmpfsBudgetMB
	if CheckTmpfsBudget(tmpfsTotal) != nil {
		return reasonTmpfsBad
	}
	if !n.Loop.BeatFitsTmpfs(body, pools, tmpfsTotal, n.Readiness.Preview(next.Floors(), previewDirs, missing)) {
		return reasonBeatTooBig
	}
	// A job still running holds the masks (a gate's plan) or the jail (an
	// agent's) it started with: engine homes in any other form (moved,
	// added, retargeted) wait until none runs.
	nextHomes := engineHomeForms(st.homes)
	if !slices.Equal(nextHomes, n.activeHomes) && n.jobsActive() {
		return reasonHomesInUse
	}
	if guardianWorkdirOf(next) != guardianWorkdirOf(n.cfg) && n.jobsActive() {
		return reasonGuardianWorkdirInUse
	}
	// Nothing below can fail.
	n.base = base
	n.activeHomes, n.canonHomes = nextHomes, st.homes
	n.gateOffered.Store(gateCap > 0)
	n.AgentExecutor.UpdateCapacities(agentCaps)
	n.AgentExecutor.UpdateWrapUpGrace(next.WrapUpGrace())
	if st.eff != nil {
		n.AgentExecutor.UpdateEngines(st.engines)
	}
	n.noteEngineHomes(next.AgentEngineHomes, st.homes) // committed: retired ones stay hidden
	n.noteGuardianWorkdir(next)
	if n.RawArchiver != nil {
		guardianWorkDir, guardianEngine := "", ""
		if next.Guardian != nil {
			guardianWorkDir, guardianEngine = next.Guardian.Workdir, next.Guardian.Engine
		}
		n.RawArchiver.SetScanConfig(st.homes, guardianWorkDir, guardianEngine)
	}
	if n.Executor != nil {
		n.Executor.SetGuardianWorkdir(guardianWorkdirOf(next))
	}
	if st.swapJail {
		n.AgentExecutor.UpdateRuntime(st.homes, st.pins, st.jail)
		n.jailVersion = st.jailVersion
		n.syncExecutorFormerRoots(next)
	} else {
		n.AgentExecutor.UpdateEngineHomes(st.homes, st.pins)
	}
	n.homesMu.Lock()
	old := n.homePins
	n.homePins = st.pins // the generation in force holds them now
	n.homesMu.Unlock()
	closePins(old)
	n.Executor.SetGateSlots(gateCap)
	if routeAgent {
		n.agentRouted = true
		n.Router.SetAgent(n.AgentExecutor)
	}
	n.Executor.SetLimits(next.GateCapMB, next.MinFreeGB)
	n.Executor.SetTmpfsBudget(tmpfsTotal)
	n.Readiness.SetFloors(next.Floors(), workDirs)
	n.policyMu.Lock()
	pol := gcPolicy{quotas: next.Quotas(n.effectiveBaseQuotas(gateCap > 0)), floors: next.Floors(), workDirs: n.gcPol.workDirs}
	if workDirs != nil {
		pol.workDirs = slices.Clone(workDirs)
	}
	n.gcPol = pol
	n.policyMu.Unlock()
	if n.Fetcher != nil {
		n.Fetcher.SetPeerMirrors(next.PeerMirrors)
	}
	if n.Guardian != nil {
		n.Guardian.UpdateConfig(next.Guardian, mergeEngineMaps(next.AgentEngines, st.engines), next.AgentEngineModels, st.homes)
	}
	if st.eff != nil {
		// The rebuilt spec carries the reloaded labels (a labels change is a
		// spec key, so st.eff is set and base is st.eff here). Refresh the
		// label-derived platform holds gate admission checks before the new
		// spec/pools are published, so a label-only reload flips os/arch
		// holds without a restart.
		if n.Syncer != nil {
			n.Syncer.SetDerived(base.DerivedPlatformHolds())
		}
		_ = n.Budget.SetTotal(tmpfsTotal) // cannot fail: CheckTmpfsBudget passed
		n.Loop.SetSpecPoolsTmpfs(body, pools, tmpfsTotal)
	}
	return ""
}

func (n *Node) reloadFailed(reason string) ReloadResult {
	n.reloads.failed.Add(1)
	gen := n.reloads.generation.Load()
	n.logf("%s generation=%d reason=%q: running configuration kept", EventReloadFailed, gen, reason)
	return ReloadResult{Event: EventReloadFailed, Generation: gen, Reason: reason}
}

func joinKeys(keys []string) string {
	if len(keys) == 0 {
		return "-"
	}
	return strings.Join(keys, ",")
}

// changedKeys are the sorted JSON key names whose values differ.
func changedKeys(a, b *Config) []string {
	va, vb := reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem()
	t := va.Type()
	var keys []string
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			name = f.Name
		}
		if !reflect.DeepEqual(va.Field(i).Interface(), vb.Field(i).Interface()) {
			keys = append(keys, name)
		}
	}
	sort.Strings(keys)
	return keys
}

// safeReloadError summarizes a LoadConfig error without any value from
// the file: the key at fault, a byte offset, or the kind of failure.
func safeReloadError(err error) string {
	var (
		fe *FieldError
		se *json.SyntaxError
		te *json.UnmarshalTypeError
		pe *fs.PathError
	)
	switch {
	case errors.As(err, &fe):
		return "invalid " + fe.Key
	case errors.Is(err, ErrNotOneObject):
		return "not exactly one JSON object"
	case errors.As(err, &se):
		return fmt.Sprintf("malformed JSON at offset %d", se.Offset)
	case errors.As(err, &te):
		if safeKeyRE.MatchString(te.Field) {
			return fmt.Sprintf("wrong type for %s (want %s)", te.Field, te.Type)
		}
		return "wrong type for a key"
	case errors.As(err, &pe):
		return "cannot read the config file: " + pe.Err.Error()
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return "truncated JSON"
	}
	if _, rest, ok := strings.Cut(err.Error(), `json: unknown field "`); ok {
		if k, _, ok := strings.Cut(rest, `"`); ok && safeKeyRE.MatchString(k) {
			return "unknown key " + k
		}
		return "unknown key"
	}
	return "invalid configuration"
}
