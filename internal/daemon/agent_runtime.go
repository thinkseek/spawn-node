package daemon

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/spec"
	"github.com/thinkseek/spawn-node/tiers"
)

// ExitRootWrite is the status of a node that would write "/" (§1.5): a
// node offering unattended capacity keeps every path it writes off the
// root device. Like 401 revoked, it must not restart-loop.
const ExitRootWrite = 78

// RootWrites lists, sorted, the paths among paths on the same device as
// "/" (st_dev(path) == st_dev("/")), the nearest existing ancestor
// standing for a path not made yet.
func RootWrites(disks hostdisk.Host, paths []string) ([]string, error) {
	root, err := disks.Dev("/")
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		d, err := disks.Dev(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if d == root {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// unattendedOffered: the node would offer unattended capacity, gates in
// the namespace sandbox or agents in the jail (the spec before the probes:
// a probe only takes capacity away).
func unattendedOffered(base *spec.Spec, c *Config, nsSupported, defaultLauncher bool) bool {
	if runtime.GOOS != "linux" || !nsSupported || !defaultLauncher || c.Sandbox == "direct-unsafe" {
		return false
	}
	gates, _ := base.CapacitiesTotal.Get("gate_sandbox")
	return gates > 0 || len(c.AgentEngineHomes) > 0 || len(c.KeepRoutes) > 0 || len(base.KeepRoutes) > 0
}

// rootWritePaths is every place the node writes: state, the work roots,
// the store, results, the L1 roots and the engine homes.
func rootWritePaths(stateDir, root string, c *Config) []string {
	workRoot, agentWorkRoot := c.WorkRoots(root)
	paths := []string{stateDir, workRoot, agentWorkRoot, filepath.Join(root, "cas"), filepath.Join(root, "results")}
	paths = append(paths, c.L1Roots...)
	for _, h := range c.AgentEngineHomes {
		paths = append(paths, h)
	}
	if dir := c.ResolveGateToolchainDir(root); dir != "" {
		paths = append(paths, dir)
	}
	return paths
}

// RootWritesErr is nil when none of paths lies on the root device.
func RootWritesErr(disks hostdisk.Host, paths []string) error {
	onRoot, err := RootWrites(disks, paths)
	if err == nil && len(onRoot) > 0 {
		err = fmt.Errorf("on the root device: %s", strings.Join(onRoot, ", "))
	}
	return err
}

// checkRootWrites is exit 78 when any of paths lies on the root device.
func checkRootWrites(disks hostdisk.Host, paths []string) error {
	onRoot, err := RootWrites(disks, paths)
	if err != nil {
		return &heartbeat.ExitError{Code: ExitRootWrite, Reason: "root-write check: " + err.Error()}
	}
	if len(onRoot) > 0 {
		return &heartbeat.ExitError{Code: ExitRootWrite, Reason: fmt.Sprintf("node data on the root device (%s): move it to a data mount", strings.Join(onRoot, ", "))}
	}
	return nil
}

// nodeProtectedPaths are the node's own paths an engine home may not
// overlap: the state dir, the configuration, the work roots, every node
// root private subtree (agentexec.NodeRootPrivatePaths: state, cas,
// d6-cas, results, raw-archive, agent-work, target-cache, controllers,
// repos, guardian, agy-homes, gate-times, gate-toolchains, cargo-homes),
// an explicit guardian workdir, the spawn-hc and Keep socket directories,
// and every configured or retained L1 root's spawn-node directory.
func nodeProtectedPaths(root, stateDir, configPath, keepSocket string, c *Config, workRoot, agentWorkRoot string, retainedL1, environ []string) []string {
	node := []string{stateDir, configPath, workRoot, agentWorkRoot}
	node = append(node, agentexec.NodeRootPrivatePaths(root)...)
	if c != nil {
		if c.Guardian != nil && c.Guardian.Workdir != "" {
			node = append(node, c.Guardian.Workdir)
		}
		node = append(node, agentexec.HerdrMaskDirs(c.HerdrSocket, environ)...)
	}
	userHome, _ := os.UserHomeDir()
	node = append(node, agentexec.KeepMaskDirs(keepSocket, userHome, environ)...)
	var roots []string
	if c != nil {
		roots = slices.Clone(c.L1Roots)
	}
	roots = append(roots, retainedL1...)
	for _, r := range roots {
		node = append(node, filepath.Join(r, "spawn-node"))
	}
	return node
}

// engineHomeConflict refuses engine homes that overlap what the node
// protects (H2/H3). The homes are compared as given (the caller checks
// them as configured and as resolved once, at boot or when staged: never
// resolved here); each protected path as given and as it resolves. A home
// may be neither equal to, an ancestor of, nor below a
// node path (state, store, results, work roots, config, the spawn-hc
// socket directories, the L1 job directories), an explicitly forbidden
// path (forbid_readable_paths: its writable bind would reopen what the
// operator closed) or another engine home. It may sit below a default
// credential mask (the jail binds it back) but never contain one (its
// writable bind would re-expose it).
func engineHomeConflict(homes map[string]string, node, forbidden, credentials []string, root ...string) error {
	type named struct{ name, path string }
	var hs []named
	for _, eng := range slices.Sorted(maps.Keys(homes)) {
		if homes[eng] == "" {
			continue
		}
		hs = append(hs, named{eng, filepath.Clean(homes[eng])})
	}
	// forms is a protected path as given and as it resolves.
	forms := func(p string) []string { return []string{filepath.Clean(p), resolvePath(p)} }
	overlap := func(a, b string) bool {
		return slices.ContainsFunc(forms(b), func(f string) bool { return withinPath(a, f) || withinPath(f, a) })
	}
	nodeRoot := ""
	if len(root) > 0 {
		nodeRoot = strings.TrimSpace(root[0])
	}
	if nodeRoot == "" {
		nodeRoot = inferNodeRoot(node)
	}
	agyCount := agyHomesCount(nodeRoot, node)
	for i, h := range hs {
		if h.path == "/" {
			return fmt.Errorf("agent_engine_homes[%s] is /", h.name)
		}
		agyDesc := agyHomeDescendant(nodeRoot, h.path)
		homeForms := []string{h.path}
		if resolved := resolvePath(h.path); resolved != "" && resolved != h.path {
			homeForms = append(homeForms, resolved)
		}
		for _, p := range node {
			if p == "" || !slices.ContainsFunc(homeForms, func(hp string) bool { return overlap(hp, p) }) {
				continue
			}
			// Only the designated node <root>/agy-homes protected path is
			// skipped for an agy profile home below it; any other protected
			// path (guardian workdir, sockets, work roots, ...) that happens
			// to equal or overlap it still refuses the home.
			if agyDesc && isAllowedAgyProtected(nodeRoot, p, agyCount) {
				continue
			}
			return fmt.Errorf("agent_engine_homes[%s] overlaps node data", h.name)
		}
		for _, p := range forbidden {
			if p != "" && overlap(h.path, p) {
				return fmt.Errorf("agent_engine_homes[%s] overlaps forbid_readable_paths", h.name)
			}
		}
		for _, p := range credentials {
			if p != "" && slices.ContainsFunc(forms(p), func(f string) bool { return withinPath(h.path, f) }) {
				return fmt.Errorf("agent_engine_homes[%s] contains a masked path", h.name)
			}
		}
		for _, o := range hs[i+1:] {
			if withinPath(h.path, o.path) || withinPath(o.path, h.path) {
				return fmt.Errorf("agent_engine_homes[%s] and [%s] overlap", h.name, o.name)
			}
		}
	}
	return nil
}

// inferNodeRoot finds the node root from a nodeProtectedPaths list when
// the caller did not name it: the parent of a <root>/agy-homes entry whose
// siblings include other node root private subdirectories.
func inferNodeRoot(node []string) string {
	has := map[string]bool{}
	for _, p := range node {
		if p != "" {
			has[filepath.Clean(p)] = true
		}
	}
	for _, p := range node {
		if p == "" {
			continue
		}
		p = filepath.Clean(p)
		if filepath.Base(p) != "agy-homes" {
			continue
		}
		root := filepath.Dir(p)
		if root == "/" || root == "." {
			continue
		}
		n := 0
		for _, sub := range agentexec.NodeRootPrivateSubdirs {
			if sub != "agy-homes" && has[filepath.Join(root, sub)] {
				n++
			}
		}
		if n >= 2 {
			return root
		}
	}
	return ""
}

// agyHomesCount counts the protected entries naming the exact node
// <root>/agy-homes path. NodeRootPrivatePaths(root) contributes it once;
// any additional entry (a guardian workdir, socket directory or work root
// with the same path) means a non-agy protected path equals it and no
// entry may be skipped as the designated one.
func agyHomesCount(root string, node []string) int {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) == "/" {
		return 0
	}
	agy := filepath.Join(filepath.Clean(root), "agy-homes")
	n := 0
	for _, p := range node {
		if p != "" && filepath.Clean(p) == agy {
			n++
		}
	}
	return n
}

// isAllowedAgyProtected reports p is the designated node <root>/agy-homes
// protected path (the single entry contributed by NodeRootPrivatePaths, so
// agyCount == 1), or a strict pure ancestor of it (such as work_root ==
// root, whose overlap is only the contained allowed subtree). A non-agy
// protected path equal to agy-homes (including via a resolved alias, or a
// duplicate of that path), or any path inside agy-homes, is not allowed.
func isAllowedAgyProtected(root, p string, agyCount int) bool {
	if root == "" || p == "" || !filepath.IsAbs(root) || filepath.Clean(root) == "/" {
		return false
	}
	root = filepath.Clean(root)
	rootReal := resolvePath(root)
	agy := filepath.Join(root, "agy-homes")
	agyReal := resolvePath(agy)
	p = filepath.Clean(p)
	if p == agy {
		if agyCount != 1 {
			return false
		}
		return !agyRealInOtherNodePrivateSubdir(root, rootReal, agyReal)
	}
	pReal := resolvePath(p)
	if p == agyReal || pReal == agy || (agyReal != "" && pReal == agyReal) {
		return false // an alias equal to agy-homes is not the designated entry
	}
	for _, pf := range []string{p, pReal} {
		if pf == "" || pf == "." {
			continue
		}
		if pf != agy && withinPath(pf, agy) {
			return true
		}
		// An ancestor of the resolved agy-homes is skipped only when it is
		// also an ancestor of the resolved node root (such as work_root ==
		// root): a protected node subtree like <root>/state is never
		// skipped because <root>/agy-homes was symlinked into it.
		if agyReal != "" && pf != agyReal && withinPath(pf, agyReal) && withinPath(pf, rootReal) {
			return true
		}
	}
	return false
}

// agyRealInOtherNodePrivateSubdir reports resolvedAgy (<root>/agy-homes
// resolved) lands inside one of the node root's other private subtrees,
// such as <root>/state when <root>/agy-homes is a symlink into protected
// node state.
func agyRealInOtherNodePrivateSubdir(root, rootReal, resolvedAgy string) bool {
	if resolvedAgy == "" {
		return false
	}
	for _, sub := range agentexec.NodeRootPrivateSubdirs {
		if sub == "agy-homes" {
			continue
		}
		for _, base := range []string{root, rootReal} {
			if base != "" && withinPath(filepath.Join(base, sub), resolvedAgy) {
				return true
			}
		}
	}
	return false
}

// agyHomeDescendant reports a home strictly below the exact node
// <root>/agy-homes directory (as given and resolved): per-profile engine
// homes live there; the directory itself and every other path named
// agy-homes elsewhere (such as a guardian workdir) stay protected.
func agyHomeDescendant(root, home string) bool {
	if root == "" || home == "" || !filepath.IsAbs(root) || filepath.Clean(root) == "/" {
		return false
	}
	home = filepath.Clean(home)
	agy := filepath.Join(filepath.Clean(root), "agy-homes")
	for _, f := range []string{agy, resolvePath(agy)} {
		if f != "" && withinPath(f, home) && home != f {
			return true
		}
	}
	return false
}

// retiredHomeConflict refuses engine homes over or under a home retired
// since boot, both compared as the strings recorded (never resolved: a
// retired alias since pointed at a home in force is not that home).
func retiredHomeConflict(homes map[string]string, retired []string) error {
	for _, eng := range slices.Sorted(maps.Keys(homes)) {
		if homes[eng] == "" {
			continue
		}
		h := filepath.Clean(homes[eng])
		for _, r := range retired {
			if r = filepath.Clean(r); withinPath(h, r) || withinPath(r, h) {
				return fmt.Errorf("agent_engine_homes[%s] overlaps a retired engine home", eng)
			}
		}
	}
	return nil
}

// resolvePath is p with symlinks followed: for a path not made yet, its
// nearest existing ancestor resolved and the rest appended.
func resolvePath(p string) string {
	p = filepath.Clean(p)
	rest := ""
	for {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filepath.Join(p, rest)
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

// withinPath: p is dir or below it.
func withinPath(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// JailEmptyFile is the jail's private empty 0444 file in the state dir;
// JailEmptyDir its private empty 0555 directory.
const (
	JailEmptyFile = "jail-empty"
	JailEmptyDir  = "jail-empty.d"
)

// jailSetup probes the agent jail on a Linux node that runs runtime-2
// agents (agent_engine_homes set) with the namespace sandbox: bwrap with
// --size and a smoke jail. It returns the jail (nil: none) and
// versions["agent-jail"] ("" off Linux, always).
func jailSetup(ctx context.Context, c *Config, nsSupported, defaultLauncher bool, stateDir, scratch string, masks agentexec.MaskSet,
	probe func(context.Context, agentexec.JailProbe) (string, error), logf func(string, ...any)) (*agentexec.Jail, string) {
	if runtime.GOOS != "linux" || !nsSupported || !defaultLauncher || c.Sandbox == "direct-unsafe" || (len(c.AgentEngineHomes) == 0 && len(c.KeepRoutes) == 0 && masks.KeepAgentSocket == "") {
		return nil, ""
	}
	path, _, _, _ := c.EffectiveGatePaths(filepath.Dir(stateDir))
	if path == "" {
		path = os.Getenv("PATH")
	}
	bwrap, err := sandbox.LookPath("bwrap", []string{"PATH=" + path})
	if err != nil {
		logf("agent jail: bwrap not found: unattended agents are not offered")
		return nil, ""
	}
	if abs, err := filepath.Abs(bwrap); err == nil {
		bwrap = abs
	}
	empty := filepath.Join(stateDir, JailEmptyFile)
	if err := agentexec.EnsureEmptyFile(empty); err != nil {
		logf("agent jail: %v: unattended agents are not offered", err)
		return nil, ""
	}
	emptyDir := filepath.Join(stateDir, JailEmptyDir)
	if err := agentexec.EnsureEmptyDir(emptyDir); err != nil {
		logf("agent jail: %v: unattended agents are not offered", err)
		return nil, ""
	}
	if probe == nil {
		probe = func(ctx context.Context, p agentexec.JailProbe) (string, error) { return p.Run(ctx) }
	}
	ms := masks.Masks()
	unreachable := herdrSockets(c.HerdrSocket, masks.Environ)
	if masks.KeepAgentSocket != "" {
		unreachable = append(unreachable, masks.KeepAgentSocket)
	}
	version, err := probe(ctx, agentexec.JailProbe{Bwrap: bwrap, Empty: empty, EmptyDir: emptyDir, Masks: ms, FormerRoots: masks.FormerRoots,
		NodeKey: filepath.Join(stateDir, identity.KeyFile), Unreachable: unreachable,
		Homes: slices.Sorted(maps.Values(c.AgentEngineHomes)), Scratch: scratch})
	if err != nil {
		logf("agent jail: %v: unattended agents are not offered", err)
		return nil, ""
	}
	logf("agent jail: %s, %s", bwrap, version)
	return &agentexec.Jail{Bwrap: bwrap, Empty: empty, EmptyDir: emptyDir, Masks: ms, FormerRoots: masks.FormerRoots, Logf: logf}, version
}

// herdrSockets are the spawn-hc endpoints the probe proves unreachable
// from inside the jail: the configured one and every one discovered.
func herdrSockets(configured string, environ []string) []string {
	var out []string
	if configured != "" {
		out = append(out, configured)
	}
	for _, s := range agentexec.DiscoverHerdrSockets(environ) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

var jobDirRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{7,63}\.[0-9]{1,20}$`)

// jobDirCandidates are where e's runtime-2 job directory can be: on an L1
// root, or under agent_work_root on a node without one.
//
// The directory the lease recorded (e.JobDir) and the one its launch
// recorded (launchDir) come first: on a root since removed from l1_roots
// they are the only way to it.
func jobDirCandidates(c *Config, agentWorkRoot string, e leases.Entry, launchDir string) []string {
	id := fmt.Sprintf("%s.%d", e.JobID, e.LeaseEpoch)
	var out []string
	add := func(d string) {
		if d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	// A recorded directory counts only as this lease's own: absolute,
	// clean, named <job>.<epoch> (a state file never points recovery
	// elsewhere).
	recorded := func(d string) {
		if agentexec.ValidRecordedJobDir(e.JobID, e.LeaseEpoch, d) {
			add(d)
		}
	}
	recorded(e.JobDir)
	recorded(launchDir)
	for _, r := range c.L1Roots {
		add(filepath.Join(r, "spawn-node", "agent", id))
	}
	add(filepath.Join(agentWorkRoot, id))
	return out
}

// recoverAgentResult rebuilds the result of an agent lease the previous
// process left running, from the first candidate job directory holding a
// complete hand-back (agentexec.RecoverHandBack). The grant is
// re-verified with the primary's key (its expiry aside: it may have passed
// while the node was down).
func recoverAgentResult(e leases.Entry, resultDir string, primary ed25519.PublicKey, nodeID string, dirs []string, env result.Env,
	logf func(string, ...any)) (int, bool) {
	if e.Kind != proto.JobKindAgent {
		return 0, false
	}
	g, _, err := proto.VerifyGrant(primary, proto.SignedGrant{Grant: e.Grant, Sig: e.GrantSig}, nodeID, 0)
	if err != nil {
		logf("leases: %s@%d: recovery: %v", e.JobID, e.LeaseEpoch, err)
		return 0, false
	}
	// A result the node persisted before it stopped (sandbox_failed,
	// inputs_missing, a completed one) stands, hand-back or not.
	if code, ok := agentexec.PersistedResult(resultDir, g.JobID, g.LeaseEpoch, dirs...); ok {
		return code, true
	}
	for _, d := range dirs {
		if _, err := os.Lstat(filepath.Join(d, "out", agentexec.HandoffFile)); err != nil {
			continue
		}
		code, err := agentexec.RecoverHandBack(d, resultDir, g, env)
		if err != nil {
			// A stale or incomplete candidate: the next may hold it.
			logf("leases: %s@%d: recovery from %s: %v", e.JobID, e.LeaseEpoch, d, err)
			continue
		}
		return code, true
	}
	return 0, false
}

// l1RootsFor is every L1 root a job may sit under for c: c's, and those
// the tiers hold now (a restored or running job on a root since removed
// included); sorted, once each.
func (n *Node) l1RootsFor(c *Config) []string {
	roots := append(slices.Clone(c.L1Roots), n.Tiers.L1Roots()...)
	slices.Sort(roots)
	return slices.Compact(roots)
}

// formerL1Roots is every L1 root a job may sit under for c that is not
// configured now (held or retained former roots), sorted.
func (n *Node) formerL1Roots(c *Config) []string {
	if n == nil || n.Tiers == nil || c == nil {
		return nil
	}
	return slices.DeleteFunc(n.l1RootsFor(c), func(r string) bool { return slices.Contains(c.L1Roots, r) })
}

// syncExecutorFormerRoots updates the gate executor's prewarm former-root
// masks from the tiers' current roots (the same set the agent jail masks).
func (n *Node) syncExecutorFormerRoots(c *Config) {
	if n == nil || n.Executor == nil || n.Tiers == nil || c == nil {
		return
	}
	n.Executor.SetFormerRoots(n.formerL1Roots(c))
}

// jailMaskSet is what the agent jail hides for a configuration c whose
// engine homes are canonical (resolved once: never resolved again here),
// over base: the parents of its engine homes (each job's own home bound
// back); every engine home a reload retired since boot (never readable
// again, even under a parent no longer masked); and, for every L1 root a
// job may sit under (l1RootsFor), its spawn-node directory and its gates'
// and agent jobs' directories, made now so the masks hold before any job
// is there (the job's own directory bound back). An L1 job directory not
// made is an error: never a jail without its mask.
func (n *Node) jailMaskSet(base agentexec.MaskSet, c *Config) (agentexec.MaskSet, error) {
	masks := base
	masks.EngineHomeRoots = slices.Clone(base.EngineHomeRoots)
	masks.ForbidReadable = slices.Clone(c.ForbidReadablePaths)
	roots := n.l1RootsFor(c)
	for _, r := range roots {
		masks.EngineHomeRoots = append(masks.EngineHomeRoots, filepath.Join(r, "spawn-node"))
	}
	for _, h := range c.AgentEngineHomes {
		masks.EngineHomeRoots = append(masks.EngineHomeRoots, filepath.Dir(h))
	}
	masks.ForbidReadable = append(masks.ForbidReadable, n.retiredEngineHomes(c)...)
	// Made for the configured roots only; another (held or retained, its
	// disk perhaps not mounted) is masked by path, never made: the jail
	// skips a mask not there and resolves it again at every launch.
	gate, agent, err := n.ensureConfiguredJobDirs(c.L1Roots)
	if err != nil {
		return agentexec.MaskSet{}, fmt.Errorf("L1 job directories: %w", err)
	}
	// Each other one is also a FormerRoot: hidden at every launch as it is
	// then (its spawn-node, or the empty mount point it is), never skipped.
	former := n.formerL1Roots(c)
	g2, a2 := tiers.JobDirPaths(former)
	masks.L1JobDirs = append(append(gate, agent...), append(g2, a2...)...)
	masks.FormerRoots = former
	masks.GuardianWorkdir = ""
	if c != nil && c.Guardian != nil {
		masks.GuardianWorkdir = c.Guardian.Workdir
	}
	masks.RetiredGuardianWorkdirs = n.guardianWorkdirsSeen()
	return masks, nil
}

// jailFor is the jail setup builds and probes over c's masks
// (n.jailMasks), or none when they cannot be known: fail closed, no
// unattended agent offered.
func (n *Node) jailFor(c *Config, setup func(agentexec.MaskSet) (*agentexec.Jail, string), logf func(string, ...any)) (*agentexec.Jail, string) {
	m, err := n.jailMasks(c)
	if err != nil {
		logf("agent jail: %v: unattended agents are not offered", err)
		return nil, ""
	}
	return setup(m)
}

// rejailHeldRoots rebuilds the agent jail (n.buildJail) when the L1 roots
// a job may sit under now (l1RootsFor: the tiers' restored leases
// included) are not built, those the jail in force was built over; ok
// reports it did.
func (n *Node) rejailHeldRoots(ctx context.Context, c *Config, built []string) (ok bool, jail *agentexec.Jail, version string) {
	if slices.Equal(n.l1RootsFor(c), built) {
		return false, nil, ""
	}
	jail, version = n.buildJail(ctx, c)
	return true, jail, version
}

// rejailAfterReconcile rebuilds the jail when a restored job holds an L1
// root it was not built over (rejailHeldRoots: built), takes it with
// homes and pins, and probes the spec again for its version from
// configured, the configured spec never probed (a probe that failed
// before, transiently, is not kept): the result is n.base, the agent
// executor's engines and capacities. ok reports a rebuild.
func (n *Node) rejailAfterReconcile(ctx context.Context, c *Config, homes map[string]string, pins map[string]agentexec.HomePin,
	built []string, configured *spec.Spec, probe func(context.Context, *spec.Spec, string) (*spec.Spec, map[string]string)) (*spec.Spec, bool) {
	ok, jail, version := n.rejailHeldRoots(ctx, c, built)
	if !ok {
		return nil, false
	}
	n.jailVersion = version
	n.AgentExecutor.UpdateRuntime(homes, pins, jail)
	n.syncExecutorFormerRoots(c)
	n.baseMu.Lock()
	eff, engines := probe(ctx, configured, version)
	n.base = eff
	n.baseMu.Unlock()
	n.AgentExecutor.UpdateEngines(engines)
	n.AgentExecutor.UpdateCapacities(agentCapacitiesFromSpec(eff))
	return eff, true
}

// rejailAfterRelease rebuilds the agent jail after a sweep released a
// former L1 root (the roots it masks changed: one whose missing mount
// point failed the jail may be gone now), probes the spec again from the
// configured one for the new jail's version, and commits both as one
// between two beats (Loop.Between, baseMu: the lock order of a reload's
// commit): the spec encoded first, then the jail, engines and agent
// capacities in the agent executor, the base and the spec published. A
// spec that does not encode changes nothing. Serialized with reloads
// (reloadOpMu), while reloadMu guards only the in-memory generation fields
// and is never held across blocking probes or Loop.Between; a node without
// a jail builder, an agent executor or engine homes has none to rebuild.
func (n *Node) rejailAfterRelease(ctx context.Context) {
	n.reloadOpMu.Lock()
	defer n.reloadOpMu.Unlock()
	n.reloadMu.Lock()
	c := n.cfg
	homes := maps.Clone(n.canonHomes)
	// A released L1 root changes the former-root masks on every node,
	// including gate-only ones with no engine homes/routes or agent
	// executor: sync the gate executor before any early return.
	n.syncExecutorFormerRoots(c)
	n.reloadMu.Unlock()
	if n.buildJail == nil || n.reprobe == nil || n.AgentExecutor == nil {
		return
	}
	if c == nil || (len(c.AgentEngineHomes) == 0 && len(c.KeepRoutes) == 0) {
		return
	}
	jail, version := n.buildJail(ctx, withHomes(c, homes))
	base := n.specBase
	if base == nil {
		base = func(c *Config) (*spec.Spec, error) { return BaseSpec(n.enrolled, c) }
	}
	configured, err := base(c)
	if err != nil {
		n.logf("agent jail: after a released L1 root: %v", err)
		return
	}
	eff, engines := n.reprobe(ctx, configured, withHomes(c, specHomes(c.AgentEngineHomes, homes)), version)
	n.homesMu.Lock()
	pins := n.homePins
	n.homesMu.Unlock()
	commit := func() error {
		n.baseMu.Lock()
		defer n.baseMu.Unlock()
		var holds map[string]string
		if n.Syncer != nil {
			holds = n.Syncer.Holds()
		}
		sp := eff.WithHolds(holds)
		body, err := sp.Marshal()
		if err != nil {
			return err // nothing changed
		}
		n.jailVersion = version
		n.AgentExecutor.UpdateRuntime(homes, pins, jail)
		n.syncExecutorFormerRoots(withHomes(c, homes))
		n.base = eff
		n.AgentExecutor.UpdateEngines(engines)
		n.AgentExecutor.UpdateCapacities(agentCapacitiesFromSpec(eff))
		if n.Loop != nil {
			n.Loop.SetSpecPools(body, sp.Pools())
		}
		return nil
	}
	if n.Loop != nil {
		n.Loop.Between(func() {
			n.reloadMu.Lock()
			defer n.reloadMu.Unlock()
			err = commit()
		})
	} else {
		n.reloadMu.Lock()
		err = commit()
		n.reloadMu.Unlock()
	}
	if err != nil {
		n.logf("agent jail: after a released L1 root: the spec does not encode, nothing changed: %v", err)
	}
}
