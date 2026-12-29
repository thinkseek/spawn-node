package agentexec

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/tiers"
)

// The agent jail (AR-5C §4.1; probe H5's rules, bwrap 0.9.0, herdr 0.9.5):
//
//	bwrap --ro-bind / / --dev /dev --ro-bind <empty dir> /dev/shm --remount-ro /dev
//	      --proc /proc --die-with-parent --unshare-pid --unshare-ipc
//	      <masks> <writable binds> --setenv TMPDIR <scratch>/tmp --chdir <scratch>
//	      -- <spawn-node> agent-wrap --dir <scratch> --out <dir>/out
//	         --mirror <mirror> --base <base> -- <engine argv>
//
//   - Never --new-session: setsid takes the engine out of the pane's
//     foreground process group and herdr's agent.get stops finding it.
//   - Never --unshare-net: the engine calls its model API.
//   - --unshare-pid: the engine cannot signal any host process.
//   - --unshare-ipc: no System V or POSIX IPC object of the host (or of
//     another job) is reachable.
//   - No writable mount outside the job's charged scratch: every RAM the
//     engine can write is the L0 tmpfs (--size, charged) or its L1
//     directory. /dev (bwrap's own tmpfs) is remounted read-only and
//     /dev/shm is an empty read-only directory; /tmp is the scratch's tmp
//     on L1 (on L0 it stays masked: bwrap binds from the host, and the L0
//     tmpfs is the jail's own; TMPDIR points into it).
//   - Masks are re-resolved at every launch (filepath.EvalSymlinks, then
//     os.Lstat): a directory gets the empty directory bound read-only (no
//     tmpfs: it would hold uncharged RAM), a regular file an
//     empty 0444 file read-only (never /dev/null, which reads EACCES), a
//     missing path is skipped silently (bwrap cannot make a mount point
//     on the read-only /), anything else (a socket) is skipped and logged.
//     Known hole, documented by H5: a path missing at launch that appears
//     later is visible to the running engine.
//   - Writable paths come last, each at its own path, so a bind below a
//     masked directory re-exposes exactly this job's paths: the job's L0
//     tmpfs (--size) or its L1 directory, its out directory, its engine
//     home; then, read-only, its context directory (a context pack the
//     node staged: Launch.ContextDigest).

// Jail starts engines inside bwrap.
type Jail struct {
	// Bwrap is the bwrap binary (absolute).
	Bwrap string
	// Empty is a private empty regular file of mode 0444 (in the node's
	// state directory) bound over every masked regular file.
	Empty string
	// EmptyDir is a private empty directory of mode 0555 (in the node's
	// state directory) bound read-only over every masked directory and
	// /dev/shm.
	EmptyDir string
	// Masks are what no engine may see (see Masks); re-resolved at launch.
	Masks []string
	// FormerRoots are L1 roots no longer configured whose job directories
	// may still be there (held or retained): re-resolved at every launch
	// (formerRootMasks), never skipped: a launch that cannot hide one is
	// refused.
	FormerRoots []string
	// Logf records invalid or unsupported masks.
	Logf func(format string, a ...any)
}

// Launch is one jailed engine start.
type Launch struct {
	Runtime string    // private job IPC directory, read-only in the jail
	Ask     tiers.Ask // L0 (its own tmpfs of Ask.MB MiB) or L1
	Dir     string    // the job directory <L1>/spawn-node/agent/<job>.<epoch>
	Home    string    // the engine's home (read-write)
	// HomeDev, HomeIno are the home's directory as staged (HomePin): when
	// set, agent-wrap checks the home is still it before the engine runs.
	HomeDev, HomeIno uint64
	Self             string   // the spawn-node binary (agent-wrap)
	Mirror           string   // the bare mirror the workspace is cloned from ("" in snapshot mode)
	Base             string   // the commit the workspace starts at ("" in snapshot-only mode)
	Git              string   // agent-wrap's git ("": git on PATH)
	Engine           []string // the engine's argv
	Extra            []string // paths bound read-write besides (absolute)
	Visible          []string // paths the launch needs to read: refused if a mask hides one
	Masks            []string // masks of this launch besides the jail's (the spawn-hc socket directory)
	// ContextDigest is the digest of the context pack staged at
	// ContextPackFile(Dir) ("": none): ContextDir is bound read-only and
	// agent-wrap unpacks the pack into the workspace.
	ContextDigest string
	// SnapshotDir is the materialized snapshot_digest workspace the engine
	// runs in (PR-C2 resume): agent-wrap uses it directly as its cwd and
	// skips the mirror clone; the jail binds it read-write.
	SnapshotDir string
	// TargetCache is the read-only warm Rust target/ cache directory.
	TargetCache string
	ToolchainID string
	// Env is the whole environment inside the jail: bwrap clears what it
	// inherited (spawn-hc's own environment) and sets these, sorted;
	// TMPDIR is always the scratch's.
	Env map[string]string
}

// Scratch is the job's writable scratch: <dir>/l0 (a tmpfs) or <dir>/l1.
func (l Launch) Scratch() string { return ScratchDir(l.Dir, l.Ask.Tier) }

// ScratchDir is a job directory's scratch for tier.
func ScratchDir(dir string, tier tiers.Tier) string { return filepath.Join(dir, tier.String()) }

// OutDir is a job directory's out directory (on L1: it outlives the job's
// namespace).
func OutDir(dir string) string { return filepath.Join(dir, "out") }

// WrapArgv is agent-wrap's command line for l (without the jail).
func WrapArgv(l Launch) []string {
	scratch := l.Scratch()
	a := []string{l.Self, "agent-wrap", "--dir", scratch, "--out", OutDir(l.Dir)}
	if l.SnapshotDir != "" {
		// Snapshot resume: the materialized tree is the workspace; the
		// mirror/base clone flags are omitted (base is carried only when
		// the grant names the original repo, as the hand-back identity).
		a = append(a, "--snapshot-dir", l.SnapshotDir)
		if l.Base != "" {
			a = append(a, "--base", l.Base)
		}
	} else {
		a = append(a, "--mirror", l.Mirror, "--base", l.Base)
	}
	if l.HomeDev != 0 || l.HomeIno != 0 {
		a = append(a, "--home", l.Home, "--home-dev", strconv.FormatUint(l.HomeDev, 10), "--home-ino", strconv.FormatUint(l.HomeIno, 10))
	}
	if l.Git != "" {
		a = append(a, "--git", l.Git)
	}
	if l.ContextDigest != "" {
		a = append(a, "--context", ContextPackFile(l.Dir), "--context-digest", l.ContextDigest)
	}
	if l.TargetCache != "" {
		a = append(a, "--target-cache", l.TargetCache)
	}
	if l.ToolchainID != "" {
		a = append(a, "--toolchain-id", l.ToolchainID)
	}
	return append(append(a, "--"), l.Engine...)
}

// ErrMaskHides: a mask would hide a path the launch must read.
var ErrMaskHides = errors.New("agent jail: a mask hides what the launch needs")

// mask is one resolved mask: a directory or a regular file.
type mask struct {
	path string
	dir  bool
}

// resolve resolves j.Masks now, skipping one not there
// (ENOENT, ENOTDIR, a dangling link) or one that is neither a directory
// nor a regular file; one not reachable (EACCES on the way) fails it:
// where its files are, and so what would show them, cannot be known.
func (j Jail) resolve() ([]mask, error) {
	return resolveMasks(j.Masks, j.Logf)
}

func resolveMasks(paths []string, logf func(string, ...any)) ([]mask, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	missing := func(err error) bool {
		return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
	}
	var out []mask
	seen := map[string]bool{}
	for _, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
			logf("jail: skip %q: not an absolute path below /", p)
			continue
		}
		real, err := filepath.EvalSymlinks(p)
		var st os.FileInfo
		if err == nil {
			st, err = os.Lstat(real)
		}
		switch {
		case missing(err):
			continue // Optional paths are checked again at every launch.
		case err != nil:
			return nil, fmt.Errorf("agent jail: mask %s: %w", p, err)
		case seen[real]:
		case st.IsDir():
			seen[real] = true
			out = append(out, mask{real, true})
		case st.Mode().IsRegular():
			seen[real] = true
			out = append(out, mask{real, false})
		default:
			logf("jail: skip %s: %v", real, st.Mode().Type())
		}
	}
	return out, nil
}

// Argv is the bwrap command line that runs l jailed.
func (j Jail) Argv(l Launch) ([]string, error) {
	a, err := j.mounts(l)
	if err != nil {
		return nil, err
	}
	return append(append(a, "--"), WrapArgv(l)...), nil
}

// mounts is bwrap and every mount and setting of l's jail, without the
// command: launches and the startup probe (JailProbe) share it, so the
// probe checks the very layout an engine gets.
func (j Jail) mounts(l Launch) ([]string, error) {
	if !filepath.IsAbs(j.Bwrap) || !filepath.IsAbs(j.Empty) || !filepath.IsAbs(j.EmptyDir) {
		return nil, errors.New("agent jail: bwrap, the empty file and the empty directory must be absolute")
	}
	if fi, err := os.Lstat(j.Empty); err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
		return nil, fmt.Errorf("agent jail: %s is not an empty regular file", j.Empty)
	}
	if err := checkEmptyDir(j.EmptyDir); err != nil {
		return nil, err
	}
	if l.TargetCache != "" && !filepath.IsAbs(l.TargetCache) {
		return nil, fmt.Errorf("agent jail: %q is not absolute", l.TargetCache)
	}
	for _, p := range append([]string{l.Dir, l.Home, l.Self, l.Mirror, l.SnapshotDir}, l.Extra...) {
		if p == "" {
			continue // Mirror is empty in snapshot-resume mode
		}
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("agent jail: %q is not absolute", p)
		}
	}
	if l.Ask.Tier == tiers.L0 && l.Ask.MB <= 0 {
		return nil, errors.New("agent jail: an L0 job needs its tmpfs size")
	}
	masks, err := Jail{Masks: append(append([]string(nil), j.Masks...), l.Masks...), Logf: j.Logf}.resolve()
	if err != nil {
		return nil, err
	}
	former, err := formerRootMasks(j.FormerRoots, l)
	if err != nil {
		return nil, err
	}
	for _, m := range former {
		if !slices.ContainsFunc(masks, func(o mask) bool { return o.path == m.path }) {
			masks = append(masks, m)
		}
	}
	// The launch must still read these through the masks (the writable
	// binds re-expose only the job's own paths).
	writable := append([]string{l.Dir, l.Home}, l.Extra...)
	if l.SnapshotDir != "" {
		writable = append(writable, l.SnapshotDir)
	}
	// No mount may show a mask's files where the jail shows them: outside
	// every mask, or in a writable bind.
	maskPaths := make([]string, len(masks))
	for i, m := range masks {
		maskPaths[i] = m.path
	}
	if err := sandbox.CheckJailMaskAliases(maskPaths, writable); err != nil {
		return nil, fmt.Errorf("agent jail: %w", err)
	}
	// The job's own mirror under a masked repos directory (MaskSet.ReposDir)
	// is re-bound read-only below, so only this job's mirror is visible.
	mirrorReal := ""
	mirrorMasked := false
	if l.Mirror != "" {
		mirrorReal = filepath.Clean(l.Mirror)
		if r, err := filepath.EvalSymlinks(l.Mirror); err == nil {
			mirrorReal = r
		}
		if !underAny(writable, mirrorReal) {
			exact := false
			for _, m := range masks {
				if m.path == mirrorReal {
					exact = true
				} else if withinDir(m.path, mirrorReal) {
					mirrorMasked = true
				}
			}
			if exact {
				mirrorMasked = false
			}
		}
	}
	for _, need := range append([]string{l.Self, l.Mirror, l.TargetCache}, l.Visible...) {
		if need == "" {
			continue // no mirror in snapshot mode
		}
		real, err := filepath.EvalSymlinks(need)
		if err != nil {
			real = need
		}
		if need == l.Mirror && mirrorMasked {
			continue
		}
		for _, m := range masks {
			if withinDir(m.path, real) && !underAny(writable, real) {
				return nil, fmt.Errorf("%w: %s under %s", ErrMaskHides, real, m.path)
			}
		}
	}
	a := []string{j.Bwrap, "--ro-bind", "/", "/",
		"--dev", "/dev", "--ro-bind", j.EmptyDir, "/dev/shm", "--remount-ro", "/dev",
		"--proc", "/proc", "--die-with-parent", "--unshare-pid", "--unshare-ipc"}
	scratch := l.Scratch()
	out := OutDir(l.Dir)
	binds := append([]string{scratch, out, l.Home}, l.Extra...)
	if l.SnapshotDir != "" {
		// The materialized checkpoint workspace is the engine's cwd and
		// must be read-write inside the jail.
		binds = append(binds, l.SnapshotDir)
	}
	if l.Ask.Tier == tiers.L1 {
		binds = append(binds, "/tmp")
	}
	// Read-only binds of the job's own (node-written, never jail-writable).
	var roBinds []string
	if mirrorMasked {
		roBinds = append(roBinds, mirrorReal)
	}
	if l.Runtime != "" {
		if !filepath.IsAbs(l.Runtime) || filepath.Dir(l.Runtime) != l.Dir || !strings.HasPrefix(filepath.Base(l.Runtime), "runtime-") {
			return nil, errors.New("invalid job runtime directory")
		}
		roBinds = append(roBinds, l.Runtime)
	}
	if l.TargetCache != "" {
		if fi, err := os.Lstat(l.TargetCache); err == nil && fi.IsDir() {
			roBinds = append(roBinds, filepath.Clean(l.TargetCache))
		}
	}
	if l.ContextDigest != "" {
		ctx := ContextDir(l.Dir)
		if fi, err := os.Lstat(ctx); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("agent jail: context directory %s is not a directory", ctx)
		}
		roBinds = append(roBinds, ctx)
	}
	// A masked directory with nothing mounted below it is the empty
	// directory, read-only. One with mounts below (a nested mask, the
	// job's own paths) is a tiny tmpfs in which bwrap makes their mount
	// points, remounted read-only before any binds bind: either way
	// no mask holds a binds byte.
	targets := append(slices.Clone(binds), roBinds...)
	for _, m := range masks {
		targets = append(targets, m.path)
	}
	var shells []string // the tmpfs masks, remounted read-only
	for _, m := range masks {
		switch {
		case m.path == "/dev/shm": // already the empty directory
		case !m.dir:
			a = append(a, "--ro-bind", j.Empty, m.path)
		case hasBelow(m.path, targets):
			a = append(a, "--size", strconv.Itoa(maskShellBytes), "--tmpfs", m.path)
			shells = append(shells, m.path)
		default:
			a = append(a, "--ro-bind", j.EmptyDir, m.path)
		}
	}
	for _, w := range append(slices.Clone(binds), roBinds...) {
		if underAny(shells, w) {
			a = append(a, "--dir", w) // its mount point, before the shell is read-only
		}
	}
	for _, sh := range shells {
		a = append(a, "--remount-ro", sh)
	}
	if l.Ask.Tier == tiers.L0 {
		a = append(a, "--size", strconv.FormatInt(l.Ask.MB<<20, 10), "--tmpfs", scratch)
	} else {
		a = append(a, "--bind", scratch, scratch, "--bind", filepath.Join(scratch, "tmp"), "/tmp")
	}
	a = append(a, "--bind", out, out, "--bind", l.Home, l.Home)
	if l.SnapshotDir != "" {
		a = append(a, "--bind", l.SnapshotDir, l.SnapshotDir)
	}
	for _, p := range l.Extra {
		a = append(a, "--bind", p, p)
	}
	for _, p := range roBinds {
		a = append(a, "--ro-bind", p, p)
	}
	a = append(a, "--clearenv")
	for _, k := range slices.Sorted(maps.Keys(l.Env)) {
		if k != "TMPDIR" && l.Env[k] != "" {
			a = append(a, "--setenv", k, l.Env[k])
		}
	}
	return append(a, "--setenv", "TMPDIR", filepath.Join(scratch, "tmp"), "--chdir", scratch), nil
}

// ErrFormerRootUnmasked: a former L1 root the jail cannot hide (not
// there, or holding what the launch needs): the launch is refused.
var ErrFormerRootUnmasked = errors.New("agent jail: a former L1 root cannot be masked")

// formerRootMasks are the masks hiding each former L1 root for l, as it is
// now: its spawn-node directory when that is a real directory; else the
// root itself, a real directory holding nothing l needs (an empty mount
// point: whatever is mounted there later is under the mask); else an
// error (ErrFormerRootUnmasked). Nothing is made on a former root.
func formerRootMasks(roots []string, l Launch) ([]mask, error) {
	var needs, writable []string
	real := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return filepath.Clean(p)
	}
	for _, p := range append([]string{l.Self, l.Mirror, l.TargetCache}, l.Visible...) {
		if p != "" {
			needs = append(needs, real(p))
		}
	}
	for _, p := range append([]string{l.Dir, l.Home, l.SnapshotDir}, l.Extra...) {
		if p != "" {
			writable = append(writable, real(p))
		}
	}
	var out []mask
	for _, r := range roots {
		if !filepath.IsAbs(r) || filepath.Clean(r) == "/" {
			return nil, fmt.Errorf("%w: %q", ErrFormerRootUnmasked, r)
		}
		sn := filepath.Join(r, "spawn-node")
		if fi, err := os.Lstat(sn); err == nil && fi.IsDir() {
			if rs, err := filepath.EvalSymlinks(sn); err == nil {
				out = append(out, mask{rs, true})
				continue
			}
		}
		rr, err := filepath.EvalSymlinks(r)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrFormerRootUnmasked, r, err)
		}
		if fi, err := os.Lstat(rr); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s is not a directory", ErrFormerRootUnmasked, r)
		}
		for _, n := range needs {
			if withinDir(rr, n) {
				return nil, fmt.Errorf("%w: %s holds %s", ErrFormerRootUnmasked, r, n)
			}
		}
		for _, w := range writable {
			if withinDir(rr, w) || withinDir(w, rr) {
				return nil, fmt.Errorf("%w: %s overlaps %s", ErrFormerRootUnmasked, r, w)
			}
		}
		out = append(out, mask{rr, true})
	}
	return out, nil
}

// maskShellBytes bounds a mask that holds mount points (read-only once
// they are made).
const maskShellBytes = 1 << 20

// hasBelow reports a path of ps strictly below dir.
func hasBelow(dir string, ps []string) bool {
	for _, p := range ps {
		if p != dir && withinDir(dir, p) {
			return true
		}
	}
	return false
}

// checkEmptyDir: dir is a real (not symlinked) empty directory.
func checkEmptyDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("agent jail: %s is not a directory", dir)
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 0 {
		return fmt.Errorf("agent jail: %s is not an empty directory", dir)
	}
	return nil
}

// EnsureEmptyDir makes (or checks) the jail's private empty 0555 directory.
func EnsureEmptyDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkEmptyDir(dir); err != nil {
		return err
	}
	return os.Chmod(dir, 0o555)
}

func underAny(roots []string, p string) bool {
	for _, r := range roots {
		if withinDir(r, p) {
			return true
		}
	}
	return false
}

// MaskSet names what the jail hides (§4.1). Every path is a candidate:
// Argv skips what does not exist.
type MaskSet struct {
	NodeRoot                string   // the node's state root (<root>); inferred when empty
	StateDir                string   // node.key
	CAS                     string   // <root>/cas
	D6CAS                   string   // <root>/d6-cas: plaintext snapshot/checkpoint CAS
	Results                 string   // the results spool
	AgentRoot               string   // every agent job directory (this job's is bound back)
	ReposDir                string   // <root>/repos: other repositories' mirrors (this job's is bound back read-only)
	EngineHomeRoots         []string // the parents of the engine homes (this engine's is bound back)
	GateJobs                string   // the gate executor's per-job slots (<work_root>/w), never its mirror
	L1JobDirs               []string // every L1 root's gate and agent job directories (this job's is bound back)
	FormerRoots             []string // L1 roots no longer configured (Jail.FormerRoots)
	ConfigFile              string   // the node configuration
	ForbidReadable          []string // forbid_readable_paths
	Home                    string   // the node user's home
	XDGConfigHome           string   // "": <home>/.config
	XDGRuntimeDir           string   // herdr-core and the user's sockets
	HerdrSocket             string   // the configured spawn-hc socket ("": discovered)
	KeepAgentSocket         string   // the configured keep-agent socket ("": none)
	GatewayKeyFile          string   // optional explicit SPAWN_NODE_GATEWAY_KEY_FILE path
	GuardianWorkdir         string   // custom guardian workdir (default <root>/guardian)
	RetiredGuardianWorkdirs []string // guardian workdirs a reload retired (never unmasked again)
	Environ                 []string // the daemon's environment (where herdr-core/keep sockets are discovered)
}

// Masks lists s's paths, plus /tmp, /dev/shm, $XDG_CONFIG_HOME/herdr and
// the node user's credentials, own engine logins and private state
// (CredentialMaskPaths: ~/.cargo credentials and environment-named stores,
// the gateway front's spawn-rsi and pa stores, <root>/guardian and
// agy-homes, <root>/cargo-homes/<R> credentials, the runtime dir's
// spawn/credentials).
func (s MaskSet) Masks() []string {
	spawnEnv := s.Environ
	if spawnEnv == nil {
		spawnEnv = os.Environ()
	}
	env := envMapOf(spawnEnv)
	var out []string
	seen := map[string]bool{}
	add := func(ps ...string) {
		for _, p := range ps {
			if p != "" && filepath.IsAbs(p) {
				p = filepath.Clean(p)
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	add(s.StateDir, s.CAS, s.D6CAS, s.Results, s.AgentRoot, s.ReposDir, s.GateJobs, s.ConfigFile, s.XDGRuntimeDir)
	add(s.EngineHomeRoots...)
	add(s.L1JobDirs...)
	add(s.ForbidReadable...)
	add("/tmp", "/dev/shm")
	add(HerdrMaskDirs(s.HerdrSocket, spawnEnv)...)
	add(KeepMaskDirs(s.KeepAgentSocket, s.Home, spawnEnv)...)
	add(SpawnConfigMaskDirs(s.XDGConfigHome, s.Home, s.GatewayKeyFile, spawnEnv)...)
	cfg := s.XDGConfigHome
	if cfg == "" {
		cfg = env["XDG_CONFIG_HOME"]
	}
	home := s.Home
	if home == "" {
		home = env["HOME"]
	}
	if cfg == "" && home != "" {
		cfg = filepath.Join(home, ".config")
	}
	if cfg != "" {
		add(filepath.Join(cfg, "herdr"))
	}
	validDir := func(p string) bool {
		return p != "" && filepath.IsAbs(p) && filepath.Clean(p) != "/"
	}
	credEnv := append([]string(nil), spawnEnv...)
	if s.Home != "" {
		credEnv = append(credEnv, "HOME="+s.Home)
	}
	if s.XDGConfigHome != "" {
		credEnv = append(credEnv, "XDG_CONFIG_HOME="+s.XDGConfigHome)
	}
	add(CredentialMaskPaths(home, credEnv)...)
	root := s.nodeRoot()
	if root == "" && validDir(home) {
		root = filepath.Join(filepath.Clean(home), ".spawn-node")
	}
	if root != "" {
		add(filepath.Join(root, "guardian"), filepath.Join(root, "agy-homes"))
		add(cargoHomesCredentialMaskPaths(root)...)
	}
	for _, gw := range append([]string{s.GuardianWorkdir}, s.RetiredGuardianWorkdirs...) {
		if gw != "" && filepath.IsAbs(gw) {
			gw = filepath.Clean(gw)
			if gw != "/" && (root == "" || !withinDir(filepath.Join(root, "guardian"), gw)) {
				add(gw)
			}
		}
	}
	// The runtime directory's node sockets and credential files.
	runUser := filepath.Join("/run/user", strconv.Itoa(os.Getuid()))
	add(filepath.Join(runUser, "spawn"), filepath.Join(runUser, "credentials"))
	xdgRuntime := s.XDGRuntimeDir
	if xdgRuntime == "" {
		xdgRuntime = env["XDG_RUNTIME_DIR"]
	}
	if validDir(xdgRuntime) {
		xdgRuntime = filepath.Clean(xdgRuntime)
		add(filepath.Join(xdgRuntime, "spawn"), filepath.Join(xdgRuntime, "credentials"))
	}
	return out
}

// cargoHomesCredentialMaskPaths are the credential files of every
// <root>/cargo-homes/<R> registry home (Syncer.RegistryDir): cargo-homes
// itself stays readable for gates, its credentials never do.
func cargoHomesCredentialMaskPaths(root string) []string {
	homesDir := filepath.Join(filepath.Clean(root), "cargo-homes")
	ents, err := os.ReadDir(homesDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		home := filepath.Join(homesDir, e.Name())
		out = append(out, filepath.Join(home, "credentials"), filepath.Join(home, "credentials.toml"))
	}
	return out
}

// nodeRoot is the node's state root: NodeRoot, else the parent of the
// first MaskSet path that is <root>/<known node root subdirectory>.
func (s MaskSet) nodeRoot() string {
	if r := strings.TrimSpace(s.NodeRoot); r != "" && filepath.IsAbs(r) && filepath.Clean(r) != "/" {
		return filepath.Clean(r)
	}
	for _, p := range []string{s.D6CAS, s.ReposDir, s.CAS, s.StateDir, s.Results} {
		p = filepath.Clean(strings.TrimSpace(p))
		if !filepath.IsAbs(p) || p == "/" {
			continue
		}
		switch filepath.Base(p) {
		case "d6-cas", "repos", "cas", "state", "results":
			if d := filepath.Dir(p); d != "/" && d != "." {
				return d
			}
		}
	}
	return ""
}

// envMapOf parses KEY=VALUE entries into a map (values preserved verbatim:
// masking a trimmed path would not match the path a process reads).
func envMapOf(environ []string) map[string]string {
	env := make(map[string]string, len(environ))
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	return env
}

// HerdrMaskDirs are the directories a spawn-hc (herdr-core) socket may sit
// in: the configured socket's directory, those of SPAWN_HERDR_SOCKET and
// HERDR_SOCKET, and every directory DiscoverHerdrSockets searches
// ($XDG_RUNTIME_DIR/herdr-core, /run/user/<uid>/herdr-core,
// $TMPDIR/herdr-core, the temp dir's herdr-core), each also resolved
// through symlinks. Masking them all keeps the endpoint a job runs under
// unreachable from inside the jail.
func HerdrMaskDirs(sock string, environ []string) []string {
	env := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	var out []string
	add := func(d string) {
		d = filepath.Clean(d)
		if !filepath.IsAbs(d) || d == "/" {
			return
		}
		out = append(out, d)
		if real, err := filepath.EvalSymlinks(d); err == nil && real != d && real != "/" {
			out = append(out, real)
		}
	}
	for _, s := range []string{sock, env["SPAWN_HERDR_SOCKET"], env["HERDR_SOCKET"]} {
		if s = strings.TrimSpace(s); s != "" {
			add(filepath.Dir(s))
		}
	}
	if environ != nil {
		if x := env["XDG_RUNTIME_DIR"]; x != "" {
			add(filepath.Join(x, "herdr-core"))
		}
		add(filepath.Join("/run/user", strconv.Itoa(os.Getuid()), "herdr-core"))
		if t := env["TMPDIR"]; t != "" {
			add(filepath.Join(t, "herdr-core"))
		}
		add(filepath.Join(os.TempDir(), "herdr-core"))
	}
	return out
}

// SpawnConfigMaskDirs are the node's config directories (<home>/.config/spawn
// AND <XDG_CONFIG_HOME>/spawn when XDG_CONFIG_HOME is set elsewhere:
// node-gateway.pk8, node-edge.env, ...) and any explicit
// SPAWN_NODE_GATEWAY_KEY_FILE path, which no engine or gate may read.
func SpawnConfigMaskDirs(xdgConfigHome, home, keyFile string, environ []string) []string {
	env := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	if xdgConfigHome == "" {
		xdgConfigHome = env["XDG_CONFIG_HOME"]
	}
	cfg := xdgConfigHome
	if home == "" {
		home = env["HOME"]
	}
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
			return
		}
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if h := home; h != "" && filepath.IsAbs(h) && filepath.Clean(h) != "/" {
		add(filepath.Join(h, ".config", "spawn"))
	}
	if cfg != "" && filepath.IsAbs(cfg) && filepath.Clean(cfg) != "/" {
		add(filepath.Join(cfg, "spawn"))
	}
	add(keyFile)
	add(env["SPAWN_NODE_GATEWAY_KEY_FILE"])
	return out
}

// KeepMaskDirs returns the host Keep directories that must be masked inside
// the agent jail so an engine cannot access keep-agent.sock, keepd.sock,
// static secrets, or other jobs' leases. A job's own Launch.Home (e.g. a CLI
// lease.Home or ephemeral per-job home) is bound afterward per bwrap's
// last-mount-wins rule.
func KeepMaskDirs(sock, home string, environ []string) []string {
	env := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(d string) {
		d = filepath.Clean(d)
		if !filepath.IsAbs(d) || d == "/" {
			return
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
		if real, err := filepath.EvalSymlinks(d); err == nil && real != d && real != "/" && !seen[real] {
			seen[real] = true
			out = append(out, real)
		}
	}
	for _, s := range []string{sock, env["SPAWN_KEEP_AGENT_SOCKET"]} {
		if s = strings.TrimSpace(s); s != "" {
			add(filepath.Dir(s))
		}
	}
	uid := strconv.Itoa(os.Getuid())
	add(filepath.Join("/run/user", uid, "keep"))
	add(filepath.Join("/run/user", uid, "keep-agent"))
	if x := env["XDG_RUNTIME_DIR"]; x != "" {
		add(filepath.Join(x, "keep"))
		add(filepath.Join(x, "keep-agent"))
	}
	add("/run/keep")
	add("/run/keep-jobs")
	if home == "" {
		home = env["HOME"]
	}
	if h := filepath.Clean(home); home != "" && filepath.IsAbs(h) && h != "/" {
		add(filepath.Join(h, ".keep"))
	}
	return out
}
