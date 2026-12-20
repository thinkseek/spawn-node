package agentexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/tiers"
	"github.com/thinkseek/spawn-node/watchdog"
)

// Agent runtime 2 (AR-5C §4.3): a grant with a workspace runs in its own
// job directory on a storage tier, its workspace a `git clone --shared` of
// the node's mirror, the engine under the jail where the node has one,
// its HOME the engine's own home, its usage tailed from its transcript,
// and its work handed back as a git bundle.

// Mirrors brings a repository's mirror to hold a commit: the gate
// executor's mirror and fetcher (executor.Executor.HoldBase).
type Mirrors interface {
	// HoldBase makes repo's mirror hold base (fetching what urls name when
	// it does not), keeps base from collection for holder until release,
	// and returns the bare mirror's directory.
	HoldBase(ctx context.Context, holder, repo, base string, urls []proto.ArtifactURL) (dir string, release func(), err error)
}

// TierWatchdog is the watchdog's tier rules (watchdog.Watchdog).
type TierWatchdog interface {
	Watch(id string, chargeBytes int64, kill func(reason string))
	Unwatch(id string)
}

// EngineBinary is what an engine runs: the configured (resolved)
// agent_engines path, else the engine's own name. An engine id is the CLI
// ("claude", "codex"); which model or backend it reaches is configuration
// of its home (a model-relay route), never another engine id.
func EngineBinary(engine, configured string) string {
	if configured = strings.TrimSpace(configured); configured != "" {
		return configured
	}
	return engine
}

// WorkerPath is the PATH every engine runs with (buildWorkerEnv): gate_path
// when set, else the daemon's own.
func WorkerPath(gatePath string) string {
	if gatePath != "" {
		return gatePath
	}
	return os.Getenv("PATH")
}

// ResolveEngine resolves the binary engine runs once, in the workers' PATH
// (WorkerPath): the configured agent_engines path (absolute, a regular
// file) or the engine's name looked up in path; symlinks followed. The
// probe and every launch use what it returns.
func ResolveEngine(engine, configured, path string) (string, error) {
	bin := EngineBinary(engine, configured)
	if strings.Contains(bin, "/") {
		if !filepath.IsAbs(bin) {
			return "", fmt.Errorf("engine binary %q is not absolute", bin)
		}
		real, err := filepath.EvalSymlinks(bin)
		if err != nil {
			return "", err
		}
		fi, err := os.Stat(real)
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() {
			return "", errors.New("engine binary path is not a regular file")
		}
		return real, nil
	}
	return lookEngine(bin, path)
}

// claudeEngine reports the Claude Code engine.
func claudeEngine(engine string) bool { return engine == "claude" }

func codexEngine(engine string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(engine)))
	return base == "codex" || base == "codex-router"
}

// agyEngine reports an Antigravity (agy) engine identifier.
func agyEngine(engine string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(engine)))
	switch base {
	case "agy", "agy-router", "antigravity":
		return true
	}
	return false
}

// unattendedEngines are the engines that can run without an operator.
func unattendedEngine(engine string) bool {
	return engine == "claude" || engine == "codex" || engine == "agy"
}

// ClaudeConfigDir is a Claude engine home's config directory: the home
// itself when settings.json sits directly in it (a CLAUDE_CONFIG_DIR, as
// a model-relay home such as N252's is), else <home>/.claude. The first is
// set as CLAUDE_CONFIG_DIR.
func ClaudeConfigDir(home string) (dir string, isConfigDir bool) {
	if fi, err := os.Stat(filepath.Join(home, "settings.json")); err == nil && fi.Mode().IsRegular() {
		return home, true
	}
	return filepath.Join(home, ".claude"), false
}

// newSessionID is a random UUIDv4.
func newSessionID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// r2 is a runtime-2 job's own state.
type r2 struct {
	runtime      *jobRuntime
	nativeActive bool
	restored     int64
	restoredHex  string
	ask          tiers.Ask
	reserved     bool    // the tier lease is held
	root         string  // the L1 root the job directory is under ("": none)
	dir          string  // the job directory
	home         string  // the engine home
	pin          HomePin // its directory as staged (zero: no check)
	jail         *Jail   // the jail in force at admission (nil: none)
	configDir    string  // Claude's config directory ("": not a Claude engine)
	setConfig    bool    // CLAUDE_CONFIG_DIR = configDir
	// tailDir is configDir under the home as it resolves (an operator's
	// symlinked home): the tailer follows no symlink of its own below
	// the home's parent.
	tailDir     string
	agyHome     string // resolved agy engine home ("": not an agy engine)
	codexHome   string // resolved codex engine home ("": not a codex engine)
	lastTailErr string // dedup repeated live tailUsage errors
	session     string // the native session id the engine writes
	unattended  bool
	release     func() // the mirror hold
	herdrSock   string // the spawn-hc socket this job's terminal runs under ("": injected)
	tailer      *agentobs.SessionTailer
	agyTailer   *agentobs.AgyTranscriptTailer
	codexTailer *agentobs.CodexTranscriptTailer
	usageSent   bool
	// usageLines is how many native usage entries this job queued, and
	// reportedModel the last model its transcript named: the usage report
	// says whether the source was read and which model it reported.
	usageLines    int
	reportedModel string
	// snapshotDir is the materialized snapshot_digest workspace staged
	// under the job directory for crash-safe resume ("": no snapshot).
	snapshotDir string
	// pending are usage lines read but not queued yet (the terminal's
	// queue full of usage, perhaps another job's): queued first, in order.
	pending []agentobs.UsageLine
	// lastCursorOff is the transcript offset last persisted to the
	// CursorStore by the observation loop (the polling goroutine only).
	lastCursorOff int64
	// lastUsageID is the pusher's id of the last usage event queued: the
	// result waits for the gateway to settle up to it (awaitUsageAck).
	lastUsageID uint64
	// keep holds this job's optional local keep-agent credential lease.
	keep *keepRunState
	// keepRetried: the one in-job backup Keep entry was already leased.
	keepRetried bool
	// quotaS: the wait the result asks for after the route exhausted ("")
	// (env.quota_retry_after_s).
	quotaS string
	// quotaTrusted: quotaS came from a source that named the wait
	// explicitly (a reset time, a Retry-After, Keep's cooling-until), so it
	// is a recovery time the usage report may carry.
	quotaTrusted bool
}

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", heartbeat.ErrRefused, fmt.Sprintf(format, a...))
}

// tierKeys are the cost keys the tiers account (not capacity pools).
func withoutTierKeys(cost map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(cost))
	for k, v := range cost {
		if k != tiers.KeyL0 && k != tiers.KeyL1 {
			out[k] = v
		}
	}
	return out
}

// agentDirRoot is where runtime-2 job directories go: <L1>/spawn-node/agent
// on the roomiest L1 root (root given: the L1 lease's), or agent_work_root
// on a node without L1 roots (attended only).
func (e *Executor) agentDirRoot(root string) (string, error) {
	if root == "" && e.cfg.Tiers != nil {
		if roots := e.cfg.Tiers.Roots(); len(roots) > 0 {
			root = roots[0]
			if best, ok := e.cfg.Tiers.Best(); ok {
				root = best
			}
		}
	}
	if root != "" {
		return filepath.Join(root, "spawn-node", "agent"), nil
	}
	base := e.cfg.WorkRoot
	if base == "" {
		return "", errors.New("no l1_roots and no agent_work_root")
	}
	return filepath.Abs(base)
}

// resolveEngineHome looks up the configured HOME and pin for (engine, profile).
// Named profiles are strictly pinned (fail-closed if absent); an empty profile
// uses homes[engine] when present or falls back deterministically to the first
// sorted "<engine>:<profile>" entry so auto-discovered profiles work without
// duplicating paths in agent_engine_homes.
func resolveEngineHome(homes map[string]string, pins map[string]HomePin, engine, profile string) (string, string, HomePin) {
	homeKey := proto.EngineHomeKey(engine, profile)
	if home := strings.TrimSpace(homes[homeKey]); home != "" || profile != "" {
		return homeKey, home, pins[homeKey]
	}
	var cands []string
	for k, v := range homes {
		if strings.TrimSpace(v) == "" {
			continue
		}
		if eng, prof, ok := proto.SplitEngineHomeKey(k); ok && eng == engine && prof != "" {
			cands = append(cands, k)
		}
	}
	if len(cands) == 0 {
		return homeKey, "", HomePin{}
	}
	slices.Sort(cands)
	picked := cands[0]
	return picked, strings.TrimSpace(homes[picked]), pins[picked]
}

// startRuntime2 admits a runtime-2 grant: the engine home, the jail when
// unattended, the tier, the slots; the job directory is made now.
func (e *Executor) startRuntime2(g *proto.Grant, in proto.AgentGrantInputs, resultDir string) (*Job, error) {
	e.mu.Lock()
	homeKey, home, pin := resolveEngineHome(e.homes, e.pins, in.Engine, in.ExecutionProfile)
	jail := e.jail // one generation
	e.mu.Unlock()
	keepRoute := e.keepRouteFor(in.Engine, in.Model)
	if in.ExecutionProfile != "" {
		// Named execution profiles pin an explicit local subscription HOME and never
		// silently fall back to a shared Keep route or another profile.
		keepRoute = ""
	}
	if keepRoute == "" {
		if home == "" {
			return nil, refuse("%s: no engine home for %s", proto.UnreadyExecutorMissing, homeKey)
		}
		if pin.Pinned() {
			// Still the directory staged: no component of its path swapped
			// for a symlink, no other directory in its place.
			if err := pin.Check(home); err != nil {
				return nil, refuse("%s: engine home of %s: %v", proto.UnreadyExecutorMissing, homeKey, err)
			}
		} else if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
			return nil, refuse("%s: engine home of %s is not a directory", proto.UnreadyExecutorMissing, homeKey)
		}
	} else if e.keep == nil {
		return nil, refuse("%s: keep route %s for %s has no keep-agent client", proto.UnreadyExecutorMissing, keepRoute, in.Engine)
	}
	if in.StructuredDriver && (jail == nil || e.cfg.Bridge == nil || in.PromptMode == "oneshot" && in.InitialPrompt == "") {
		return nil, refuse("structured agent needs a jail, bridge and initial oneshot prompt")
	}
	unattended := in.PromptMode == "oneshot"
	if unattended && jail == nil {
		return nil, refuse("an unattended agent needs the jail, which this node has not")
	}
	if unattended && !unattendedEngine(in.Engine) {
		return nil, refuse("engine %s runs attended only", in.Engine)
	}
	ask, hasAsk, err := tiers.Of(g.Cost)
	if err != nil {
		return nil, refuse("%v", err)
	}
	if unattended && !hasAsk {
		return nil, refuse("an unattended agent names tmpfs_mb or scratch_mb")
	}
	if !hasAsk {
		ask = tiers.Ask{Tier: tiers.L1} // attended: scratch on the operator's disk, unreserved
	}
	if ask.Tier == tiers.L0 && jail == nil {
		return nil, refuse("an L0 workspace needs the jail's tmpfs")
	}
	if hasAsk && e.cfg.Tiers == nil {
		return nil, refuse("this node has no storage tiers")
	}
	charges, bin, err := e.reserve(withoutTierKeys(g.Cost), in.Engine)
	if err != nil {
		return nil, err
	}
	id := g.JobID + "." + strconv.FormatUint(g.LeaseEpoch, 10)
	st := &r2{ask: ask, home: home, pin: pin, jail: jail, unattended: unattended}
	undo := func() {
		if st.keep != nil && st.keep.lease != nil {
			releaseKeepLease(st.keep.client, st.keep.lease.LeaseID, e.cfg.Logf)
			st.keep = nil
		}
		e.release(charges)
		if st.reserved {
			e.cfg.Tiers.Release(id)
		}
	}
	// The job directory is registered with the tiers (reserved, or for an
	// attended job without an ask admitted) before it is made: the GC
	// sweep never takes a directory being made (Tiers.Exclusive).
	var root string
	switch {
	case hasAsk:
		lease, err := e.cfg.Tiers.Reserve(id, ask)
		if err != nil {
			undo()
			return nil, refuse("%v", err)
		}
		st.reserved, root = true, lease.Root
	case e.cfg.Tiers != nil && len(e.cfg.Tiers.Roots()) > 0:
		lease, err := e.cfg.Tiers.Admit(id)
		if err != nil {
			undo()
			return nil, refuse("%v", err)
		}
		st.reserved, root = true, lease.Root
	}
	st.root = root
	agentRoot, err := e.agentDirRoot(root)
	if err != nil {
		undo()
		return nil, refuse("%v", err)
	}
	st.dir = filepath.Join(agentRoot, id)
	if err := e.checkNotForbidden(st.dir); err != nil {
		undo()
		return nil, refuse("%v", err)
	}
	// A stale directory of this very lease, removed through handles
	// pinned to its filesystem: one holding a mount (another disk, a bind
	// mount) is refused whole, never emptied, and so is the admission.
	if err := safedir.RemovePath(st.dir, e.cfg.fsOf); err != nil {
		undo()
		return nil, err
	}
	mk := []string{ScratchDir(st.dir, ask.Tier), OutDir(st.dir)}
	if ask.Tier == tiers.L1 {
		mk = append(mk, filepath.Join(ScratchDir(st.dir, ask.Tier), "tmp"))
	}
	for _, d := range mk {
		if err := os.MkdirAll(d, 0o700); err != nil {
			undo()
			return nil, err
		}
	}
	if keepRoute != "" {
		kState, kHome, err := e.acquireKeepForJob(g, in, keepRoute, st.dir)
		switch {
		case err == nil:
			st.keep = kState
			st.home = kHome
			st.pin = HomePin{}
			home = kHome
		case unattended && isKeepExhaustedErr(err):
			// No entry can serve: the job is admitted and ends as quota
			// exhausted, no engine (and no bwrap) launched.
			st.quotaS, st.quotaTrusted = func() (string, bool) {
				n, trusted := keepRetryWindowTrusted(err.Error(), e.cfg.Now, keepQuotaRetryDefault)
				return strconv.FormatInt(n, 10), trusted
			}()
		default:
			undo()
			_ = safedir.RemovePath(st.dir, e.cfg.fsOf)
			return nil, refuse("keep lease for %s (route %s): %v", in.Engine, keepRoute, err)
		}
	}
	// Crash-safe resume / cross-host failover (spawn-node#32): a grant
	// naming snapshot_digest restores the checkpoint workspace via cassync
	// before the engine (and its wrap) starts. The snapshot is staged under
	// the job directory as `snapshot/`; the recovery/wrap path consumes it
	// as the workspace source alongside the mirror checkout.
	if in.SnapshotDigest != "" && st.quotaS == "" {
		snapDir := filepath.Join(st.dir, "snapshot")
		if err := e.MaterializeSnapshot(context.Background(), g, in, snapDir); err != nil {
			undo()
			_ = safedir.RemovePath(st.dir, e.cfg.fsOf)
			return nil, refuse("materialize snapshot %s: %v", in.SnapshotDigest, err)
		}
		st.snapshotDir = snapDir
	}
	if st.quotaS == "" {
		switch {
		case claudeEngine(in.Engine):
			st.stageHome(in.Engine, home)
			if !unattended {
				st.session = in.ResumeNativeSessionID
			}
			if st.session == "" {
				if st.session, err = newSessionID(); err != nil {
					undo()
					_ = safedir.RemovePath(st.dir, e.cfg.fsOf)
					return nil, err
				}
			}
		case agyEngine(in.Engine):
			st.stageHome(in.Engine, home)
		case codexEngine(in.Engine):
			st.stageHome(in.Engine, home)
		}
	}
	if err := os.MkdirAll(resultDir, 0o700); err != nil {
		undo()
		_ = safedir.RemovePath(st.dir, e.cfg.fsOf)
		return nil, err
	}
	j := e.newJob(g, in, resultDir, ScratchDir(st.dir, ask.Tier), charges, bin)
	j.r2 = st
	if err := j.prepareNative(); err != nil {
		undo()
		_ = safedir.RemovePath(st.dir, e.cfg.fsOf)
		return nil, refuse("%v", err)
	}
	j.nativeSessID = st.session
	if e.cfg.Watchdog != nil && hasAsk {
		var charge int64
		if ask.Tier == tiers.L0 {
			charge = ask.MB << 20 // its own tmpfs fills the host's Shmem
		}
		e.cfg.Watchdog.Watch(id, charge, j.Cancel)
	}
	return j, nil
}

// stageHome makes home the job's engine home and stages what follows from it
// (a Claude config and transcript directory, or an agy transcript home).
// A pinned home's pin is the caller's.
func (st *r2) stageHome(engine, home string) {
	st.home = home
	if st.tailer != nil {
		st.tailer.Close()
		st.tailer = nil
	}
	st.agyTailer = nil
	st.agyHome = ""
	st.codexTailer = nil
	st.codexHome = ""
	st.lastTailErr = ""
	switch {
	case claudeEngine(engine):
		st.configDir, st.setConfig = ClaudeConfigDir(home)
		st.tailDir = st.configDir
		if r, err := filepath.EvalSymlinks(home); err == nil {
			st.tailDir, _ = ClaudeConfigDir(r)
		}
	case agyEngine(engine):
		st.agyHome = home
		if r, err := filepath.EvalSymlinks(home); err == nil {
			st.agyHome = r
		}
	case codexEngine(engine):
		codexDir := filepath.Join(home, ".codex")
		if fi, err := os.Stat(filepath.Join(home, "sessions")); err == nil && fi.IsDir() {
			codexDir = home
		}
		st.codexHome = codexDir
		if r, err := filepath.EvalSymlinks(codexDir); err == nil {
			st.codexHome = r
		}
	}
}

// r2Env is the engine's environment: HOME its engine home, TMPDIR in its
// scratch, a git identity, no system git config, CLAUDE_CONFIG_DIR when
// the home is a Claude config directory.
func (j *Job) r2Env(env map[string]string) {
	st := j.r2
	scratch := ScratchDir(st.dir, st.ask.Tier)
	ident := "spawn-agent@" + j.e.cfg.Node
	if j.e.cfg.Node == "" {
		ident = "spawn-agent@node"
	}
	env["HOME"] = st.home
	env["TMPDIR"] = filepath.Join(scratch, "tmp")
	env["GIT_AUTHOR_NAME"] = "spawn-agent"
	env["GIT_AUTHOR_EMAIL"] = ident
	env["GIT_COMMITTER_NAME"] = "spawn-agent"
	env["GIT_COMMITTER_EMAIL"] = ident
	env["GIT_CONFIG_NOSYSTEM"] = "1"
	if st.setConfig {
		env["CLAUDE_CONFIG_DIR"] = st.configDir
	}
}

// agyUnattendedSettings is the inline --settings JSON for an unattended agy
// print run: every tool call auto-proceeds and the feedback survey is off
// so the non-interactive turn never blocks on UI. The staged engine home
// (HOME=st.home) carries agy's login under .gemini/antigravity-cli.
const agyUnattendedSettings = `{"toolPermission":"always-proceed","showFeedbackSurvey":false}`

// r2EngineArgv is the engine's argv: unattended Claude runs
// `-p --dangerously-skip-permissions --setting-sources user --session-id
// <uuid> [--model M] <prompt>`; attended Claude has no -p, no skip and gets
// its prompt through the pane. Claude reads user settings only: the engine
// home configures it (its model route included), never the workspace's
// project settings. Codex keeps its exec argv for pre-prompt fallback.
// Unattended agy takes the prompt as the argument to -p.
func (j *Job) r2EngineArgv() []string {
	st, in := j.r2, j.in
	a := []string{EngineBinary(in.Engine, j.engineBin)}
	switch {
	case claudeEngine(in.Engine):
		if st.unattended {
			a = append(a, "-p", "--dangerously-skip-permissions")
		}
		a = append(a, "--setting-sources", "user")
		if st.restored > 0 {
			a = append(a, "--resume", st.session)
		} else if !st.unattended && in.ResumeNativeSessionID != "" {
			a = append(a, "--resume", in.ResumeNativeSessionID)
		} else {
			a = append(a, "--session-id", st.session)
		}
	case in.Engine == "codex" && st.unattended:
		a = append(a, "exec", "--dangerously-bypass-approvals-and-sandbox")
	case in.Engine == "agy" && st.unattended:
		a = append(a, "--dangerously-skip-permissions", "--settings", agyUnattendedSettings)
		if in.ResumeNativeSessionID != "" {
			a = append(a, "--conversation", in.ResumeNativeSessionID)
		}
	}
	if in.Model != "" {
		a = append(a, "--model", in.Model)
	}
	if st.unattended && in.InitialPrompt != "" && (!in.StructuredDriver || in.Engine == "codex") {
		switch in.Engine {
		case "agy":
			a = append(a, "-p")
		case "claude":
			a = append(a, "--")
		}
		a = append(a, in.InitialPrompt)
	}
	return a
}

// r2Argv holds the base in the mirror, stages the context pack when the
// grant has one (stageContext), and returns what spawn-hc starts:
// agent-wrap around the engine, inside the jail where the node has one.
// A snapshot_digest grant runs the engine directly in the materialized
// st.snapshotDir (the checkpoint tree is the workspace); no mirror clone
// or git checkout is performed in that mode.
func (j *Job) r2Argv(env map[string]string) ([]string, error) {
	st, in := j.r2, j.in
	snapshotMode := st.snapshotDir != ""
	if !snapshotMode && j.e.cfg.Mirrors == nil {
		return nil, errors.New("no mirror on this node")
	}
	if st.pin.Pinned() && st.home != "" {
		// Right before the launch: the home bound (and agent-wrap,
		// inside, checks it again) is still the directory staged.
		if err := st.pin.Check(st.home); err != nil {
			return nil, err
		}
	}
	var mirror, base string
	if snapshotMode {
		// The materialized checkpoint tree is the engine's working
		// directory; the original workspace base, when the grant names
		// one, is carried only as the hand-back identity.
		if in.Workspace != nil {
			base = in.Workspace.Base
		}
	} else {
		var release func()
		var err error
		mirror, release, err = j.e.cfg.Mirrors.HoldBase(j.ctx, "agent-"+j.g.JobID+"."+strconv.FormatUint(j.g.LeaseEpoch, 10),
			in.Workspace.Repo, in.Workspace.Base, j.g.ArtifactURLs)
		if err != nil {
			return nil, err
		}
		st.release = release
		base = in.Workspace.Base
	}
	contextDigest, err := j.stageContext()
	if err != nil {
		return nil, err
	}
	self := j.e.cfg.Self
	if self == "" {
		if self, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	tcID := ""
	if j.e.cfg.ToolchainID != nil {
		tcID = j.e.cfg.ToolchainID()
	}
	l := Launch{Ask: st.ask, Dir: st.dir, Home: st.home, HomeDev: st.pin.Dev, HomeIno: st.pin.Ino, Self: self, Mirror: mirror,
		Base: base, Engine: j.r2EngineArgv(), Env: env, ContextDigest: contextDigest, SnapshotDir: st.snapshotDir,
		TargetCache: j.e.cfg.TargetCache, ToolchainID: tcID}
	if in.StructuredDriver {
		if err := j.startStructured(&l); err != nil {
			return nil, err
		}
	}
	if st.jail == nil {
		return WrapArgv(l), nil
	}
	if p, err := lookEngine(l.Engine[0], j.e.cfg.Path); err == nil {
		l.Visible = append(l.Visible, p)
	}
	// The socket this very job's terminal runs under and host Keep dirs:
	// hidden whatever the static mask set says (a reachable spawn-hc lets
	// the engine open an unjailed pane: probe H5; host Keep dirs hold
	// keep-agent.sock, static secrets and other jobs' leases).
	l.Masks = append(HerdrMaskDirs(st.herdrSock, nil), KeepMaskDirs(j.e.cfg.KeepAgentSocket, j.e.cfg.Home, nil)...)
	if st.keep != nil && st.keep.lease != nil && st.keep.lease.Dir != "" {
		ld := filepath.Clean(st.keep.lease.Dir)
		if filepath.IsAbs(ld) && ld != "/" && ld != st.home &&
			!withinDir(ld, st.dir) && (mirror == "" || !withinDir(ld, mirror)) && !withinDir(ld, self) {
			l.Masks = append(l.Masks, ld)
		}
	}
	return st.jail.Argv(l)
}

// usageKey dedups and keys one usage line of this job's terminal.
func (j *Job) usageKey(u agentobs.UsageLine) string {
	return agentobs.UsageKey(j.e.cfg.BootID, j.localTerm, u.ModelUsage)
}

// tailUsage emits the model_usage entries the transcript gained and
// reports whether it was read to its end. Usage it cannot build or queue
// is never dropped silently: the job is marked usageFailed and the error
// returned. No usage is ever evicted: a line is queued only while the
// terminal's queue holds fewer than QueueCap usage events
// (TryEnqueueUsage; screen events never count, jobs sharing the terminal
// do). A line that finds no room waits in r2.pending: a live tick leaves
// it for the next, the drain waits for one usage slot to free
// (awaitUsageRoom).
// Nothing more is read while one waits.
func (j *Job) tailUsage(drain bool) (bool, error) {
	st := j.r2
	if st == nil || j.e.cfg.Pusher == nil {
		return true, nil
	}
	if st.agyHome != "" {
		return j.tailAgy(drain)
	}
	if st.codexHome != "" {
		return j.tailCodex(drain)
	}
	if st.configDir == "" {
		return true, nil
	}
	if st.tailer == nil {
		st.tailer = agentobs.NewSessionTailer(st.tailDir, st.session, j.usageKey)
		var fallbacks []string
		if st.home != "" {
			fallbacks = append(fallbacks, filepath.Join(st.home, ".claude-cfg"))
		}
		if st.dir != "" {
			fallbacks = append(fallbacks, filepath.Join(ScratchDir(st.dir, st.ask.Tier), "tmp"))
		}
		st.tailer.SetFallbackDirs(fallbacks...)
		st.tailer.SeekOffset(st.restored)
	}
	p := j.e.cfg.Pusher
	complete, err := false, error(nil)
	if len(st.pending) == 0 {
		limit := agentobs.MaxPollLines
		if maxQ := p.QueueCap(); maxQ > 0 {
			limit = maxQ
			if !drain {
				// Read no more than there is room for (the transcript
				// waits where it is).
				avail := maxQ - p.PendingUsage(j.localTerm)
				if avail <= 0 {
					return false, nil
				}
				limit = avail
			}
		}
		var lines []agentobs.UsageLine
		lines, complete, err = st.tailer.PollLimit(drain, limit)
		st.pending = lines
	}
	if ok, perr := j.enqueuePendingUsage(drain); !ok || perr != nil {
		if perr != nil {
			return false, perr
		}
		return false, err
	}
	return complete, err
}

func (j *Job) tailAgy(drain bool) (bool, error) {
	st := j.r2
	if st == nil || st.agyHome == "" || j.e.cfg.Pusher == nil {
		return true, nil
	}
	if st.agyTailer == nil {
		started := j.started
		if started.IsZero() && j.e.cfg.Now != nil {
			started = j.e.cfg.Now()
		}
		resumeID := j.in.ResumeNativeSessionID
		if resumeID == "" {
			resumeID = st.session
		}
		st.agyTailer = agentobs.NewAgyTranscriptTailer(st.agyHome, started, resumeID)
		if st.restored > 0 {
			st.agyTailer.SeekOffset(st.restored)
		}
	}
	if len(st.pending) > 0 {
		if ok, perr := j.enqueuePendingUsage(drain); !ok || perr != nil {
			return false, perr
		}
	}
	p := j.e.cfg.Pusher
	if !drain {
		if maxQ := p.QueueCap(); maxQ > 0 && p.PendingUsage(j.localTerm) >= maxQ {
			return false, nil
		}
	}
	events, complete, err := st.agyTailer.Poll(drain)
	if sid := st.agyTailer.SessionID(); sid != "" && st.session != sid {
		st.session = sid
		j.mu.Lock()
		j.nativeSessID = sid
		j.mu.Unlock()
	}
	for _, aev := range events {
		if aev.Usage != nil {
			st.pending = append(st.pending, *aev.Usage)
			continue
		}
		entry, berr := agentobs.BuildAgyEvent(j.e.cfg.BootID, j.localTerm, "agy", aev)
		if berr != nil {
			j.logf("build agy event: %v", berr)
			continue
		}
		kept, eerr := p.EnqueueKept(j.localTerm, agentobs.UsageFidelity, entry.SourceEventID, entry)
		if eerr != nil {
			j.logf("enqueue agy event: %v", eerr)
			continue
		}
		if kept {
			j.mu.Lock()
			j.latestKey = entry.SourceEventID
			j.mu.Unlock()
		}
	}
	if len(st.pending) > 0 {
		if ok, perr := j.enqueuePendingUsage(drain); !ok || perr != nil {
			if perr != nil {
				return false, perr
			}
			return false, err
		}
	}
	return complete, err
}

func (j *Job) tailCodex(drain bool) (bool, error) {
	st := j.r2
	if st == nil || st.codexHome == "" || j.e.cfg.Pusher == nil {
		return true, nil
	}
	if st.codexTailer == nil {
		started := j.started
		if started.IsZero() && j.e.cfg.Now != nil {
			started = j.e.cfg.Now()
		}
		resumeID := j.in.ResumeNativeSessionID
		if resumeID == "" {
			resumeID = st.session
		}
		st.codexTailer = agentobs.NewCodexTranscriptTailer(st.codexHome, started, resumeID)
	}
	if len(st.pending) > 0 {
		if ok, perr := j.enqueuePendingUsage(drain); !ok || perr != nil {
			return false, perr
		}
	}
	lines, complete, err := st.codexTailer.Poll(drain)
	if sid := st.codexTailer.SessionID(); sid != "" && st.session != sid {
		st.session = sid
		j.mu.Lock()
		j.nativeSessID = sid
		j.mu.Unlock()
	}
	if len(lines) > 0 {
		st.pending = append(st.pending, lines...)
		if ok, perr := j.enqueuePendingUsage(drain); !ok || perr != nil {
			if perr != nil {
				return false, perr
			}
			return false, err
		}
	}
	return complete, err
}

func (j *Job) enqueuePendingUsage(drain bool) (bool, error) {
	st := j.r2
	p := j.e.cfg.Pusher
	usageEngine := j.in.Engine
	if agyEngine(usageEngine) {
		usageEngine = "agy"
	}
	for len(st.pending) > 0 {
		ev, berr := agentobs.BuildUsageEvent(j.e.cfg.BootID, j.localTerm, usageEngine, st.session, st.pending[0])
		var id uint64
		ok := false
		if berr == nil {
			id, ok, berr = p.TryEnqueueUsage(j.localTerm, ev.SourceEventID, ev)
		}
		if berr == nil && !ok {
			if !drain {
				return false, nil // the rest waits for the next tick
			}
			berr = j.awaitUsageRoom() // one usage slot free, or the lease over
		}
		if berr != nil {
			j.usageFailed = true
			return false, fmt.Errorf("model_usage: %w", berr)
		}
		if !ok {
			continue // try the same line again
		}
		line := st.pending[0]
		st.pending = st.pending[1:]
		st.lastUsageID = id
		st.usageLines++
		if line.Model != "" {
			st.reportedModel = line.Model
		}
		j.mu.Lock()
		j.latestKey = ev.SourceEventID
		j.mu.Unlock()
		st.usageSent = true
		// A queued model_usage line is a real completed model turn: fire
		// the serial turn-boundary checkpoint with the monotonic TurnSeq
		// and this event's id (not only at job end, never hardcoded seq).
		j.noteTurnBoundary(ev.SourceEventID)
	}
	st.pending = nil
	return true, nil
}

// drainUsage reads the transcript to its end once the engine is gone,
// waiting for the gateway's acknowledgement between budgeted polls (so
// the pusher's queue never overflows), and reports whether all of it was
// read and acknowledged. A failure or the lease ending marks the job
// usageFailed: no completed result claims its usage.
func (j *Job) drainUsage() bool {
	// A search the live polls left under way may have passed the project
	// before the transcript appeared in it: the drain searches afresh,
	// once (its own polls go on where the last stopped).
	if j.r2 != nil && j.r2.tailer != nil {
		j.r2.tailer.ResetScan()
	}
	for {
		complete, err := j.tailUsage(true)
		if err != nil {
			j.appendLog("usage not read: " + err.Error())
			j.usageFailed = true
			return false
		}
		if j.r2.usageSent && j.e.cfg.Pusher != nil {
			if err := j.awaitUsageAck(); err != nil {
				j.appendLog("usage not delivered: " + err.Error())
				j.usageFailed = true
				return false
			}
		}
		if complete {
			return true
		}
		if j.ctx.Err() != nil {
			j.appendLog("usage not read to its end before the lease ended")
			j.usageFailed = true
			return false
		}
	}
}

// MaxHandoffBytes bounds handoff.json.
const MaxHandoffBytes = 4 << 10

// agentReturn reads the wrapper's handoff and report into an AgentReturn
// and copies the bundle into the result directory; nil when the wrapper
// handed nothing back. Every file is agent-controlled: read through
// readOut/openOut only (no symlink, no FIFO, bounded before reading).
func (j *Job) agentReturn() (*result.AgentReturn, *int, error) {
	base := ""
	if j.in.Workspace != nil {
		base = j.in.Workspace.Base
	}
	ret, _, sig, err := handBack(j.r2.dir, j.dir, base)
	return ret, sig, err
}

// handBack reads jobDir's hand-back (see agentReturn) against base, copies
// its bundle into resultDir and returns it with how the engine ended:
// exactly one of its exit status and the signal that ended it.
func handBack(jobDir, resultDir, base string) (*result.AgentReturn, *int, *int, error) {
	b, err := readOut(jobDir, HandoffFile, MaxHandoffBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	var h Handoff
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return nil, nil, nil, fmt.Errorf("handoff.json: %v", err)
	}
	if h.Base != base {
		return nil, nil, nil, errors.New("handoff.json names another base")
	}
	if (h.EngineExit == nil) == (h.EngineSignal == nil) {
		return nil, nil, nil, errors.New("handoff.json names neither, or both, an engine exit status and signal")
	}
	// A snapshot-resume wrap (--snapshot-dir) writes a minimal handoff
	// with an empty Head when the grant names no workspace base: the
	// cassync turn checkpoints are the persistence and there is no git
	// bundle/agent_return. The engine outcome still stands.
	if h.Head == "" {
		return nil, h.EngineExit, h.EngineSignal, nil
	}
	// out/ is agent-writable: only what the result's wire allows (an exit
	// status 0..255, a signal 1..128).
	if e := h.EngineExit; e != nil && !validExit(*e) {
		return nil, nil, nil, fmt.Errorf("handoff.json: engine exit status %d out of range", *e)
	}
	if s := h.EngineSignal; s != nil && !validSignal(*s) {
		return nil, nil, nil, fmt.Errorf("handoff.json: engine signal %d out of range", *s)
	}
	report, err := readOut(jobDir, ReportFile, proto.MaxAgentReport)
	if errors.Is(err, os.ErrNotExist) {
		report, err = nil, nil
	}
	if err != nil {
		return nil, nil, nil, err
	}
	// A stray NUL in the agent's markdown never costs it its committed
	// bundle: dropped here (out/ is agent-writable), so the strict wire
	// contract (no NUL in the report) still holds.
	report = bytes.ReplaceAll(report, []byte{0}, nil)
	ret := &result.AgentReturn{Base: h.Base, Head: h.Head, BundleBytes: h.BundleBytes, BundleSHA256: h.BundleSHA256, Report: string(report)}
	if err := ret.Validate(); err != nil {
		return nil, nil, nil, err
	}
	dst := filepath.Join(resultDir, result.BundleFile)
	_ = os.Remove(dst)
	if h.BundleBytes > 0 {
		if err := copyChecked(jobDir, BundleFile, dst, h.BundleBytes, h.BundleSHA256); err != nil {
			return nil, nil, nil, err
		}
	}
	return ret, h.EngineExit, h.EngineSignal, nil
}

// RecoveredLog is the log of a result recovered after a restart.
const RecoveredLog = "spawn-node: the node restarted after the agent handed its work back; result recovered from the hand-back\n"

// RecoverHandBack makes the result of a runtime-2 job the node was running
// when it stopped (H5): a job whose wrapper completed its hand-back
// (handoff.json with the engine's exit status) and whose usage the gateway
// acknowledged (the durable UsageAckedFile, written before any result)
// before the daemon could publish it. A result already in resultDir
// (meta.json for this lease: a completed result or a sandbox_failed one)
// is kept verbatim and its exit status returned. Otherwise it rebuilds the
// result as the live path would (meta.json with agent_return, the bundle,
// a log saying so) and returns the engine's exit status; an error when
// there is no complete, acknowledged hand-back (nothing is written then).
func RecoverHandBack(jobDir, resultDir string, g *proto.Grant, env result.Env) (int, error) {
	if code, ok := PersistedResult(resultDir, g.JobID, g.LeaseEpoch, jobDir); ok {
		return code, nil
	}
	in, err := proto.ParseAgentGrantInputs(g.Inputs)
	if err != nil {
		return 0, err
	}
	if in.Workspace == nil {
		return 0, errors.New("not a workspace grant")
	}
	if !usageAcked(jobDir) {
		return 0, errors.New("the job's usage was never acknowledged")
	}
	if err := safedir.RemovePath(resultDir, nil); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(resultDir, 0o700); err != nil {
		return 0, err
	}
	ret, exit, sig, err := handBack(jobDir, resultDir, in.Workspace.Base)
	if err != nil {
		_ = safedir.RemovePath(resultDir, nil)
		return 0, err
	}
	logText := []byte(RecoveredLog)
	if err := os.WriteFile(filepath.Join(resultDir, "log"), logText, 0o600); err != nil {
		return 0, err
	}
	meta := result.Meta{
		V: 1, JobID: g.JobID, LeaseEpoch: g.LeaseEpoch, ExitCode: exit, Signal: sig,
		StdoutBytes: int64(len(logText)), LogBytes: int64(len(logText)), LogSHA256: proto.SHA256Hex(logText),
		Env: &env, AgentReturn: ret,
	}
	line, err := meta.Marshal()
	if err == nil {
		err = result.WriteMeta(resultDir, line)
	}
	if err != nil {
		_ = safedir.RemovePath(resultDir, nil)
		return 0, err
	}
	if exit == nil {
		return -1, nil // a signal ended the engine (leases: -1 for a signal)
	}
	return *exit, nil
}

// copyChecked copies <jobDir>/out/name to dst (tmp + rename), refusing a
// size or digest other than declared; the original is never touched.
func copyChecked(jobDir, name, dst string, size int64, sum string) error {
	in, n, err := openOut(jobDir, name, proto.MaxResultBundle)
	if err != nil {
		return err
	}
	defer in.Close()
	if n != size {
		return fmt.Errorf("bundle is %d bytes, handoff says %d", n, size)
	}
	tmp := dst + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	copied, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(in, size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
	case copied != size:
		err = fmt.Errorf("bundle changed size while copied (%d bytes)", copied)
	case hex.EncodeToString(h.Sum(nil)) != sum:
		err = errors.New("bundle digest differs from handoff.json")
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// r2Done releases what a runtime-2 job held and removes its scratch (the
// workspace) and its staged context pack. The job directory itself, with
// out/ (the original handoff, report and bundle), stays until no lease
// holds the job any more: the daemon's GC removes it once the gateway
// acknowledged the result (daemon.SweepJobDirs), so a crash before the
// result is durably published or acknowledged never loses the agent's
// work.
func (j *Job) r2Done() {
	st := j.r2
	if st == nil {
		return
	}
	// Close the turn-checkpoint worker (draining every real turn boundary
	// pushed during the run) and push one final quiesced boundary with a
	// continuing TurnSeq while the workspace is still present and before
	// scratch/context cleanup and tier release. Best-effort.
	j.pushFinalCheckpoint()
	id := j.g.JobID + "." + strconv.FormatUint(j.g.LeaseEpoch, 10)
	if j.e.cfg.Watchdog != nil {
		j.e.cfg.Watchdog.Unwatch(id)
	}
	if st.release != nil {
		st.release()
	}
	if err := safedir.RemovePath(ScratchDir(st.dir, st.ask.Tier), j.e.cfg.fsOf); err != nil {
		j.logf("remove scratch: %v", err)
	}
	if err := safedir.RemovePath(ContextDir(st.dir), j.e.cfg.fsOf); err != nil {
		j.logf("remove context pack: %v", err)
	}
	if st.keep != nil && st.keep.ephemeralHome != "" {
		if err := safedir.RemovePath(st.keep.ephemeralHome, j.e.cfg.fsOf); err != nil {
			j.logf("remove ephemeral keep home: %v", err)
		}
	}
	if st.reserved {
		j.e.cfg.Tiers.Release(id)
	}
}

// killedFor is the wrapper error of a job the watchdog killed.
func killedFor(reason string) string {
	switch reason {
	case watchdog.Reason:
		return result.WrapTmpfsBudgetExceeded
	case watchdog.ReasonScratch:
		return result.WrapScratchBudgetExceeded
	}
	return ""
}

// UsageAckedFile marks, at the root of a job directory (<jobDir>/usage.acked,
// outside the jail-writable out/: the root is never writable from the
// jail, only scratch, out and the home are bound), that the
// job's usage was delivered, or that it had none to deliver. It is written
// durably before the result, and RecoverHandBack requires it: a crash
// before the gateway acknowledged the usage never publishes agent_return.
const UsageAckedFile = "usage.acked"

// markUsageAcked writes UsageAckedFile durably: a fresh file, fsynced,
// renamed into place, the directory fsynced.
func markUsageAcked(jobDir string) error {
	root, err := os.OpenRoot(jobDir)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp := UsageAckedFile + ".part"
	_ = root.Remove(tmp)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString("acked\n")
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, UsageAckedFile)
	}
	if err != nil {
		return err
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// usageAcked reports a regular UsageAckedFile in jobDir (no symlink).
func usageAcked(jobDir string) bool {
	root, err := os.OpenRoot(jobDir)
	if err != nil {
		return false
	}
	defer root.Close()
	fi, err := root.Lstat(UsageAckedFile)
	return err == nil && fi.Mode().IsRegular()
}

// PersistedResult reports a complete result already in resultDir for the
// lease (jobID, epoch) and its exit status (-1 without one): meta.json for
// that lease, its log matching log_bytes and log_sha256, and, when it
// returns a bundle, the bundle matching its size and digest. Such a result
// (completed, sandbox_failed, inputs_missing, ...) was written before a
// restart and is kept verbatim. One returning the agent's work
// (agent_return) counts only when one of jobDirs holds its durable usage
// acknowledgement (<jobDir>/usage.acked, at the job directory's root,
// never out/, which the jail can write): never published unacknowledged.
func PersistedResult(resultDir, jobID string, epoch uint64, jobDirs ...string) (int, bool) {
	m, err := result.ReadMeta(resultDir)
	if err != nil || m.JobID != jobID || m.LeaseEpoch != epoch || m.Validate() != nil {
		return 0, false
	}
	if !fileMatches(filepath.Join(resultDir, "log"), m.LogBytes, m.LogSHA256) {
		return 0, false
	}
	if r := m.AgentReturn; r != nil && r.BundleBytes > 0 &&
		!fileMatches(filepath.Join(resultDir, result.BundleFile), r.BundleBytes, r.BundleSHA256) {
		return 0, false
	}
	if m.AgentReturn != nil && !slices.ContainsFunc(jobDirs, usageAcked) {
		return 0, false
	}
	if m.ExitCode == nil {
		return -1, true
	}
	return *m.ExitCode, true
}

// fileMatches reports a regular file (no symlink) of size bytes whose
// SHA-256 is sum.
func fileMatches(path string, size int64, sum string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != size {
		return false
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, size+1)); err != nil || n != size {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == sum
}
