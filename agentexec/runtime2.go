package agentexec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/heartbeat"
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
	Watch(id string, kill func(reason string))
	Unwatch(id string)
}

// DefaultEngineBinary is the binary an engine runs when agent_engines
// names none: ccr is Claude Code with its own config directory.
func DefaultEngineBinary(engine string) string {
	if engine == "ccr" {
		return "claude"
	}
	return engine
}

// claudeFamily reports an engine that is Claude Code.
func claudeFamily(engine string) bool { return engine == "claude" || engine == "ccr" }

// unattendedEngines are the engines that can run without an operator.
func unattendedEngine(engine string) bool { return claudeFamily(engine) || engine == "codex" }

// ClaudeConfigDir is a Claude engine home's config directory: the home
// itself when settings.json sits directly in it (a CLAUDE_CONFIG_DIR, as
// N252's ccr home /home/tiger/.t3/ccr-claude is), else <home>/.claude.
// The first is set as CLAUDE_CONFIG_DIR.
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
	ask        tiers.Ask
	reserved   bool   // the tier lease is held
	dir        string // the job directory
	home       string // the engine home
	configDir  string // Claude's config directory ("": not a Claude engine)
	setConfig  bool   // CLAUDE_CONFIG_DIR = configDir
	session    string // the native session id the engine writes
	unattended bool
	release    func() // the mirror hold
	tailer     *agentobs.SessionTailer
	usageSent  bool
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

// startRuntime2 admits a runtime-2 grant: the engine home, the jail when
// unattended, the tier, the slots; the job directory is made now.
func (e *Executor) startRuntime2(g *proto.Grant, in proto.AgentGrantInputs, resultDir string) (*Job, error) {
	e.mu.Lock()
	home := e.homes[in.Engine]
	e.mu.Unlock()
	if home == "" {
		return nil, refuse("%s: no engine home for %s", proto.UnreadyExecutorMissing, in.Engine)
	}
	if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
		return nil, refuse("%s: engine home of %s is not a directory", proto.UnreadyExecutorMissing, in.Engine)
	}
	unattended := in.PromptMode == "oneshot"
	if unattended && e.cfg.Jail == nil {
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
	if ask.Tier == tiers.L0 && e.cfg.Jail == nil {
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
	st := &r2{ask: ask, home: home, unattended: unattended}
	undo := func() {
		e.release(charges)
		if st.reserved {
			e.cfg.Tiers.Release(id)
		}
	}
	var root string
	if hasAsk {
		lease, err := e.cfg.Tiers.Reserve(id, ask)
		if err != nil {
			undo()
			return nil, refuse("%v", err)
		}
		st.reserved, root = true, lease.Root
	}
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
	_ = os.RemoveAll(st.dir) // a stale directory of this very lease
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
	if claudeFamily(in.Engine) {
		st.configDir, st.setConfig = ClaudeConfigDir(home)
		st.session = in.ResumeNativeSessionID
		if st.session == "" {
			if st.session, err = newSessionID(); err != nil {
				undo()
				_ = os.RemoveAll(st.dir)
				return nil, err
			}
		}
	}
	if err := os.MkdirAll(resultDir, 0o700); err != nil {
		undo()
		_ = os.RemoveAll(st.dir)
		return nil, err
	}
	j := e.newJob(g, in, resultDir, ScratchDir(st.dir, ask.Tier), charges, bin)
	j.r2 = st
	j.nativeSessID = st.session
	if e.cfg.Watchdog != nil && hasAsk {
		e.cfg.Watchdog.Watch(id, j.Cancel)
	}
	return j, nil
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

// r2EngineArgv is the engine's argv: unattended Claude runs
// `-p --dangerously-skip-permissions [--setting-sources user] --session-id
// <uuid> [--model M] <prompt>`; attended Claude has no -p, no skip and gets
// its prompt through the pane. Codex runs `exec` unattended.
func (j *Job) r2EngineArgv() []string {
	st, in := j.r2, j.in
	bin := j.engineBin
	if bin == "" {
		bin = DefaultEngineBinary(in.Engine)
	}
	a := []string{bin}
	switch {
	case claudeFamily(in.Engine):
		if st.unattended {
			a = append(a, "-p", "--dangerously-skip-permissions")
		}
		if in.Engine == "ccr" {
			a = append(a, "--setting-sources", "user")
		}
		if in.ResumeNativeSessionID != "" {
			a = append(a, "--resume", in.ResumeNativeSessionID)
		} else {
			a = append(a, "--session-id", st.session)
		}
		if in.Model != "" {
			a = append(a, "--model", in.Model)
		}
	case in.Engine == "codex" && st.unattended:
		a = append(a, "exec", "--dangerously-bypass-approvals-and-sandbox")
		if in.Model != "" {
			a = append(a, "--model", in.Model)
		}
	default:
		if in.Model != "" {
			a = append(a, "--model", in.Model)
		}
	}
	if st.unattended && in.InitialPrompt != "" {
		a = append(a, in.InitialPrompt)
	}
	return a
}

// r2Argv holds the base in the mirror and returns what spawn-hc starts:
// agent-wrap around the engine, inside the jail where the node has one.
func (j *Job) r2Argv() ([]string, error) {
	st, in := j.r2, j.in
	if j.e.cfg.Mirrors == nil {
		return nil, errors.New("no mirror on this node")
	}
	mirror, release, err := j.e.cfg.Mirrors.HoldBase(j.ctx, "agent-"+j.g.JobID+"."+strconv.FormatUint(j.g.LeaseEpoch, 10),
		in.Workspace.Repo, in.Workspace.Base, j.g.ArtifactURLs)
	if err != nil {
		return nil, err
	}
	st.release = release
	self := j.e.cfg.Self
	if self == "" {
		if self, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	l := Launch{Ask: st.ask, Dir: st.dir, Home: st.home, Self: self, Mirror: mirror, Base: in.Workspace.Base, Engine: j.r2EngineArgv()}
	if j.e.cfg.Jail == nil {
		return WrapArgv(l), nil
	}
	if p, err := lookEngine(l.Engine[0], j.e.cfg.Path); err == nil {
		l.Visible = append(l.Visible, p)
	}
	return j.e.cfg.Jail.Argv(l)
}

// usageKey dedups and keys one usage line of this job's terminal.
func (j *Job) usageKey(u agentobs.UsageLine) string {
	return agentobs.UsageKey(j.e.cfg.BootID, j.localTerm, u.ModelUsage)
}

// tailUsage emits the model_usage entries the transcript gained.
func (j *Job) tailUsage(drain bool) {
	st := j.r2
	if st == nil || st.configDir == "" || j.e.cfg.Pusher == nil {
		return
	}
	if st.tailer == nil {
		st.tailer = agentobs.NewSessionTailer(st.configDir, st.session, j.usageKey)
	}
	for _, u := range st.tailer.Poll(drain) {
		ev, err := agentobs.BuildUsageEvent(j.e.cfg.BootID, j.localTerm, j.in.Engine, st.session, u)
		if err != nil {
			j.logf("model_usage: %v", err)
			continue
		}
		if err := j.e.cfg.Pusher.Enqueue(j.localTerm, agentobs.UsageFidelity, ev.SourceEventID, ev); err != nil {
			j.logf("enqueue model_usage: %v", err)
			continue
		}
		j.mu.Lock()
		j.latestKey = ev.SourceEventID
		j.mu.Unlock()
		st.usageSent = true
	}
}

// UsageAckWait bounds how long a finishing job waits for its last usage
// push to be acknowledged (the cost fold must see every message before the
// job is consumed).
const UsageAckWait = 30 * time.Second

// agentReturn reads the wrapper's handoff and report into an AgentReturn
// and moves the bundle into the result directory; nil when the wrapper
// handed nothing back.
func (j *Job) agentReturn() (*result.AgentReturn, error) {
	out := OutDir(j.r2.dir)
	b, err := os.ReadFile(filepath.Join(out, HandoffFile))
	if err != nil {
		return nil, err
	}
	var h Handoff
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return nil, fmt.Errorf("handoff.json: %v", err)
	}
	if h.Base != j.in.Workspace.Base {
		return nil, errors.New("handoff.json names another base")
	}
	report, err := os.ReadFile(filepath.Join(out, ReportFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ret := &result.AgentReturn{Base: h.Base, Head: h.Head, BundleBytes: h.BundleBytes, BundleSHA256: h.BundleSHA256, Report: string(report)}
	if err := ret.Validate(); err != nil {
		return nil, err
	}
	dst := filepath.Join(j.dir, result.BundleFile)
	_ = os.Remove(dst)
	if h.BundleBytes > 0 {
		src := filepath.Join(out, BundleFile)
		if err := copyChecked(src, dst, h.BundleBytes, h.BundleSHA256); err != nil {
			return nil, err
		}
	}
	return ret, nil
}

// copyChecked copies src to dst, refusing a size or digest other than
// declared.
func copyChecked(src, dst string, size int64, sum string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst+".part", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(in, size+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != size {
		err = fmt.Errorf("bundle is %d bytes, handoff says %d", n, size)
	}
	if err == nil {
		var got string
		if got, err = fileSHA256(dst + ".part"); err == nil && got != sum {
			err = errors.New("bundle digest differs from handoff.json")
		}
	}
	if err != nil {
		_ = os.Remove(dst + ".part")
		return err
	}
	return os.Rename(dst+".part", dst)
}

func fileSHA256(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	return proto.SHA256Hex(b), nil
}

// r2Done releases what a runtime-2 job held and removes its directory (the
// result directory holds the bundle until the gateway acknowledges it).
func (j *Job) r2Done() {
	st := j.r2
	if st == nil {
		return
	}
	id := j.g.JobID + "." + strconv.FormatUint(j.g.LeaseEpoch, 10)
	if j.e.cfg.Watchdog != nil {
		j.e.cfg.Watchdog.Unwatch(id)
	}
	if st.release != nil {
		st.release()
	}
	if err := os.RemoveAll(st.dir); err != nil {
		j.logf("remove job directory: %v", err)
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
