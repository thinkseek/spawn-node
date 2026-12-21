package agentexec

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/proto"
)

// The in-jail wrapper, `spawn-node agent-wrap` (AR-5C §4.2):
//
//  1. git clone --shared --no-checkout <mirror> D/ws; checkout --detach <base>;
//     with --context, the context pack verified and unpacked under
//     D/ws/.spawn/context, .spawn/context/ kept in .git/info/exclude
//     (unpackContext);
//  2. run the engine in the same process group (no setsid, no setpgid: the
//     pane's foreground group is where herdr finds the engine), its
//     standard streams on the PTY, HUP/INT/TERM forwarded to it;
//  3. when it exits: stage everything but .spawn (with --context and an
//     exit status of 0, .spawn/handoff.json too, alone of .spawn:
//     stageHandoff) and commit --no-verify when anything is staged; with
//     --context, refuse a history of which any commit has .spawn/context
//     (checkNoContext); bundle <base>..HEAD into O/bundle when HEAD moved;
//     copy .spawn/report.md (at most 64 KiB) to O/report; write
//     O/handoff.json {base, head, bundle_bytes, bundle_sha256};
//  4. exit with the engine's status.
//
// A failure before the engine starts exits WrapFailedExit without a
// handoff.json: the executor reports it as a wrapper error.

// Files in a job's out directory.
const (
	HandoffFile = "handoff.json"
	ReportFile  = "report"
	BundleFile  = "bundle"
)

// WrapFailedExit is agent-wrap's status when it could not start the
// engine (or could not hand back its work).
const WrapFailedExit = 125

// Handoff is O/handoff.json.
type Handoff struct {
	Base         string `json:"base"`
	Head         string `json:"head"`
	BundleBytes  int64  `json:"bundle_bytes"`
	BundleSHA256 string `json:"bundle_sha256"`
	// EngineExit is the engine's exit status, or EngineSignal the signal
	// that ended it (exactly one): a daemon that restarts before
	// publishing the result recovers it from here.
	EngineExit   *int `json:"engine_exit,omitempty"`
	EngineSignal *int `json:"engine_signal,omitempty"`
}

// WrapOptions is agent-wrap's command line.
type WrapOptions struct {
	Runtime string
	Dir     string // D: the job's scratch (L0 tmpfs or L1)
	Out     string // O: the job's out directory
	Mirror  string // the bare mirror
	Base    string // the commit the workspace starts at
	Git     string // git ("": git on PATH)
	// Home, HomeDev, HomeIno: the engine home and its directory as staged;
	// checked (CheckHome) before the workspace is touched ("": none).
	Home             string
	HomeDev, HomeIno uint64
	// Context and ContextDigest: the context pack the node staged (a
	// plain tar, read-only) and its digest ("sha256:<hex>"); both or
	// neither.
	Context, ContextDigest string
	// TargetCache and ToolchainID select the warm Rust target/ cache.
	TargetCache string
	ToolchainID string
	// SnapshotDir, when set, is the materialized snapshot_digest workspace
	// the engine runs in directly (PR-C2 crash-safe resume): Wrap skips the
	// git clone/checkout and the git bundle hand-back (cassync
	// checkpoints are the persistence), runs the engine with cmd.Dir equal
	// to SnapshotDir, unpacks the context pack into it when given, and
	// writes a minimal handoff.json carrying the engine outcome. The
	// normal git workspace path uses Dir/ws and leaves this empty.
	SnapshotDir string
	Engine      []string // the engine's argv
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
}

// ParseWrapArgs reads `agent-wrap --dir D --out O --mirror M --base B
// [--git G] [--home H --home-dev N --home-ino N] [--context P
// --context-digest sha256:<hex>] -- <engine argv>`.
func ParseWrapArgs(args []string) (WrapOptions, error) {
	fs := flag.NewFlagSet("agent-wrap", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o WrapOptions
	fs.StringVar(&o.Runtime, "runtime", "", "")
	fs.StringVar(&o.Dir, "dir", "", "")
	fs.StringVar(&o.Out, "out", "", "")
	fs.StringVar(&o.Mirror, "mirror", "", "")
	fs.StringVar(&o.Base, "base", "", "")
	fs.StringVar(&o.Git, "git", "", "")
	fs.StringVar(&o.Home, "home", "", "")
	fs.Uint64Var(&o.HomeDev, "home-dev", 0, "")
	fs.Uint64Var(&o.HomeIno, "home-ino", 0, "")
	fs.StringVar(&o.Context, "context", "", "")
	fs.StringVar(&o.ContextDigest, "context-digest", "", "")
	fs.StringVar(&o.SnapshotDir, "snapshot-dir", "", "")
	fs.StringVar(&o.TargetCache, "target-cache", "", "")
	fs.StringVar(&o.ToolchainID, "toolchain-id", "", "")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if (o.Home != "") != (o.HomeDev != 0 || o.HomeIno != 0) || o.Home != "" && !filepath.IsAbs(o.Home) {
		return o, errors.New("agent-wrap: --home (absolute) goes with --home-dev and --home-ino")
	}
	if (o.Context != "") != (o.ContextDigest != "") || o.Context != "" && (!filepath.IsAbs(o.Context) || !proto.ValidContextDigest(o.ContextDigest)) {
		return o, errors.New("agent-wrap: --context (absolute) goes with --context-digest sha256:<64 hex>")
	}
	o.Engine = fs.Args()
	if o.TargetCache != "" && !filepath.IsAbs(o.TargetCache) {
		return o, errors.New("agent-wrap: --target-cache must be absolute")
	}
	for _, p := range []string{o.Dir, o.Out} {
		if !filepath.IsAbs(p) {
			return o, fmt.Errorf("agent-wrap: --dir and --out must be absolute")
		}
	}
	if o.SnapshotDir != "" {
		// Snapshot resume: the materialized tree is the workspace, so the
		// mirror/base checkout is skipped. --snapshot-dir is absolute; a
		// base is optional (the hand-back identity when the grant names
		// the original repo).
		if !filepath.IsAbs(o.SnapshotDir) {
			return o, errors.New("agent-wrap: --snapshot-dir must be absolute")
		}
		if o.Mirror != "" && !filepath.IsAbs(o.Mirror) {
			return o, errors.New("agent-wrap: --mirror must be absolute")
		}
		if o.Base != "" && !proto.IsLowerHex(o.Base, 40) {
			return o, errors.New("agent-wrap: --base must be a 40-hex commit or empty in snapshot mode")
		}
	} else {
		if !filepath.IsAbs(o.Mirror) {
			return o, fmt.Errorf("agent-wrap: --mirror must be absolute")
		}
		if !proto.IsLowerHex(o.Base, 40) {
			return o, errors.New("agent-wrap: --base must be a 40-hex commit")
		}
	}
	if len(o.Engine) == 0 {
		return o, errors.New("agent-wrap: no engine after --")
	}
	return o, nil
}

// Workspace is D/ws.
func (o WrapOptions) Workspace() string { return filepath.Join(o.Dir, "ws") }

func (o WrapOptions) git(ctx context.Context, dir string, args ...string) ([]byte, error) {
	return o.runGit(ctx, dir, nil, args)
}

// gitIn runs git in the held workspace ws (ws.start), never by its path.
func (o WrapOptions) gitIn(ctx context.Context, ws *workspace, args ...string) ([]byte, error) {
	return o.runGit(ctx, "", ws, args)
}

// runGit runs git with args in dir, or in the held workspace ws when
// given (started by ws.start, its environment handBackGitEnv's).
func (o WrapOptions) runGit(ctx context.Context, dir string, ws *workspace, args []string) ([]byte, error) {
	bin := o.Git
	if bin == "" {
		bin = "git"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := cmd.Start
	if ws != nil {
		cmd.Env = handBackGitEnv(os.Environ())
		start = func() error { return ws.start(cmd) }
	}
	err := start()
	if err == nil {
		err = cmd.Wait()
	}
	if err != nil {
		return stdout.Bytes(), fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, firstLineLimited(stderr.String(), 200))
	}
	return stdout.Bytes(), nil
}

// gitReportBlob reads at most proto.MaxAgentReport bytes of the git blob
// spec through the held workspace. The read is bounded: when the blob is
// larger, the producer is killed after the prefix so git never blocks on a
// full pipe. A missing blob is an error.
func (o WrapOptions) gitReportBlob(ctx context.Context, ws *workspace, spec string) ([]byte, error) {
	bin := cmp.Or(o.Git, "git")
	cmd := exec.CommandContext(ctx, bin, "cat-file", "blob", spec)
	cmd.Env = handBackGitEnv(os.Environ())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := ws.start(cmd); err != nil {
		return nil, err
	}
	b, readErr := io.ReadAll(io.LimitReader(stdout, proto.MaxAgentReport))
	if len(b) >= proto.MaxAgentReport {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, readErr
	}
	if waitErr != nil && len(b) < proto.MaxAgentReport {
		return nil, fmt.Errorf("git cat-file blob %s: %v: %s", spec, waitErr, firstLineLimited(stderr.String(), 200))
	}
	return b, nil
}

// Wrap runs the wrapper and returns the process status.
func Wrap(o WrapOptions) int {
	o.Stdin = cmp.Or[io.Reader](o.Stdin, os.Stdin)
	o.Stdout = cmp.Or[io.Writer](o.Stdout, os.Stdout)
	o.Stderr = cmp.Or[io.Writer](o.Stderr, os.Stderr)
	fail := func(format string, a ...any) int {
		fmt.Fprintf(o.Stderr, "spawn-node agent-wrap: "+format+"\n", a...)
		return WrapFailedExit
	}
	if o.Home != "" {
		// The home bound in is still the directory staged: nothing
		// swapped between the node's last check and the bind.
		if err := CheckHome(o.Home, o.HomeDev, o.HomeIno); err != nil {
			return fail("%v", err)
		}
	}
	ctx := context.Background()
	if err := os.MkdirAll(filepath.Join(o.Dir, "tmp"), 0o700); err != nil {
		return fail("%v", err)
	}
	// Both launch modes pin the exact workspace before connecting stdio.
	ws, pin := o.SnapshotDir, pinDir
	if ws == "" {
		ws = o.Workspace()
		pin = func(string) (*workspace, error) { return pinWorkspace(o.Dir) }
		if _, err := o.git(ctx, o.Dir, "clone", "--quiet", "--shared", "--no-checkout", o.Mirror, ws); err != nil {
			return fail("%v", err)
		}
		if _, err := o.git(ctx, ws, "checkout", "--quiet", "--detach", o.Base); err != nil {
			return fail("%v", err)
		}
	} else if fi, err := os.Stat(ws); err != nil || !fi.IsDir() {
		return fail("snapshot-dir %s is not a directory: %v", ws, err)
	}
	o.seedTarget(ws)
	if o.Context != "" {
		if err := unpackContext(ws, o.Context, o.ContextDigest); err != nil {
			return fail("context pack: %v", err)
		}
	}
	if err := excludeWorkspacePattern(ws, ReportExclude); err != nil {
		return fail("exclude report: %v", err)
	}
	// The workspace as checked out, held: the report is read from this
	// very directory, whatever takes its name while the engine runs.
	held, err := pin(ws)
	if err != nil {
		return fail("workspace: %v", err)
	}
	defer held.Close()
	exit, sig, err := runEngine(o, ws)
	if err != nil {
		// The engine never ran (or was never waited for): no exit status
		// to hand back, so no hand-back at all.
		return fail("%v", err)
	}
	// Nothing the engine left behind runs on while the hand-back reads
	// and commits the workspace.
	if err := quiesceChildren(); err != nil {
		return fail("%v", err)
	}
	o.harvestTarget(ws, exit, sig)
	if err := o.handBack(ctx, exit, sig, held); err != nil {
		return fail("hand back: %v", err)
	}
	if sig != nil {
		return 128 + *sig // the process status; handoff.json keeps the signal
	}
	return *exit
}

// runEngine runs the engine in this process group with the PTY as its
// standard streams, forwarding HUP, INT and TERM; it returns exactly one
// of its exit status and the signal that ended it, or an error when it
// could not be started (or waited for): never an exit status made up.
func runEngine(o WrapOptions, ws string) (exit, sig *int, err error) {
	code := func(c int) (*int, *int, error) { return &c, nil, nil }
	cmd := exec.Command(o.Engine[0], o.Engine[1:]...)
	cmd.Dir = ws
	cmd.Stdin, cmd.Stdout, cmd.Stderr = o.Stdin, o.Stdout, o.Stderr
	if o.Runtime != "" {
		conn, err := dialJob(o.Runtime)
		if err != nil {
			return nil, nil, err
		}
		defer conn.Close()
		// Probe only before sending a prompt. Replaying after a failed
		// turn could run a tool twice.
		if len(o.Engine) > 1 && o.Engine[1] == "app-server" {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := exec.CommandContext(ctx, o.Engine[0], "app-server", "--help").Run()
			cancel()
			if err != nil {
				if _, err := conn.Write([]byte{0}); err != nil {
					return nil, nil, err
				}
				if err := json.NewDecoder(conn).Decode(&o.Engine); err != nil || len(o.Engine) == 0 {
					return nil, nil, errors.New("missing fallback argv")
				}
				o.Runtime = ""
				return runEngine(o, ws)
			}
		}
		if _, err := conn.Write([]byte{1}); err != nil {
			return nil, nil, err
		}
		// Keep human attach line-oriented and separate from engine JSONL.
		tty, err := dialJob(o.Runtime)
		if err != nil {
			return nil, nil, err
		}
		defer tty.Close()
		go io.Copy(tty, o.Stdin)
		go io.Copy(o.Stdout, tty)
		cmd.Stdin = nil
		in, err := cmd.StdinPipe()
		if err != nil {
			return nil, nil, err
		}
		go func() { io.Copy(in, conn); in.Close() }()
		cmd.Stdout = conn
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start %s: %w", o.Engine[0], err)
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigs:
				_ = cmd.Process.Signal(s)
			case <-done:
				return
			}
		}
	}()
	err = cmd.Wait()
	close(done)
	if err == nil {
		return code(0)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			s := int(ws.Signal())
			return nil, &s, nil
		}
		return code(ee.ExitCode())
	}
	return nil, nil, fmt.Errorf("wait %s: %w", o.Engine[0], err)
}

// handBack commits the engine's work, bundles base..HEAD, copies the
// report and writes handoff.json (last: its presence means the rest is
// complete). Every step is in the workspace as checked out (ws, held):
// one the engine renamed, or replaced by another at its path, is still
// the one handed back, its commits with its report.
func (o WrapOptions) handBack(ctx context.Context, exit, sig *int, ws *workspace) error {
	// CAS persists snapshots, so they only need a report and exit status.
	if o.SnapshotDir != "" {
		return o.saveHandoff(ctx, ws, Handoff{Base: o.Base, Head: o.Base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: exit, EngineSignal: sig})
	}
	git := func(args ...string) ([]byte, error) { return o.gitIn(ctx, ws, args...) }
	// Before any git: .git as checked out (its config, no attributes of
	// its own), so nothing the engine configured runs.
	if err := ws.restoreGit(); err != nil {
		return fmt.Errorf("workspace: %w", err)
	}
	if err := ws.check(git, ""); err != nil {
		return fmt.Errorf("workspace: %w", err)
	}
	if _, err := o.gitIn(ctx, ws, "add", "-A", "--", ":(top)", ":(top,exclude).spawn"); err != nil {
		return err
	}
	// What the engine itself staged under .spawn goes back to HEAD's
	// state: .spawn is the agent's hand-back channel, never work.
	if _, err := o.gitIn(ctx, ws, "reset", "-q", "HEAD", "--", ":(top).spawn"); err != nil {
		return err
	}
	// A context job that ended cleanly hands its next handoff back in its
	// commit (the control plane seals it from there): that one file of
	// .spawn, nothing else.
	if o.Context != "" && exit != nil && *exit == 0 {
		if err := o.stageHandoff(ctx, ws); err != nil {
			return fmt.Errorf("%s: %w", SpawnHandoffPath, err)
		}
	}
	if _, err := o.gitIn(ctx, ws, "diff", "--cached", "--quiet"); err != nil {
		// No global configuration: an identity of its own (the
		// environment's GIT_AUTHOR_* and GIT_COMMITTER_* still win).
		if _, err := o.gitIn(ctx, ws, "-c", "user.name=spawn-agent", "-c", "user.email=agent@spawn.local",
			"commit", "--quiet", "--no-verify", "-m", "spawn agent: uncommitted work at exit"); err != nil {
			return err
		}
	}
	headOut, err := o.gitIn(ctx, ws, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	head := strings.TrimSpace(string(headOut))
	if !proto.IsLowerHex(head, 40) {
		return fmt.Errorf("HEAD %q", head)
	}
	if o.Context != "" {
		if err := o.checkNoContext(ctx, ws); err != nil {
			return err
		}
	}
	h := Handoff{Base: o.Base, Head: head, BundleSHA256: hex.EncodeToString(sha256.New().Sum(nil)), EngineExit: exit, EngineSignal: sig}
	bundle, err := filepath.Abs(filepath.Join(o.Out, BundleFile)) // git runs elsewhere
	if err != nil {
		return err
	}
	_ = os.Remove(bundle)
	if head != o.Base {
		// The objects as they are, never a replacement the engine made
		// (what checkNoContext read).
		if _, err := o.gitIn(ctx, ws, "--no-replace-objects", "bundle", "create", "--quiet", bundle, o.Base+".."+"HEAD"); err != nil {
			return err
		}
		f, err := os.Open(bundle)
		if err != nil {
			return err
		}
		sum := sha256.New()
		n, err := io.Copy(sum, f)
		f.Close()
		if err != nil {
			return err
		}
		if n > proto.MaxResultBundle {
			return fmt.Errorf("bundle of %d bytes over %d", n, proto.MaxResultBundle)
		}
		h.BundleBytes, h.BundleSHA256 = n, hex.EncodeToString(sum.Sum(nil))
	}
	if err := ws.check(git, head); err != nil { // the bundle is that workspace's
		return fmt.Errorf("workspace: %w", err)
	}
	return o.saveHandoff(ctx, ws, h)
}
func (o WrapOptions) saveHandoff(ctx context.Context, ws *workspace, h Handoff) error {
	report, err := ws.report()
	if err != nil {
		return err
	}
	// A repo that tracks .spawn/report.md carries a stale report in base.
	// When the agent never moved HEAD and left the workspace copy byte-identical
	// to base's blob, that file is not the agent's report: hand back none. An
	// agent that modified it (even with head == base) keeps its copy.
	if o.SnapshotDir == "" && h.Head == h.Base && len(report) > 0 {
		if baseReport, err := o.gitReportBlob(ctx, ws, h.Base+":.spawn/report.md"); err == nil && bytes.Equal(report, baseReport) {
			report = nil
		}
	}
	if err := saveReport(report, filepath.Join(o.Out, ReportFile)); err != nil {
		return err
	}
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	tmp := filepath.Join(o.Out, HandoffFile+".part")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(o.Out, HandoffFile))
}

// SpawnHandoffPath is the engine's handoff in the workspace, the one file
// of .spawn a context job's commit carries (stageHandoff); at most
// MaxSpawnHandoffBytes.
const (
	SpawnHandoffPath     = ".spawn/handoff.json"
	MaxSpawnHandoffBytes = 1 << 20
)

// stageHandoff stages .spawn/handoff.json of the held workspace, when
// there is one: .spawn a directory and handoff.json a regular file of at
// most MaxSpawnHandoffBytes, neither a symlink (spawnFile), staged as a
// regular file (checked in the index after). None is nothing to do.
// Nothing runs in the workspace any more (quiesceChildren).
func (o WrapOptions) stageHandoff(ctx context.Context, ws *workspace) error {
	f, err := ws.spawnFile("handoff.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	f.Close()
	switch {
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return fmt.Errorf("not a regular file (%v)", fi.Mode().Type())
	case fi.Size() > MaxSpawnHandoffBytes:
		return fmt.Errorf("%d bytes over %d", fi.Size(), MaxSpawnHandoffBytes)
	}
	path := ":(top,literal)" + SpawnHandoffPath
	if _, err := o.gitIn(ctx, ws, "add", "-f", "--", path); err != nil {
		return err
	}
	out, err := o.gitIn(ctx, ws, "ls-files", "-s", "-z", "--", path)
	if err != nil {
		return err
	}
	if mode, _, _ := strings.Cut(string(out), " "); mode != "100644" && mode != "100755" {
		return fmt.Errorf("staged as mode %q, not a regular file", mode)
	}
	return nil
}

// checkNoContext fails unless no commit of base..HEAD has or touches
// .spawn/context: an engine's own commits (a .gitignore that re-includes
// it, a commit that adds it and a later one that removes it) never hand
// the context pack back. The history is read as it is: no replace object,
// and no graft or shallow boundary (either could hide a commit) of the
// engine's making. Every commit's change is listed, a merge's against
// each parent, a root's whole, so a commit whose tree holds .spawn/context
// is caught where it first appears (the base never has it: unpackContext).
func (o WrapOptions) checkNoContext(ctx context.Context, ws *workspace) error {
	r, err := ws.gitRoot()
	if err != nil {
		return fmt.Errorf("workspace .git: %w", err)
	}
	for _, name := range []string{"info/grafts", "shallow"} {
		if _, err := r.Lstat(name); err == nil {
			r.Close()
			return fmt.Errorf("workspace .git/%s: history rewritten", name)
		} else if !errors.Is(err, os.ErrNotExist) {
			r.Close()
			return err
		}
	}
	r.Close()
	out, err := o.gitIn(ctx, ws, "--no-replace-objects", "log", "-m", "--root", "--no-renames",
		"--format=", "--name-only", "-z", o.Base+"..HEAD")
	if err != nil {
		return err
	}
	for _, p := range strings.FieldsFunc(string(out), func(c rune) bool { return c == 0 || c == '\n' }) {
		if p == ".spawn/context" || strings.HasPrefix(p, ".spawn/context/") {
			return fmt.Errorf("a commit of %s..HEAD has %s: the context pack is never handed back", o.Base, p)
		}
	}
	return nil
}

// pinLast opens the directory p: its parent as given (the node's own),
// its last step never followed nor waited on (openDirAt).
func pinLast(p string) (*os.File, error) {
	d, err := os.Open(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return openDirAt(d, filepath.Base(p))
}

// writeReport is writeReportFromDir on the workspace ws (pinLast).
func writeReport(ws, dst string) error {
	f, err := pinLast(ws)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeReportFromDir(f, dst)
}

// writeReportFromDir copies at most MaxAgentReport bytes of
// .spawn/report.md below the workspace ws (a held directory) to dst, cut
// back to a whole UTF-8 sequence, invalid bytes and NUL bytes dropped
// (the ledger's jsonb refuses \u0000). .spawn and report.md are opened
// relative to ws (openat), never following a symlink at either step,
// never blocking on a FIFO, the file checked on its descriptor. No
// report, a symlinked .spawn or report.md, or anything not a regular file
// is an empty report.
func writeReportFromDir(ws *os.File, dst string) error {
	b, err := readReport(ws)
	if err != nil {
		return err
	}
	return saveReport(b, dst)
}

// saveReport writes the report b to dst (see writeReportFromDir).
func saveReport(b []byte, dst string) error {
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0 && !utf8.Valid(b); i++ {
		b = b[:len(b)-1] // a sequence the cut split
	}
	b = []byte(strings.ToValidUTF8(string(b), "")) // only ever shrinks
	b = bytes.ReplaceAll(b, []byte{0}, nil)        // so does this
	return os.WriteFile(dst, b, 0o600)
}

// readReport is the report's first MaxAgentReport bytes (nil when there
// is none to read: see writeReportFromDir).
func readReport(ws *os.File) ([]byte, error) {
	spawn, err := openDirAt(ws, ".spawn")
	if err != nil {
		return nil, nil // none, a symlink, a FIFO, a file: no report
	}
	defer spawn.Close()
	f, err := openFileAt(spawn, "report.md")
	if err != nil {
		return nil, nil
	}
	return readRegular(f)
}

// readRegular is f's first MaxAgentReport bytes when f is a regular
// file, nil otherwise; f is closed.
func readRegular(f *os.File) ([]byte, error) {
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(f, proto.MaxAgentReport))
}
