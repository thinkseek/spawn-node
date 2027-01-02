package agentexec

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/tiers"
	"github.com/thinkseek/spawn-node/watchdog"
)

// testHelpers are the test binary's other roles (os.Args[1]), each
// registered by the test that re-executes it.
var testHelpers = map[string]func(args []string) int{
	"acp":             func([]string) int { return fakeACPEngine() },
	"keep-bind-alias": keepBindAliasRun,
}

// TestMain lets the test binary stand in for spawn-node: the executor runs
// `<self> agent-wrap ...`.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		if h, ok := testHelpers[os.Args[1]]; ok {
			os.Exit(h(os.Args[2:]))
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "agent-wrap" {
		o, err := ParseWrapArgs(os.Args[2:])
		if err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(2)
		}
		os.Exit(Wrap(o))
	}
	os.Exit(m.Run())
}

// procHerdr runs a terminal's argv as a plain child process.
type procHerdr struct {
	mu   sync.Mutex
	req  RunTerminalReq
	cmd  *exec.Cmd
	exit *int
	out  bytes.Buffer
}

func (p *procHerdr) ServerStatus(context.Context) (ServerStatus, error) { return ServerStatus{}, nil }
func (p *procHerdr) ListTerminals(context.Context) ([]string, error)    { return nil, nil }
func (p *procHerdr) ReadTerminal(context.Context, string, int) (string, error) {
	return "", nil
}
func (p *procHerdr) SendText(context.Context, string, string) error { return nil }
func (p *procHerdr) KillTerminal(context.Context, string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	return nil
}
func (p *procHerdr) RunTerminal(_ context.Context, req RunTerminalReq) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.req = req
	cmd := exec.Command(req.Argv[0], req.Argv[1:]...)
	cmd.Dir = req.Cwd
	for k, v := range req.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Stdout, cmd.Stderr = &p.out, &p.out
	if err := cmd.Start(); err != nil {
		return "", err
	}
	p.cmd = cmd
	go func() {
		err := cmd.Wait()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		p.mu.Lock()
		p.exit = &code
		p.mu.Unlock()
	}()
	return "a-term", nil
}
func (p *procHerdr) GetTerminal(context.Context, string) (agentobs.HerdrTerminalInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	info := agentobs.HerdrTerminalInfo{Address: "a-term", Alive: p.exit == nil, Exit: p.exit}
	if p.cmd != nil && p.cmd.Process != nil {
		info.PID = p.cmd.Process.Pid
	}
	return info, nil
}

type fixedMirror struct{ dir string }

func (f fixedMirror) HoldBase(context.Context, string, string, string, []proto.ArtifactURL) (string, func(), error) {
	return f.dir, func() {}, nil
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// r2Setup is a runtime-2 fixture: a mirror with one commit (base), a claude
// home that is a CLAUDE_CONFIG_DIR, and a fake Claude that writes one usage
// line to its transcript, edits a.txt, stages a report under .spawn and
// exits 3.
// r2Wrap, r2Config and r2Grant adjust runR2WithGateway's spawn-hc, its
// executor's configuration and its grant (a test sets them, then resets
// them).
var (
	r2Wrap   func(p *procHerdr) HerdrAPI
	r2Config func(c *Config)
	r2Grant  func(g *proto.Grant)
	r2Start  func(j *Job) // the job, once started
)

// r2EngineExtra is shell the fake engine runs after it wrote its
// transcript ($tr) and before its work (a test sets it, then resets it).
var r2EngineExtra string

func r2Setup(t *testing.T) (root, mirror, base, home, engine string) {
	t.Helper()
	root, _ = filepath.EvalSymlinks(t.TempDir())
	src := filepath.Join(root, "src")
	mirror = filepath.Join(root, "repos", "spawn.git")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	git(t, src, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, src, "add", ".")
	git(t, src, "commit", "-q", "-m", "base")
	base = git(t, src, "rev-parse", "HEAD")
	git(t, root, "clone", "-q", "--bare", src, mirror)

	home = filepath.Join(root, "homes", "claude")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "settings.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine = filepath.Join(root, "bin", "fake-claude")
	if err := os.MkdirAll(filepath.Dir(engine), 0o700); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
sid=""
while [ $# -gt 0 ]; do [ "$1" = "--session-id" ] && sid=$2; shift; done
mkdir -p "$CLAUDE_CONFIG_DIR/projects/p"
tr="$CLAUDE_CONFIG_DIR/projects/p/$sid.jsonl"
printf '%s\n' '{"type":"assistant","timestamp":"2026-11-04T05:46:12.345Z","message":{"id":"msg_1","model":"m","usage":{"input_tokens":1}}}' >"$tr"
` + r2EngineExtra + `
echo "$HOME|$GIT_CONFIG_NOSYSTEM|$GIT_AUTHOR_EMAIL" >env.txt
echo work >>a.txt
mkdir -p .spawn && printf 'did the work\n' >.spawn/report.md
git add -A .spawn
exit 3
`
	if err := os.WriteFile(engine, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return root, mirror, base, home, engine
}

// An attended runtime-2 claude job, end to end without a jail: agent-wrap
// clones the base from the mirror, the engine (a script) runs with its
// engine home as a Claude config directory, edits and reports; the
// wrapper commits, bundles and hands back; the result carries
// agent_return, the bundle sits in the result directory, the job
// directory is gone.
func TestRuntime2AttendedEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	root, mirror, base, home, engine := r2Setup(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gitPath, _ := exec.LookPath("git")
	h := &procHerdr{}
	e, err := New(Config{
		WorkRoot: filepath.Join(root, "agent-work"), Node: "n1", BootID: "b00tb00t-0000",
		Capacities: map[string]int64{"agent_claude": 1}, Engines: map[string]string{"claude": engine},
		EngineHomes: map[string]string{"claude": home}, Mirrors: fixedMirror{mirror}, Self: self,
		Path: filepath.Dir(gitPath) + ":/usr/bin:/bin", Herdr: h, PollInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base},
		PromptMode: "interactive", Model: "model_api/seed"})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent,
		Cost: map[string]int64{"agent_claude": 1}, Inputs: inputs}
	resDir := filepath.Join(root, "results", "agent-0123456789.2")
	job, err := e.Start(g, resDir)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-job.Done():
	case <-time.After(60 * time.Second):
		t.Fatal("job did not finish")
	}
	argv := strings.Join(h.req.Argv, " ")
	if !strings.Contains(argv, self+" agent-wrap --dir ") || !strings.Contains(argv, " -- "+engine+" --setting-sources user --session-id ") ||
		!strings.HasSuffix(argv, "--model model_api/seed") || slices.Contains(h.req.Argv, "-p") ||
		slices.Contains(h.req.Argv, "--context") { // no context_digest: no context pack
		t.Fatalf("argv: %s", argv)
	}
	if h.req.Env["CLAUDE_CONFIG_DIR"] != home || h.req.Env["HOME"] != home || h.req.Env["GIT_CONFIG_NOSYSTEM"] != "1" ||
		h.req.Env["GIT_AUTHOR_EMAIL"] != "spawn-agent@n1" || !strings.HasSuffix(h.req.Env["TMPDIR"], "/l1/tmp") {
		t.Fatalf("env: %v", h.req.Env)
	}
	line, err := os.ReadFile(filepath.Join(resDir, result.MetaFile))
	if err != nil {
		t.Fatalf("no meta: %v\n%s", err, h.out.String())
	}
	var meta result.Meta
	if err := json.Unmarshal(line, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.ExitCode == nil || *meta.ExitCode != 3 || meta.WrapperError != "" || meta.AgentReturn == nil {
		t.Fatalf("meta: %s\n%s", line, h.out.String())
	}
	ret := meta.AgentReturn
	if ret.Base != base || ret.Head == base || ret.BundleBytes <= 0 || ret.Report != "did the work\n" {
		t.Fatalf("agent_return: %+v", ret)
	}
	bundle := filepath.Join(resDir, result.BundleFile)
	b, err := os.ReadFile(bundle)
	if err != nil || int64(len(b)) != ret.BundleBytes || proto.SHA256Hex(b) != ret.BundleSHA256 {
		t.Fatalf("bundle: %d bytes, %v", len(b), err)
	}
	// The bundle applies on the mirror and its head holds the edit,
	// committed as spawn-agent, .spawn excluded.
	git(t, mirror, "fetch", "-q", bundle, "HEAD:refs/heads/agent")
	if got := git(t, mirror, "rev-parse", "refs/heads/agent"); got != ret.Head {
		t.Fatalf("bundle head %s, want %s", got, ret.Head)
	}
	if got := git(t, mirror, "show", ret.Head+":a.txt"); got != "a\nwork" {
		t.Fatalf("a.txt at head: %q", got)
	}
	if got := git(t, mirror, "log", "-1", "--format=%ae", ret.Head); got != "spawn-agent@n1" {
		t.Fatalf("author %q", got)
	}
	if out := git(t, mirror, "ls-tree", "-r", "--name-only", ret.Head); strings.Contains(out, ".spawn") || !strings.Contains(out, "env.txt") {
		t.Fatalf("tree: %s", out)
	}
	// The crash window (High #5): the workspace is gone, but the job
	// directory keeps the original hand-back until no lease holds the job
	// (the daemon's sweep removes it after the gateway's acknowledgement),
	// so a crash before the result is durably published loses nothing.
	jobDir := filepath.Join(root, "agent-work", "agent-0123456789.2")
	if _, err := os.Stat(filepath.Join(jobDir, "l1")); !os.IsNotExist(err) {
		t.Fatalf("scratch left: %v", err)
	}
	for _, f := range []string{HandoffFile, ReportFile, BundleFile} {
		if _, err := os.Stat(filepath.Join(OutDir(jobDir), f)); err != nil {
			t.Fatalf("original %s gone before the result was acknowledged: %v", f, err)
		}
	}
	tl := agentobs.NewSessionTailer(home, sessionOf(h.req.Argv), func(u agentobs.UsageLine) string { return u.MessageID })
	if us, complete, err := tl.Poll(true); len(us) != 1 || us[0].InputTokens != 1 || !complete || err != nil {
		t.Fatalf("transcript usage: %+v", us)
	}
}

func sessionOf(argv []string) string {
	for i, a := range argv {
		if a == "--session-id" && i+1 < len(argv) {
			return argv[i+1]
		}
	}
	return ""
}

// Runtime 2 refuses what it cannot run safely.
func TestRuntime2Refusals(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	_ = os.MkdirAll(home, 0o700)
	e, err := New(Config{WorkRoot: root, Capacities: map[string]int64{"agent_claude": 2}, Herdr: &procHerdr{},
		EngineHomes: map[string]string{"claude": home}})
	if err != nil {
		t.Fatal(err)
	}
	base := strings.Repeat("a", 40)
	grant := func(engine, mode string, cost map[string]int64) *proto.Grant {
		in, _ := json.Marshal(proto.AgentGrantInputs{Engine: engine, Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}, PromptMode: mode})
		return &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 1, Kind: proto.JobKindAgent, Cost: cost, Inputs: in}
	}
	for name, g := range map[string]*proto.Grant{
		"no engine home":            grant("codex", "interactive", map[string]int64{"agent_claude": 1}),
		"unattended with no jail":   grant("claude", "oneshot", map[string]int64{"agent_claude": 1, "tmpfs_mb": 1024}),
		"L0 with no jail":           grant("claude", "interactive", map[string]int64{"agent_claude": 1, "tmpfs_mb": 1024}),
		"both tiers":                grant("claude", "interactive", map[string]int64{"agent_claude": 1, "tmpfs_mb": 1, "scratch_mb": 1}),
		"L1 on a node with no tier": grant("claude", "interactive", map[string]int64{"agent_claude": 1, "scratch_mb": 1}),
	} {
		if _, err := e.Start(g, filepath.Join(root, "r")); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	if e.used["agent_claude"] != 0 {
		t.Fatalf("a refusal kept a slot: %v", e.used)
	}
}

// Unattended Claude: -p and skip-permissions, user settings only, the
// session id, the model, the prompt last; codex runs exec; agy runs print
// with the prompt as -p's own argument. A backend (Seed through
// model-relay) is the claude engine's home configuration, so "ccr" is no
// engine at all.
func TestRuntime2EngineArgv(t *testing.T) {
	j := &Job{in: proto.AgentGrantInputs{Engine: "claude", Model: "claude-opus-5-5", InitialPrompt: "do it"},
		r2: &r2{unattended: true, session: "s-1"}, engineBin: "/bin/claude"}
	if got := strings.Join(j.r2EngineArgv(), " "); got != "/bin/claude -p --dangerously-skip-permissions --setting-sources user --session-id s-1 --model claude-opus-5-5 -- do it" {
		t.Fatalf("claude unattended: %s", got)
	}
	j.engineBin = ""
	j.r2.unattended = false
	if got := strings.Join(j.r2EngineArgv(), " "); got != "claude --setting-sources user --session-id s-1 --model claude-opus-5-5" {
		t.Fatalf("claude attended: %s", got)
	}
	if EngineBinary("ccr", "") != "ccr" || claudeEngine("ccr") || unattendedEngine("ccr") {
		t.Fatal(`"ccr" is special-cased`)
	}
	j.in.Engine, j.r2.unattended = "codex", true
	if got := strings.Join(j.r2EngineArgv(), " "); got != "codex exec --dangerously-bypass-approvals-and-sandbox --model claude-opus-5-5 do it" {
		t.Fatalf("codex unattended: %s", got)
	}
}

// Unattended agy: -p/--print takes the prompt as its own string argument
// (verified against agy 1.5.27: a bare "-p" fails with "flag needs an
// argument: -p"), so the prompt is passed once, immediately after -p, and
// never appended again as a positional.
func TestRuntime2AgyUnattendedArgv(t *testing.T) {
	if !unattendedEngine("agy") {
		t.Fatal("agy must be an unattended engine")
	}
	for _, eng := range []string{"claude", "codex"} {
		if !unattendedEngine(eng) {
			t.Fatalf("%s must stay unattended", eng)
		}
	}
	for _, eng := range []string{"ccr", "gemini", "opencode", "cursor-agent", ""} {
		if unattendedEngine(eng) {
			t.Fatalf("%q must not be an unattended engine", eng)
		}
	}
	// The inline settings must be compact JSON carrying the two keys.
	var settings map[string]any
	if err := json.Unmarshal([]byte(agyUnattendedSettings), &settings); err != nil {
		t.Fatalf("settings not JSON: %v", err)
	}
	if settings["toolPermission"] != "always-proceed" || settings["showFeedbackSurvey"] != false {
		t.Fatalf("unexpected settings: %s", agyUnattendedSettings)
	}

	cases := []struct {
		name string
		in   proto.AgentGrantInputs
		bin  string
		want []string
	}{
		{
			name: "model and prompt",
			in:   proto.AgentGrantInputs{Engine: "agy", Model: "gemini-3-pro", InitialPrompt: "fix the bug"},
			bin:  "/opt/agy/bin/agy",
			want: []string{"/opt/agy/bin/agy", "--dangerously-skip-permissions", "--settings", agyUnattendedSettings,
				"--model", "gemini-3-pro", "-p", "fix the bug"},
		},
		{
			name: "conversation resume with one prompt",
			in:   proto.AgentGrantInputs{Engine: "agy", Model: "gemini-3-pro", ResumeNativeSessionID: "conv-abc", InitialPrompt: "continue"},
			bin:  "",
			want: []string{"agy", "--dangerously-skip-permissions", "--settings", agyUnattendedSettings,
				"--conversation", "conv-abc", "--model", "gemini-3-pro", "-p", "continue"},
		},
		{
			name: "no model",
			in:   proto.AgentGrantInputs{Engine: "agy", InitialPrompt: "hello"},
			bin:  "agy",
			want: []string{"agy", "--dangerously-skip-permissions", "--settings", agyUnattendedSettings, "-p", "hello"},
		},
		{
			name: "resume without model or prompt",
			in:   proto.AgentGrantInputs{Engine: "agy", ResumeNativeSessionID: "c1"},
			bin:  "agy",
			want: []string{"agy", "--dangerously-skip-permissions", "--settings", agyUnattendedSettings, "--conversation", "c1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := &Job{in: tc.in, r2: &r2{unattended: true}, engineBin: tc.bin}
			got := j.r2EngineArgv()
			if !slices.Equal(got, tc.want) {
				t.Fatalf("argv mismatch:\n got %#v\nwant %#v", got, tc.want)
			}
			// The prompt is -p's value exactly once and is not a trailing
			// duplicate positional.
			if tc.in.InitialPrompt != "" {
				count := 0
				for _, arg := range got {
					if arg == tc.in.InitialPrompt {
						count++
					}
				}
				if count != 1 {
					t.Fatalf("prompt appears %d times in %v", count, got)
				}
				i := slices.Index(got, "-p")
				if i < 0 || i+1 >= len(got) || got[i+1] != tc.in.InitialPrompt {
					t.Fatalf("-p must be immediately followed by the prompt: %v", got)
				}
				if got[len(got)-1] != tc.in.InitialPrompt {
					t.Fatalf("prompt must be the final argument: %v", got)
				}
			}
		})
	}
}

// Unattended runs of engines not on the allow-list are refused at admission
// even when a jail and an engine home are present.
func TestRuntime2UnsupportedEngineOneshotRefused(t *testing.T) {
	root := t.TempDir()
	homes := map[string]string{}
	for _, eng := range []string{"gemini", "ccr"} {
		h := filepath.Join(root, "home-"+eng)
		if err := os.MkdirAll(h, 0o700); err != nil {
			t.Fatal(err)
		}
		homes[eng] = h
	}
	e, err := New(Config{WorkRoot: root, Herdr: &procHerdr{}, EngineHomes: homes})
	if err != nil {
		t.Fatal(err)
	}
	e.jail = &Jail{} // a jail is present; the engine gate must still refuse
	for _, eng := range []string{"gemini", "ccr"} {
		in := proto.AgentGrantInputs{Engine: eng, PromptMode: "oneshot", InitialPrompt: "hi"}
		g := &proto.Grant{V: 1, JobID: "job-" + eng, LeaseEpoch: 1, Kind: proto.JobKindAgent}
		if _, err := e.startRuntime2Ctx(context.Background(), g, in, filepath.Join(root, "result-"+eng)); err == nil ||
			!strings.Contains(err.Error(), "runs attended only") {
			t.Fatalf("%s oneshot: want attended-only refusal, got %v", eng, err)
		}
	}
}

func TestClaudeConfigDir(t *testing.T) {
	home := t.TempDir()
	if d, cfg := ClaudeConfigDir(home); d != filepath.Join(home, ".claude") || cfg {
		t.Fatalf("plain home: %s %v", d, cfg)
	}
	_ = os.WriteFile(filepath.Join(home, "settings.json"), []byte("{}"), 0o600)
	if d, cfg := ClaudeConfigDir(home); d != home || !cfg {
		t.Fatalf("config-dir home: %s %v", d, cfg)
	}
}

type r2Signer struct {
	priv   ed25519.PrivateKey
	nodeID string
	bootID string
	mu     sync.Mutex
	seq    uint64
}

func (f *r2Signer) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	f.mu.Lock()
	f.seq++
	seq := f.seq
	f.mu.Unlock()
	return proto.NewSignedRequest(f.priv, method, target, f.nodeID, f.bootID, seq, uint64(time.Now().UnixMilli()), body)
}

// r2Gateway is a gateway for runtime-2 usage pushes: reply answers each
// push (signed through sign, or not at all), under mu with the result
// directory's state at that moment.
type r2Gateway struct {
	mu        sync.Mutex
	metaEarly bool // a push arrived after the result was written
	acked     bool // the job dir held the durable usage acknowledgement
}

// runR2WithGateway runs one attended runtime-2 claude job whose usage goes
// to a gateway answering with reply; it returns the result's metadata
// ("" when none), the pusher and the job's terminal.
func runR2WithGateway(t *testing.T, gw *r2Gateway, reply func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), refuse func(int, string))) (string, *agentobs.Pusher, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	root, mirror, _, home, engine := r2Setup(t)
	base := git(t, mirror, "rev-parse", "HEAD")
	resDir := filepath.Join(root, "results", "agent-0123456789.2")
	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	signer := &r2Signer{priv: nodePriv, nodeID: proto.KeyID(nodePriv.Public().(ed25519.PublicKey)), bootID: strings.Repeat("a", 32)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var push proto.AgentEventsPush
		_ = json.Unmarshal(b, &push)
		gw.mu.Lock()
		defer gw.mu.Unlock()
		if _, err := os.Stat(filepath.Join(resDir, result.MetaFile)); err == nil {
			gw.metaEarly = true
		}
		now := uint64(time.Now().UnixMilli())
		seq, _ := proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		env := proto.Envelope{NodeID: signer.nodeID, BootID: signer.bootID, Seq: seq}
		sign := func(status int, ans []byte) {
			hdr, _ := proto.SignResponse(primPriv, env, status, now, ans)
			for k, v := range hdr {
				w.Header()[k] = v
			}
			w.WriteHeader(status)
			_, _ = w.Write(ans)
		}
		refuse := func(status int, code string) { // a signed refusal the pusher believes
			sign(status, []byte(`{"error":"`+code+`","server_time_ms":`+strconv.FormatUint(now, 10)+`}`))
		}
		reply(w, push, sign, refuse)
	}))
	t.Cleanup(srv.Close)
	tgw, _ := transport.ParseGateway(srv.URL, srv.Client())
	cs, err := agentobs.OpenCursorStore(filepath.Join(root, agentobs.CursorsFile))
	if err != nil {
		t.Fatal(err)
	}
	pusher, err := agentobs.NewPusher(agentobs.PusherConfig{Gateway: tgw, Signer: signer, Primary: primPriv.Public().(ed25519.PublicKey), Cursors: cs,
		FlushInterval: time.Hour}) // only the executor's own flushes push
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	gitPath, _ := exec.LookPath("git")
	h := &procHerdr{}
	var api HerdrAPI = h
	if r2Wrap != nil {
		api = r2Wrap(h)
	}
	cfg := Config{
		WorkRoot: filepath.Join(root, "agent-work"), Node: "n1", BootID: signer.bootID,
		Capacities: map[string]int64{"agent_claude": 1}, Engines: map[string]string{"claude": engine},
		EngineHomes: map[string]string{"claude": home}, Mirrors: fixedMirror{mirror}, Self: self,
		Path: filepath.Dir(gitPath) + ":/usr/bin:/bin", Herdr: api, PollInterval: 20 * time.Millisecond,
		Pusher: pusher, Cursors: cs, Logf: t.Logf,
	}
	if r2Config != nil {
		r2Config(&cfg)
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}, PromptMode: "interactive"})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent, Cost: map[string]int64{"agent_claude": 1}, Inputs: inputs}
	if r2Grant != nil {
		r2Grant(g)
	}
	job, err := e.Start(g, resDir)
	if err != nil {
		t.Fatal(err)
	}
	if r2Start != nil {
		r2Start(job.(*Job))
	}
	select {
	case <-job.Done():
	case <-time.After(60 * time.Second):
		t.Fatal("job did not finish")
	}
	meta, _ := os.ReadFile(filepath.Join(resDir, result.MetaFile))
	_ = filepath.WalkDir(filepath.Join(root, "agent-work"), func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == UsageAckedFile {
			gw.acked = true
		}
		return nil
	})
	return string(meta), pusher, LocalTerminalName(g.JobID)
}

func ackPush(push proto.AgentEventsPush, sign func(int, []byte)) {
	ans, _ := json.Marshal(proto.AgentEventsAnswer{V: 1, ServerTimeMs: uint64(time.Now().UnixMilli()), TerminalAddress: "n1/" + push.Terminal,
		Received: uint64(len(push.Events)), Inserted: uint64(len(push.Events))})
	sign(200, ans)
}

// M1: a runtime-2 result is published only once the gateway acknowledged
// the job's usage. The gateway refuses the pushes for 4 s (a signed
// beat_first, then transient 503s), longer than a bounded flush; the
// executor keeps retrying, and the result appears only after the signed
// 200.
func TestRuntime2ResultWaitsForUsageAck(t *testing.T) {
	const refuseFor = 4 * time.Second // past the 3 s an unacknowledged flush used to get
	var (
		gw      r2Gateway
		first   time.Time
		refused int
		acked   int
	)
	meta, pusher, term := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), refuse func(int, string)) {
		if first.IsZero() {
			first = time.Now()
		}
		switch {
		case refused == 0: // a signed beat_first
			refused++
			refuse(http.StatusConflict, "beat_first")
		case time.Since(first) < refuseFor: // unsigned and transient, longer than any bounded flush
			refused++
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			acked++
			ackPush(push, sign)
		}
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if refused < 2 || acked == 0 {
		t.Fatalf("pushes: %d refused, %d acknowledged", refused, acked)
	}
	if gw.metaEarly {
		t.Fatal("the result was written before the gateway acknowledged the usage")
	}
	if pusher.Pending(term) != 0 {
		t.Fatal("usage still queued after the result")
	}
	if !strings.Contains(meta, `"agent_return"`) || strings.Contains(meta, "wrapper_error") || !gw.acked {
		t.Fatalf("no completed result (or no durable ack, %v) after the acknowledgement: %s", gw.acked, meta)
	}
}

// M1 (round 3): usage the gateway refused (a signed 400 drops the batch
// from the queue) is not acknowledged usage. The queue ends empty, yet
// the job publishes no completed result: a sandbox failure, no
// agent_return.
func TestRuntime2RefusedUsageIsNoCompletedResult(t *testing.T) {
	var gw r2Gateway
	meta, pusher, term := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, _ func(int, []byte), refuse func(int, string)) {
		refuse(http.StatusBadRequest, "bad_event")
	})
	if pusher.Pending(term) != 0 || pusher.UsageLost(term) == 0 {
		t.Fatalf("pending %d, lost %d", pusher.Pending(term), pusher.UsageLost(term))
	}
	if strings.Contains(meta, `"agent_return"`) || !strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) || gw.acked {
		t.Fatalf("refused usage, yet a completed result: %s", meta)
	}
}

// M4 (round 3): ResolveEngine looks the engine up in the given PATH only
// and refuses a relative configured path.
func TestResolveEngine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "codex")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(p)
	if got, err := ResolveEngine("codex", "", dir); err != nil || got != want {
		t.Fatalf("in path: %q %v", got, err)
	}
	if got, err := ResolveEngine("codex", "", "/nonexistent"); err == nil {
		t.Fatalf("not in path: %q", got)
	}
	if got, err := ResolveEngine("codex", p, "/nonexistent"); err != nil || got != want {
		t.Fatalf("configured: %q %v", got, err)
	}
	if _, err := ResolveEngine("codex", "bin/codex", dir); err == nil {
		t.Fatal("a relative configured path was accepted")
	}
	if _, err := ResolveEngine("codex", dir, dir); err == nil {
		t.Fatal("a directory was accepted")
	}
}

// P1-4: a transcript longer than a poll's budget, its last line without
// its '\n', is drained to its end once the engine is gone: every usage
// entry pushed and acknowledged before usage.acked and the result.
func TestRuntime2DrainsLongTranscript(t *testing.T) {
	r2EngineExtra = `pad=$(printf '%01000d' 0)
yes "{\"type\":\"user\",\"pad\":\"$pad\"}" | head -n 34000 >>"$tr"
printf '%s' '{"type":"assistant","timestamp":"2026-11-04T05:46:13.345Z","message":{"id":"msg_2","model":"m","usage":{"input_tokens":2}}}' >>"$tr"`
	t.Cleanup(func() { r2EngineExtra = "" })
	var (
		gw    r2Gateway
		usage int
	)
	meta, pusher, term := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		for _, e := range push.Events {
			if strings.Contains(e.SourceEventID, ":usage:") {
				usage++
			}
		}
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if usage != 2 {
		t.Fatalf("%d usage entries acknowledged, want 2 (one past the poll budget, one without its newline)", usage)
	}
	if gw.metaEarly || pusher.Pending(term) != 0 {
		t.Fatal("the result was written before all usage was acknowledged")
	}
	if !strings.Contains(meta, `"agent_return"`) || strings.Contains(meta, "wrapper_error") || !gw.acked {
		t.Fatalf("drained run: acked=%v meta=%s", gw.acked, meta)
	}
}

// P1-4: a transcript that cannot be read to its end (it became a FIFO)
// is no delivered usage: no usage.acked, a sandbox failure without
// agent_return.
func TestRuntime2IncompleteDrainIsNoCompletedResult(t *testing.T) {
	r2EngineExtra = `rm -f "$tr" && mkfifo "$tr"`
	t.Cleanup(func() { r2EngineExtra = "" })
	var gw r2Gateway
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if strings.Contains(meta, `"agent_return"`) || !strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) || gw.acked {
		t.Fatalf("incomplete drain: acked=%v meta=%s", gw.acked, meta)
	}
}

// lateHerdr is a spawn-hc whose kill takes effect a while after it is
// asked: meanwhile the engine still writes (late, before the pane ends);
// stuck, it never takes effect.
type lateHerdr struct {
	*procHerdr
	late  func(p *procHerdr)
	stuck bool
	once  sync.Once
}

func (l *lateHerdr) KillTerminal(_ context.Context, addr string) error {
	if l.stuck {
		return nil
	}
	l.once.Do(func() {
		go func() {
			time.Sleep(200 * time.Millisecond)
			l.late(l.procHerdr)
			time.Sleep(100 * time.Millisecond)
			_ = l.procHerdr.KillTerminal(context.Background(), addr)
		}()
	})
	return nil
}

// onlyPaneKills leaves the engine to spawn-hc's kill alone: the node's
// own process-group kill and /proc reaper (Linux) do not reach it.
func onlyPaneKills(c *Config) {
	c.KillProcessGroup = func(int, string, syscall.Signal) error { return nil }
	c.ReapJobProcesses = func(ReapQuery) (int, error) { return 0, nil }
}

// appendUsage appends a usage line for message id to the job's transcript.
func appendUsage(p *procHerdr, id string) {
	p.mu.Lock()
	cfg, sid := p.req.Env["CLAUDE_CONFIG_DIR"], sessionOf(p.req.Argv)
	p.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(cfg, "projects", "p", sid+".jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(`{"type":"assistant","timestamp":"2026-11-04T05:46:14.000Z","message":{"id":"` + id + `","model":"m","usage":{"input_tokens":3}}}` + "\n")
}

// P1-4: at a turn timeout the kill takes a moment, and the engine writes
// one more usage line before its pane ends. The exit is confirmed first,
// so the final drain sees that line: it is acknowledged before the result.
func TestRuntime2LateUsageBeforeExitIsDelivered(t *testing.T) {
	r2EngineExtra = `sleep 3`
	r2Wrap = func(p *procHerdr) HerdrAPI {
		return &lateHerdr{procHerdr: p, late: func(p *procHerdr) { appendUsage(p, "msg_late") }}
	}
	r2Grant = func(g *proto.Grant) { g.TimeoutS = 1 }
	r2Config = onlyPaneKills
	t.Cleanup(func() { r2EngineExtra, r2Wrap, r2Grant, r2Config = "", nil, nil, nil })
	var (
		gw   r2Gateway
		late bool
	)
	runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		for _, e := range push.Events {
			late = late || strings.Contains(e.SourceEventID, ":usage:msg_late:")
		}
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if !late {
		t.Fatal("the usage line written while the pane ended was never delivered")
	}
	// Round 10: a run its turn timeout ended (a kill reason) writes no
	// usage.acked: a restart never rebuilds a completed result from it.
	if gw.acked || gw.metaEarly {
		t.Fatalf("acked=%v metaEarly=%v", gw.acked, gw.metaEarly)
	}
}

// P1-4: when the agent's exit cannot be confirmed (the kill never takes),
// its usage is not claimed delivered (no usage.acked) and its work is not
// returned (no agent_return; the turn timeout ended it: timed_out).
func TestRuntime2UnconfirmedExitDeliversNothing(t *testing.T) {
	r2EngineExtra = `sleep 3`
	var stuck *lateHerdr
	r2Wrap = func(p *procHerdr) HerdrAPI {
		stuck = &lateHerdr{procHerdr: p, stuck: true}
		return stuck
	}
	r2Grant = func(g *proto.Grant) { g.TimeoutS = 1 }
	r2Config = func(c *Config) { onlyPaneKills(c); c.SettleTimeout = 500 * time.Millisecond }
	t.Cleanup(func() {
		r2EngineExtra, r2Wrap, r2Grant, r2Config = "", nil, nil, nil
		if stuck != nil {
			_ = stuck.procHerdr.KillTerminal(context.Background(), "")
		}
	})
	var gw r2Gateway
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	// Round 11 (P2-5): the turn timeout ended it: timed_out says so, no
	// wrapper error over it.
	if gw.acked || strings.Contains(meta, `"agent_return"`) || !strings.Contains(meta, `"timed_out":true`) || strings.Contains(meta, `"wrapper_error"`) {
		t.Fatalf("unconfirmed exit: acked=%v meta=%s", gw.acked, meta)
	}
}

// earlyHerdr runs the engine to its end (its hand-back on disk) inside
// terminal.run, then answers as then decides.
type earlyHerdr struct {
	*procHerdr
	then func(ctx context.Context, addr string) (string, error)
}

// ListTerminalLabels lists the engine's pane, labelled as terminal.run
// asked: a settle finds it without terminal.run's answer.
func (h *earlyHerdr) ListTerminalLabels(context.Context) ([]LabeledTerminal, error) {
	h.procHerdr.mu.Lock()
	defer h.procHerdr.mu.Unlock()
	if h.procHerdr.cmd == nil {
		return nil, nil
	}
	return []LabeledTerminal{{Address: "a-term", Labels: h.procHerdr.req.Labels}}, nil
}

func (h *earlyHerdr) RunTerminal(ctx context.Context, req RunTerminalReq) (string, error) {
	addr, err := h.procHerdr.RunTerminal(ctx, req)
	if err != nil {
		return "", err
	}
	for {
		if info, _ := h.procHerdr.GetTerminal(ctx, addr); info.Exit != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return h.then(ctx, addr)
}

var metaBeforeSettle atomic.Bool

// Round 7 (P1-4): a job that ends around its launch (the lease ending
// while terminal.run is in flight, terminal.run failing, the lease ending
// right after it answered) settles first and never returns the hand-back
// its engine left on disk: no agent_return, no usage.acked.
func TestRuntime2EarlyEndsNeverReturnHandBack(t *testing.T) {
	for name, tc := range map[string]struct {
		then func(j *Job) func(ctx context.Context, addr string) (string, error)
	}{
		"lease ended during terminal.run": {func(j *Job) func(context.Context, string) (string, error) {
			return func(_ context.Context, addr string) (string, error) {
				j.Cancel(leases.KillFenced)
				time.Sleep(200 * time.Millisecond) // the answer comes late
				if _, err := os.Stat(filepath.Join(j.dir, result.MetaFile)); err == nil {
					metaBeforeSettle.Store(true) // written while the pane was unaccounted for
				}
				return addr, nil
			}
		}},
		"terminal.run failed": {func(*Job) func(context.Context, string) (string, error) {
			return func(context.Context, string) (string, error) {
				return "", &HerdrRefusedError{Method: "terminal.run", Kind: "internal", Message: "flush_saved failed"}
			}
		}},
		"lease ended right after terminal.run": {func(j *Job) func(context.Context, string) (string, error) {
			return func(_ context.Context, addr string) (string, error) {
				j.Cancel(leases.KillFenced)
				return addr, nil
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			jobc := make(chan *Job, 1)
			var handBack atomic.Bool
			r2Wrap = func(p *procHerdr) HerdrAPI {
				return &earlyHerdr{procHerdr: p, then: func(ctx context.Context, addr string) (string, error) {
					j := <-jobc
					if _, err := os.Stat(filepath.Join(OutDir(j.r2.dir), HandoffFile)); err == nil {
						handBack.Store(true)
					}
					return tc.then(j)(ctx, addr)
				}}
			}
			r2Start = func(j *Job) { jobc <- j }
			r2Config = func(c *Config) { onlyPaneKills(c); c.SettleTimeout = 500 * time.Millisecond }
			t.Cleanup(func() { r2Wrap, r2Start, r2Config = nil, nil, nil })
			var gw r2Gateway
			meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
				ackPush(push, sign)
			})
			if !handBack.Load() {
				t.Fatal("the engine left no hand-back: the test proves nothing")
			}
			if metaBeforeSettle.Swap(false) {
				t.Fatal("meta.json was written before the launch settled")
			}
			gw.mu.Lock()
			defer gw.mu.Unlock()
			if meta == "" || strings.Contains(meta, `"agent_return"`) || gw.acked {
				t.Fatalf("acked=%v meta=%s", gw.acked, meta)
			}
		})
	}
}

// launchSpy reads LaunchesFile as terminal.run starts.
type launchSpy struct {
	*procHerdr
	path string
	seen []map[string]any
}

func (l *launchSpy) RunTerminal(ctx context.Context, req RunTerminalReq) (string, error) {
	b, _ := os.ReadFile(l.path)
	_ = json.Unmarshal(b, &l.seen)
	return l.procHerdr.RunTerminal(ctx, req)
}

// Round 7 (P1-5c): a launch's record names its scratch: tier, size and
// the L1 root its job directory is under, written before terminal.run.
func TestRuntime2LaunchRecordsScratchRoot(t *testing.T) {
	l1, _ := filepath.EvalSymlinks(t.TempDir())
	path := filepath.Join(t.TempDir(), LaunchesFile)
	spy := &launchSpy{path: path}
	r2Wrap = func(p *procHerdr) HerdrAPI { spy.procHerdr = p; return spy }
	r2Config = func(c *Config) {
		c.LaunchesPath = path
		c.Tiers = tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: []string{l1}, FloorL1: func() uint64 { return 0 },
			Statfs: func(string) (hostdisk.Usage, error) {
				return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
			}})
	}
	r2Grant = func(g *proto.Grant) { g.Cost[tiers.KeyL1] = 64 }
	var jobDir string
	r2Start = func(j *Job) { jobDir = leases.JobDirOwner(j).JobDir() } // what the lease records
	t.Cleanup(func() { r2Wrap, r2Config, r2Grant, r2Start = nil, nil, nil, nil })
	var gw r2Gateway
	runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	if len(spy.seen) != 1 || spy.seen[0]["scratch_root"] != l1 || spy.seen[0]["scratch_tier"] != "l1" ||
		spy.seen[0]["scratch_mb"] != float64(64) || spy.seen[0]["created_at_ms"] == nil ||
		jobDir == "" || spy.seen[0]["job_dir"] != jobDir || !strings.HasPrefix(jobDir, l1+"/") {
		t.Fatalf("record at terminal.run: %+v", spy.seen)
	}
}

// endHerdr reports the engine's pane as spawn-hc 0.1.22 may: with a reason
// (server_stop) once it ended, and, once killed, a real exit code.
type endHerdr struct {
	*procHerdr
	reason string
	killed atomic.Bool
	stale  atomic.Int32 // answers still "alive" once the process died
}

func (h *endHerdr) KillTerminal(ctx context.Context, addr string) error {
	h.killed.Store(true)
	return h.procHerdr.KillTerminal(ctx, addr)
}

func (h *endHerdr) GetTerminal(ctx context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	info, err := h.procHerdr.GetTerminal(ctx, addr)
	if err == nil && info.Exit != nil && h.stale.Add(-1) >= 0 {
		return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: info.PID}, nil // its holder's exit not seen yet
	}
	if err == nil && info.Exit != nil {
		info.State, info.Reason = "finished", h.reason
		if h.killed.Load() {
			c := 7
			info.Exit = &c
		}
	}
	return info, err
}

func (h *endHerdr) alive() bool {
	h.procHerdr.mu.Lock()
	defer h.procHerdr.mu.Unlock()
	return h.procHerdr.cmd != nil && h.procHerdr.exit == nil
}

// drainCutoffRun runs the engine until a drain cutoff (at once), the pane
// then ending with reason (and, killed, exit code 7), the process scan and
// the pid's start identity proving it gone; it returns the meta and
// whether a drain_handoff observation was pushed.
func drainCutoffRun(t *testing.T, reason string, stale int32) (string, bool, *r2Gateway) {
	meta, handoffEv, _, gw := drainRun(t, reason, stale, nil, func(push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	return meta, handoffEv, gw
}

// drainRun is drainCutoffRun answering pushes with reply, cfg (when set)
// adjusting the executor's configuration; it also returns the
// drain_handoff event's key as pushed ("" when never pushed).
func drainRun(t *testing.T, reason string, stale int32, cfg func(*Config),
	reply func(push proto.AgentEventsPush, sign func(int, []byte), refuse func(int, string))) (string, bool, string, *r2Gateway) {
	r2EngineExtra = `sleep 3`
	var h *endHerdr
	r2Wrap = func(p *procHerdr) HerdrAPI {
		h = &endHerdr{procHerdr: p, reason: reason}
		h.stale.Store(stale)
		return h
	}
	r2Config = func(c *Config) {
		onlyPaneKills(c)
		c.ProcessStartID = func(int) (string, bool) { return "s-engine", h.alive() }
		c.ProcessAlive = func(int) bool { return h.alive() }
		if cfg != nil {
			cfg(c)
		}
	}
	r2Start = func(j *Job) {
		go func() {
			time.Sleep(400 * time.Millisecond)
			j.RequestDrain(time.Now().Add(150 * time.Millisecond)) // the cutoff at once
		}()
	}
	t.Cleanup(func() { r2EngineExtra, r2Wrap, r2Config, r2Start = "", nil, nil, nil })
	var (
		gw         r2Gateway
		handoffEv  bool
		handoffKey string
	)
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), refuse func(int, string)) {
		for _, ev := range push.Events {
			if b, _ := json.Marshal(ev); strings.Contains(string(b), "drain_handoff") {
				handoffEv, handoffKey = true, ev.SourceEventID
			}
		}
		reply(push, sign, refuse)
	})
	return meta, handoffEv, handoffKey, &gw
}

// Round 9 (P2): at the drain cutoff the pane still runs; it then ends,
// lost (server_stop) with a real exit code, the process scan and the pid's
// start identity proving it gone. The settle still asks spawn-hc how it
// ended: sandbox_failed with that exit code, no hand-off, no
// drain_handoff observation, no usage.acked.
func TestRuntime2LostAfterDrainCutoffProcGone(t *testing.T) {
	meta, handoffEv, gw := drainCutoffRun(t, "server_stop", 0)
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if !strings.Contains(meta, `"exit_code":7`) || !strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) ||
		strings.Contains(meta, `"agent_handoff"`) || strings.Contains(meta, `"agent_return"`) || handoffEv || gw.acked {
		t.Fatalf("drain_handoff=%v acked=%v meta=%s", handoffEv, gw.acked, meta)
	}
}

// Round 9 (P2): the same drain, the pane ended by the drain's own kill (no
// loss): agent_drained with its drain hand-off, observed as drain_handoff
// once the settle stood it; a drain's result carries no exit code.
func TestRuntime2DrainHandoffObservedAfterSettle(t *testing.T) {
	meta, handoffEv, gw := drainCutoffRun(t, "", 0)
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if !strings.Contains(meta, `"wrapper_error":"agent_drained"`) || !strings.Contains(meta, `"handoff_reason":"drain"`) ||
		!strings.Contains(meta, `"exit_code":null`) || !handoffEv {
		t.Fatalf("drain_handoff=%v meta=%s", handoffEv, meta)
	}
}

// Round 9 (P2): a pane that ends with its hand-back on disk, yet lost
// (holder_lost, server_stop come with an exit code too), writes no
// usage.acked (a restart could rebuild a completed result from it) and
// returns nothing: sandbox_failed.
func TestRuntime2AbnormalEndWritesNoUsageAck(t *testing.T) {
	for _, reason := range []string{"holder_lost", "server_stop"} {
		t.Run(reason, func(t *testing.T) {
			var j *Job
			r2Wrap = func(p *procHerdr) HerdrAPI { return &endHerdr{procHerdr: p, reason: reason} }
			r2Start = func(job *Job) { j = job }
			t.Cleanup(func() { r2Wrap, r2Start = nil, nil })
			var gw r2Gateway
			meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
				ackPush(push, sign)
			})
			if _, err := os.Stat(filepath.Join(OutDir(j.r2.dir), HandoffFile)); err != nil {
				t.Fatalf("no hand-back on disk: the test proves nothing (%v)", err)
			}
			gw.mu.Lock()
			defer gw.mu.Unlock()
			if gw.acked || strings.Contains(meta, `"agent_return"`) || !strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) {
				t.Fatalf("acked=%v meta=%s", gw.acked, meta)
			}
		})
	}
}

// Round 10 (P2-2): the process died, but spawn-hc still answers "alive"
// for a moment (its holder's exit not processed yet): the settle's probe
// asks again and still learns the loss (server_stop) and the exit code.
func TestRuntime2EndProbeOutwaitsStaleAlive(t *testing.T) {
	meta, handoffEv, gw := drainCutoffRun(t, "server_stop", 2)
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if !strings.Contains(meta, `"exit_code":7`) || !strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) ||
		strings.Contains(meta, `"agent_handoff"`) || handoffEv || gw.acked {
		t.Fatalf("drain_handoff=%v acked=%v meta=%s", handoffEv, gw.acked, meta)
	}
}

// Round 10 (P2-1): at the drain cutoff the kill never takes (the exit is
// not confirmed): no drain hand-off, no drain_handoff, sandbox_failed.
func TestRuntime2UnconfirmedDrainHasNoHandoff(t *testing.T) {
	r2EngineExtra = `sleep 3`
	var stuck *lateHerdr
	r2Wrap = func(p *procHerdr) HerdrAPI { stuck = &lateHerdr{procHerdr: p, stuck: true}; return stuck }
	r2Config = func(c *Config) { onlyPaneKills(c); c.SettleTimeout = 500 * time.Millisecond }
	r2Start = func(j *Job) {
		go func() {
			time.Sleep(400 * time.Millisecond)
			j.RequestDrain(time.Now().Add(150 * time.Millisecond))
		}()
	}
	t.Cleanup(func() {
		r2EngineExtra, r2Wrap, r2Config, r2Start = "", nil, nil, nil
		if stuck != nil {
			_ = stuck.procHerdr.KillTerminal(context.Background(), "")
		}
	})
	var (
		gw        r2Gateway
		handoffEv bool
	)
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		b, _ := json.Marshal(push.Events)
		handoffEv = handoffEv || strings.Contains(string(b), "drain_handoff")
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if !strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) || strings.Contains(meta, `"agent_handoff"`) ||
		strings.Contains(meta, `"agent_return"`) || handoffEv || gw.acked {
		t.Fatalf("drain_handoff=%v acked=%v meta=%s", handoffEv, gw.acked, meta)
	}
}

// hiddenExitHerdr hides the engine's exit until reveal: the job is killed
// (the watchdog) after its hand-back reached disk.
type hiddenExitHerdr struct {
	*procHerdr
	reveal atomic.Bool
}

func (h *hiddenExitHerdr) GetTerminal(ctx context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	info, err := h.procHerdr.GetTerminal(ctx, addr)
	if err == nil && info.Exit != nil && !h.reveal.Load() {
		return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: info.PID}, nil
	}
	return info, err
}

// Round 10 (P2-3): the watchdog kills a job whose hand-back is already on
// disk: no usage.acked (a restart never rebuilds a completed result from
// it), the watchdog's wrapper error, no agent_return.
func TestRuntime2WatchdogKillWritesNoUsageAck(t *testing.T) {
	var h *hiddenExitHerdr
	r2Wrap = func(p *procHerdr) HerdrAPI { h = &hiddenExitHerdr{procHerdr: p}; return h }
	handBack := make(chan bool, 1)
	r2Start = func(j *Job) {
		go func() {
			out := filepath.Join(OutDir(j.r2.dir), HandoffFile)
			for range 500 {
				if _, err := os.Stat(out); err == nil {
					time.Sleep(50 * time.Millisecond)
					j.Cancel(watchdog.Reason)
					h.reveal.Store(true)
					handBack <- true
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			handBack <- false
		}()
	}
	t.Cleanup(func() { r2Wrap, r2Start = nil, nil })
	var gw r2Gateway
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	if !<-handBack {
		t.Fatal("no hand-back on disk: the test proves nothing")
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if gw.acked || strings.Contains(meta, `"agent_return"`) || !strings.Contains(meta, `"wrapper_error":"`+result.WrapTmpfsBudgetExceeded+`"`) {
		t.Fatalf("acked=%v meta=%s", gw.acked, meta)
	}
}

// Review round 27 (P1-3): an unattended (oneshot) grant without a
// workspace is refused before any runtime is chosen, with the jail in
// force or none (a failed rebuild): never admitted to runtime 1,
// unjailed. One with a workspace is refused while there is no jail.
func TestOneshotNeedsWorkspaceAndJail(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	_ = os.MkdirAll(home, 0o700)
	e, err := New(Config{WorkRoot: root, Capacities: map[string]int64{"agent_claude": 2, "agent_session": 2}, Herdr: &procHerdr{},
		EngineHomes: map[string]string{"claude": home}, Engines: map[string]string{"claude": "claude"}})
	if err != nil {
		t.Fatal(err)
	}
	grant := func(ws *proto.AgentWorkspace) *proto.Grant {
		in, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: ws, PromptMode: "oneshot", InitialPrompt: "do it"})
		return &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 1, Kind: proto.JobKindAgent,
			Cost: map[string]int64{"agent_claude": 1}, Inputs: in}
	}
	check := func(name string, g *proto.Grant) {
		t.Helper()
		_, err := e.Start(g, filepath.Join(root, "r"))
		if !errors.Is(err, heartbeat.ErrRefused) || !strings.Contains(err.Error(), "oneshot") ||
			!strings.Contains(err.Error(), string(proto.UnreadyExecutorMissing)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	check("no workspace, no jail", grant(nil))
	check("a workspace, no jail", grant(&proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)}))
	e.UpdateRuntime(map[string]string{"claude": home}, nil, &Jail{Bwrap: "/usr/bin/bwrap"})
	check("no workspace, jailed", grant(nil))
	if len(e.used) != 0 {
		t.Fatalf("a refusal kept a slot: %v", e.used)
	}
}

// usageRig is a job whose transcript holds n usage lines and a pusher
// with queue cap queueCap, pushing to a gateway that answers each push
// once gate (when not nil) is closed. delivered reports the events
// acknowledged and the largest push.
type usageRig struct {
	e      *Executor
	j      *Job
	pusher *agentobs.Pusher
	mu     sync.Mutex
	got    []string
	batch  int
}

func (r *usageRig) delivered() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.got), r.batch
}

func newUsageRig(t *testing.T, n, queueCap int, gate chan struct{}) *usageRig {
	t.Helper()
	r := &usageRig{}
	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	signer := &r2Signer{priv: nodePriv, nodeID: proto.KeyID(nodePriv.Public().(ed25519.PublicKey)), bootID: strings.Repeat("a", 32)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if gate != nil {
			<-gate
		}
		body, _ := io.ReadAll(req.Body)
		var push proto.AgentEventsPush
		_ = json.Unmarshal(body, &push)
		r.mu.Lock()
		for _, ev := range push.Events {
			r.got = append(r.got, ev.SourceEventID)
		}
		r.batch = max(r.batch, len(push.Events))
		r.mu.Unlock()
		seq, _ := proto.ParseDecimal(req.Header.Get(proto.HeaderNodeSeq))
		env := proto.Envelope{NodeID: signer.nodeID, BootID: signer.bootID, Seq: seq}
		now := uint64(time.Now().UnixMilli()) // one clock read: the signed time is the body's
		ans, _ := json.Marshal(proto.AgentEventsAnswer{V: 1, ServerTimeMs: now, TerminalAddress: "n1/" + push.Terminal,
			Received: uint64(len(push.Events)), Inserted: uint64(len(push.Events))})
		hdr, _ := proto.SignResponse(primPriv, env, 200, now, ans)
		for k, v := range hdr {
			w.Header()[k] = v
		}
		w.WriteHeader(200)
		_, _ = w.Write(ans)
	}))
	t.Cleanup(srv.Close)
	tgw, _ := transport.ParseGateway(srv.URL, srv.Client())
	cs, err := agentobs.OpenCursorStore(filepath.Join(t.TempDir(), agentobs.CursorsFile))
	if err != nil {
		t.Fatal(err)
	}
	r.pusher, err = agentobs.NewPusher(agentobs.PusherConfig{Gateway: tgw, Signer: signer, Primary: primPriv.Public().(ed25519.PublicKey), Cursors: cs,
		FlushInterval: time.Hour, MaxQueuePerTerminal: queueCap})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Config{WorkRoot: t.TempDir(), Node: "n1", BootID: signer.bootID, Capacities: map[string]int64{"agent_claude": 1},
		Herdr: &procHerdr{}, Pusher: r.pusher, Cursors: cs, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	r.e = e
	r.j = r.job(t, "agent-0123456789", LocalTerminalName("agent-0123456789"), "msg_", n)
	return r
}

// job is a job of the rig's executor on terminal whose transcript holds n
// usage lines, message ids prefix0 .. prefix<n-1>.
func (r *usageRig) job(t *testing.T, jobID, terminal, prefix string, n int) *Job {
	t.Helper()
	cfgDir := t.TempDir()
	session := "0b4c3e5a-6f1d-4a3b-9c7e-2d5f8a1b0c9d"
	if err := os.MkdirAll(filepath.Join(cfgDir, "projects", "p"), 0o700); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := range n {
		b.WriteString(`{"type":"assistant","timestamp":"2026-11-04T05:46:12.345Z","message":{"id":"` + prefix + strconv.Itoa(i) +
			`","model":"m","usage":{"input_tokens":1}}}` + "\n")
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "projects", "p", session+".jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return &Job{e: r.e, g: &proto.Grant{JobID: jobID, LeaseEpoch: 2}, in: proto.AgentGrantInputs{Engine: "claude"},
		localTerm: terminal, ctx: ctx, r2: &r2{configDir: cfgDir, tailDir: cfgDir, session: session}}
}

// Review round 28 (P2-2): the final drain of a transcript longer than the
// pusher's queue (60 usage lines, a queue of 16) waits for the gateway's
// acknowledgement whenever the queue is full: every line delivered, none
// evicted (UsageLost 0).
func TestDrainUsageNeverOverrunsQueue(t *testing.T) {
	r := newUsageRig(t, 60, 16, nil)
	if !r.j.drainUsage() {
		t.Fatalf("drain failed: %s", r.j.logBuf.buf)
	}
	delivered, maxBatch := r.delivered()
	if lost := r.pusher.UsageLost(r.j.localTerm); lost != 0 || delivered != 60 || r.j.usageFailed {
		t.Fatalf("lost %d, delivered %d, failed %v", lost, delivered, r.j.usageFailed)
	}
	if maxBatch > 16 {
		t.Fatalf("a push of %d events: the queue went over its cap", maxBatch)
	}
}

// Review round 30 (P2-3), round 31 (P2-3): live ticks read no more than
// the queue has room for in usage; screen events take none (they are
// evicted first). With a queue of 16 holding 5 screen events and 4 usage
// events of another job, and the gateway stalled, the first tick reads 12
// of 60 usage lines (the screen events evicted), the later ticks read
// nothing, and no usage is lost; once the gateway answers, the drain
// delivers all 60, once each, in order.
func TestLiveUsageTicksStopAtQueueRoom(t *testing.T) {
	gate := make(chan struct{})
	r := newUsageRig(t, 60, 16, gate)
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	term := r.j.localTerm
	for i := range 5 {
		ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{BootID: strings.Repeat("a", 32), Terminal: term, Fidelity: "screen_only",
			Origins: []string{"herdr_pty"}, EventKind: "output_delta", Summary: "screen", ObservedAtMs: 1_700_000_000_000 + int64(i), Seq: uint64(i + 1)})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.pusher.Enqueue(term, "screen_only", ev.SourceEventID, ev); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 4 { // another job's usage on the same terminal
		ev, err := agentobs.BuildUsageEvent(r.j.e.cfg.BootID, term, "claude", "other",
			agentobs.UsageLine{ModelUsage: proto.ModelUsage{MessageID: "other_" + strconv.Itoa(i), Model: "m", InputTokens: 1}, AtMs: 1_793_771_172_345})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := r.pusher.TryEnqueueUsage(term, ev.SourceEventID, ev); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	flushed := make(chan error, 1)
	for tick := range 5 {
		complete, err := r.j.tailUsage(false)
		if err != nil || complete {
			t.Fatalf("tick %d: complete %v, %v", tick, complete, err)
		}
		if got := r.pusher.PendingUsage(term); got != 16 || r.pusher.Pending(term) != 16 {
			t.Fatalf("tick %d: %d usage of %d queued, want 16", tick, got, r.pusher.Pending(term))
		}
		if tick == 0 {
			go func() { flushed <- r.pusher.FlushTerminal(r.j.ctx, term) }() // stalls at the gateway
		}
	}
	if lost := r.pusher.UsageLost(term); lost != 0 || r.pusher.DroppedCount() != 5 {
		t.Fatalf("lost %d, dropped %d while stalled (want the 5 screen events)", lost, r.pusher.DroppedCount())
	}
	release()
	if err := <-flushed; err != nil {
		t.Fatal(err)
	}
	if !r.j.drainUsage() {
		t.Fatalf("drain failed: %s", r.j.logBuf.buf)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var usage []string
	for _, id := range r.got {
		if strings.Contains(id, ":usage:msg_") {
			usage = append(usage, id)
		}
	}
	if lost := r.pusher.UsageLost(term); lost != 0 || len(usage) != 60 || len(r.got) != 64 || r.batch > 16 {
		t.Fatalf("lost %d, delivered %d usage of %d, largest push %d", lost, len(usage), len(r.got), r.batch)
	}
	for i, id := range usage {
		if want := "msg_" + strconv.Itoa(i); !strings.Contains(id, ":usage:"+want+":") {
			t.Fatalf("event %d is %s, want %s", i, id, want)
		}
	}
}

// Review round 30 (P2-3): a queue of one still makes progress. Each live
// tick reads one line (or none while the queue is full) and the flushes
// deliver them; the drain then starts with the queue full and waits for
// its acknowledgement before each line: 30 lines, pushes of one, nothing
// lost.
func TestUsageQueueCapOneProgresses(t *testing.T) {
	r := newUsageRig(t, 30, 1, nil)
	term := r.j.localTerm
	for tick := range 21 { // the last (20) leaves its line queued
		before := r.pusher.Pending(term)
		complete, err := r.j.tailUsage(false)
		if err != nil || complete {
			t.Fatalf("tick %d: complete %v, %v", tick, complete, err)
		}
		if got := r.pusher.Pending(term); got != 1 {
			t.Fatalf("tick %d: %d queued (was %d)", tick, got, before)
		}
		if tick%3 != 2 { // some ticks find the queue full
			if err := r.pusher.FlushTerminal(r.j.ctx, term); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := r.pusher.Pending(term); got != 1 {
		t.Fatalf("%d queued before the drain, want a full queue", got)
	}
	if !r.j.drainUsage() {
		t.Fatalf("drain failed: %s", r.j.logBuf.buf)
	}
	delivered, maxBatch := r.delivered()
	if lost := r.pusher.UsageLost(term); lost != 0 || delivered != 30 || maxBatch != 1 || r.pusher.DroppedCount() != 0 {
		t.Fatalf("lost %d, delivered %d, largest push %d, dropped %d", lost, delivered, maxBatch, r.pusher.DroppedCount())
	}
}

// Review round 31 (P2-3): at a queue of one, a screen event queued before
// every live tick (the supervision order) never starves usage: screen
// events take no usage room and are evicted first. 30 lines, all
// delivered, none lost, the drain finishing at once.
func TestScreenEventsNeverStarveUsageAtCapOne(t *testing.T) {
	r := newUsageRig(t, 30, 1, nil)
	term := r.j.localTerm
	for tick := range 40 {
		ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{BootID: strings.Repeat("a", 32), Terminal: term, Fidelity: "screen_only",
			Origins: []string{"herdr_pty"}, EventKind: "output_delta", Summary: "screen", ObservedAtMs: 1_700_000_000_000 + int64(tick), Seq: uint64(tick + 1)})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.pusher.Enqueue(term, "screen_only", ev.SourceEventID, ev); err != nil {
			t.Fatal(err)
		}
		if _, err := r.j.tailUsage(false); err != nil {
			t.Fatal(err)
		}
		if err := r.pusher.FlushTerminal(r.j.ctx, term); err != nil {
			t.Fatal(err)
		}
	}
	r.mu.Lock()
	var usage int
	for _, id := range r.got {
		if strings.Contains(id, ":usage:") {
			usage++
		}
	}
	r.mu.Unlock()
	if usage != 30 {
		t.Fatalf("%d of 30 usage lines delivered by the live ticks: starved", usage)
	}
	if !r.j.drainUsage() {
		t.Fatalf("drain failed: %s", r.j.logBuf.buf)
	}
	if lost := r.pusher.UsageLost(term); lost != 0 {
		t.Fatalf("lost %d", lost)
	}
}

// Review round 31 (P2-4): two jobs on one terminal (a queue of 4), each
// with 80 usage lines, ticking, flushing and draining at once: each
// delivers every line once, no usage is lost, none evicted.
func TestTwoJobsShareTerminalQueue(t *testing.T) {
	r := newUsageRig(t, 0, 4, nil)
	term := LocalTerminalName("agent-shared0001")
	jobs := []*Job{r.job(t, "agent-0123456789", term, "a_", 80), r.job(t, "agent-9876543210", term, "b_", 80)}
	var wg sync.WaitGroup
	errs := make(chan string, len(jobs))
	for _, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for tick := range 200 {
				complete, err := j.tailUsage(false)
				if err != nil {
					errs <- err.Error()
					return
				}
				if tick%2 == 0 {
					_ = r.pusher.FlushTerminal(j.ctx, term)
				}
				if complete {
					break
				}
			}
			if !j.drainUsage() {
				errs <- "drain: " + string(j.logBuf.buf)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if err := r.pusher.FlushTerminal(context.Background(), term); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]int{}
	for _, id := range r.got {
		seen[id]++
	}
	for _, prefix := range []string{"a_", "b_"} {
		for i := range 80 {
			n := 0
			for id, c := range seen {
				if strings.Contains(id, ":usage:"+prefix+strconv.Itoa(i)+":") {
					n += c
				}
			}
			if n != 1 {
				t.Fatalf("%s%d delivered %d times", prefix, i, n)
			}
		}
	}
	if lost := r.pusher.UsageLost(term); lost != 0 || r.pusher.DroppedCount() != 0 || len(r.got) != 160 || r.batch > 4 {
		t.Fatalf("lost %d, dropped %d, delivered %d, largest push %d", lost, r.pusher.DroppedCount(), len(r.got), r.batch)
	}
}

// Review round 32 (P2-2): a job's result waits only for what was queued
// on its terminal when it finished, never for what another job on the
// same terminal keeps queueing. Job B queues screen and usage events
// without pause on a healthy gateway; job A (40 usage lines) drains and
// settles promptly, every line of its delivered, none lost.
func TestDrainNotStalledBySharedTerminalTraffic(t *testing.T) {
	r := newUsageRig(t, 0, 4, nil)
	term := LocalTerminalName("agent-shared0002")
	a := r.job(t, "agent-0123456789", term, "a_", 40)
	r.e.cfg.UsageAckTimeout = 5 * time.Second
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { // job B
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{BootID: strings.Repeat("a", 32), Terminal: term, Fidelity: "screen_only",
				Origins: []string{"herdr_pty"}, EventKind: "output_delta", Summary: "b", ObservedAtMs: 1_700_000_000_000 + int64(i), Seq: uint64(i + 1)})
			if err == nil {
				_ = r.pusher.Enqueue(term, "screen_only", ev.SourceEventID, ev)
			}
			u, err := agentobs.BuildUsageEvent(r.e.cfg.BootID, term, "claude", "b",
				agentobs.UsageLine{ModelUsage: proto.ModelUsage{MessageID: "b_" + strconv.Itoa(i), Model: "m", InputTokens: 1}, AtMs: 1_793_771_172_345})
			if err == nil {
				_, _, _ = r.pusher.TryEnqueueUsage(term, u.SourceEventID, u)
			}
			time.Sleep(200 * time.Microsecond)
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
	start := time.Now()
	if !a.drainUsage() {
		t.Fatalf("drain failed: %s", a.logBuf.buf)
	}
	if err := a.awaitUsageAck(); err != nil {
		t.Fatalf("the result's wait: %v", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("job A waited %v behind job B", took)
	}
	if lost := r.pusher.UsageLost(term); lost != 0 {
		t.Fatalf("lost %d", lost)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range 40 {
		n := 0
		for _, id := range r.got {
			if strings.Contains(id, ":usage:a_"+strconv.Itoa(i)+":") {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("a_%d delivered %d times", i, n)
		}
	}
}

// mountAt is an fsOf hook (safedir) making mnt, and all below it, a
// separate mount on the same device (a bind mount).
func mountAt(mnt string) safedir.FSIDFunc {
	return func(p string, _ *os.Root) (safedir.FSID, error) {
		if p == mnt || strings.HasPrefix(p, mnt+"/") {
			return safedir.FSID{Dev: 1, Mnt: 2}, nil
		}
		return safedir.FSID{Dev: 1, Mnt: 1}, nil
	}
}

// Review round 33 (P1): a stale job directory of the very lease admitted
// holding a mount (a bind mount below its scratch) is never emptied: the
// admission is refused, the mount's contents stay, the slot is released.
func TestRuntime2AdmissionRefusesStaleDirWithMount(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	home := filepath.Join(root, "homes", "claude")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(root, "agent-work")
	e, err := New(Config{WorkRoot: work, Node: "n1", BootID: strings.Repeat("a", 32), Capacities: map[string]int64{"agent_claude": 1},
		Engines: map[string]string{"claude": "claude"}, EngineHomes: map[string]string{"claude": home}, Herdr: &procHerdr{}, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	agentRoot, err := e.agentDirRoot("")
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(agentRoot, "agent-0123456789.2")
	mnt := filepath.Join(stale, "l1", "mnt")
	if err := os.MkdirAll(mnt, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mnt, "data"), []byte("the mount's"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.cfg.fsOf = mountAt(mnt)
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)},
		PromptMode: "interactive"})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent, Cost: map[string]int64{"agent_claude": 1}, Inputs: inputs}
	if _, err := e.Start(g, filepath.Join(root, "results", "agent-0123456789.2")); err == nil || !strings.Contains(err.Error(), "another filesystem or mount") {
		t.Fatalf("admitted over a mount: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(mnt, "data")); err != nil || string(b) != "the mount's" {
		t.Fatalf("the mount emptied: %q %v", b, err)
	}
	if e.used["agent_claude"] != 0 {
		t.Fatalf("the slot kept: %v", e.used)
	}
}

// Review round 33 (P1): the scratch removed when a job ends is removed
// through handles pinned to its filesystem: a mount below it (a bind
// mount made in the scratch) keeps its contents.
func TestRuntime2ScratchRemovalStopsAtMount(t *testing.T) {
	var at atomic.Pointer[string]
	r2Config = func(c *Config) {
		c.fsOf = func(p string, r *os.Root) (safedir.FSID, error) {
			if m := at.Load(); m != nil && (p == *m || strings.HasPrefix(p, *m+"/")) {
				return safedir.FSID{Dev: 1, Mnt: 2}, nil
			}
			return safedir.FSID{Dev: 1, Mnt: 1}, nil
		}
	}
	r2Start = func(j *Job) {
		mnt := filepath.Join(ScratchDir(j.r2.dir, j.r2.ask.Tier), "mnt")
		at.Store(&mnt)
		if err := os.MkdirAll(mnt, 0o700); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(filepath.Join(mnt, "data"), []byte("the mount's"), 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { r2Config, r2Start = nil, nil })
	var gw r2Gateway
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	if meta == "" {
		t.Fatal("no result")
	}
	if b, err := os.ReadFile(filepath.Join(*at.Load(), "data")); err != nil || string(b) != "the mount's" {
		t.Fatalf("the mount emptied: %q %v", b, err)
	}
}

// Review round 33 (P2-4 of R32): the handoff names drain_handoff as its
// latest key only once the gateway acknowledged it: delivered, it does;
// refused as poison (400) it names the job's last event before it; never
// acknowledged in time (503 until the wait ends), no handoff names it
// either (the run fails: its usage unacknowledged).
func TestDrainHandoffKeyOnlyWhenDelivered(t *testing.T) {
	for _, answer := range []string{"200", "400", "503"} {
		t.Run(answer, func(t *testing.T) {
			var cfg func(*Config)
			if answer == "503" {
				cfg = func(c *Config) { c.UsageAckTimeout = 1500 * time.Millisecond }
			}
			meta, handoffEv, key, gw := drainRun(t, "", 0, cfg, func(push proto.AgentEventsPush, sign func(int, []byte), refuse func(int, string)) {
				b, _ := json.Marshal(push.Events)
				if !strings.Contains(string(b), "drain_handoff") || answer == "200" {
					ackPush(push, sign)
					return
				}
				if answer == "400" {
					refuse(http.StatusBadRequest, "bad_event")
				} else {
					refuse(http.StatusServiceUnavailable, "busy")
				}
			})
			gw.mu.Lock()
			defer gw.mu.Unlock()
			var m struct {
				Handoff *struct {
					LatestKey string `json:"latest_key"`
				} `json:"agent_handoff"`
			}
			if err := json.Unmarshal([]byte(meta), &m); err != nil || !handoffEv || key == "" {
				t.Fatalf("meta %s (%v), handoff pushed %v %q", meta, err, handoffEv, key)
			}
			if answer == "200" && (m.Handoff == nil || m.Handoff.LatestKey != key) {
				t.Fatalf("delivered, yet the handoff names %+v, not %q: %s", m.Handoff, key, meta)
			}
			// Undelivered: billing already settled, so a graceful drain handoff stays
			// intact (non-nil) without naming the undelivered drain_handoff.
			if answer != "200" && (m.Handoff == nil || m.Handoff.LatestKey == key) {
				t.Fatalf("%s: handoff=%+v (must be preserved and must not name undelivered %q): %s", answer, m.Handoff, key, meta)
			}
		})
	}
}

// Review round 33 (P2-4 of R32): another job's usage filling the shared
// terminal's protected slots never evicts drain_handoff: it waits for a
// slot (flushing), is queued, delivered, acknowledged.
func TestDrainHandoffWaitsForRoom(t *testing.T) {
	r := newUsageRig(t, 0, 2, nil)
	term := LocalTerminalName("agent-shared0003")
	a := r.job(t, "agent-0123456789", term, "a_", 0)
	for i := range 2 { // another job's usage: every protected slot
		u, err := agentobs.BuildUsageEvent(r.e.cfg.BootID, term, "claude", "b",
			agentobs.UsageLine{ModelUsage: proto.ModelUsage{MessageID: "b_" + strconv.Itoa(i), Model: "m", InputTokens: 1}, AtMs: 1_793_771_172_345})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := r.pusher.TryEnqueueUsage(term, u.SourceEventID, u); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	key, id, ack := a.emitDrainHandoff()
	if key == "" || id == 0 || ack == nil {
		t.Fatalf("not queued: %q %d", key, id)
	}
	if err := r.pusher.FlushThrough(a.ctx, term, id); err != nil {
		t.Fatal(err)
	}
	select {
	case ok := <-ack:
		if !ok {
			t.Fatal("not delivered")
		}
	default:
		t.Fatal("not settled")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Contains(r.got, key) || r.pusher.UsageLost(term) != 0 {
		t.Fatalf("pushed %v, lost %d", r.got, r.pusher.UsageLost(term))
	}
}

func TestR2EnvConfigDirsTempAndNoHostHomeLeak(t *testing.T) {
	base := t.TempDir()
	jobDir := filepath.Join(base, "job")
	ephemeralHome := filepath.Join(jobDir, "home")
	if err := os.MkdirAll(ephemeralHome, 0o700); err != nil {
		t.Fatal(err)
	}
	// Bare Keep ephemeral HOME (no settings.json directly in home): r2Env still
	// exports CLAUDE_CONFIG_DIR=<home>/.claude and TMPDIR/TMP/TEMP=<scratch>/tmp.
	st := &r2{dir: jobDir, ask: tiers.Ask{Tier: tiers.L1}}
	st.stageHome("claude", ephemeralHome)
	j := &Job{
		e:         &Executor{cfg: Config{Home: "/daemon/home", Node: "n252", Path: "/usr/bin"}},
		g:         &proto.Grant{JobID: "agent-env-1", LeaseEpoch: 1},
		in:        proto.AgentGrantInputs{Engine: "claude"},
		localTerm: "a-env1",
		r2:        st,
	}
	_, envMap, err := j.buildWorkerEnv("/unused-tmp")
	if err != nil {
		t.Fatalf("buildWorkerEnv: %v", err)
	}
	wantTmp := filepath.Join(ScratchDir(jobDir, tiers.L1), "tmp")
	if envMap["HOME"] != ephemeralHome || envMap["CLAUDE_CONFIG_DIR"] != filepath.Join(ephemeralHome, ".claude") {
		t.Fatalf("claude env HOME=%q CLAUDE_CONFIG_DIR=%q", envMap["HOME"], envMap["CLAUDE_CONFIG_DIR"])
	}
	if envMap["TMPDIR"] != wantTmp || envMap["TMP"] != wantTmp || envMap["TEMP"] != wantTmp {
		t.Fatalf("temp env TMPDIR=%q TMP=%q TEMP=%q, want %q", envMap["TMPDIR"], envMap["TMP"], envMap["TEMP"], wantTmp)
	}

	// Codex with a symlinked engine home: CODEX_HOME stays engine-visible under
	// st.home while st.codexHome resolves only home (never a .codex symlink).
	realHome := filepath.Join(base, "real-codex")
	if err := os.MkdirAll(realHome, 0o700); err != nil {
		t.Fatal(err)
	}
	symHome := filepath.Join(base, "sym-codex")
	if err := os.Symlink(realHome, symHome); err != nil {
		t.Fatal(err)
	}
	evilTarget := filepath.Join(base, "outside")
	if err := os.MkdirAll(evilTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evilTarget, filepath.Join(realHome, ".codex")); err != nil {
		t.Fatal(err)
	}
	stCodex := &r2{dir: jobDir, ask: tiers.Ask{Tier: tiers.L1}}
	stCodex.stageHome("codex", symHome)
	resolvedReal, err := filepath.EvalSymlinks(realHome)
	if err != nil {
		t.Fatal(err)
	}
	if stCodex.codexDir != filepath.Join(symHome, ".codex") || stCodex.codexHome != filepath.Join(resolvedReal, ".codex") {
		t.Fatalf("codexDir=%q codexHome=%q", stCodex.codexDir, stCodex.codexHome)
	}
	jCodex := &Job{
		e:         &Executor{cfg: Config{Home: "/daemon/home", Node: "n252", Path: "/usr/bin"}},
		g:         &proto.Grant{JobID: "agent-env-2", LeaseEpoch: 1},
		in:        proto.AgentGrantInputs{Engine: "codex"},
		localTerm: "a-env2",
		r2:        stCodex,
	}
	_, cEnv, err := jCodex.buildWorkerEnv("/unused-tmp")
	if err != nil {
		t.Fatalf("buildWorkerEnv(codex): %v", err)
	}
	if cEnv["CODEX_HOME"] != filepath.Join(symHome, ".codex") || cEnv["HOME"] != symHome {
		t.Fatalf("codex env HOME=%q CODEX_HOME=%q", cEnv["HOME"], cEnv["CODEX_HOME"])
	}
}
