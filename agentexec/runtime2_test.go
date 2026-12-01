package agentexec

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

// TestMain lets the test binary stand in for spawn-node: the executor runs
// `<self> agent-wrap ...`.
func TestMain(m *testing.M) {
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

// r2Setup is a runtime-2 fixture: a mirror with one commit (base), a ccr
// home that is a CLAUDE_CONFIG_DIR, and a fake Claude that writes one usage
// line to its transcript, edits a.txt, stages a report under .spawn and
// exits 3.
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

	home = filepath.Join(root, "homes", "ccr")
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
printf '%s\n' '{"type":"assistant","timestamp":"2026-11-04T05:46:12.345Z","message":{"id":"msg_1","model":"m","usage":{"input_tokens":1}}}' >"$CLAUDE_CONFIG_DIR/projects/p/$sid.jsonl"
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

// An attended runtime-2 ccr job, end to end without a jail: agent-wrap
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
		Capacities: map[string]int64{"agent_ccr": 1}, Engines: map[string]string{"ccr": engine},
		EngineHomes: map[string]string{"ccr": home}, Mirrors: fixedMirror{mirror}, Self: self,
		Path: filepath.Dir(gitPath) + ":/usr/bin:/bin", Herdr: h, PollInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "ccr", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base},
		PromptMode: "interactive", Model: "model_api/seed"})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent,
		Cost: map[string]int64{"agent_ccr": 1}, Inputs: inputs}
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
		!strings.HasSuffix(argv, "--model model_api/seed") || slices.Contains(h.req.Argv, "-p") {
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
	if us := tl.Poll(true); len(us) != 1 || us[0].InputTokens != 1 {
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

// Unattended Claude: -p and skip-permissions, the session id, the model,
// the prompt last; ccr reads user settings only; codex runs exec.
func TestRuntime2EngineArgv(t *testing.T) {
	j := &Job{in: proto.AgentGrantInputs{Engine: "claude", Model: "claude-opus-5-5", InitialPrompt: "do it"},
		r2: &r2{unattended: true, session: "s-1"}, engineBin: "/bin/claude"}
	if got := strings.Join(j.r2EngineArgv(), " "); got != "/bin/claude -p --dangerously-skip-permissions --session-id s-1 --model claude-opus-5-5 do it" {
		t.Fatalf("claude unattended: %s", got)
	}
	j.in.Engine, j.engineBin = "ccr", ""
	if got := strings.Join(j.r2EngineArgv(), " "); got != "claude -p --dangerously-skip-permissions --setting-sources user --session-id s-1 --model claude-opus-5-5 do it" {
		t.Fatalf("ccr unattended: %s", got)
	}
	j.r2.unattended = false
	if got := strings.Join(j.r2EngineArgv(), " "); got != "claude --setting-sources user --session-id s-1 --model claude-opus-5-5" {
		t.Fatalf("ccr attended: %s", got)
	}
	j.in.Engine, j.r2.unattended = "codex", true
	if got := strings.Join(j.r2EngineArgv(), " "); got != "codex exec --dangerously-bypass-approvals-and-sandbox --model claude-opus-5-5 do it" {
		t.Fatalf("codex unattended: %s", got)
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

// M1: a runtime-2 result is published only once the gateway acknowledged
// the job's usage. The gateway refuses the pushes for 4 s (a signed
// beat_first, then transient 503s), longer than a bounded flush; the
// executor keeps retrying, and the result appears only after the signed
// 200.
func TestRuntime2ResultWaitsForUsageAck(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	root, mirror, _, home, engine := r2Setup(t)
	base := git(t, mirror, "rev-parse", "HEAD")
	resDir := filepath.Join(root, "results", "agent-0123456789.2")

	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	signer := &r2Signer{priv: nodePriv, nodeID: proto.KeyID(nodePriv.Public().(ed25519.PublicKey)), bootID: strings.Repeat("a", 32)}
	const refuseFor = 4 * time.Second // past the 3 s an unacknowledged flush used to get
	var (
		mu        sync.Mutex
		first     time.Time
		refused   int
		acked     int
		metaEarly bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var push proto.AgentEventsPush
		_ = json.Unmarshal(b, &push)
		mu.Lock()
		defer mu.Unlock()
		if _, err := os.Stat(filepath.Join(resDir, result.MetaFile)); err == nil {
			metaEarly = true
		}
		now := uint64(time.Now().UnixMilli())
		seq, _ := proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		env := proto.Envelope{NodeID: signer.nodeID, BootID: signer.bootID, Seq: seq}
		answer := func(status int, ans []byte) {
			hdr, _ := proto.SignResponse(primPriv, env, status, now, ans)
			for k, v := range hdr {
				w.Header()[k] = v
			}
			w.WriteHeader(status)
			_, _ = w.Write(ans)
		}
		if first.IsZero() {
			first = time.Now()
		}
		switch {
		case refused == 0: // a signed beat_first
			refused++
			answer(http.StatusConflict, []byte(`{"error":"beat_first"}`))
			return
		case time.Since(first) < refuseFor: // unsigned and transient, longer than any bounded flush
			refused++
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		acked++
		ans, _ := json.Marshal(proto.AgentEventsAnswer{V: 1, ServerTimeMs: now, TerminalAddress: "n1/" + push.Terminal,
			Received: uint64(len(push.Events)), Inserted: uint64(len(push.Events))})
		answer(200, ans)
	}))
	defer srv.Close()
	gw, _ := transport.ParseGateway(srv.URL, srv.Client())
	cs, err := agentobs.OpenCursorStore(filepath.Join(root, agentobs.CursorsFile))
	if err != nil {
		t.Fatal(err)
	}
	pusher, err := agentobs.NewPusher(agentobs.PusherConfig{Gateway: gw, Signer: signer, Primary: primPriv.Public().(ed25519.PublicKey), Cursors: cs,
		FlushInterval: time.Hour}) // only the executor's own flushes push
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	gitPath, _ := exec.LookPath("git")
	h := &procHerdr{}
	e, err := New(Config{
		WorkRoot: filepath.Join(root, "agent-work"), Node: "n1", BootID: signer.bootID,
		Capacities: map[string]int64{"agent_ccr": 1}, Engines: map[string]string{"ccr": engine},
		EngineHomes: map[string]string{"ccr": home}, Mirrors: fixedMirror{mirror}, Self: self,
		Path: filepath.Dir(gitPath) + ":/usr/bin:/bin", Herdr: h, PollInterval: 20 * time.Millisecond,
		Pusher: pusher, Cursors: cs,
	})
	if err != nil {
		t.Fatal(err)
	}
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "ccr", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}, PromptMode: "interactive"})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent, Cost: map[string]int64{"agent_ccr": 1}, Inputs: inputs}
	job, err := e.Start(g, resDir)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-job.Done():
	case <-time.After(60 * time.Second):
		t.Fatal("job did not finish")
	}
	mu.Lock()
	defer mu.Unlock()
	if refused < 2 || acked == 0 {
		t.Fatalf("pushes: %d refused, %d acknowledged", refused, acked)
	}
	if metaEarly {
		t.Fatal("the result was written before the gateway acknowledged the usage")
	}
	if pusher.Pending(LocalTerminalName(g.JobID)) != 0 {
		t.Fatal("usage still queued after the result")
	}
	if _, err := os.Stat(filepath.Join(resDir, result.MetaFile)); err != nil {
		t.Fatalf("no result after the acknowledgement: %v\n%s", err, h.out.String())
	}
}
