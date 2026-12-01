//go:build linux

package agentexec_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
)

// bwrapUsable skips unless this host runs unprivileged bubblewrap.
func bwrapUsable(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap not installed")
	}
	if out, err := exec.Command(bin, "--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "--proc", "/proc", "true").CombinedOutput(); err != nil {
		t.Skipf("bwrap cannot create namespaces here: %v: %s", err, out)
	}
	return bin
}

// An engine a job starts on a bwrap node cannot open the node's key file,
// list its CAS, read a host credential under $HOME or a hidden file, or
// write outside its work directory and its own state; it can use those
// two (spawn-node#25). The argv is exactly the one handed to spawn-hc,
// executed as spawn-hc would.
func TestBwrapEngineCannotReadNodeSecrets(t *testing.T) {
	bwrap := bwrapUsable(t)
	// Outside /tmp, which the sandbox empties anyway: only the masks hide
	// the CAS and the secret file here, as on a node whose CAS is on a
	// data disk.
	base, err := os.MkdirTemp("/var/tmp", "spawn-jail-")
	if err != nil {
		t.Skipf("no /var/tmp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home")
	state := filepath.Join(home, ".spawn-node", "state")
	cas := filepath.Join(base, "cas")
	secret := filepath.Join(base, "pg.pass")
	workRoot := filepath.Join(base, "work")
	for _, d := range []string{state, cas, workRoot, filepath.Join(home, ".ssh"), filepath.Join(home, ".claude", "projects")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(state, "node.key"):                    "NODE-KEY-SECRET",
		filepath.Join(cas, "blob"):                          "CAS-BLOB",
		filepath.Join(home, ".ssh", "id_ed25519"):           "SSH-KEY-SECRET",
		filepath.Join(home, ".claude", ".credentials.json"): "ENGINE-LOGIN",
		secret: "PG-PASSWORD-SECRET",
	}
	for p, c := range files {
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The engine: report what it can reach, one fact per line.
	engine := makeFakeEngineBin(t, "claude", `
probe() { if out=$(eval "$2" 2>/dev/null); then echo "$1 ok $out"; else echo "$1 denied"; fi; }
probe key "cat '`+filepath.Join(state, "node.key")+`'"
probe cas "ls -A '`+cas+`'"
probe ssh "cat '`+filepath.Join(home, ".ssh", "id_ed25519")+`'"
probe secret "cat '`+secret+`'"
probe login "cat '`+filepath.Join(home, ".claude", ".credentials.json")+`'"
probe transcript "echo line > '`+filepath.Join(home, ".claude", "projects", "t.jsonl")+`'"
probe work "echo done > \"\$PWD/out\""
probe state-write "touch '`+filepath.Join(state, "planted")+`'"
probe usr-write "touch /usr/spawn-planted"
probe home-write "touch '`+filepath.Join(home, ".bashrc-planted")+`'"
`)

	var req agentexec.RunTerminalReq
	api := &scriptedHerdrAPI{
		runFn: func(r agentexec.RunTerminalReq) (string, error) { req = r; return "a-x", nil },
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			z := 0
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: false, Exit: &z}, nil
		},
	}
	ex, err := agentexec.New(agentexec.Config{
		Confinement:    agentexec.Bwrap{Bin: bwrap, Hide: []string{state, cas, secret}},
		ForbiddenRoots: []string{state, cas},
		WorkRoot:       workRoot, Home: home,
		Capacities: map[string]int64{"agent_claude": 1},
		Engines:    map[string]string{"claude": engine}, Herdr: api,
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := ex.Start(agentGrant("agent-jail01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	<-job.Done()
	if len(req.Argv) == 0 {
		t.Fatal("spawn-hc was asked to start nothing")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
	cmd.Dir = req.Cwd
	for k, v := range req.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	sort.Strings(cmd.Env)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("confined engine: %v\n%s", err, out)
	}
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		k, v, _ := strings.Cut(l, " ")
		got[k] = v
	}
	for k, want := range map[string]string{
		"key":         "denied",
		"cas":         "ok ",
		"ssh":         "denied",
		"secret":      "denied", // /dev/null on a nodev bind: not even openable
		"login":       "ok ENGINE-LOGIN",
		"transcript":  "ok ",
		"work":        "ok ",
		"state-write": "denied",
		"usr-write":   "denied",
	} {
		if got[k] != want {
			t.Errorf("%s: %q, want %q\n%s", k, got[k], want, out)
		}
	}
	for _, leak := range []string{"NODE-KEY-SECRET", "CAS-BLOB", "SSH-KEY-SECRET", "PG-PASSWORD-SECRET"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("the engine read %s:\n%s", leak, out)
		}
	}
	// The engine's writes that matter land on the host; the rest vanish.
	if b, err := os.ReadFile(filepath.Join(req.Cwd, "out")); err != nil || string(b) != "done\n" {
		t.Errorf("work dir write: %q %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(home, ".claude", "projects", "t.jsonl")); err != nil || string(b) != "line\n" {
		t.Errorf("transcript write: %q %v", b, err)
	}
	for _, p := range []string{filepath.Join(state, "planted"), filepath.Join(home, ".bashrc-planted")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("the engine planted %s on the host", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(state, "node.key")); string(b) != "NODE-KEY-SECRET" {
		t.Errorf("node.key changed: %q", b)
	}
}
