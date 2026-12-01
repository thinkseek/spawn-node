package agentexec

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

// Review round 12 (P2-2): spawn-hc reporting the pane ended with both an
// exit code and a signal is a conflicting outcome: neither is believed,
// the run is sandbox_failed (no usage.acked, no agent_return); a kill
// reason (timed_out) still stands.
func TestRuntime2ConflictingExitAndSignalIsNoOutcome(t *testing.T) {
	n := func(v int) *int { return &v }
	for name, end := range map[string]agentobs.HerdrTerminalInfo{
		"exit 0 signal 129": {State: "finished", Exit: n(0), Signal: n(129)},
		"exit 0 signal 9":   {State: "finished", Exit: n(0), Signal: n(9)},
	} {
		t.Run(name, func(t *testing.T) {
			meta, acked := r2End(t, end)
			if !strings.Contains(meta, `"exit_code":null`) || !strings.Contains(meta, `"signal":null`) ||
				!strings.Contains(meta, `"wrapper_error":"sandbox_failed"`) || strings.Contains(meta, `"agent_return"`) || acked {
				t.Fatalf("acked=%v meta=%s", acked, meta)
			}
		})
	}
	t.Run("timed_out", func(t *testing.T) {
		r2EngineExtra = `sleep 3`
		r2Grant = func(g *proto.Grant) { g.TimeoutS = 1 }
		t.Cleanup(func() { r2EngineExtra, r2Grant = "", nil })
		meta, acked := r2End(t, agentobs.HerdrTerminalInfo{State: "finished", Exit: n(0), Signal: n(9)})
		if !strings.Contains(meta, `"timed_out":true`) || strings.Contains(meta, `"wrapper_error"`) ||
			!strings.Contains(meta, `"exit_code":null`) || !strings.Contains(meta, `"signal":null`) || acked {
			t.Fatalf("acked=%v meta=%s", acked, meta)
		}
	})
}

// Review round 12 (P2-3): a persisted meta.json upstream would refuse (an
// explicit empty wrapper_error, a negative duration, stdout_bytes over
// log_bytes, a log digest that is not hex) is no result: recovery rebuilds
// it from the acknowledged hand-back.
func TestPersistedResultFullValidateParity(t *testing.T) {
	logText := []byte("done\n")
	sum := proto.SHA256Hex(logText)
	line := func(extra string) string {
		return `{"v":1,"job_id":"agent-0123456789","lease_epoch":2,"exit_code":0,"signal":null,"timed_out":false,"self_fenced":false,` +
			`"seconds":0,"verdict_raw":null,"stdout_bytes":5,"log_bytes":5,"log_sha256":"` + sum + `"` + extra + `}`
	}
	for name, body := range map[string]string{
		"empty wrapper_error": line(`,"wrapper_error":""`),
		"negative seconds":    strings.Replace(line(""), `"seconds":0`, `"seconds":-1`, 1),
		"stdout over log":     strings.Replace(line(""), `"stdout_bytes":5`, `"stdout_bytes":6`, 1),
		"digest upper":        strings.Replace(line(""), sum, strings.ToUpper(sum), 1),
		"v 2":                 strings.Replace(line(""), `"v":1`, `"v":2`, 1),
		// Review round 13 (P2-1): a verdict over 64 KiB.
		"verdict over 64 KiB": strings.Replace(line(""), `"verdict_raw":null`, `"verdict_raw":"`+strings.Repeat("v", result.MaxVerdict+1)+`"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			resDir, jobDir := t.TempDir(), t.TempDir()
			_ = os.WriteFile(filepath.Join(resDir, result.MetaFile), []byte(body), 0o600)
			_ = os.WriteFile(filepath.Join(resDir, "log"), logText, 0o600)
			if _, ok := PersistedResult(resDir, "agent-0123456789", 2); ok {
				t.Fatal("an invalid persisted result counted")
			}
			base := strings.Repeat("a", 40)
			inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
			g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent, Inputs: inputs}
			_ = os.MkdirAll(OutDir(jobDir), 0o700)
			exit := 7
			b, _ := json.Marshal(Handoff{EngineExit: &exit, Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex})
			_ = os.WriteFile(filepath.Join(OutDir(jobDir), HandoffFile), b, 0o600)
			if err := markUsageAcked(jobDir); err != nil {
				t.Fatal(err)
			}
			if code, err := RecoverHandBack(jobDir, resDir, g, result.Env{}); err != nil || code != 7 {
				t.Fatalf("recover: %d %v", code, err)
			}
			if m, err := result.ReadMeta(resDir); err != nil || m.Validate() != nil {
				t.Fatalf("rebuilt meta %+v %v", m, err)
			}
		})
	}
	// The same line, valid, counts.
	resDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(resDir, result.MetaFile), []byte(line("")), 0o600)
	_ = os.WriteFile(filepath.Join(resDir, "log"), logText, 0o600)
	if code, ok := PersistedResult(resDir, "agent-0123456789", 2); !ok || code != 0 {
		t.Fatalf("a valid persisted result: %d %v", code, ok)
	}
}

// Review round 12 (P2-4): an engine home the operator names through a
// symlink is tailed under the home it resolves to: the run's usage is
// read and acknowledged as for a plain home.
func TestRuntime2SymlinkedHomeUsageDelivered(t *testing.T) {
	r2Config = func(c *Config) {
		home := c.EngineHomes["claude"]
		alias := filepath.Join(t.TempDir(), "claude-home")
		if err := os.Symlink(home, alias); err != nil {
			t.Fatal(err)
		}
		c.EngineHomes = map[string]string{"claude": alias}
	}
	t.Cleanup(func() { r2Config = nil })
	var gw r2Gateway
	usage := false
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		for _, e := range push.Events {
			usage = usage || strings.Contains(e.SourceEventID, ":usage:")
		}
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if !usage || !gw.acked || !strings.Contains(meta, `"agent_return"`) {
		t.Fatalf("usage=%v acked=%v meta=%s", usage, gw.acked, meta)
	}
}

// unjailHerdr records the jailed argv spawn-hc is asked to run, then runs
// only its command (what follows "--"): bwrap itself is not run here.
type unjailHerdr struct {
	*procHerdr
	mu   sync.Mutex
	argv []string
}

func (h *unjailHerdr) RunTerminal(ctx context.Context, req RunTerminalReq) (string, error) {
	h.mu.Lock()
	h.argv = slices.Clone(req.Argv)
	h.mu.Unlock()
	if i := slices.Index(req.Argv, "--"); i >= 0 {
		req.Argv = req.Argv[i+1:]
	}
	return h.procHerdr.RunTerminal(ctx, req)
}

// Review round 13 (P1-6): a jailed runtime-2 launch clears spawn-hc's
// environment and sets the job's own (its markers, HOME, git identity,
// PATH) with --setenv, before the command.
func TestRuntime2JailedLaunchSetsJobEnvironment(t *testing.T) {
	var h *unjailHerdr
	r2Wrap = func(p *procHerdr) HerdrAPI { h = &unjailHerdr{procHerdr: p}; return h }
	r2Config = func(c *Config) {
		state := t.TempDir()
		empty, emptyDir := filepath.Join(state, "empty"), filepath.Join(state, "empty.d")
		if err := EnsureEmptyFile(empty); err != nil {
			t.Fatal(err)
		}
		if err := EnsureEmptyDir(emptyDir); err != nil {
			t.Fatal(err)
		}
		c.Jail = &Jail{Bwrap: "/usr/bin/bwrap", Empty: empty, EmptyDir: emptyDir}
	}
	t.Cleanup(func() { r2Wrap, r2Config = nil, nil })
	var gw r2Gateway
	runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	h.mu.Lock()
	argv := h.argv
	h.mu.Unlock()
	end := slices.Index(argv, "--")
	clear := slices.Index(argv, "--clearenv")
	if end < 0 || clear < 0 || clear > end {
		t.Fatalf("no --clearenv before the command: %q", argv)
	}
	set := map[string]string{}
	for i := clear; i+2 < end; i++ {
		if argv[i] == "--setenv" {
			set[argv[i+1]] = argv[i+2]
		}
	}
	for _, k := range []string{"SPAWN_JOB_ID", "SPAWN_AGENT_TERMINAL", "HOME", "PATH", "GIT_AUTHOR_NAME", "TMPDIR"} {
		if set[k] == "" {
			t.Errorf("--setenv %s missing: %q", k, argv[clear:end])
		}
	}
}
