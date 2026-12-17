package agentexec

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func TestKeepRouteFor(t *testing.T) {
	prefixes := map[string][]string{"claude": {"model_api/", "ark/"}}
	routes := map[string]string{"claude": "claude-main", "codex": "codex-main"}
	cfg := Config{KeepRoutes: routes, KeepRouteSkipModelPrefixes: prefixes}
	e := &Executor{cfg: cfg}
	for _, tc := range []struct {
		name, engine, model, want string
	}{
		{"matching prefix", "claude", "model_api/seed-serving-dev-test-20261128", ""},
		{"second prefix", "claude", "ark/ark-v3", ""},
		{"prefix must start the model", "claude", "claude-opus-5-5[model_api/]", "claude-main"},
		{"other model keeps the route", "claude", "claude-opus-5-5", "claude-main"},
		{"empty model keeps the route", "claude", "", "claude-main"},
		{"engine without skips", "codex", "model_api/x", "codex-main"},
		{"engine without route", "agy", "claude-opus-5-5", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := e.keepRouteFor(tc.engine, tc.model); got != tc.want {
				t.Fatalf("keepRouteFor(%q, %q) = %q, want %q", tc.engine, tc.model, got, tc.want)
			}
		})
	}
	for _, prefix := range []string{"", " ", "model_api/ ", "\tmodel_api/", "model api/", "\n"} {
		if ValidKeepRouteSkipPrefix(prefix) {
			t.Errorf("ValidKeepRouteSkipPrefix(%q) = true", prefix)
		}
	}
	if !ValidKeepRouteSkipPrefix("model_api/") {
		t.Error("ValidKeepRouteSkipPrefix(model_api/) = false")
	}
}

// New copies the skip prefixes: a caller editing its Config afterwards
// changes no running job's route.
func TestNewClonesKeepRouteSkipModelPrefixes(t *testing.T) {
	cfg := Config{
		KeepRoutes:                 map[string]string{"claude": "claude-main"},
		KeepRouteSkipModelPrefixes: map[string][]string{"claude": {"model_api/"}},
	}
	e, err := New(cfg)
	mustOK(t, err)
	t.Cleanup(e.Close)
	cfg.KeepRouteSkipModelPrefixes["claude"][0] = "claude-"
	cfg.KeepRouteSkipModelPrefixes["codex"] = []string{""}
	if got := e.keepRouteFor("claude", "claude-opus-5-5"); got != "claude-main" {
		t.Fatalf("route after the caller's edit = %q, want claude-main", got)
	}
	if got := e.keepRouteFor("codex", "codex"); got != "" {
		t.Fatalf("codex route after the caller's edit = %q, want \"\"", got)
	}
}

// An engine with a Keep route and a pinned home: a model under a skip
// prefix runs on the pinned home with no lease, the engine's other models
// still lease through Keep, and a skipped model with no home is refused.
func TestKeepRouteSkipModelPrefixes(t *testing.T) {
	srv, zero := startFakeKeepServer(t), 0
	srv.nextLease, srv.nextKey = KeepLease{LeaseID: "lease-opus-1", Kind: "claude_proxy", BaseURL: "https://relay.test/ant"}, "sk-ant-synth-1"
	homeDir := t.TempDir()
	pin, err := PinHome(homeDir)
	mustOK(t, err)
	t.Cleanup(pin.Close)
	herdr := &scriptHerdr{screen: "ok\n", exitCode: &zero}
	ex := newKeepExec(t, srv, herdr, "claude", "claude-main", func(c *Config) {
		c.EngineHomes, c.HomePins = map[string]string{"claude": homeDir}, map[string]HomePin{"claude": pin}
		c.KeepRouteSkipModelPrefixes = map[string][]string{"claude": {"model_api/"}}
	})
	grant := func(jobID, model string) *proto.Grant {
		raw, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Model: model, PromptMode: "interactive", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)}})
		return &proto.Grant{V: 1, JobID: jobID, LeaseEpoch: 1, Kind: proto.JobKindAgent, Cost: map[string]int64{"agent_claude": 1}, Inputs: raw}
	}
	run := func(jobID, model string) leases.Job {
		t.Helper()
		job, err := ex.Start(grant(jobID, model), filepath.Join(t.TempDir(), "res"))
		mustOK(t, err)
		<-job.Done()
		return job
	}
	if job := run("job-model-api", "model_api/seed-serving-dev-test-20261128"); job.(*Job).r2.keep != nil {
		t.Fatal("a model under a skip prefix leased through Keep")
	}
	if home := herdr.req.Env["HOME"]; home != homeDir {
		t.Fatalf("skipped model HOME = %q, want the pinned engine home %q", home, homeDir)
	}
	if _, has := herdr.req.Env["ANTHROPIC_AUTH_TOKEN"]; has || len(srv.leaseRoutes) != 0 {
		t.Fatalf("skipped model touched Keep: leases=%v", srv.leaseRoutes)
	}
	run("job-opus", "claude-opus-5-5")
	if !slices.Equal(srv.leaseRoutes, []string{"claude-main"}) || !slices.Equal(srv.releasedIDs, []string{"lease-opus-1"}) {
		t.Fatalf("other model's leases = %v, released = %v; want one lease of claude-main", srv.leaseRoutes, srv.releasedIDs)
	}
	if home := herdr.req.Env["HOME"]; home == "" || home == homeDir {
		t.Fatalf("Keep model HOME = %q, want the lease's isolated home", home)
	}

	bare := newKeepExec(t, srv, &scriptHerdr{screen: "ok\n", exitCode: &zero}, "claude", "claude-main", func(c *Config) {
		c.KeepRouteSkipModelPrefixes = map[string][]string{"claude": {"model_api/"}}
	})
	if job, err := bare.Start(grant("job-no-home", "model_api/x"), filepath.Join(t.TempDir(), "res")); !errors.Is(err, heartbeat.ErrRefused) || !strings.Contains(err.Error(), string(proto.UnreadyExecutorMissing)) || job != nil {
		t.Fatalf("skipped model without an engine home: job=%v err=%v", job, err)
	}
	if len(srv.leaseRoutes) != 1 {
		t.Fatalf("refused job leased through Keep: %v", srv.leaseRoutes)
	}
}
