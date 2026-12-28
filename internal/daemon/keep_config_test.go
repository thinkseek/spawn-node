package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/spec"
)

func TestLoadConfigKeepFieldsAndValidation(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg, err := LoadConfig(write("valid.json", `{"keep_agent_socket":"/run/user/1000/keep-agent/keep-agent.sock","keep_routes":{"claude":"claude-main","codex":"codex-pool"}}`))
	if err != nil || spec.ValidateKeepConfig(cfg.KeepAgentSocket, cfg.KeepRoutes) != nil || cfg.KeepAgentSocket != "/run/user/1000/keep-agent/keep-agent.sock" || cfg.KeepRoutes["claude"] != "claude-main" {
		t.Fatalf("valid keep config: cfg=%+v err=%v", cfg, err)
	}
	cfg2, err := LoadConfig(write("nosock.json", `{"keep_routes":{"claude":"claude-main"}}`))
	if err != nil || spec.ValidateKeepConfig(cfg2.KeepAgentSocket, cfg2.KeepRoutes) == nil {
		t.Fatalf("nosock config: err=%v validate=%v", err, spec.ValidateKeepConfig(cfg2.KeepAgentSocket, cfg2.KeepRoutes))
	}
	if _, err := LoadConfig(write("badroute.json", `{"keep_agent_socket":"/run/keep.sock","keep_routes":{"claude":"BAD ROUTE"}}`)); err == nil {
		t.Fatal("LoadConfig accepted bad route")
	}
}

// keep_route_skip_model_prefixes round-trips through the config JSON and
// rejects a prefix that is empty or holds whitespace, and a key that is
// not an engine name.
func TestLoadConfigKeepRouteSkipModelPrefixes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const body = `{"keep_agent_socket":"/run/keep.sock","keep_routes":{"claude":"claude-main"},` +
		`"keep_route_skip_model_prefixes":{"claude":["model_api/","ark/"]}}`
	cfg, err := LoadConfig(write("skip.json", body))
	if err != nil || !slices.Equal(cfg.KeepRouteSkipModelPrefixes["claude"], []string{"model_api/", "ark/"}) || spec.ValidateKeepConfig(cfg.KeepAgentSocket, cfg.KeepRoutes) != nil {
		t.Fatalf("skip config: prefixes=%v err=%v keep=%v", cfg.KeepRouteSkipModelPrefixes, err, spec.ValidateKeepConfig(cfg.KeepAgentSocket, cfg.KeepRoutes))
	}
	round, err := json.Marshal(cfg)
	if err != nil || !strings.Contains(string(round), `"keep_route_skip_model_prefixes":{"claude":["model_api/","ark/"]}`) {
		t.Fatalf("marshal = %s err=%v", round, err)
	}
	again := &Config{}
	if err := json.Unmarshal(round, again); err != nil || !reflect.DeepEqual(again.KeepRouteSkipModelPrefixes, cfg.KeepRouteSkipModelPrefixes) {
		t.Fatalf("round trip = %v err=%v", again.KeepRouteSkipModelPrefixes, err)
	}
	for _, tc := range []struct{ name, value, key string }{
		{"empty prefix", `{"claude":["model_api/",""]}`, "keep_route_skip_model_prefixes"},
		{"whitespace prefix", `{"claude":[" model_api/"]}`, "keep_route_skip_model_prefixes"},
		{"whitespace inside", `{"claude":["model api/"]}`, "keep_route_skip_model_prefixes"},
		{"not an engine", `{"Claude":["x"]}`, "keep_route_skip_model_prefixes"},
	} {
		var fe *FieldError
		_, err := LoadConfig(write(tc.name+".json", `{"keep_route_skip_model_prefixes":`+tc.value+`}`))
		if !errors.As(err, &fe) || fe.Key != tc.key || !strings.Contains(fe.Error(), "keep_route_skip_model_prefixes") {
			t.Errorf("%s: LoadConfig = %v, want a FieldError of %s", tc.name, err, tc.key)
		}
	}
	if cfg, err := LoadConfig(write("none.json", `{"keep_agent_socket":"/run/keep.sock","keep_routes":{"claude":"claude-main"}}`)); err != nil || cfg.KeepRouteSkipModelPrefixes != nil {
		t.Fatalf("config without the key: prefixes=%v err=%v", cfg.KeepRouteSkipModelPrefixes, err)
	}
}

func TestPrepareEffectiveSpecKeepRoutesWithoutStaticHomes(t *testing.T) {
	base := &spec.Spec{V: 1, Name: "n-keep", CellID: "c0", CapacitiesTotal: spec.Ordered[int64]{{K: "agent_claude", V: 2}}}
	cfg := &Config{KeepAgentSocket: "/run/user/1000/keep-agent/keep-agent.sock", KeepRoutes: map[string]string{"claude": "claude-main"}, AgentEngines: map[string]string{"claude": "/usr/local/bin/claude"}}
	eff, resolved := prepareEffectiveSpec(
		context.Background(), base, cfg, true, true, "bwrap 0.9.0",
		func(context.Context, string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Version: "herdr-0.9.5"}
		},
		func(_ context.Context, eng, bin string) agentexec.EngineProbeResult {
			return agentexec.EngineProbeResult{Engine: eng, OK: true, Binary: bin, Version: "claude 1.0"}
		},
		func(string, string) {},
	)
	capClaude, _ := eff.CapacitiesTotal.Get("agent_claude")
	rt, _ := eff.Versions.Get(agentexec.AgentRuntime)
	nat, _ := eff.Versions.Get(agentexec.NativeResumeClaudeCapability)
	if capClaude != 2 || rt != agentexec.AgentRuntimeVersion || nat != agentexec.NativeResumeVersion || resolved["claude"] != "/usr/local/bin/claude" {
		t.Fatalf("cap=%d rt=%q nat=%q resolved=%v", capClaude, rt, nat, resolved)
	}
}

func TestPrepareEffectiveSpecNativeResumeCapabilityGates(t *testing.T) {
	herdrOK := func(context.Context, string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Version: "herdr-0.9.5"}
	}
	engOK := func(_ context.Context, eng, bin string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: eng, OK: true, Binary: bin, Version: eng + " 1.0"}
	}
	staticHome := t.TempDir()
	cases := []struct {
		name    string
		base    *spec.Spec
		cfg     *Config
		jailVer string
		want    string
	}{
		{
			name:    "no jail",
			base:    &spec.Spec{V: 1, Name: "n", CellID: "c0", CapacitiesTotal: spec.Ordered[int64]{{K: "agent_claude", V: 1}}, Versions: spec.Ordered[string]{{K: agentexec.NativeResumeClaudeCapability, V: "1"}}},
			cfg:     &Config{KeepAgentSocket: "/run/keep.sock", KeepRoutes: map[string]string{"claude": "claude-main"}, AgentEngines: map[string]string{"claude": "/usr/local/bin/claude"}},
			jailVer: "",
			want:    "",
		},
		{
			name:    "static home without keep",
			base:    &spec.Spec{V: 1, Name: "n", CellID: "c0", CapacitiesTotal: spec.Ordered[int64]{{K: "agent_claude", V: 1}}},
			cfg:     &Config{AgentEngineHomes: map[string]string{"claude": staticHome}, AgentEngines: map[string]string{"claude": "/usr/local/bin/claude"}},
			jailVer: "bwrap 0.9.0",
			want:    "",
		},
		{
			name:    "non-claude engine with keep and jail",
			base:    &spec.Spec{V: 1, Name: "n", CellID: "c0", CapacitiesTotal: spec.Ordered[int64]{{K: "agent_codex", V: 1}}},
			cfg:     &Config{KeepAgentSocket: "/run/keep.sock", KeepRoutes: map[string]string{"codex": "codex-main"}, AgentEngines: map[string]string{"codex": "/usr/local/bin/codex"}},
			jailVer: "bwrap 0.9.0",
			want:    "",
		},
		{
			name:    "claude with keep and jail",
			base:    &spec.Spec{V: 1, Name: "n", CellID: "c0", CapacitiesTotal: spec.Ordered[int64]{{K: "agent_claude", V: 1}}},
			cfg:     &Config{KeepAgentSocket: "/run/keep.sock", KeepRoutes: map[string]string{"claude": "claude-main"}, AgentEngines: map[string]string{"claude": "/usr/local/bin/claude"}},
			jailVer: "bwrap 0.9.0",
			want:    agentexec.NativeResumeVersion,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eff, _ := prepareEffectiveSpec(context.Background(), tc.base, tc.cfg, true, true, tc.jailVer, herdrOK, engOK, func(string, string) {})
			got, _ := eff.Versions.Get(agentexec.NativeResumeClaudeCapability)
			if got != tc.want {
				t.Fatalf("%s = %q, want %q", agentexec.NativeResumeClaudeCapability, got, tc.want)
			}
		})
	}
}
