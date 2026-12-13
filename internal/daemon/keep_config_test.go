package daemon

import (
	"context"
	"os"
	"path/filepath"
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
	if err != nil || cfg.ValidateKeep() != nil || cfg.KeepAgentSocket != "/run/user/1000/keep-agent/keep-agent.sock" || cfg.KeepRoutes["claude"] != "claude-main" {
		t.Fatalf("valid keep config: cfg=%+v err=%v", cfg, err)
	}
	cfg2, err := LoadConfig(write("nosock.json", `{"keep_routes":{"claude":"claude-main"}}`))
	if err != nil || cfg2.ValidateKeep() == nil {
		t.Fatalf("nosock config: err=%v validate=%v", err, cfg2.ValidateKeep())
	}
	if _, err := LoadConfig(write("badroute.json", `{"keep_agent_socket":"/run/keep.sock","keep_routes":{"claude":"BAD ROUTE"}}`)); err == nil {
		t.Fatal("LoadConfig accepted bad route")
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
