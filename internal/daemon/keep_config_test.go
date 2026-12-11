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
	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte(`{
		"keep_agent_socket": "/run/user/1000/keep-agent/keep-agent.sock",
		"keep_routes": {"claude": "claude-main", "codex": "codex-pool"}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(validPath)
	if err != nil {
		t.Fatalf("LoadConfig valid: %v", err)
	}
	if err := cfg.ValidateKeep(); err != nil {
		t.Fatalf("ValidateKeep valid: %v", err)
	}
	if cfg.KeepAgentSocket != "/run/user/1000/keep-agent/keep-agent.sock" || cfg.KeepRoutes["claude"] != "claude-main" {
		t.Fatalf("unexpected keep config: %+v", cfg)
	}

	// keep_routes without keep_agent_socket loads (allowing flag/env override)
	// but fails ValidateKeep until socket is supplied.
	noSockPath := filepath.Join(dir, "nosock.json")
	if err := os.WriteFile(noSockPath, []byte(`{"keep_routes": {"claude": "claude-main"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadConfig(noSockPath)
	if err != nil {
		t.Fatalf("LoadConfig nosock: %v", err)
	}
	if err := cfg2.ValidateKeep(); err == nil {
		t.Fatal("ValidateKeep without socket succeeded, want error")
	}

	// Bad route name fails LoadConfig immediately.
	badRoutePath := filepath.Join(dir, "badroute.json")
	if err := os.WriteFile(badRoutePath, []byte(`{"keep_agent_socket": "/run/keep.sock", "keep_routes": {"claude": "BAD ROUTE"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(badRoutePath); err == nil {
		t.Fatal("LoadConfig bad route succeeded, want error")
	}
}

func TestPrepareEffectiveSpecKeepRoutesWithoutStaticHomes(t *testing.T) {
	base := &spec.Spec{
		V:               1,
		Name:            "n-keep",
		CellID:          "c0",
		CapacitiesTotal: spec.Ordered[int64]{{K: "agent_claude", V: 2}},
	}
	cfg := &Config{
		KeepAgentSocket: "/run/user/1000/keep-agent/keep-agent.sock",
		KeepRoutes:      map[string]string{"claude": "claude-main"},
		AgentEngines:    map[string]string{"claude": "/usr/local/bin/claude"},
	}
	eff, resolved := prepareEffectiveSpec(
		context.Background(),
		base,
		cfg,
		true,
		true,
		"bwrap 0.9.0",
		func(context.Context, string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Version: "herdr-0.9.5"}
		},
		func(_ context.Context, eng, bin string) agentexec.EngineProbeResult {
			return agentexec.EngineProbeResult{Engine: eng, OK: true, Binary: bin, Version: "claude 1.0"}
		},
		func(string, string) {},
	)
	capClaude, _ := eff.CapacitiesTotal.Get("agent_claude")
	if capClaude != 2 {
		t.Fatalf("agent_claude capacity = %d, want 2 (Keep route satisfies runtime-2 home)", capClaude)
	}
	if rt, _ := eff.Versions.Get(agentexec.AgentRuntime); rt != agentexec.AgentRuntimeVersion {
		t.Fatalf("agent-runtime = %q, want %q", rt, agentexec.AgentRuntimeVersion)
	}
	if resolved["claude"] != "/usr/local/bin/claude" {
		t.Fatalf("resolved claude = %q", resolved["claude"])
	}
}
