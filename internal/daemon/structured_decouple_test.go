package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/spec"
)

// Scheme B: with spawn-hc down, a jailed Linux node keeps the capacities of
// engines that can run the direct-pipe structured driver (claude/agy) and
// advertises structured-driver=1, while the herdr-bound agent_session pool
// and any non-structured engine pool are zeroed.
func TestEffectiveSpecStructuredSurvivesHerdrOutage(t *testing.T) {
	home := t.TempDir()
	base := &spec.Spec{V: 1, Name: "n", CellID: "c0",
		CapacitiesTotal: spec.Ordered[int64]{
			{K: "agent_claude", V: 2},
			{K: "agent_agy", V: 2},
			{K: "agent_gemini", V: 1},
			{K: "agent_session", V: 4},
		}}
	cfg := &Config{
		AgentEngines: map[string]string{
			"claude": "/usr/local/bin/claude",
			"agy":    "/usr/local/bin/agy",
			"gemini": "/usr/local/bin/gemini",
		},
		AgentEngineHomes: map[string]string{
			"claude": home,
			"agy":    home,
			"gemini": home,
		},
	}
	hp := func(context.Context, string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: false, Error: "socket missing"}
	}
	eng := func(_ context.Context, e, b string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: e, OK: true, Binary: b, Version: e + " 9.9"}
	}
	var notes []string
	eff, resolved := prepareEffectiveSpec(context.Background(), base, cfg, true, true, "bwrap 0.11.0", hp, eng, func(what, _ string) {
		notes = append(notes, what)
	})

	cap := func(k string) int64 {
		v, _ := eff.CapacitiesTotal.Get(k)
		return v
	}
	if cap("agent_claude") != 2 {
		t.Errorf("agent_claude = %d, want 2 (structured survives)", cap("agent_claude"))
	}
	if cap("agent_agy") != 2 {
		t.Errorf("agent_agy = %d, want 2 (structured survives)", cap("agent_agy"))
	}
	if cap("agent_gemini") != 0 {
		t.Errorf("agent_gemini = %d, want 0 (non-structured zeroed)", cap("agent_gemini"))
	}
	if cap("agent_session") != 0 {
		t.Errorf("agent_session = %d, want 0 (herdr PTY pool zeroed)", cap("agent_session"))
	}
	ver := func(k string) string { v, _ := eff.Versions.Get(k); return v }
	if ver("structured-driver") != "1" {
		t.Errorf("structured-driver = %q, want 1", ver("structured-driver"))
	}
	if ver(agentexec.AgentJailVersion) != "bwrap 0.11.0" {
		t.Errorf("agent-jail = %q", ver(agentexec.AgentJailVersion))
	}
	if ver("claude") != "claude 9.9" || ver("agy") != "agy 9.9" {
		t.Errorf("engine versions lost: claude=%q agy=%q", ver("claude"), ver("agy"))
	}
	if ver("spawn-hc") != "" {
		t.Errorf("spawn-hc version must be absent when probe fails: %q", ver("spawn-hc"))
	}
	if resolved["claude"] == "" || resolved["agy"] == "" {
		t.Errorf("resolved binaries missing: %+v", resolved)
	}
	if resolved["gemini"] != "" {
		t.Errorf("non-structured gemini must not resolve: %+v", resolved)
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "spawn-hc unavailable; zeroing non-structured agent_gemini") {
		t.Errorf("missing non-structured zero note; notes=%v", notes)
	}
}

// With spawn-hc healthy the historical behavior is unchanged: every probed
// engine keeps capacity and spawn-hc is versioned.
func TestEffectiveSpecHerdrHealthyUnchanged(t *testing.T) {
	home := t.TempDir()
	base := &spec.Spec{V: 1, Name: "n", CellID: "c0",
		CapacitiesTotal: spec.Ordered[int64]{{K: "agent_claude", V: 2}, {K: "agent_session", V: 4}}}
	cfg := &Config{
		AgentEngines:     map[string]string{"claude": "/usr/local/bin/claude"},
		AgentEngineHomes: map[string]string{"claude": home},
	}
	hp := func(context.Context, string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Version: "herdr-1.0"}
	}
	eng := func(_ context.Context, e, b string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: e, OK: true, Version: "claude 1"}
	}
	eff, _ := prepareEffectiveSpec(context.Background(), base, cfg, true, true, "bwrap 0.11.0", hp, eng, func(string, string) {})
	if v, _ := eff.CapacitiesTotal.Get("agent_claude"); v != 2 {
		t.Fatalf("agent_claude=%d want 2", v)
	}
	if v, _ := eff.CapacitiesTotal.Get("agent_session"); v != 4 {
		t.Fatalf("agent_session=%d want 4 (unchanged when herdr healthy)", v)
	}
	if got, _ := eff.Versions.Get("spawn-hc"); got != "herdr-1.0" {
		t.Fatalf("spawn-hc=%q", got)
	}
	if got, _ := eff.Versions.Get("structured-driver"); got != "1" {
		t.Fatalf("structured-driver=%q want 1", got)
	}
	// Guard the proto mapping the test relies on.
	if proto.StructuredDriverKind("agy") != "acp" || proto.StructuredDriverKind("claude") != "claude_stream" {
		t.Fatal("structured kind mapping changed")
	}
}
