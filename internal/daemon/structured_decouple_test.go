package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/spec"
)

func TestEffectiveSpecStructuredSurvivesHerdrOutage(t *testing.T) {
	home := t.TempDir()
	base := &spec.Spec{V: 1, Name: "n", CellID: "c0", CapacitiesTotal: spec.Ordered[int64]{
		{K: "agent_claude", V: 2}, {K: "agent_agy", V: 2}, {K: "agent_gemini", V: 1}, {K: "agent_session", V: 4},
	}}
	cfg := &Config{
		AgentEngines:     map[string]string{"claude": "/usr/local/bin/claude", "agy": "/usr/local/bin/agy", "gemini": "/usr/local/bin/gemini"},
		AgentEngineHomes: map[string]string{"claude": home, "agy": home, "gemini": home},
	}
	eng := func(_ context.Context, e, b string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: e, OK: true, Binary: b, Version: e + " 9.9"}
	}
	var notes []string
	eff, res := prepareEffectiveSpec(context.Background(), base, cfg, true, true, "bwrap 0.11.0",
		func(context.Context, string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: false, Error: "socket missing"}
		}, eng, func(what, _ string) { notes = append(notes, what) })

	capOf := func(s *spec.Spec, k string) int64 { v, _ := s.CapacitiesTotal.Get(k); return v }
	verOf := func(s *spec.Spec, k string) string { v, _ := s.Versions.Get(k); return v }
	if capOf(eff, "agent_claude") != 2 || capOf(eff, "agent_agy") != 2 || capOf(eff, "agent_gemini") != 0 || capOf(eff, "agent_session") != 0 {
		t.Fatalf("unexpected outage capacities: %+v", eff.CapacitiesTotal)
	}
	if verOf(eff, "structured-driver") != "1" || verOf(eff, "claude") != "claude 9.9" || verOf(eff, "agy") != "agy 9.9" || verOf(eff, "spawn-hc") != "" {
		t.Fatalf("unexpected outage versions: %+v", eff.Versions)
	}
	if res["claude"] == "" || res["agy"] == "" || res["gemini"] != "" {
		t.Fatalf("unexpected resolved binaries: %+v", res)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "spawn-hc unavailable; zeroing non-structured agent_gemini") {
		t.Fatalf("missing non-structured zero note: %v", notes)
	}

	// Healthy spawn-hc keeps historical behavior for all pools and versions.
	effOK, _ := prepareEffectiveSpec(context.Background(), base, cfg, true, true, "bwrap 0.11.0",
		func(context.Context, string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Version: "herdr-1.0"}
		}, eng, func(string, string) {})
	if capOf(effOK, "agent_claude") != 2 || capOf(effOK, "agent_session") != 4 || capOf(effOK, "agent_gemini") != 1 {
		t.Fatalf("unexpected healthy capacities: %+v", effOK.CapacitiesTotal)
	}
	if verOf(effOK, "spawn-hc") != "herdr-1.0" || verOf(effOK, "structured-driver") != "1" {
		t.Fatalf("unexpected healthy versions: %+v", effOK.Versions)
	}
	if proto.StructuredDriverKind("agy") != "acp" || proto.StructuredDriverKind("claude") != "claude_stream" {
		t.Fatal("structured kind mapping changed")
	}
}
