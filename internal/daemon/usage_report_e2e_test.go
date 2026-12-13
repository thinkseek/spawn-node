package daemon

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// agentEventBodies is every agent-events batch the fake gateway received.
func agentEventBodies(n *node) string {
	var b strings.Builder
	for _, s := range n.gw.Seen() {
		if s.Env.Path == proto.AgentEventsPath {
			b.Write(s.Body)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// runOneAgentJob runs one runtime-1 agent grant through the real daemon,
// executor and pusher against a fake gateway advertising (or not) the
// usage-report feature, and returns every agent-events body it received.
func runOneAgentJob(t *testing.T, advertise bool) string {
	t.Helper()
	hc := startMockDaemonHerdr(t)
	claudeBin := makePortableEngineScript(t, "claude")
	spec := []byte(`{"v":1,"name":"mac24","cell_id":"c0","labels":["darwin","arm64"],` +
		`"resources_total":{"cores":12,"mem_mb":65536,"disk_mb":500000},` +
		`"capacities_total":{"gate_sandbox":0,"agent_claude":2},"tmpfs_budget_mb":4096}`)
	n := newCustomAgentNode(t, spec, &Config{
		Sandbox:      "namespace",
		HerdrSocket:  hc.sock,
		AgentEngines: map[string]string{"claude": claudeBin},
	})
	job := "agent-0123456789abcdee"
	grantBytes, err := json.Marshal(map[string]any{
		"v":           1,
		"job_id":      job,
		"lease_epoch": 1,
		"node_id":     n.nodeID,
		"kind":        proto.JobKindAgent,
		"expires_ms":  n.gw.Now() + 60_000,
		"attempt":     2,
		"timeout_s":   300,
		"cost":        map[string]int64{"agent_claude": 1},
		"inputs": map[string]any{
			"engine": "claude", "terminal": "t-usage", "initial_prompt": "run",
			"turn_timeout_s": 300, "model": "claude-opus-5-5",
		},
		"env": map[string]string{}, "requires": map[string]string{},
		"artifact_urls": []proto.ArtifactURL{},
	})
	if err != nil {
		t.Fatal(err)
	}
	sg := n.gw.SignGrant(grantBytes)
	var mu sync.Mutex
	beats := 0
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		a := proto.Ack{NextBeatMs: 30, LeaseTTLS: 90}
		if advertise {
			a.Features = map[string]int64{proto.UsageReportCapability: 1}
		}
		mu.Lock()
		beats++
		// Grant on the second beat: the first answer's feature must have
		// been applied before the job can finish and report.
		if beats == 2 {
			a.Grants = []proto.SignedGrant{sg}
		}
		mu.Unlock()
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		if len(n.gw.Results()) > 0 {
			for _, p := range hb.LeaseResultsPending {
				a.AckedResults = append(a.AckedResults, p)
			}
		}
		return n.gw.Ack(a)
	}
	startAgentNode(n, func(o *Options) {
		o.SandboxSupported = func() bool { return false }
		o.ProbeHerdr = func(_ context.Context, sock string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Socket: sock, Generation: 1, Version: "herdr-0.9.0"}
		}
		o.ProbeEngine = func(_ context.Context, engine, bin string) agentexec.EngineProbeResult {
			return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: bin, Version: "claude 1.2.3"}
		}
		o.AgentEventPollInterval = 20 * time.Millisecond
	})
	eventually(t, 10*time.Second, "the agent result", func() bool { return len(n.gw.Results()) == 1 })
	return agentEventBodies(n)
}

// TestUsageReportReachesTheWireOnlyWhenAdvertised runs one agent job
// through the real daemon with and without the gateway's feature. An agy or
// runtime-1 run has no native usage: the report says so explicitly, and it
// is absent when the gateway advertises nothing (an old gateway, or one
// rolled back).
func TestUsageReportReachesTheWireOnlyWhenAdvertised(t *testing.T) {
	with := runOneAgentJob(t, true)
	if !strings.Contains(with, `"usage_report"`) {
		t.Fatalf("the new gateway received no usage report:\n%s", with)
	}
	if !strings.Contains(with, `"no_native_usage"`) {
		t.Fatalf("the report does not name why usage is missing:\n%s", with)
	}
	if !strings.Contains(with, `"attempt":2`) || !strings.Contains(with, `"requested_model":"claude-opus-5-5"`) {
		t.Fatalf("the report is not associated with the attempt and model:\n%s", with)
	}
	without := runOneAgentJob(t, false)
	if strings.Contains(without, `"usage_report"`) {
		t.Fatalf("a gateway that advertised nothing received a report:\n%s", without)
	}
}
