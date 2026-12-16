package agentexec

import (
	"testing"

	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func TestParkLendsOnlyEngineSlot(t *testing.T) {
	e, _ := New(Config{Capacities: map[string]int64{"agent_claude": 1, "agent_session": 2}})
	defer e.Close()
	cost := map[string]int64{"agent_claude": 1, "agent_session": 1}
	ch, _, err := e.reserve(cost, "claude")
	mustOK(t, err)
	g := &proto.Grant{JobID: "job", LeaseEpoch: 1}
	j := e.newJob(g, proto.AgentGrantInputs{Engine: "claude", StructuredDriver: true}, "", "", ch, "")
	defer j.cancel()
	running := []leases.Held{{JobEpoch: proto.JobEpoch{JobID: "job", LeaseEpoch: 1}, Cost: cost}}
	j.engineSlot(t.Context(), true)
	if w := e.Withheld(running); w["agent_claude"] != -1 || w["agent_session"] != 0 {
		t.Fatal(w)
	}
	other, _, err := e.reserve(cost, "claude")
	mustOK(t, err)
	e.release(other)
	j.engineSlot(t.Context(), false)
	if e.Withheld(running)["agent_claude"] != 0 || e.used["agent_claude"] != 1 {
		t.Fatal("slot not restored")
	}
}
