package agentexec_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

// The engine binary is taken with the slot: a reload (UpdateEngines) after
// admission never pairs the old admission with the new binary; the next
// grant gets the new one.
func TestEngineBinarySnapshotAtReservation(t *testing.T) {
	argv0 := make(chan string, 2)
	release := make(chan struct{})
	api := &scriptedHerdrAPI{
		getFn: func(int, string) (agentobs.HerdrTerminalInfo, error) {
			z := 0
			return agentobs.HerdrTerminalInfo{Exit: &z}, nil
		},
		runFn: func(req agentexec.RunTerminalReq) (string, error) {
			argv0 <- req.Argv[0]
			<-release
			return "", errors.New("scripted: no terminal")
		},
	}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:     t.TempDir(),
		Capacities:   map[string]int64{"agent_claude": 2},
		Engines:      map[string]string{"claude": "/opt/old/claude"},
		Herdr:        api,
		PollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var jobs []interface{ Done() <-chan struct{} }
	start := func(id string) {
		t.Helper()
		j, err := exec.Start(&proto.Grant{
			V: 1, JobID: id, LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
			Cost:   map[string]int64{"agent_claude": 1},
			Inputs: json.RawMessage(`{"engine":"claude","terminal":"` + id + `"}`),
		}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		jobs = append(jobs, j)
	}
	start("agent-snap1")
	exec.UpdateEngines(map[string]string{"claude": "/opt/new/claude"}) // reload right after admission
	start("agent-snap2")
	// Registered after the result dirs, so it runs before they go.
	t.Cleanup(func() {
		close(release)
		// The failed terminal.run is ambiguous and this spawn-hc cannot
		// list panes by label: stop waiting for a confirmation.
		exec.Close()
		for _, j := range jobs {
			<-j.Done()
		}
	})
	got := map[string]bool{}
	for range 2 {
		select {
		case a := <-argv0:
			got[a] = true
		case <-time.After(5 * time.Second):
			t.Fatal("terminal.run not called")
		}
	}
	if !got["/opt/old/claude"] || !got["/opt/new/claude"] {
		t.Fatalf("launched %v, want the first grant on the old binary and the second on the new", got)
	}
}
