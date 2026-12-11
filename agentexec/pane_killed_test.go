package agentexec

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

// endedPaneHerdr is spawn-hc with a pane it does not run here: terminal.run
// answers with an address, terminal.get reports the pane ended as end, and
// nothing ever hands work back (out/handoff.json is never written).
type endedPaneHerdr struct {
	*procHerdr
	end agentobs.HerdrTerminalInfo
}

func (h *endedPaneHerdr) RunTerminal(context.Context, RunTerminalReq) (string, error) {
	return "a-ended", nil
}

func (h *endedPaneHerdr) KillTerminal(context.Context, string) error { return nil }

func (h *endedPaneHerdr) GetTerminal(_ context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	end := h.end
	end.Address = addr
	return end, nil
}

// r2PaneEnd runs one runtime-2 job whose pane spawn-hc reports ended as end
// and that hands nothing back; it returns the metadata and whether
// usage.acked was written.
func r2PaneEnd(t *testing.T, end agentobs.HerdrTerminalInfo) (result.Meta, bool) {
	t.Helper()
	r2Wrap = func(p *procHerdr) HerdrAPI { return &endedPaneHerdr{procHerdr: p, end: end} }
	t.Cleanup(func() { r2Wrap = nil })
	var gw r2Gateway
	meta, _, _ := runR2WithGateway(t, &gw, func(w http.ResponseWriter, push proto.AgentEventsPush, sign func(int, []byte), _ func(int, string)) {
		ackPush(push, sign)
	})
	gw.mu.Lock()
	defer gw.mu.Unlock()
	var m result.Meta
	if err := json.Unmarshal([]byte(meta), &m); err != nil {
		t.Fatalf("meta %q: %v", meta, err)
	}
	return m, gw.acked
}

// An agent pane an external terminal.kill ended (spawn-hc's "killed"
// reason, the plane's signal, no exit code) hands nothing back, and no
// Cancel of the executor's own ended it: the result says pane_killed, its
// signal stands, and the kill is never flattened into sandbox_failed.
func TestRuntime2KilledPaneIsPaneKilled(t *testing.T) {
	one := 1
	m, _ := r2PaneEnd(t, agentobs.HerdrTerminalInfo{State: "finished", Reason: "killed", Signal: &one})
	if m.WrapperError != result.WrapPaneKilled || m.ExitCode != nil || m.Signal == nil || *m.Signal != 1 ||
		m.AgentReturn != nil || m.AgentHandoff != nil || m.TimedOut || m.SelfFenced {
		t.Fatalf("meta = %+v", m)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("meta invalid: %v", err)
	}
}

// A pane spawn-hc reported lost (holder_lost), or one that exited on its
// own and handed nothing back, is still sandbox_failed: only the external
// kill is pane_killed.
func TestRuntime2OtherEndsWithoutHandBackStaySandboxFailed(t *testing.T) {
	three := 3
	for name, end := range map[string]agentobs.HerdrTerminalInfo{
		"holder_lost":        {State: "finished", Reason: "holder_lost"},
		"exit, no hand-back": {State: "finished", Exit: &three},
	} {
		t.Run(name, func(t *testing.T) {
			m, acked := r2PaneEnd(t, end)
			if m.WrapperError != result.WrapSandboxFailed || m.AgentReturn != nil || m.AgentHandoff != nil {
				t.Fatalf("acked=%v meta=%+v", acked, m)
			}
			if err := m.Validate(); err != nil {
				t.Fatalf("meta invalid: %v", err)
			}
		})
	}
}
