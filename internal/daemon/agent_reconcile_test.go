package daemon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/tiers"
)

// restartHerdr is spawn-hc as a restarted daemon finds it: still listing
// the pane of an agent the last run left running; a kill ends it or not.
type restartHerdr struct {
	mu    sync.Mutex
	panes map[string]map[string]string
	dies  bool
	ended map[string]bool
}

func (h *restartHerdr) ServerStatus(context.Context) (agentexec.ServerStatus, error) {
	return agentexec.ServerStatus{}, nil
}
func (h *restartHerdr) ListTerminals(context.Context) ([]string, error) { return nil, nil }
func (h *restartHerdr) GetTerminal(_ context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.panes[addr]; !ok {
		return agentobs.HerdrTerminalInfo{}, &agentexec.HerdrRefusedError{Method: "terminal.get", Kind: "not_found", Message: "gone"}
	}
	if h.ended[addr] {
		return agentobs.HerdrTerminalInfo{Address: addr, State: "finished", Reason: "killed"}, nil
	}
	return agentobs.HerdrTerminalInfo{Address: addr, Alive: true}, nil
}
func (h *restartHerdr) ReadTerminal(context.Context, string, int) (string, error) { return "", nil }
func (h *restartHerdr) SendText(context.Context, string, string) error            { return nil }
func (h *restartHerdr) RunTerminal(context.Context, agentexec.RunTerminalReq) (string, error) {
	return "", &agentexec.HerdrRefusedError{Method: "terminal.run", Kind: "unavailable", Message: "test"}
}
func (h *restartHerdr) KillTerminal(_ context.Context, addr string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dies {
		h.ended[addr] = true // spawn-hc keeps the finished record
	}
	return nil
}
func (h *restartHerdr) ListTerminalLabels(context.Context) ([]agentexec.LabeledTerminal, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []agentexec.LabeledTerminal
	for a, l := range h.panes {
		out = append(out, agentexec.LabeledTerminal{Address: a, Labels: l})
	}
	return out, nil
}
func (h *restartHerdr) RemoveTerminal(context.Context, string) error { return nil }

// P1-5: an agent a previous daemon run left tainted (its launch recorded
// in the state directory) is reconciled at startup, before the first sweep.
// Unconfirmed: its slot stays withheld, agent_faults reports it, and the
// sweep keeps its L1 job directory. Confirmed (the kill ends it): its
// record is cleared, the slot is free and the directory is swept.
func TestStartupReconcileDetachedAgent(t *testing.T) {
	for _, tc := range []struct {
		name string
		dies bool
	}{{"unconfirmed", false}, {"confirmed", true}} {
		t.Run(tc.name, func(t *testing.T) {
			root, state := t.TempDir(), t.TempDir()
			statfs := func(string) (hostdisk.Usage, error) {
				return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
			}
			n := &Node{Tiers: tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: []string{root}, Statfs: statfs,
				FloorL1: func() uint64 { return 0 }})}
			var err error
			if n.Leases, err = leases.Open(state, filepath.Join(state, "results"), leases.Options{}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { n.Leases.Close() })
			dir := filepath.Join(root, "spawn-node", "agent", "agent-0ld0000001.2")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(state, agentexec.LaunchesFile)
			recs, _ := json.Marshal([]map[string]any{{
				"job_id": "agent-0ld0000001", "lease_epoch": 2, "launch": "nonce-old", "herdr_addr": "a-old",
				"charges": map[string]int64{"agent_claude": 1}, "job_dir": dir, "tainted": true,
			}})
			if err := os.WriteFile(path, recs, 0o600); err != nil {
				t.Fatal(err)
			}
			api := &restartHerdr{dies: tc.dies, ended: map[string]bool{}, panes: map[string]map[string]string{
				"a-old": {"spawn_job_id": "agent-0ld0000001", "spawn_job_epoch": "2", "spawn_launch": "nonce-old"},
			}}
			n.AgentExecutor, err = agentexec.New(agentexec.Config{
				WorkRoot:         t.TempDir(),
				Capacities:       map[string]int64{"agent_claude": 1},
				Engines:          map[string]string{"claude": "claude"},
				Herdr:            api,
				Tiers:            n.Tiers,
				LaunchesPath:     path,
				PollInterval:     10 * time.Millisecond,
				ProcessAlive:     func(int) bool { return false },
				ProcessStartID:   func(int) (string, bool) { return "", false },
				KillProcessGroup: func(int, string, syscall.Signal) error { return nil },
				ReapJobProcesses: func(agentexec.ReapQuery) (int, error) { return 0, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
			defer cancel()
			if err := n.AgentExecutor.ReconcileDetached(ctx, nil); err != nil {
				t.Fatal(err)
			}
			rm := n.sweepJobDirs()
			faults := n.TelemetrySnapshot().AgentFaults
			withheld := n.AgentExecutor.Withheld(nil)["agent_claude"]
			b, _ := os.ReadFile(path)
			var left []map[string]any
			_ = json.Unmarshal(b, &left)
			if !tc.dies {
				if len(rm) != 0 || len(faults) != 1 || withheld != 1 || len(left) != 1 {
					t.Fatalf("swept %v faults %v withheld %d records %s", rm, faults, withheld, b)
				}
				// The executor's hold alone keeps it too (no tier reservation).
				n.Tiers.Release("agent-0ld0000001.2")
				if rm := n.sweepJobDirs(); len(rm) != 0 {
					t.Fatalf("swept a tainted agent's directory: %v", rm)
				}
				if _, err := os.Stat(dir); err != nil {
					t.Fatalf("the held job directory: %v", err)
				}
				return
			}
			if !reflect.DeepEqual(rm, []string{dir}) || len(faults) != 0 || withheld != 0 || len(left) != 0 {
				t.Fatalf("swept %v faults %v withheld %d records %s", rm, faults, withheld, b)
			}
		})
	}
}
