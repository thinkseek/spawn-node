package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/spec"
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

// Review round 26 (P1-2): an L1 root whose job directories cannot be made
// leaves the agent jail unknown: no jail and no version (no unattended
// agent offered), never a jail without the L1 masks.
func TestJailFailsClosedWithoutL1JobDirs(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Config{L1Roots: []string{file}}
	n := &Node{Tiers: tiers.New(tiers.Config{L1Roots: []string{file}})}
	n.jailMasks = func(c *Config) (agentexec.MaskSet, error) { return n.jailMaskSet(agentexec.MaskSet{}, c) }
	if m, err := n.jailMasks(c); err == nil || len(m.L1JobDirs) != 0 || len(m.EngineHomeRoots) != 0 {
		t.Fatalf("masks %+v %v", m, err)
	}
	var logged []string
	built := false
	jail, version := n.jailFor(c, func(agentexec.MaskSet) (*agentexec.Jail, string) {
		built = true
		return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
	}, func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) })
	if jail != nil || version != "" || built || len(logged) != 1 {
		t.Fatalf("jail %v version %q built %v logged %v", jail, version, built, logged)
	}
}

// Review rounds 26 (P1-2) and 27 (P1-1): after a restart, an unconfirmed
// agent launch restored on an L1 root since removed from l1_roots (an L1
// job, or an L0 one whose out and ws sit there) still holds that root:
// the tiers keep it (L1Roots: what every gate shields and masks), and the
// jail is rebuilt (its version taken), masking that root's spawn-node,
// gate and agent directories as well as the configured one's.
func TestRestoredJobOnRemovedL1RootRejails(t *testing.T) {
	for _, tier := range []string{"l1", "l0"} {
		t.Run(tier, func(t *testing.T) { restoredOnRemovedRoot(t, tier) })
	}
}

func restoredOnRemovedRoot(t *testing.T, tier string) {
	kept, removed, state := t.TempDir(), t.TempDir(), t.TempDir()
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
	}
	c := &Config{L1Roots: []string{kept}}
	n := &Node{Tiers: tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: c.L1Roots, Statfs: statfs,
		FloorL1: func() uint64 { return 0 }})}
	built := n.l1RootsFor(c) // what the boot jail was built over
	var err error
	if n.Leases, err = leases.Open(state, filepath.Join(state, "results"), leases.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Leases.Close() })
	dir := filepath.Join(removed, "spawn-node", "agent", "agent-0ld0000001.2")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, agentexec.LaunchesFile)
	rec := map[string]any{
		"job_id": "agent-0ld0000001", "lease_epoch": 2, "launch": "nonce-old", "herdr_addr": "a-old",
		"charges": map[string]int64{"agent_claude": 1}, "job_dir": dir, "tainted": true,
		"scratch_tier": tier, "scratch_mb": 64,
	}
	recs, _ := json.Marshal([]map[string]any{rec})
	if err := os.WriteFile(path, recs, 0o600); err != nil {
		t.Fatal(err)
	}
	api := &restartHerdr{ended: map[string]bool{}, panes: map[string]map[string]string{
		"a-old": {"spawn_job_id": "agent-0ld0000001", "spawn_job_epoch": "2", "spawn_launch": "nonce-old"},
	}}
	n.AgentExecutor, err = agentexec.New(agentexec.Config{
		WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_claude": 1}, Engines: map[string]string{"claude": "claude"},
		Herdr: api, Tiers: n.Tiers, LaunchesPath: path, PollInterval: 10 * time.Millisecond,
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
	if got := n.Tiers.L1Roots(); !slices.Contains(got, removed) {
		t.Fatalf("the tiers dropped the removed root: %v", got)
	}
	var masks agentexec.MaskSet
	n.jailMasks = func(c *Config) (agentexec.MaskSet, error) { return n.jailMaskSet(agentexec.MaskSet{}, c) }
	n.buildJail = func(_ context.Context, c *Config) (*agentexec.Jail, string) {
		return n.jailFor(c, func(m agentexec.MaskSet) (*agentexec.Jail, string) {
			masks = m
			return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
		}, t.Logf)
	}
	ok, jail, version := n.rejailHeldRoots(ctx, c, built)
	if !ok || jail == nil || version != "bwrap 0.11.0" {
		t.Fatalf("not rebuilt: %v %v %q", ok, jail, version)
	}
	all := masks.Masks()
	for _, r := range []string{kept, removed} {
		for _, want := range []string{filepath.Join(r, "spawn-node"), filepath.Join(r, "spawn-node", "gate"), filepath.Join(r, "spawn-node", "agent")} {
			if !slices.Contains(all, want) {
				t.Errorf("%s not masked: %v", want, all)
			}
		}
	}
	// Nothing held beyond l1_roots: no rebuild.
	n.Tiers.Release("agent-0ld0000001.2")
	if ok, _, _ := n.rejailHeldRoots(ctx, c, built); ok {
		t.Fatal("rebuilt with nothing held on a removed root")
	}
}

// Review round 27 (P2-3): the startup probe failed transiently (agent
// capacity 0); the jail rebuilt after reconcile probes again from the
// configured spec, never from that probe's result: full capacity is back.
func TestRejailReprobesFromConfiguredSpec(t *testing.T) {
	kept, removed := t.TempDir(), t.TempDir()
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
	}
	c := &Config{L1Roots: []string{kept}}
	configured := &spec.Spec{CapacitiesTotal: spec.Ordered[int64]{{K: "agent_claude", V: 2}}}
	failed := &spec.Spec{CapacitiesTotal: spec.Ordered[int64]{{K: "agent_claude", V: 0}}}
	n := &Node{base: failed, Tiers: tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: c.L1Roots, Statfs: statfs,
		FloorL1: func() uint64 { return 0 }})}
	built := n.l1RootsFor(c)
	n.Tiers.ForceHold("agent-0ld0000001.2", tiers.Ask{Tier: tiers.L1, MB: 1}, removed)
	var err error
	n.AgentExecutor, err = agentexec.New(agentexec.Config{WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_claude": 0}})
	if err != nil {
		t.Fatal(err)
	}
	n.jailMasks = func(c *Config) (agentexec.MaskSet, error) { return n.jailMaskSet(agentexec.MaskSet{}, c) }
	n.buildJail = func(_ context.Context, c *Config) (*agentexec.Jail, string) {
		return n.jailFor(c, func(agentexec.MaskSet) (*agentexec.Jail, string) {
			return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, "bwrap 0.11.0"
		}, t.Logf)
	}
	var probed *spec.Spec
	eff, ok := n.rejailAfterReconcile(context.Background(), c, nil, nil, built, configured,
		func(_ context.Context, base *spec.Spec, version string) (*spec.Spec, map[string]string) {
			probed = base
			if version != "bwrap 0.11.0" {
				t.Errorf("probed for %q", version)
			}
			return base.Clone(), map[string]string{"claude": "/bin/claude"}
		})
	if !ok || probed != configured || n.jailVersion != "bwrap 0.11.0" {
		t.Fatalf("rebuilt %v, probed %p (configured %p), version %q", ok, probed, configured, n.jailVersion)
	}
	if got := agentCapacitiesFromSpec(eff)["agent_claude"]; got != 2 || agentCapacitiesFromSpec(n.base)["agent_claude"] != 2 {
		t.Fatalf("capacity %d, base %v", got, n.base.CapacitiesTotal)
	}
	if n.AgentExecutor.Jail() == nil {
		t.Fatal("the executor kept no jail")
	}
}

// Review rounds 28 (P2-1), 29 (P2-2) and 31 (P2-2): an
// agent-launches.json or l1-roots.json that cannot be decoded, is null,
// holds a null or non-object entry, the same job epoch or path twice, a
// launch without a valid job id, lease epoch or nonce, a job directory
// not its own, or an id that is not one (round 32, P2-1) stops startup
// before the leases open (a
// lease left running would be dropped): the lease table and its result
// directories are left as they are, no job directory is swept, no beat
// sent. Repaired, the next boot starts.
func TestStartupFailsOnCorruptLaunches(t *testing.T) {
	rec := `{"job_id":"agent-0123456789","lease_epoch":1,"launch":"n1"}`
	for _, tc := range []struct{ file, body string }{
		{agentexec.LaunchesFile, "{not json"},
		{agentexec.LaunchesFile, "null"},
		{agentexec.LaunchesFile, "[null]"},
		{agentexec.LaunchesFile, "[" + rec + ",7]"},
		{agentexec.LaunchesFile, "[" + rec + "," + rec + "]"},
		{agentexec.LaunchesFile, `[{"job_id":"agent-0123456789","lease_epoch":1}]`},
		{agentexec.LaunchesFile, `[{"job_id":"X","lease_epoch":1,"launch":"n1"}]`},
		{agentexec.LaunchesFile, `[{"job_id":"agent-0123456789","lease_epoch":0,"launch":"n1"}]`},
		{agentexec.LaunchesFile, `[{"job_id":"agent-0123456789","launch":"n1"}]`},
		{agentexec.LaunchesFile, `[{"job_id":"agent-0123456789","lease_epoch":1,"launch":"n1","job_dir":"rel/agent-0123456789.1"}]`},
		{agentexec.LaunchesFile, `[{"job_id":"agent-0123456789","lease_epoch":1,"launch":"n1","job_dir":"/l1/spawn-node/agent/agent-0123456789.2"}]`},
		{agentexec.LaunchesFile, `[{"job_id":"agent-0123456789","lease_epoch":1,"launch":"n1","job_dir":"/l1/x/../agent-0123456789.1"}]`},
		{L1RootsFile, "null"},
		{L1RootsFile, "[null]"},
		{L1RootsFile, `[{"path":"/x"},{"path":"/x"}]`},
		{L1RootsFile, `[{"path":"/x","id":null}]`},
	} {
		file, body := tc.file, tc.body
		t.Run(file+" "+body, func(t *testing.T) {
			n := newNode(t)
			l1 := t.TempDir()
			n.cfg.L1Roots, n.cfg.L1CapMB = []string{l1}, 1024
			dir := filepath.Join(l1, "spawn-node", "agent", "agent-0123456789.1")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(n.root, "state")
			m, err := leases.Open(state, filepath.Join(n.root, "results"), leases.Options{})
			if err != nil {
				t.Fatal(err)
			}
			addFinished(t, m, "agent-0123456789", 1, dir) // a result not acknowledged yet
			// And one running when the node stopped: the leases' recovery
			// would drop it (its result directory too), so none opens
			// before the launches are read.
			je := addFinished(t, m, "agent-0123456789", 2, dir)
			var res []string
			logBytes := []byte("done\n")
			for _, e := range []uint64{1, 2} {
				r := m.ResultDir("agent-0123456789", e)
				if err := os.MkdirAll(r, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(r, "log"), logBytes, 0o600); err != nil {
					t.Fatal(err)
				}
				meta := fmt.Sprintf(`{"job_id":"agent-0123456789","lease_epoch":%d,"exit_code":0,"seconds":1,"log_bytes":%d,"log_sha256":%q}`,
					e, len(logBytes), proto.SHA256Hex(logBytes))
				if err := os.WriteFile(filepath.Join(r, "meta.json"), []byte(meta), 0o600); err != nil {
					t.Fatal(err)
				}
				res = append(res, r)
			}
			m.Close()
			markRunning(t, state, je)
			table, err := os.ReadFile(filepath.Join(state, leases.FileName))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, file), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			err, beats := startupFails(t, n)
			if err == nil || !strings.Contains(err.Error(), file) {
				t.Fatalf("Run: %v", err)
			}
			if after, _ := os.ReadFile(filepath.Join(state, leases.FileName)); string(after) != string(table) {
				t.Fatalf("the lease table changed:\n%s\n%s", table, after)
			}
			for _, r := range res {
				if _, err := os.Stat(filepath.Join(r, "log")); err != nil {
					t.Fatalf("the result directory: %v", err)
				}
			}
			if _, err := os.Stat(dir); err != nil || beats != 0 {
				t.Fatalf("swept %v, %d beats", err, beats)
			}
			// Repaired: the next boot starts, the result still pending (gateway transient 503 holds it unacked).
			if err := os.WriteFile(filepath.Join(state, file), []byte("[]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			n.gw.OnBeat = nil
			resultHit := make(chan struct{}, 1)
			n.gw.OnResult = func(proto.Envelope, []byte, []byte) fakegw.Reply {
				select {
				case resultHit <- struct{}{}:
				default:
				}
				return n.gw.Refusal(503, "busy")
			}
			d := n.start()
			// Let the pending result finish one complete 503 upload round-trip
			// before Cleanup stops the node: canceling the node context mid-POST
			// would truncate the request body and look to the gateway like a
			// protocol violation.
			select {
			case <-resultHit:
			case <-time.After(10 * time.Second):
				t.Fatal("pending result was not uploaded")
			}
			eventually(t, 5*time.Second, "submitter to apply the 503 backoff", func() bool {
				snap := d.Submitter.TelemetrySnapshot()
				return snap.Gateway503 > 0 && snap.BackoffEvents > 0
			})
			if _, pending := d.Leases.Snapshot(); len(pending) != 1 {
				t.Fatalf("pending after the repair: %v", pending)
			}
		})
	}
}

// startupFails runs the daemon of n to its end (it must not get ready)
// and returns its error, and how many beats it sent.
func startupFails(t *testing.T, n *node) (error, int64) {
	t.Helper()
	var beats atomic.Int64
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		beats.Add(1)
		return n.gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90})
	}
	st, err := identity.Open(filepath.Join(n.root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	o := Options{Gateway: n.g, Root: n.root, State: st, Config: n.cfg,
		MinNextBeat: 20 * time.Millisecond, EdgeSpacing: 20 * time.Millisecond,
		Ready: func(*Node) { t.Error("ready") }}
	n.hermetic(&o)
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), o) }()
	select {
	case err = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("startup did not stop")
	}
	return err, beats.Load()
}

// Review round 29 (P1-2): l1-roots.json that cannot be saved stops
// startup before any sweep, route or beat.
func TestStartupFailsWhenL1RootsUnsaved(t *testing.T) {
	n := newNode(t)
	l1 := t.TempDir()
	n.cfg.L1Roots, n.cfg.L1CapMB = []string{l1}, 1024
	dir := filepath.Join(l1, "spawn-node", "agent", "agent-0123456789.1")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The temporary file's name taken by a non-empty directory.
	if err := os.MkdirAll(filepath.Join(n.root, "state", L1RootsFile+".part", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	err, beats := startupFails(t, n)
	if err == nil || !strings.Contains(err.Error(), "save "+L1RootsFile) {
		t.Fatalf("Run: %v", err)
	}
	if _, err := os.Stat(dir); err != nil || beats != 0 {
		t.Fatalf("swept %v, %d beats", err, beats)
	}
}

// Review round 29 (P2-1), (a): an engine home inside a retained former L1
// root's job directories (that root no longer configured, a job directory
// left on it) stops startup: nothing swept, no beat.
func TestBootRefusesEngineHomeInRetainedRoot(t *testing.T) {
	n := newNode(t)
	former := t.TempDir()
	left := filepath.Join(former, "spawn-node", "agent", "agent-0123456789.1")
	home := filepath.Join(former, "spawn-node", "homes", "claude")
	for _, d := range []string{left, home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := saveL1Roots(filepath.Join(n.root, "state"), []persistedL1Root{{Path: former}}); err != nil {
		t.Fatal(err)
	}
	n.cfg.AgentEngineHomes = map[string]string{"claude": home}
	err, beats := startupFails(t, n)
	if err == nil || !strings.Contains(err.Error(), "overlaps node data") {
		t.Fatalf("Run: %v", err)
	}
	if _, err := os.Stat(left); err != nil || beats != 0 {
		t.Fatalf("swept %v, %d beats", err, beats)
	}
}

// markRunning rewrites je's lease in state's lease table as running (as
// a node stopping mid-job leaves it).
func markRunning(t *testing.T, state string, je proto.JobEpoch) {
	t.Helper()
	path := filepath.Join(state, leases.FileName)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range f["leases"].([]any) {
		e := l.(map[string]any)
		if e["job_id"] == je.JobID && uint64(e["lease_epoch"].(float64)) == je.LeaseEpoch {
			e["state"], found = string(leases.Running), true
		}
	}
	if !found {
		t.Fatalf("%v not in %s", je, b)
	}
	if b, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Review round 32 (P1-1): a configured L1 root persisted with an id whose
// disk is not there at boot (an empty mount point left at its path, or
// another disk with another id) stops startup: nothing made on it, no id
// stamped, l1-roots.json unchanged, no beat.
func TestBootRefusesConfiguredRootOffItsDisk(t *testing.T) {
	for _, how := range []string{"empty mount point", "another disk"} {
		t.Run(how, func(t *testing.T) {
			n := newNode(t)
			l1 := t.TempDir()
			n.cfg.L1Roots, n.cfg.L1CapMB = []string{l1}, 1024
			state := filepath.Join(n.root, "state")
			want := strings.Repeat("5", 32)
			if err := saveL1Roots(state, []persistedL1Root{{Path: l1, ID: want}}); err != nil {
				t.Fatal(err)
			}
			if how == "another disk" {
				if err := os.MkdirAll(filepath.Join(l1, "spawn-node"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(l1, "spawn-node", RootIDFile), []byte(strings.Repeat("6", 32)+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(filepath.Join(state, L1RootsFile))
			if err != nil {
				t.Fatal(err)
			}
			err, beats := startupFails(t, n)
			if err == nil || !strings.Contains(err.Error(), "expected disk id "+want) || beats != 0 {
				t.Fatalf("Run: %v, %d beats", err, beats)
			}
			if after, _ := os.ReadFile(filepath.Join(state, L1RootsFile)); string(after) != string(before) {
				t.Fatalf("l1-roots.json changed:\n%s\n%s", before, after)
			}
			ents, _ := os.ReadDir(l1)
			switch how {
			case "empty mount point":
				if len(ents) != 0 {
					t.Fatalf("made on the mount point: %v", ents)
				}
			default:
				sn, _ := os.ReadDir(filepath.Join(l1, "spawn-node"))
				if len(ents) != 1 || len(sn) != 1 {
					t.Fatalf("made on another disk: %v %v", ents, sn)
				}
			}
		})
	}
}

// Review round 33 (P1-1): a configured root persisted without an id (a
// former root only ever seen unmounted) whose disk is not there at boot
// (its path gone, or an empty mount point) stops startup: no spawn-node
// directory made on what may be a fallback filesystem, no id stamped,
// l1-roots.json unchanged, no beat.
func TestBootRefusesConfiguredRootKnownWithoutID(t *testing.T) {
	for _, how := range []string{"gone", "empty mount point"} {
		t.Run(how, func(t *testing.T) {
			n := newNode(t)
			l1 := filepath.Join(t.TempDir(), "data01")
			if how == "empty mount point" {
				if err := os.Mkdir(l1, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			n.cfg.L1Roots, n.cfg.L1CapMB = []string{l1}, 1024
			state := filepath.Join(n.root, "state")
			if err := saveL1Roots(state, []persistedL1Root{{Path: l1}}); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(state, L1RootsFile))
			if err != nil {
				t.Fatal(err)
			}
			err, beats := startupFails(t, n)
			if err == nil || !strings.Contains(err.Error(), "spawn-node directory not there") || beats != 0 {
				t.Fatalf("Run: %v, %d beats", err, beats)
			}
			if after, _ := os.ReadFile(filepath.Join(state, L1RootsFile)); string(after) != string(before) {
				t.Fatalf("l1-roots.json changed:\n%s\n%s", before, after)
			}
			ents, err := os.ReadDir(l1)
			if how == "gone" && !os.IsNotExist(err) || how != "gone" && len(ents) != 0 {
				t.Fatalf("made on it: %v %v", ents, err)
			}
		})
	}
}

// A test node, and a gate-only node with no spawn-hc configured and no
// launch ever recorded, never connect to a spawn-hc they merely discover
// (the host's live one): startup reconciliation would settle (kill) every
// labelled pane on it as a launch of its own.
func TestRunNeverTouchesDiscoveredHerdr(t *testing.T) {
	xdg, err := os.MkdirTemp("/tmp", "sp-") // short under /tmp (< 104B sun_path under ADR-012 long TMPDIR)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(xdg) })
	sock := filepath.Join(xdg, "herdr-core", "default.sock")
	if err := os.Mkdir(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			c.Close()
		}
	}()
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	for _, k := range []string{"HC_SOCKET", "SPAWN_HERDR_SOCKET", "HERDR_SOCKET"} {
		t.Setenv(k, "")
	}
	// Discovery would pick this fake first: the host's spawn-hc is never reached.
	if got := agentexec.DiscoverHerdrSockets(os.Environ()); len(got) == 0 || got[0] != sock {
		t.Fatalf("discovered %v, want %s first", got, sock)
	}
	for _, unconfigured := range []bool{false, true} {
		n := newNode(t)
		if unconfigured {
			n.cfg.HerdrSocket = ""
		}
		n.start()
		n.stop()
		if c := conns.Load(); c != 0 {
			t.Fatalf("unconfigured=%v: the discovered spawn-hc got %d connections, want 0", unconfigured, c)
		}
		if _, err := os.Stat(filepath.Join(n.root, "state", agentexec.LaunchesFile)); unconfigured && !os.IsNotExist(err) {
			t.Fatalf("gate-only node wrote %s: %v", agentexec.LaunchesFile, err)
		}
	}
}
