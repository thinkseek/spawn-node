package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// The enrolled spec of newNode advertises tmpfs_budget_mb 65536; a gate
// grant (grantFor) costs tmpfs_mb 20480.
const (
	enrolledTmpfsMB = 65536
	gateTmpfsMB     = 20480
)

func specTmpfs(t *testing.T, body []byte) int64 {
	t.Helper()
	var s struct {
		TmpfsBudgetMB *int64 `json:"tmpfs_budget_mb"`
	}
	if err := json.Unmarshal(body, &s); err != nil || s.TmpfsBudgetMB == nil {
		t.Fatalf("spec without tmpfs_budget_mb: %v", err)
	}
	return *s.TmpfsBudgetMB
}

// BaseSpec takes tmpfs_budget_mb from the file only when the file has
// it: omitted keeps the enrolled budget, an explicit 0 replaces it.
func TestBaseSpecTmpfsBudgetOmittedVersusZero(t *testing.T) {
	enrolled := []byte(`{"v":1,"name":"n","cell_id":"c0","labels":["linux"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":1},"tmpfs_budget_mb":4096}`)
	for _, tc := range []struct {
		body string
		want int64
	}{
		{`{}`, 4096},
		{`{"tmpfs_budget_mb":0}`, 0},
		{`{"tmpfs_budget_mb":8192}`, 8192},
	} {
		c, _, err := decodeConfig([]byte(tc.body))
		if err == nil {
			err = c.validate()
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.body, err)
		}
		s, err := BaseSpec(enrolled, c)
		if err != nil || s.TmpfsBudgetMB != tc.want {
			t.Fatalf("%s: tmpfs_budget_mb %d (%v), want %d", tc.body, s.TmpfsBudgetMB, err, tc.want)
		}
	}
	for _, bad := range []string{`{"tmpfs_budget_mb":-1}`, `{"tmpfs_budget_mb":8796093022208}`, `{"tmpfs_budget_mb":9007199254740991}`} {
		c, _, err := decodeConfig([]byte(bad))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.validate(); safeReloadError(err) != "invalid tmpfs_budget_mb" {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	c, _, _ := decodeConfig([]byte(`{"tmpfs_budget_mb":8796093022207}`))
	if err := c.validate(); err != nil || *c.TmpfsBudgetMB != proto.MaxTmpfsBudgetMB {
		t.Fatalf("MaxTmpfsBudgetMB budget refused: %v", err)
	}
}

// A tmpfs budget out of bounds in the enrolled spec (no config override)
// fails Run closed before a boot is spent.
func TestRunRefusesEnrolledTmpfsOutOfBoundsBeforeBoot(t *testing.T) {
	for _, v := range []string{"-1", "8796093022208", "9007199254740992"} {
		n := newNode(t)
		specPath := filepath.Join(n.root, "state", enroll.SpecFile)
		b, err := os.ReadFile(specPath)
		if err != nil {
			t.Fatal(err)
		}
		b = bytes.Replace(b, []byte(`"tmpfs_budget_mb":65536`), []byte(`"tmpfs_budget_mb":`+v), 1)
		if err := os.WriteFile(specPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := identity.Open(filepath.Join(n.root, "state"))
		if err != nil {
			t.Fatal(err)
		}
		counter := func() string {
			b, _ := os.ReadFile(filepath.Join(st.Dir, identity.BootCounterFile))
			return string(b)
		}
		boot := counter()
		err = Run(context.Background(), Options{Gateway: n.g, Root: n.root, State: st, Config: n.cfg})
		st.Close()
		// -1 and 2^43 are refused by the bound; 2^53 already by the spec's
		// own parser.
		if err == nil || (v != "9007199254740992" && !strings.Contains(err.Error(), "tmpfs_budget_mb")) {
			t.Fatalf("tmpfs_budget_mb %s: Run = %v", v, err)
		}
		if counter() != boot {
			t.Fatalf("tmpfs_budget_mb %s: a boot was spent", v)
		}
		if len(n.gw.Seen()) != 1 { // the enrollment only
			t.Fatalf("tmpfs_budget_mb %s: the gateway was contacted", v)
		}
	}
}

// tmpfsNode is a node running one gate job that holds its lease (and its
// 20480 MB reservation) until release is called, configured from path
// and reloaded through the reload channel (SIGHUP). Every beat is checked
// to name only a spec the gateway was sent before it.
type tmpfsNode struct {
	*node
	d        *Node
	path     string
	head     string // the configuration file without its closing brace
	job      string
	reload   chan struct{}
	release  func()
	unposted atomic.Int64
}

func startTmpfsNode(t *testing.T) *tmpfsNode {
	t.Helper()
	n := newNode(t)
	tn := &tmpfsNode{node: n, job: "gate-tmpfs-reload-0001", reload: make(chan struct{})}
	workRoot := t.TempDir()
	tn.head = `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"work_root":"` + workRoot + `"`
	tn.path = filepath.Join(t.TempDir(), "node.json")
	writeConfig(t, tn.path, tn.head+`}`)
	c, err := LoadConfig(tn.path)
	if err != nil {
		t.Fatal(err)
	}
	n.cfg = c

	gateDir := t.TempDir()
	startedFile := filepath.Join(gateDir, "started")
	releaseFile := filepath.Join(gateDir, "release")
	exitedFile := filepath.Join(gateDir, "exited")
	var once sync.Once
	tn.release = func() {
		once.Do(func() {
			if err := os.WriteFile(releaseFile, []byte("go\n"), 0o600); err != nil {
				t.Error(err)
			}
		})
	}
	// The job ends on release, and on its own once gateDir is gone (the
	// test is over), so it never outlives the test.
	sg := n.grantFor(tn.job, 1, fmt.Sprintf(`#!/bin/sh
trap ': > %[3]q' EXIT
: > %[1]q
while [ ! -f %[2]q ]; do
	[ -d %[4]q ] || exit 1
	sleep 0.02
done
printf '{"v":1,"verdict":"accepted"}\n' > "$SPAWN_GATE_VERDICT"
exit 0
`, startedFile, releaseFile, exitedFile, gateDir))

	var granted atomic.Bool
	var first string
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		if first == "" {
			first = hb.SpecSHA256 // the enrolled spec
		}
		posted := hb.SpecSHA256 == first
		for _, b := range n.specs {
			posted = posted || proto.SHA256Hex(b) == hb.SpecSHA256
		}
		n.mu.Unlock()
		if !posted {
			tn.unposted.Add(1)
		}
		a := proto.Ack{NextBeatMs: 30, LeaseTTLS: 90}
		if !granted.Swap(true) {
			a.Grants = []proto.SignedGrant{sg}
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		// Acknowledge only results the gateway has received: a result
		// acknowledged before its upload is dropped from the pending set.
		uploaded := map[proto.JobEpoch]bool{}
		for _, r := range n.gw.Results() {
			var je proto.JobEpoch
			if json.Unmarshal(r.Meta, &je) == nil {
				uploaded[je] = true
			}
		}
		for _, je := range hb.LeaseResultsPending {
			if uploaded[je] {
				a.AckedResults = append(a.AckedResults, je)
			}
		}
		return n.gw.Ack(a)
	}
	tn.d = n.startWith(func(o *Options) { o.ConfigPath, o.Reload = tn.path, tn.reload })
	// Registered after the node's own cleanup, so it runs first: release
	// the job, wait for it to exit and then for a beat without its lease
	// (the lease retires only once the daemon has reaped the process),
	// before the node stops. The node beats until then, so a job released
	// earlier by the test is seen gone just the same.
	t.Cleanup(func() {
		tn.release()
		eventually(t, 15*time.Second, "the gate job exited", func() bool {
			_, err := os.Stat(exitedFile)
			return err == nil
		})
		n.waitBeat("the gate lease retired after process reap", func(hb proto.Heartbeat) bool {
			return len(hb.Leases) == 0
		})
	})
	eventually(t, 15*time.Second, "the gate job started", func() bool {
		_, err := os.Stat(startedFile)
		return err == nil
	})
	n.waitBeat("a beat carrying the held lease", func(hb proto.Heartbeat) bool {
		return len(hb.Leases) == 1 && hb.TmpfsBudgetMB == proto.FreeTotal{Free: enrolledTmpfsMB - gateTmpfsMB, Total: enrolledTmpfsMB}
	})
	if b := tn.d.Budget; b.Total() != enrolledTmpfsMB || b.Free() != enrolledTmpfsMB-gateTmpfsMB {
		t.Fatalf("setup: budget %d free of %d", b.Free(), b.Total())
	}
	return tn
}

// sighup writes body and delivers one reload, returning once it was
// counted (applied, refused or failed).
func (tn *tmpfsNode) sighup(t *testing.T, body string) {
	t.Helper()
	before := tn.d.ReloadStats()
	writeConfig(t, tn.path, body)
	tn.reload <- struct{}{}
	eventually(t, 10*time.Second, "the reload counted", func() bool {
		s := tn.d.ReloadStats()
		return s.Reloaded+s.Refused+s.Failed > before.Reloaded+before.Refused+before.Failed
	})
}

func (tn *tmpfsNode) leaseHeld() bool {
	running, _ := tn.d.Leases.Snapshot()
	return len(running) == 1 && running[0].JobID == tn.job
}

// Lowering tmpfs_budget_mb (with capacities_total) by SIGHUP while a job
// holds 20480 MB applies as one generation: the spec naming the new
// budget is posted before any beat names it, beats carry the new total
// with nothing free (never a negative Free), the local budget refuses new
// reservations, and the running job keeps its lease and reservation and
// finishes accepted. Once it is gone the whole new budget is free.
func TestReloadTmpfsBudgetKeepsHeldLease(t *testing.T) {
	tn := startTmpfsNode(t)
	const lowered = 16384
	tn.sighup(t, tn.head+`,"tmpfs_budget_mb":16384,"capacities_total":{"gate_sandbox":3}}`)
	if s := tn.d.ReloadStats(); s != (ReloadStats{Generation: 1, Reloaded: 1}) {
		t.Fatalf("stats %+v", s)
	}
	lines := tn.configLines()
	if len(lines) != 1 || lines[0] != "config.reloaded generation=1 keys=capacities_total,tmpfs_budget_mb" {
		t.Fatalf("config events %q", lines)
	}
	if strings.Contains(lines[0], "16384") {
		t.Fatal("event leaks a value")
	}
	if b := tn.d.Budget; b.Total() != lowered || b.Free() != 0 {
		t.Fatalf("budget %d free of %d, want 0 of %d", b.Free(), b.Total(), lowered)
	}
	if err := tn.d.Budget.Reserve("probe", 1); err == nil {
		t.Fatal("an over-committed budget took a new reservation")
	}
	if tn.d.Loop.TmpfsTotalMB() != lowered || specTmpfs(t, tn.d.Loop.Spec()) != lowered {
		t.Fatalf("loop total %d", tn.d.Loop.TmpfsTotalMB())
	}
	if !tn.leaseHeld() {
		t.Fatal("the reload dropped the running lease")
	}
	tn.waitBeat("a beat with the new budget, nothing free, the lease held", func(hb proto.Heartbeat) bool {
		v, _ := capOf(hb, "gate_sandbox")
		return v == 3 && len(hb.Leases) == 1 && hb.TmpfsBudgetMB == proto.FreeTotal{Free: 0, Total: lowered}
	})
	tn.mu.Lock()
	if len(tn.specs) == 0 || specTmpfs(t, tn.specs[len(tn.specs)-1]) != lowered {
		tn.mu.Unlock()
		t.Fatal("the spec naming the new budget was not posted")
	}
	for _, hb := range tn.beats {
		if hb.TmpfsBudgetMB.Free < 0 || hb.TmpfsBudgetMB.Free > hb.TmpfsBudgetMB.Total {
			tn.mu.Unlock()
			t.Fatalf("a beat advertised tmpfs %+v", hb.TmpfsBudgetMB)
		}
	}
	tn.mu.Unlock()

	tn.release()
	eventually(t, 15*time.Second, "the held job's result uploaded", func() bool { return len(tn.gw.Results()) == 1 })
	meta := tn.gw.Results()[0].Meta
	var m struct {
		JobID      string  `json:"job_id"`
		ExitCode   *int    `json:"exit_code"`
		VerdictRaw *string `json:"verdict_raw"`
	}
	if err := json.Unmarshal(meta, &m); err != nil || m.JobID != tn.job || m.ExitCode == nil || *m.ExitCode != 0 ||
		m.VerdictRaw == nil || !strings.Contains(*m.VerdictRaw, "accepted") || bytes.Contains(meta, []byte("tmpfs_budget_exceeded")) {
		t.Fatalf("result meta %s (%v)", meta, err)
	}
	tn.waitBeat("the whole new budget free", func(hb proto.Heartbeat) bool {
		return len(hb.Leases) == 0 && hb.TmpfsBudgetMB == proto.FreeTotal{Free: lowered, Total: lowered}
	})
	eventually(t, 5*time.Second, "the reservation refunded", func() bool { return tn.d.Budget.Free() == lowered })
	if n := tn.unposted.Load(); n != 0 {
		t.Fatalf("%d beats named a spec the gateway had not been sent", n)
	}
}

// A negative tmpfs_budget_mb fails the reload with a value-free reason:
// the budget, the loop's total, the spec and the running lease are as
// they were.
func TestReloadNegativeTmpfsBudgetFails(t *testing.T) {
	tn := startTmpfsNode(t)
	spec := tn.d.Loop.Spec()
	specs := func() int { tn.mu.Lock(); defer tn.mu.Unlock(); return len(tn.specs) }
	specsBefore := specs()
	tn.sighup(t, tn.head+`,"tmpfs_budget_mb":-4096,"capacities_total":{"gate_sandbox":3}}`)
	if s := tn.d.ReloadStats(); s != (ReloadStats{Failed: 1}) {
		t.Fatalf("stats %+v", s)
	}
	lines := tn.configLines()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], `config.reload_failed generation=0 reason="invalid tmpfs_budget_mb"`) ||
		strings.Contains(lines[0], "4096") {
		t.Fatalf("config events %q", lines)
	}
	if tn.d.Config().TmpfsBudgetMB != nil {
		t.Fatal("the configuration in force changed")
	}
	if b := tn.d.Budget; b.Total() != enrolledTmpfsMB || b.Free() != enrolledTmpfsMB-gateTmpfsMB {
		t.Fatalf("budget %d free of %d", b.Free(), b.Total())
	}
	if tn.d.Loop.TmpfsTotalMB() != enrolledTmpfsMB || !bytes.Equal(tn.d.Loop.Spec(), spec) || !tn.leaseHeld() {
		t.Fatal("the loop's total, the spec or the lease changed")
	}
	for _, hb := range tn.beatsSince(tn.beatCount(), 3) {
		v, _ := capOf(hb, "gate_sandbox")
		if v != 2 || hb.TmpfsBudgetMB != (proto.FreeTotal{Free: enrolledTmpfsMB - gateTmpfsMB, Total: enrolledTmpfsMB}) {
			t.Fatalf("a beat after the failed reload: gate_sandbox %d, tmpfs %+v", v, hb.TmpfsBudgetMB)
		}
	}
	if specs() != specsBefore {
		t.Fatal("a failed reload posted a spec")
	}
}

// An explicit "tmpfs_budget_mb": 0 overrides the enrolled 65536 (it is
// not taken for "omitted"); removing the key again restores the enrolled
// budget. Both are tmpfs_budget_mb changes.
func TestReloadTmpfsBudgetExplicitZero(t *testing.T) {
	n, d, path := reloadNode(t, baseConfig)
	if d.Budget.Total() != enrolledTmpfsMB || d.Loop.TmpfsTotalMB() != enrolledTmpfsMB {
		t.Fatalf("setup: budget %d, loop %d", d.Budget.Total(), d.Loop.TmpfsTotalMB())
	}
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"tmpfs_budget_mb":0}`)
	res := d.Reload(context.Background(), path)
	if res.Event != EventReloaded || res.Generation != 1 || !slices.Equal(res.Keys, []string{"tmpfs_budget_mb"}) {
		t.Fatalf("reload = %+v", res)
	}
	if d.Budget.Total() != 0 || d.Loop.TmpfsTotalMB() != 0 || specTmpfs(t, d.Loop.Spec()) != 0 {
		t.Fatalf("budget %d, loop %d", d.Budget.Total(), d.Loop.TmpfsTotalMB())
	}
	n.waitBeat("a beat with a zero budget", func(hb proto.Heartbeat) bool {
		return hb.TmpfsBudgetMB == proto.FreeTotal{}
	})
	eventually(t, 5*time.Second, "the zero-budget spec posted", func() bool {
		return string(n.lastSpec()["tmpfs_budget_mb"]) == "0"
	})

	writeConfig(t, path, baseConfig)
	res = d.Reload(context.Background(), path)
	if res.Event != EventReloaded || res.Generation != 2 || !slices.Equal(res.Keys, []string{"tmpfs_budget_mb"}) {
		t.Fatalf("reload back = %+v", res)
	}
	if d.Budget.Total() != enrolledTmpfsMB || d.Loop.TmpfsTotalMB() != enrolledTmpfsMB {
		t.Fatalf("budget %d, loop %d after omitting the key", d.Budget.Total(), d.Loop.TmpfsTotalMB())
	}
	n.waitBeat("a beat with the enrolled budget", func(hb proto.Heartbeat) bool {
		return hb.TmpfsBudgetMB == proto.FreeTotal{Free: enrolledTmpfsMB, Total: enrolledTmpfsMB}
	})
}

func TestReloadGateCapAutoAndTmpfsBudget(t *testing.T) {
	n, d, path := reloadNode(t, baseConfig)
	if capMB, _ := d.Executor.Limits(); capMB != executor.AutoGateCapMB(enrolledTmpfsMB) {
		t.Fatalf("boot auto cap = %d, want %d", capMB, executor.AutoGateCapMB(enrolledTmpfsMB))
	}
	specLimits := func(body []byte) (capMB, headroomMB int64) {
		var s struct {
			GateCapMB    int64 `json:"gate_cap_mb"`
			L0HeadroomMB int64 `json:"l0_headroom_mb"`
		}
		if err := json.Unmarshal(body, &s); err != nil {
			t.Fatalf("unmarshal spec: %v", err)
		}
		return s.GateCapMB, s.L0HeadroomMB
	}
	for _, tc := range []struct {
		body    string
		wantCap int64
	}{
		{`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"gate_cap_mb":32768}`, 32768},
		{`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"gate_cap_mb":0}`, 61440},
		{`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"tmpfs_budget_mb":131072}`, 126976},
	} {
		writeConfig(t, path, tc.body)
		if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
			t.Fatalf("%s: %+v", tc.body, res)
		}
		if capMB, _ := d.Executor.Limits(); capMB != tc.wantCap {
			t.Fatalf("%s: Limits cap = %d, want %d", tc.body, capMB, tc.wantCap)
		}
		eventually(t, 5*time.Second, fmt.Sprintf("spec gate_cap_mb=%d", tc.wantCap), func() bool {
			n.mu.Lock()
			defer n.mu.Unlock()
			if len(n.specs) == 0 {
				return false
			}
			gotCap, gotHeadroom := specLimits(n.specs[len(n.specs)-1])
			return gotCap == tc.wantCap && gotHeadroom == executor.HeadroomMB
		})
	}
}
