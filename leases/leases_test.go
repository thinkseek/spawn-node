package leases_test

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

type testProc struct {
	pid  int
	done chan struct{}
	mu   sync.Mutex
	code int
}

func startProc(cmd *exec.Cmd) (*testProc, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &testProc{pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode() // -1 when killed by a signal
		} else if err != nil {
			code = -1
		}
		p.mu.Lock()
		p.code = code
		p.mu.Unlock()
		close(p.done)
	}()
	return p, nil
}

func (p *testProc) Pgid() int             { return p.pid }
func (p *testProc) Done() <-chan struct{} { return p.done }
func (p *testProc) ExitCode() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.code
}

func open(t *testing.T, dir string) *leases.Manager {
	t.Helper()
	m, err := leases.Open(filepath.Join(dir, "state"), filepath.Join(dir, "results"), leases.Options{Grace: 200 * time.Millisecond, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func grant(id string, epoch uint64) *proto.Grant {
	return &proto.Grant{JobID: id, LeaseEpoch: epoch, Kind: "gate", Cost: map[string]int64{"gate_sandbox": 1}}
}

// The table is rewritten whole on each change, through a temporary file
// and a rename; nothing temporary is left behind.
func TestTableRewrittenWhole(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := open(t, dir)
	m.Add(grant("gate-aaaaaaaa", 1), proto.SignedGrant{Grant: "g", Sig: "s"}, "b", nil, time.Now(), time.Hour)
	m.Add(grant("gate-bbbbbbbb", 2), proto.SignedGrant{}, "b", nil, time.Now(), time.Hour)
	m.MarkFinished(proto.JobEpoch{JobID: "gate-bbbbbbbb", LeaseEpoch: 2}, 0)
	b, err := os.ReadFile(filepath.Join(dir, "state", leases.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		V      int
		Leases []leases.Entry
	}
	if err := json.Unmarshal(b, &f); err != nil || f.V != 1 || len(f.Leases) != 2 || f.Leases[0].State != leases.Running || f.Leases[1].State != leases.Finished || f.Leases[0].Grant != "g" {
		t.Fatalf("table: %s (%v)", b, err)
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "state"))
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temporary file left: %s", e.Name())
		}
	}
	fi, _ := os.Stat(filepath.Join(dir, "state", leases.FileName))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("leases.json mode %v", fi.Mode())
	}
}

// A cooperative job ends on SIGTERM, well before the grace.
func TestKillGroupTermFirst(t *testing.T) {
	p, err := startProc(exec.Command("sh", "-c", "sleep 300 & wait"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	leases.KillGroup(p, 5*time.Second)
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("SIGTERM was not enough: %v", el)
	}
	select {
	case <-p.Done():
	default:
		t.Fatal("leader not reaped")
	}
}

// A self-fence fires on the monotonic deadline: beat send + ttl - effective margin.
func TestSelfFenceDeadline(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "state"), 0o700)
	m := open(t, dir)
	p, err := startProc(exec.Command("sleep", "300"))
	if err != nil {
		t.Fatal(err)
	}
	sent := time.Now()
	je := proto.JobEpoch{JobID: "gate-deadline1", LeaseEpoch: 1}
	ttl := 1200 * time.Millisecond // effective margin = ttl/3 = 400ms => deadline at +800ms
	m.Add(grant(je.JobID, 1), proto.SignedGrant{}, "b", p, sent, ttl)
	running, _ := m.Snapshot()
	if want := sent.Add(800 * time.Millisecond); !running[0].Deadline.Equal(want) {
		t.Fatalf("deadline %v, want %v", running[0].Deadline, want)
	}
	m.Renew(je, sent.Add(300*time.Millisecond), ttl) // a later beat renews it to +1100ms
	time.Sleep(900 * time.Millisecond)
	if !m.Holds(je) {
		t.Fatal("fenced before the renewed deadline")
	}
	deadline := time.Now().Add(3 * time.Second)
	for m.Holds(je) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if m.Holds(je) {
		t.Fatal("not self-fenced")
	}
	<-p.Done()
	if since := time.Since(sent); since < 1100*time.Millisecond {
		t.Fatalf("fenced after %v", since)
	}
}

func TestRenewShortensSelfFenceDeadline(t *testing.T) {
	dir := t.TempDir()
	m, err := leases.Open(dir, filepath.Join(dir, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	sent := time.Now()
	je := proto.JobEpoch{JobID: "gate-ttlshrink", LeaseEpoch: 1}
	if err := m.Add(grant(je.JobID, je.LeaseEpoch), proto.SignedGrant{}, "b", nil, sent, 90*time.Second); err != nil {
		t.Fatal(err)
	}
	renewed := sent.Add(time.Second)
	m.Renew(je, renewed, 15*time.Second)
	running, _ := m.Snapshot()
	if len(running) != 1 || !running[0].Deadline.Equal(renewed.Add(10*time.Second)) {
		t.Fatalf("after 90s -> 15s renewal: %+v, want fence 10s after renewing beat", running)
	}
}

// NB4: a self-fence SIGKILLs a group that ignores SIGTERM within
// EffectiveSelfFenceGrace of the deadline, inside EffectiveSelfFenceMargin, even
// when the configured grace (the 10 s default) would reach the primary's expiry.
func TestSelfFenceKillInsideMargin(t *testing.T) {
	if leases.SelfFenceGrace >= leases.SelfFenceMargin {
		t.Fatalf("grace %v does not fit the margin %v", leases.SelfFenceGrace, leases.SelfFenceMargin)
	}
	if g := leases.KillGrace(leases.KillSelfFenced, 10*time.Second); g != leases.SelfFenceGrace {
		t.Fatalf("self-fence grace %v", g)
	}
	if g := leases.KillGrace(leases.KillFenced, 10*time.Second); g != 10*time.Second {
		t.Fatalf("fence grace %v", g)
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "state"), 0o700)
	m, err := leases.Open(filepath.Join(dir, "state"), filepath.Join(dir, "results"), leases.Options{Logf: t.Logf}) // default 10 s grace
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	// SIGTERM is ignored by the shell and (inherited) by its children.
	p, err := startProc(exec.Command("sh", "-c", "trap '' TERM; while :; do sleep 0.1; done"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		select {
		case <-p.Done(): // reaped: its pgid may be another process's now
		default:
			_ = syscall.Kill(-p.Pgid(), syscall.SIGKILL)
		}
	})
	ttl := 3 * time.Second // adaptive margin = 1s, deadline at +2s, adaptive grace = 500ms
	margin := leases.EffectiveSelfFenceMargin(ttl)
	grace := time.Duration(leases.SpawnLeaseFenceEffectiveSelfFenceGraceNs(int64(ttl)))
	sent := time.Now()
	m.Add(grant("gate-selfkill1", 1), proto.SignedGrant{}, "b", p, sent, ttl)
	select {
	case <-p.Done():
	case <-time.After(ttl + margin):
		t.Fatal("group never killed")
	}
	expiry := sent.Add(ttl) // the earliest the primary's lease could expire
	if el := time.Now(); !el.Before(expiry) {
		t.Fatalf("SIGKILL landed %v after the lease could expire", el.Sub(expiry))
	}
	if el := time.Since(sent); el < (ttl-margin)+grace-150*time.Millisecond {
		t.Fatalf("killed after %v: SIGTERM was not ignored?", el)
	}
}

func TestAdaptiveSelfFenceMarginAndLongTurnRenewal(t *testing.T) {
	cases := []struct {
		ttl    time.Duration
		margin time.Duration
		grace  time.Duration
	}{
		{0, 0, 0},
		{15 * time.Second, 5 * time.Second, 2500 * time.Millisecond},
		{30 * time.Second, 10 * time.Second, 5 * time.Second},
		{90 * time.Second, 10 * time.Second, 5 * time.Second},
	}
	for _, tc := range cases {
		if got := leases.EffectiveSelfFenceMargin(tc.ttl); got != tc.margin {
			t.Errorf("EffectiveSelfFenceMargin(%v) = %v, want %v", tc.ttl, got, tc.margin)
		}
		if got := time.Duration(leases.SpawnLeaseFenceEffectiveSelfFenceGraceNs(int64(tc.ttl))); got != tc.grace {
			t.Errorf("EffectiveSelfFenceGrace(%v) = %v, want %v", tc.ttl, got, tc.grace)
		}
	}

	// Verify 15s compressed TTL with 5s-6s heartbeat jitter window keeps margin
	// window at 10s (> 6s beat interval) and renews continuously without false fence.
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "state"), 0o700)
	m := open(t, dir)
	p, err := startProc(exec.Command("sleep", "300"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { leases.KillGroup(p, 50*time.Millisecond) })
	je := proto.JobEpoch{JobID: "agent-longturn01", LeaseEpoch: 1}
	ttl := 15 * time.Second
	t0 := time.Now()
	if err := m.Add(&proto.Grant{JobID: je.JobID, LeaseEpoch: 1, Kind: proto.JobKindAgent}, proto.SignedGrant{}, "b", p, t0, ttl); err != nil {
		t.Fatal(err)
	}
	// Simulate jittered renewals every 5.8s equivalent via monotonic timestamps.
	r, _ := m.Snapshot()
	if want := t0.Add(10 * time.Second); !r[0].Deadline.Equal(want) {
		t.Fatalf("15s TTL initial deadline = %v, want +10s (%v)", r[0].Deadline, want)
	}
	t1 := t0.Add(6 * time.Second)
	m.Renew(je, t1, ttl)
	r, _ = m.Snapshot()
	if want := t1.Add(10 * time.Second); !r[0].Deadline.Equal(want) {
		t.Fatalf("15s TTL renewed deadline = %v, want %v", r[0].Deadline, want)
	}
	if !m.Holds(je) {
		t.Fatal("lease unexpectedly lost during continuous renewal")
	}

	// Short adaptive TTL (900ms => margin 300ms => self-fences at ~600ms, SIGKILL before 900ms).
	jeShort := proto.JobEpoch{JobID: "agent-shortttl1", LeaseEpoch: 1}
	pShort, err := startProc(exec.Command("sh", "-c", "trap '' TERM; while :; do sleep 0.05; done"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		select {
		case <-pShort.Done():
		default:
			_ = syscall.Kill(-pShort.Pgid(), syscall.SIGKILL)
		}
	})
	sentShort := time.Now()
	shortTTL := 900 * time.Millisecond
	if err := m.Add(&proto.Grant{JobID: jeShort.JobID, LeaseEpoch: 1, Kind: proto.JobKindAgent}, proto.SignedGrant{}, "b", pShort, sentShort, shortTTL); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pShort.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("short adaptive TTL never self-fenced")
	}
	if time.Now().After(sentShort.Add(shortTTL)) {
		t.Fatalf("self-fence under %v TTL finished after primary expiry", shortTTL)
	}
}

// H5 (round 3): Open offers each entry left running to Recover before
// dropping it; one it recovers is kept finished with its exit code (its
// result directory kept), the others are dropped with theirs.
func TestOpenRecoversRunningEntries(t *testing.T) {
	state := t.TempDir()
	results := filepath.Join(state, "results")
	m, err := leases.Open(state, results, leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"agent-0000000001", "agent-0000000002"} {
		if err := m.Add(&proto.Grant{JobID: job, LeaseEpoch: 1, Kind: "agent"}, proto.SignedGrant{}, "b1", nil, time.Now(), time.Hour); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(m.ResultDir(job, 1), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m.Close()
	var offered []string
	dirs := map[string]string{}
	m, err = leases.Open(state, results, leases.Options{Recover: func(e leases.Entry, dir string) (int, bool) {
		offered = append(offered, e.JobID)
		dirs[e.JobID] = dir
		return 7, e.JobID == "agent-0000000001"
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if len(offered) != 2 {
		t.Fatalf("offered %v", offered)
	}
	running, pending := m.Snapshot()
	if len(running) != 0 || len(pending) != 1 || pending[0].JobID != "agent-0000000001" {
		t.Fatalf("running %v pending %v", running, pending)
	}
	if dirs["agent-0000000001"] != m.ResultDir("agent-0000000001", 1) {
		t.Fatalf("Recover got %v", dirs)
	}
	if _, err := os.Stat(m.ResultDir("agent-0000000001", 1)); err != nil {
		t.Fatal("the recovered result directory was removed")
	}
	if _, err := os.Stat(m.ResultDir("agent-0000000002", 1)); !os.IsNotExist(err) {
		t.Fatal("an unrecovered entry's work was kept")
	}
}

// dirJob is a Job with a directory of its own, never finishing.
type dirJob struct {
	dir  string
	done chan struct{}
}

func (d dirJob) Pgid() int             { return 0 }
func (d dirJob) Done() <-chan struct{} { return d.done }
func (d dirJob) ExitCode() int         { return 0 }
func (d dirJob) JobDir() string        { return d.dir }

// Round 10 (P2-4): a lease records its job's own directory (Add, from a
// JobDirOwner), persisted with the table, so a restart finds it on a root
// since removed from the configuration.
func TestLeaseRecordsJobDir(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	_ = os.MkdirAll(state, 0o700)
	m, err := leases.Open(state, filepath.Join(dir, "results"), leases.Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	job := dirJob{dir: "/removed/spawn-node/agent/agent-a.1", done: make(chan struct{})}
	jobB := dirJob{dir: "/old/spawn-node/agent/agent-b.1", done: make(chan struct{})}
	if err := m.Add(grant("agent-a", 1), proto.SignedGrant{}, "b", job, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(grant("agent-b", 1), proto.SignedGrant{}, "b", jobB, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(state, leases.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Leases []leases.Entry `json:"leases"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range f.Leases {
		got[e.JobID] = e.JobDir
	}
	if len(got) != 2 || got["agent-a"] != job.dir || got["agent-b"] != jobB.dir {
		t.Fatalf("persisted job dirs %v", got)
	}
	close(job.done)
	close(jobB.done)
	m.Close()
}
