package heartbeat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func groupGone(pgid int) bool { return errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) }

// Missed ACKs: the first answer grants a job with lease_ttl_s 2, so with
// adaptive margin (min(10s, ttl/3) = 666ms) the self-fence deadline is the
// beat's send time + ~1.33s; every later answer is lost (an unsigned 503).
// The job's whole process group, which ignores SIGTERM, is killed by SIGKILL
// after the adaptive grace (< 2s), and its work is deleted.
func TestSelfFenceKillsProcessGroupAfterMissedAcks(t *testing.T) {
	h := newHarness(t, opts{script: `trap "" TERM; sleep 300 & sleep 300 & wait`, grace: 300 * time.Millisecond})
	var n atomic.Int64
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if n.Add(1) == 1 {
			return h.gw.Ack(proto.Ack{NextBeatMs: 200, LeaseTTLS: 2, Grants: []proto.SignedGrant{h.grant("gate-selffence-01", 1, "")}})
		}
		return fakegw.Reply{Status: 503, Body: []byte(`{"error":"busy"}`), Unsigned: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.loop.Run(ctx) }()

	je := proto.JobEpoch{JobID: "gate-selffence-01", LeaseEpoch: 1}
	eventually(t, 3*time.Second, "the grant is running", func() bool { return h.runner.job(je.JobID) != nil })
	granted := time.Now()
	job := h.runner.job(je.JobID)
	pgid := job.Pgid()
	if groupGone(pgid) {
		t.Fatal("group not running")
	}
	eventually(t, 5*time.Second, "self-fence drops the lease", func() bool { return !h.mgr.Holds(je) })
	if el := time.Since(granted); el < 500*time.Millisecond {
		t.Fatalf("self-fenced after %v, before the deadline (~1 s)", el)
	}
	eventually(t, 5*time.Second, "the whole process group is gone", func() bool { return groupGone(pgid) })
	if job.ExitCode() != -1 {
		t.Fatalf("leader exit %d, want killed by a signal", job.ExitCode())
	}
	eventually(t, 2*time.Second, "work deleted", func() bool {
		_, err := os.Stat(h.mgr.ResultDir(je.JobID, je.LeaseEpoch))
		return os.IsNotExist(err)
	})
	running, pending := h.mgr.Snapshot()
	if len(running) != 0 || len(pending) != 0 {
		t.Fatalf("after self-fence: running %v pending %v", running, pending)
	}
	if s := h.loop.Snapshot(); s.Failures == 0 {
		t.Fatal("unsigned 503s were not counted as failures")
	}
	cancel()
	<-done
}

// Renewed leases are not self-fenced: the same short TTL, but every answer
// is signed and lists the lease in `renewed`.
func TestRenewalKeepsLeaseAlive(t *testing.T) {
	h := newHarness(t, opts{script: `sleep 300`})
	var n atomic.Int64
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		a := proto.Ack{NextBeatMs: 150, LeaseTTLS: 2}
		if n.Add(1) == 1 {
			a.Grants = []proto.SignedGrant{h.grant("gate-renewed-0001", 1, "")}
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		return h.gw.Ack(a)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.loop.Run(ctx) }()
	je := proto.JobEpoch{JobID: "gate-renewed-0001", LeaseEpoch: 1}
	eventually(t, 3*time.Second, "granted", func() bool { return h.mgr.Holds(je) })
	time.Sleep(2500 * time.Millisecond) // 2.5 × the unrenewed deadline
	if !h.mgr.Holds(je) || groupGone(h.runner.job(je.JobID).Pgid()) {
		t.Fatal("a renewed lease was self-fenced")
	}
	cancel()
	<-done
	h.mgr.StopAll()
}

// A crash leaves a finished, unacknowledged job and a running one. The next
// process advertises the finished one in lease_results_pending (and not the
// running one in leases) until the primary acknowledges it.
func TestRestartAdvertisesFinishedUnackedJobs(t *testing.T) {
	dir := t.TempDir()
	_, node, _ := ed25519.GenerateKey(nil)
	_, primary, _ := ed25519.GenerateKey(nil)
	gw := fakegw.New(primary)

	// Boot 1.
	h1 := newHarness(t, opts{script: `if [ -n "${RESULT_DIR##*sleeper*}" ]; then echo ok > "$RESULT_DIR/out"; else sleep 300; fi`, dir: dir, node: node, gw: gw})
	gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		return h1.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, Grants: []proto.SignedGrant{
			h1.grant("gate-finished-001", 3, ""), h1.grant("gate-sleeper-0001", 1, "")}})
	}
	if out := h1.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("boot 1 beat: %v", out.err)
	}
	fin := proto.JobEpoch{JobID: "gate-finished-001", LeaseEpoch: 3}
	eventually(t, 3*time.Second, "job finished", func() bool {
		_, p := h1.mgr.Snapshot()
		return len(p) == 1 && p[0] == fin
	})
	sleeper := h1.runner.job("gate-sleeper-0001")
	// The crash: the daemon dies; systemd's control-group kill takes its jobs.
	h1.mgr.Close()
	syscall.Kill(-sleeper.Pgid(), syscall.SIGKILL)
	<-sleeper.Done()

	// Boot 2: a new process, a new boot counter, the same state directory.
	var bodies [][]byte
	gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		bodies = append(bodies, raw)
		if len(bodies) == 1 {
			return gw.Ack(proto.Ack{NextBeatMs: 5000, LeaseTTLS: 90})
		}
		return gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, AckedResults: hb.LeaseResultsPending})
	}
	h2 := newHarness(t, opts{dir: dir, node: node, gw: gw, bootID: "0000000000000002" + "0123456789abcdef"})
	for i := 0; i < 3; i++ {
		if out := h2.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
			t.Fatalf("boot 2 beat %d: %v", i, out.err)
		}
	}
	var first proto.Heartbeat
	if err := json.Unmarshal(bodies[0], &first); err != nil {
		t.Fatal(err)
	}
	if len(first.LeaseResultsPending) != 1 || first.LeaseResultsPending[0] != fin {
		t.Fatalf("boot 2 first beat pending = %v, want [%v]", first.LeaseResultsPending, fin)
	}
	if len(first.Leases) != 0 {
		t.Fatalf("boot 2 advertised a lease the crashed boot held: %v", first.Leases)
	}
	if first.State != "active" {
		t.Fatalf("state %q with a pending result", first.State)
	}
	// Advertised again until acknowledged; gone after.
	if !bytes.Contains(bodies[1], []byte(`"lease_results_pending":[{"job_id":"gate-finished-001","lease_epoch":3}]`)) {
		t.Fatalf("second beat: %s", bodies[1])
	}
	if !bytes.Contains(bodies[2], []byte(`"lease_results_pending":[]`)) {
		t.Fatalf("still advertised after acked_results: %s", bodies[2])
	}
	if b, _ := os.ReadFile(filepath.Join(h2.mgr.ResultDir(fin.JobID, fin.LeaseEpoch), "out")); string(b) != "ok\n" {
		t.Fatal("the acknowledged result directory was not kept for GC")
	}
	if _, err := os.Stat(h2.mgr.ResultDir("gate-sleeper-0001", 1)); !os.IsNotExist(err) {
		t.Fatal("the crashed boot's running job left its work")
	}
	if gc := h2.mgr.GCList(); len(gc) != 1 || gc[0] != fin {
		t.Fatalf("gc %v", gc)
	}
}

// An unsigned or wrongly signed answer, whatever it says, changes no state
// and no clock: a Cloudflare Worker's blanket 200 is a transport failure.
func TestUnsignedAnswerChangesNothing(t *testing.T) {
	h := newHarness(t, opts{script: `sleep 300`, wallNow: func() time.Time { return time.UnixMilli(1795600000000) }})
	defer h.mgr.StopAll()
	h.gw.Now = func() uint64 { return 1795600000000 }
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, Grants: []proto.SignedGrant{h.grant("gate-held-000001", 1, "")}})
	}
	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatal(out.err)
	}
	held := proto.JobEpoch{JobID: "gate-held-000001", LeaseEpoch: 1}
	running, _ := h.mgr.Snapshot()
	if len(running) != 1 {
		t.Fatal("setup: no held lease")
	}
	deadline0 := running[0].Deadline
	before := h.loop.Snapshot()
	leasesJSON0, _ := os.ReadFile(filepath.Join(h.state, leases.FileName))

	_, forger, _ := ed25519.GenerateKey(nil)
	evil := proto.Ack{NextBeatMs: 1, LeaseTTLS: 100000, NeedSpec: true, Drain: true,
		Renewed: []proto.JobEpoch{held}, Fenced: []proto.Fenced{{JobID: held.JobID, LeaseEpoch: 1, Reason: "not_held"}},
		Grants: []proto.SignedGrant{h.grant("gate-injected-01", 1, "")}}
	cases := map[string]func() fakegw.Reply{
		"blanket 200 (unsigned)": func() fakegw.Reply { r := h.gw.Ack(evil); r.Unsigned = true; return r },
		"forged signature":       func() fakegw.Reply { r := h.gw.Ack(evil); r.SignWith = forger; return r },
		"unsigned clock_skew": func() fakegw.Reply {
			r := h.gw.RefusalAt(409, "clock_skew", 1795600000000+3_600_000)
			r.Unsigned = true
			return r
		},
		"forged clock_skew": func() fakegw.Reply {
			r := h.gw.RefusalAt(409, "clock_skew", 1795600000000+3_600_000)
			r.SignWith = forger
			return r
		},
		"unsigned revoked":    func() fakegw.Reply { r := h.gw.Refusal(401, "revoked"); r.Unsigned = true; return r },
		"unsigned stale_boot": func() fakegw.Reply { r := h.gw.Refusal(409, "stale_boot"); r.Unsigned = true; return r },
		"html 200":            func() fakegw.Reply { return fakegw.Reply{Status: 200, Body: []byte("<html>ok</html>"), Unsigned: true} },
	}
	for name, reply := range cases {
		h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply { return reply() }
		out := h.loop.cycle(context.Background(), proto.EdgeTimer)
		if out.kind != failure {
			t.Errorf("%s: outcome %v, want a transport failure", name, out.kind)
		}
		after := h.loop.Snapshot()
		if after.OffsetMs != before.OffsetMs || after.NextBeat != before.NextBeat || after.LeaseTTL != before.LeaseTTL || after.Drain || after.SignedAnswer != before.SignedAnswer {
			t.Errorf("%s: loop state changed: %+v -> %+v", name, before, after)
		}
		running, pending := h.mgr.Snapshot()
		if len(running) != 1 || running[0].JobEpoch != held || !running[0].Deadline.Equal(deadline0) || len(pending) != 0 {
			t.Errorf("%s: lease table changed: %v %v", name, running, pending)
		}
		if b, _ := os.ReadFile(filepath.Join(h.state, leases.FileName)); !bytes.Equal(b, leasesJSON0) {
			t.Errorf("%s: leases.json rewritten", name)
		}
		if h.loop.takeSpecPending() {
			t.Errorf("%s: need_spec believed", name)
		}
	}
	if groupGone(h.runner.job(held.JobID).Pgid()) {
		t.Fatal("an unsigned fence killed the job")
	}
	for _, s := range h.gw.Seen() {
		if s.Env.Path != "/node/v1/heartbeat" {
			t.Fatalf("an unsigned need_spec made the node send %s", s.Env.Path)
		}
	}
}

// Signed 409 clock_skew sets offset_ms = server_time_ms − local_now_ms and
// retries at once, once; the retry carries the corrected ts.
func TestSignedClockSkewAdjustsAndRetriesOnce(t *testing.T) {
	const local = int64(1795600000000)
	const server = local + 300_000
	h := newHarness(t, opts{wallNow: func() time.Time { return time.UnixMilli(local) }})
	h.gw.Now = func() uint64 { return uint64(server) }
	var n atomic.Int64
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if n.Add(1) == 1 {
			return h.gw.RefusalAt(409, "clock_skew", uint64(server))
		}
		return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90})
	}
	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatal(out.err)
	}
	seen := h.gw.Seen()
	if len(seen) != 2 || seen[0].Env.TsMs != uint64(local) || seen[1].Env.TsMs != uint64(server) || seen[1].Env.Seq != seen[0].Env.Seq+1 {
		t.Fatalf("requests: %+v", seen)
	}
	if off := h.loop.Snapshot().OffsetMs; off != 300_000 {
		t.Fatalf("offset %d", off)
	}
	// A second skew right after the retry backs off instead of looping.
	h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
		return h.gw.RefusalAt(409, "clock_skew", uint64(server))
	}
	if out := h.loop.cycle(context.Background(), proto.EdgeTimer); out.kind != failure {
		t.Fatalf("repeated skew: %v", out.kind)
	}
	if got := len(h.gw.Seen()); got != 4 {
		t.Fatalf("%d requests, want 4 (one retry only)", got)
	}
}

func TestRefusalReactions(t *testing.T) {
	t.Run("revoked stops every job and exits 78", func(t *testing.T) {
		h := newHarness(t, opts{script: `trap "" TERM; sleep 300`, grace: 200 * time.Millisecond})
		var n atomic.Int64
		h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
			if n.Add(1) == 1 {
				return h.gw.Ack(proto.Ack{NextBeatMs: 10, LeaseTTLS: 90, Grants: []proto.SignedGrant{h.grant("gate-revoked-001", 1, "")}})
			}
			return h.gw.Refusal(401, "revoked")
		}
		err := h.loop.Run(context.Background())
		var ee *ExitError
		if !errors.As(err, &ee) || ee.Code != ExitRevoked {
			t.Fatalf("Run: %v", err)
		}
		eventually(t, 2*time.Second, "the revoked job's whole process group is gone", func() bool {
			return groupGone(h.runner.job("gate-revoked-001").Pgid())
		})
	})
	t.Run("stale_boot exits non-zero", func(t *testing.T) {
		h := newHarness(t, opts{})
		h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply { return h.gw.Refusal(409, "stale_boot") }
		var ee *ExitError
		if err := h.loop.Run(context.Background()); !errors.As(err, &ee) || ee.Code != ExitStaleBoot || ee.Code == 0 {
			t.Fatalf("Run: %v", err)
		}
	})
	t.Run("replay advances seq and retries", func(t *testing.T) {
		h := newHarness(t, opts{})
		var n atomic.Int64
		h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
			if n.Add(1) == 1 {
				r := h.gw.Refusal(409, "replay")
				r.Body = []byte(fmt.Sprintf(`{"v":1,"error":"replay","seq":41,"server_time_ms":%d}`, h.gw.Now()))
				return r
			}
			return h.gw.Ack(proto.Ack{NextBeatMs: 30000})
		}
		if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
			t.Fatal(out.err)
		}
		seen := h.gw.Seen()
		if len(seen) != 2 || seen[0].Env.Seq != 1 || seen[1].Env.Seq != 42 {
			t.Fatalf("seqs: %d then %d", seen[0].Env.Seq, seen[len(seen)-1].Env.Seq)
		}
	})
	t.Run("beat_first on spec sends a heartbeat then the spec", func(t *testing.T) {
		h := newHarness(t, opts{})
		var specs atomic.Int64
		h.gw.OnSpec = func(env proto.Envelope, body []byte) fakegw.Reply {
			if specs.Add(1) == 1 {
				return h.gw.Refusal(409, "beat_first")
			}
			return h.gw.Ack(proto.Ack{})
		}
		h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
			return h.gw.Ack(proto.Ack{NextBeatMs: 30000, NeedSpec: specs.Load() == 0})
		}
		if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
			t.Fatal(out.err)
		}
		var paths []string
		for _, s := range h.gw.Seen() {
			paths = append(paths, s.Env.Path)
			if s.Env.Path == "/node/v1/spec" && !bytes.Equal(s.Body, h.loop.cfg.Spec) {
				t.Fatal("spec body differs")
			}
		}
		want := "/node/v1/heartbeat /node/v1/spec /node/v1/heartbeat /node/v1/spec"
		if strings.Join(paths, " ") != want {
			t.Fatalf("paths %v", paths)
		}
	})
	t.Run("busy backs off without an immediate retry", func(t *testing.T) {
		h := newHarness(t, opts{})
		h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply { return h.gw.Refusal(503, "busy") }
		if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != failure || len(h.gw.Seen()) != 1 {
			t.Fatalf("busy: %v, %d requests", out.kind, len(h.gw.Seen()))
		}
	})
	t.Run("fenced in a signed answer kills a running job", func(t *testing.T) {
		h := newHarness(t, opts{script: `sleep 300`, grace: 200 * time.Millisecond})
		h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
			return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, Grants: []proto.SignedGrant{h.grant("gate-fenced-0001", 2, "")}})
		}
		h.loop.cycle(context.Background(), proto.EdgeBoot)
		pgid := h.runner.job("gate-fenced-0001").Pgid()
		h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
			return h.gw.Ack(proto.Ack{NextBeatMs: 30000, Fenced: []proto.Fenced{{JobID: "gate-fenced-0001", LeaseEpoch: 2, Reason: "not_held"}}})
		}
		h.loop.cycle(context.Background(), proto.EdgeTimer)
		eventually(t, 3*time.Second, "fenced job's group gone", func() bool { return groupGone(pgid) })
		if h.mgr.Holds(proto.JobEpoch{JobID: "gate-fenced-0001", LeaseEpoch: 2}) {
			t.Fatal("still held")
		}
	})
}

// Grants are believed only when signed by the primary, for this node,
// unexpired, without a forbidden env key, and when they fit.
func TestGrantChecks(t *testing.T) {
	h := newHarness(t, opts{script: `sleep 300`})
	defer h.mgr.StopAll()
	_, forger, _ := ed25519.GenerateKey(nil)
	forged := h.grant("gate-forged-0001", 1, "")
	forged.Sig = proto.B64U(ed25519.Sign(forger, proto.GrantSigningInput(mustB64(t, forged.Grant))))
	other := h.gw.SignGrant([]byte(fmt.Sprintf(`{"v":1,"job_id":"gate-othernode-1","lease_epoch":1,"node_id":"%064d","kind":"gate","expires_ms":%d}`, 0, time.Now().Add(time.Minute).UnixMilli())))
	expired := h.gw.SignGrant([]byte(fmt.Sprintf(`{"v":1,"job_id":"gate-expired-001","lease_epoch":1,"node_id":%q,"kind":"gate","expires_ms":%d}`, h.nodeID, time.Now().Add(-time.Second).UnixMilli())))
	var bad []proto.SignedGrant
	bad = append(bad, forged, other, expired)
	for _, k := range proto.ForbiddenGrantEnv {
		bad = append(bad, h.grant("gate-env-"+strings.ToLower(strings.ReplaceAll(k, "_", "-")), 1, fmt.Sprintf(`,"env":{%q:"x"}`, k)))
	}
	bad = append(bad, h.grant("gate-unknown-env", 1, `,"env":{"SPAWN_DATABASE_URL":"x"}`))
	for _, g := range bad {
		h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
			return h.gw.Ack(proto.Ack{NextBeatMs: 30000, Grants: []proto.SignedGrant{g}})
		}
		h.loop.cycle(context.Background(), proto.EdgeTimer)
	}
	if r, _ := h.mgr.Snapshot(); len(r) != 0 {
		t.Fatalf("bad grants accepted: %v", r)
	}
	// Five gate grants in one answer: only two are read; four sandboxes
	// exist, so the next answer's three fit only two more.
	five := []proto.SignedGrant{}
	for i := 0; i < 5; i++ {
		five = append(five, h.grant(fmt.Sprintf("gate-burst-%05d", i), 1, `,"env":{"LANG":"C.UTF-8","SPAWN_GATE_JOBS":"8"}`))
	}
	h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
		return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, Grants: five})
	}
	h.loop.cycle(context.Background(), proto.EdgeTimer)
	if r, _ := h.mgr.Snapshot(); len(r) != 2 {
		t.Fatalf("%d grants taken from one answer, want 2", len(r))
	}
	h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
		return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, Grants: []proto.SignedGrant{
			h.grant("gate-fit-0000001", 1, ""), h.grant("gate-fit-0000002", 1, "")}})
	}
	h.loop.cycle(context.Background(), proto.EdgeTimer)
	h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
		return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, Grants: []proto.SignedGrant{h.grant("gate-nofit-00001", 1, "")}})
	}
	h.loop.cycle(context.Background(), proto.EdgeTimer)
	if r, _ := h.mgr.Snapshot(); len(r) != 3 {
		// 3 × 20480 tmpfs_mb fit in 65536; the fourth does not.
		t.Fatalf("%d held, want 3 (tmpfs budget)", len(r))
	}
	body, _, _ := h.loop.BuildBeat(proto.EdgeTimer)
	var hb proto.Heartbeat
	json.Unmarshal(body, &hb)
	if !bytes.Contains(body, []byte(`"gate_sandbox":{"free":1,"total":4}`)) || hb.TmpfsBudgetMB.Free != 65536-3*20480 {
		t.Fatalf("free capacities not net of leases: %s", body)
	}
}

// A beat near 4 KiB drops phase and elapsed_s; one still over is refused
// locally (nothing sent) and grants are paused until it fits.
func TestOversizeBeatDropsPhaseThenPauses(t *testing.T) {
	h := newHarness(t, opts{})
	add := func(i int) {
		id := fmt.Sprintf("gate-%059d", i) // 64 characters, the longest job id
		g := &proto.Grant{JobID: id, LeaseEpoch: 1, Kind: "gate"}
		if err := h.mgr.Add(g, proto.SignedGrant{}, h.loop.cfg.BootID, nil, time.Now(), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	dropped := false
	i := 0
	for ; i < 200; i++ {
		add(i)
		body, fits, err := h.loop.BuildBeat(proto.EdgeTimer)
		if err != nil {
			t.Fatal(err)
		}
		if !fits {
			break
		}
		if len(body) > proto.MaxHeartbeatBody {
			t.Fatalf("a %d-byte beat reported as fitting", len(body))
		}
		if !bytes.Contains(body, []byte(`"phase"`)) {
			dropped = true
		} else if dropped {
			t.Fatal("phase came back")
		}
	}
	if !dropped || i == 200 {
		t.Fatalf("dropped %v at %d leases", dropped, i)
	}
	sent := len(h.gw.Seen())
	if out := h.loop.cycle(context.Background(), proto.EdgeTimer); out.kind != localSkip {
		t.Fatalf("outcome %v, want refused locally", out.kind)
	}
	if len(h.gw.Seen()) != sent || !h.loop.Snapshot().GrantsPaused {
		t.Fatal("an over-cap beat was sent, or grants not paused")
	}
	h.mgr.Fence(proto.JobEpoch{JobID: fmt.Sprintf("gate-%059d", i), LeaseEpoch: 1}, "test")
	if out := h.loop.cycle(context.Background(), proto.EdgeTimer); out.kind != beatOK || h.loop.Snapshot().GrantsPaused {
		t.Fatalf("after shrinking: %v, paused %v", out.err, h.loop.Snapshot().GrantsPaused)
	}
}

// Strictly serial beats, every request valid, edges coalesced to one beat
// per EdgeSpacing, adaptive next_beat_ms.
func TestSerialBeatsAndCoalescedEdges(t *testing.T) {
	h := newHarness(t, opts{})
	h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
		r := h.gw.Ack(proto.Ack{NextBeatMs: 60000, LeaseTTLS: 90}) // only edges wake the loop
		r.Delay = 30 * time.Millisecond
		return r
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	stop := make(chan struct{})
	go func() {
		edges := []string{proto.EdgeSlotFree, proto.EdgeCompleted, proto.EdgeSync, proto.EdgeGrant}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			h.loop.Notify(edges[i%len(edges)])
			time.Sleep(time.Millisecond)
		}
	}()
	h.loop.Run(ctx)
	close(stop)
	seen := h.gw.Seen()
	if h.gw.MaxInFlight() != 1 {
		t.Fatalf("%d beats in flight at once", h.gw.MaxInFlight())
	}
	if len(seen) < 4 || len(seen) > 13 {
		t.Fatalf("%d beats in 1.2 s with 100 ms edge spacing", len(seen))
	}
	var first proto.Heartbeat
	json.Unmarshal(seen[0].Body, &first)
	if first.Edge != proto.EdgeBoot {
		t.Fatalf("first edge %q", first.Edge)
	}
	for i := 1; i < len(seen); i++ {
		if seen[i].Env.Seq != seen[i-1].Env.Seq+1 {
			t.Fatalf("seq %d after %d", seen[i].Env.Seq, seen[i-1].Env.Seq)
		}
		if gap := seen[i].At.Sub(seen[i-1].At); gap < 80*time.Millisecond {
			t.Fatalf("beats %v apart; edges must coalesce to one per 100 ms", gap)
		}
	}
	if nb := h.loop.Snapshot().NextBeat; nb != 60*time.Second {
		t.Fatalf("next beat %v, want the signed 60000 ms", nb)
	}
}

func TestJitterAndFullJitterBounds(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 9))
	var lo, hi time.Duration = time.Hour, 0
	for i := 0; i < 20000; i++ {
		d := Jitter(5*time.Second, r)
		lo, hi = min(lo, d), max(hi, d)
		if d < 4*time.Second || d > 6*time.Second {
			t.Fatalf("jitter %v outside U(0.8, 1.2) × 5 s", d)
		}
	}
	if lo > 4100*time.Millisecond || hi < 5900*time.Millisecond {
		t.Fatalf("jitter range [%v, %v] does not span U(0.8, 1.2)", lo, hi)
	}
	pol := transport.DefaultBackoffPolicy()
	for n := 0; n < 40; n++ {
		ceil := pol.Ceiling(n)
		half := ceil / 2
		var sum time.Duration
		for i := 0; i < 2000; i++ {
			d := pol.Delay(n, r)
			if d < half || d > ceil {
				t.Fatalf("backoff(%d) = %v outside [%v, %v]", n, d, half, ceil)
			}
			sum += d
		}
		if mean := sum / 2000; mean < ceil*7/10 || mean > ceil*8/10 {
			t.Fatalf("backoff(%d) mean %v, want about %v", n, mean, ceil*3/4)
		}
	}
}

func mustB64(t *testing.T, s string) []byte {
	b, err := proto.DecodeB64U(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A changed spec (holds updated by a sync) is posted before the next beat,
// which a `sync` edge sends at once and which names the new spec_sha256.
func TestSetSpecPostsBeforeSyncBeat(t *testing.T) {
	h := newHarness(t, opts{})
	var mu sync.Mutex
	var order []string
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		mu.Lock()
		order = append(order, "beat:"+hb.Edge+":"+hb.SpecSHA256[:8])
		mu.Unlock()
		return h.gw.Ack(proto.Ack{NextBeatMs: 60000, LeaseTTLS: 90})
	}
	h.gw.OnSpec = func(env proto.Envelope, body []byte) fakegw.Reply {
		mu.Lock()
		order = append(order, "spec:"+proto.SHA256Hex(body)[:8])
		mu.Unlock()
		return h.gw.Ack(proto.Ack{})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.loop.Run(ctx)
	eventually(t, 5*time.Second, "boot beat", func() bool { mu.Lock(); defer mu.Unlock(); return len(order) == 1 })
	spec := []byte(`{"v":1,"name":"t","cell_id":"c0","holds":{"registry":"r"}}`)
	sum := proto.SHA256Hex(spec)[:8]
	h.loop.SetSpecPools(spec, h.loop.getPools())
	h.loop.SetSpecPools(spec, h.loop.getPools()) // unchanged: nothing more
	eventually(t, 5*time.Second, "spec then sync beat", func() bool { mu.Lock(); defer mu.Unlock(); return len(order) >= 3 })
	mu.Lock()
	defer mu.Unlock()
	if order[1] != "spec:"+sum || order[2] != "beat:sync:"+sum || len(order) != 3 {
		t.Fatalf("order %v", order)
	}
}

func TestPowerTelemetryInBeatsAndEarlyMoveTrigger(t *testing.T) {
	u8 := func(v uint8) *uint8 { return &v }
	u32 := func(v uint32) *uint32 { return &v }

	var mu sync.Mutex
	curPower := &proto.PowerTelemetry{OnAC: true, BatteryPct: u8(80), Charging: true, RemainingMins: u32(45)}

	h := newHarness(t, opts{
		cfg: func(c *Config) {
			c.MinNextBeat = 10 * time.Second
			c.EdgeSpacing = 60 * time.Millisecond
			c.PowerPollInterval = 15 * time.Millisecond
			c.Power = func() *proto.PowerTelemetry {
				mu.Lock()
				defer mu.Unlock()
				if curPower == nil {
					return nil
				}
				cp := *curPower
				if curPower.BatteryPct != nil {
					v := *curPower.BatteryPct
					cp.BatteryPct = &v
				}
				if curPower.RemainingMins != nil {
					v := *curPower.RemainingMins
					cp.RemainingMins = &v
				}
				return &cp
			}
		},
	})

	var beats []proto.Heartbeat
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		mu.Lock()
		beats = append(beats, hb)
		mu.Unlock()
		return h.gw.Ack(proto.Ack{NextBeatMs: 60_000, LeaseTTLS: 90})
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.loop.Run(ctx)

	// 1. Boot beat carries initial AC 80% telemetry.
	eventually(t, 3*time.Second, "boot beat", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(beats) == 1
	})
	mu.Lock()
	first := beats[0]
	mu.Unlock()
	if first.Power == nil || !first.Power.OnAC || first.Power.BatteryPct == nil || *first.Power.BatteryPct != 80 {
		t.Fatalf("boot beat power = %+v", first.Power)
	}

	// 2. Sub-threshold change (80 -> 77) while AC+charging stay same MUST NOT trigger early beat.
	mu.Lock()
	curPower = &proto.PowerTelemetry{OnAC: true, BatteryPct: u8(77), Charging: true, RemainingMins: u32(40)}
	mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	countBeforeMove := len(beats)
	mu.Unlock()
	if countBeforeMove != 1 {
		t.Fatalf("expected no early beat for 3-point change, got %d beats", countBeforeMove)
	}

	// 3. Significant transition (unplugged AC -> battery 75%) triggers early beat cleanly.
	started := time.Now()
	mu.Lock()
	curPower = &proto.PowerTelemetry{OnAC: false, BatteryPct: u8(75), Charging: false, RemainingMins: u32(180)}
	mu.Unlock()
	eventually(t, 3*time.Second, "early power move beat", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(beats) >= 2
	})
	elapsed := time.Since(started)
	if elapsed > 2*time.Second {
		t.Fatalf("early beat took %v, expected well below 10s MinNextBeat", elapsed)
	}
	mu.Lock()
	second := beats[1]
	mu.Unlock()
	if second.Power == nil || second.Power.OnAC || second.Power.Charging ||
		second.Power.BatteryPct == nil || *second.Power.BatteryPct != 75 ||
		second.Power.RemainingMins == nil || *second.Power.RemainingMins != 180 {
		t.Fatalf("second beat power = %+v", second.Power)
	}
}

type resetTrackingTransport struct {
	base   http.RoundTripper
	resets atomic.Int64
}

func (r *resetTrackingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return r.base.RoundTrip(req)
}

func (r *resetTrackingTransport) CloseIdleConnections() {
	r.resets.Add(1)
	if closer, ok := r.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// A transport timeout must close pooled idle connections so the next retry
// dials a fresh TCP/TLS session instead of pinning retries to a black-holed
// HTTP/2 connection; a subsequent healthy beat must not reset connections.
func TestSendResetsIdleConnectionsOnTimeout(t *testing.T) {
	h := newHarness(t, opts{
		cfg: func(c *Config) { c.Timeout = 80 * time.Millisecond },
	})
	tracker := &resetTrackingTransport{base: h.gateway.Client.Transport}
	h.gateway.Client.Transport = tracker

	var calls atomic.Int64
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if calls.Add(1) == 1 {
			return fakegw.Reply{Status: 200, Delay: 250 * time.Millisecond}
		}
		return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90})
	}

	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != failure || out.class != RefusalTransport {
		t.Fatalf("stalled beat outcome = %+v, want transport failure", out)
	}
	if got := tracker.resets.Load(); got != 1 {
		t.Fatalf("CloseIdleConnections calls after timeout = %d, want 1", got)
	}

	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("recovery beat outcome = %+v, want beatOK", out)
	}
	if got := tracker.resets.Load(); got != 1 {
		t.Fatalf("CloseIdleConnections calls after recovery = %d, want 1", got)
	}
}
