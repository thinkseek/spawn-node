package heartbeat

import (
	"encoding/json"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func (h *harness) holdLease(job string, cost map[string]int64) proto.JobEpoch {
	h.t.Helper()
	g := &proto.Grant{JobID: job, LeaseEpoch: 1, Kind: "gate", Cost: cost}
	if err := h.mgr.Add(g, proto.SignedGrant{}, h.loop.cfg.BootID, nil, time.Now(), time.Hour); err != nil {
		h.t.Fatal(err)
	}
	return proto.JobEpoch{JobID: job, LeaseEpoch: 1}
}

func (h *harness) builtBeat() (proto.Heartbeat, int, bool) {
	h.t.Helper()
	body, ok, err := h.loop.BuildBeat(proto.EdgeCompleted)
	if err != nil {
		h.t.Fatal(err)
	}
	var hb proto.Heartbeat
	if ok {
		if err := json.Unmarshal(body, &hb); err != nil {
			h.t.Fatal(err)
		}
		if err := proto.ValidateHeartbeat(hb); err != nil {
			h.t.Fatalf("built beat fails validation: %v", err)
		}
	}
	return hb, len(body), ok
}

// A lease finishing between a reload's check and the next beat frees the
// tmpfs it held (free 0 becomes the whole total, 4 more bytes) and moves
// it to lease_results_pending: a configuration whose beat fits now only
// with free 0 is refused by BeatFitsTmpfs, since the beat after the job
// ends would pass 4 KiB.
func TestBeatFitsTmpfsCountsLeaseFinishing(t *testing.T) {
	const total = 20480
	h := newHarness(t, opts{cfg: func(c *Config) { c.TmpfsTotalMB = total }})
	je := h.holdLease("gate-tmpfs-finish-0001", map[string]int64{"gate_sandbox": 1, "tmpfs_mb": total})
	spec := h.loop.Spec()
	pad := func(k int) proto.Pools {
		return proto.Pools{{Name: "gate_sandbox", Free: 4, Total: 4}, {Name: "p" + strings.Repeat("a", k), Free: 1, Total: 1}}
	}
	// The widest padding whose beat fits now (free 0, phase dropped).
	k := -1
	for i := 3000; i < 4096; i++ {
		h.loop.SetSpecPoolsTmpfs(spec, pad(i), total)
		if _, _, ok := h.builtBeat(); !ok {
			break
		}
		k = i
	}
	if k < 0 {
		t.Fatal("setup: no padding fits")
	}
	h.loop.SetSpecPoolsTmpfs(spec, pad(k), total)
	hb, size, _ := h.builtBeat()
	if hb.TmpfsBudgetMB != (proto.FreeTotal{Free: 0, Total: total}) || size > proto.MaxHeartbeatBody {
		t.Fatalf("setup: beat %d bytes, tmpfs %+v", size, hb.TmpfsBudgetMB)
	}
	if h.loop.BeatFitsTmpfs(spec, pad(k), total, nil) {
		t.Fatalf("BeatFitsTmpfs accepted a %d-byte beat that grows when its lease ends", size)
	}
	// What it guarded against: the lease ends, and the beat is over.
	h.mgr.MarkFinished(je, 0)
	if _, size, ok := h.builtBeat(); ok {
		t.Fatalf("the beat after the lease ended fits (%d bytes): the check was not needed", size)
	}
	// With room for the growth, both agree it fits.
	h.loop.SetSpecPoolsTmpfs(spec, pad(k-8), total)
	if !h.loop.BeatFitsTmpfs(spec, pad(k-8), total, nil) {
		t.Fatal("BeatFitsTmpfs refused a beat with room to grow")
	}
	if hb, _, ok := h.builtBeat(); !ok || hb.TmpfsBudgetMB != (proto.FreeTotal{Free: total, Total: total}) || len(hb.LeaseResultsPending) != 1 {
		t.Fatalf("finished beat: fits %v, tmpfs %+v", ok, hb.TmpfsBudgetMB)
	}
}

// The beat's free tmpfs and the grant check count what the local budget
// actually holds, not only the running leases' declared cost.tmpfs_mb:
// (a) a job charged the gate's cap because its grant declared none, and
// (b) a fenced job whose reservation is not released yet.
func TestTmpfsFreeCountsLocalReservations(t *testing.T) {
	var used atomic.Int64
	h := newHarness(t, opts{cfg: func(c *Config) { c.TmpfsUsed = used.Load }})
	const total = 65536

	// (a) A lease without cost.tmpfs_mb, charged 16384 locally.
	je := h.holdLease("gate-fallback-charge-1", map[string]int64{"gate_sandbox": 1})
	used.Store(16384)
	if hb, _, _ := h.builtBeat(); hb.TmpfsBudgetMB != (proto.FreeTotal{Free: total - 16384, Total: total}) {
		t.Fatalf("fallback charge: tmpfs %+v", hb.TmpfsBudgetMB)
	}
	if h.loop.fits(map[string]int64{"tmpfs_mb": total - 16384 + 1}) || !h.loop.fits(map[string]int64{"tmpfs_mb": total - 16384}) {
		t.Fatal("fits ignores the fallback charge")
	}
	// Declared costs above what is reserved still count.
	used.Store(0)
	h.holdLease("gate-declared-cost-01", map[string]int64{"gate_sandbox": 1, "tmpfs_mb": 20480})
	if hb, _, _ := h.builtBeat(); hb.TmpfsBudgetMB.Free != total-20480 {
		t.Fatalf("declared cost: tmpfs %+v", hb.TmpfsBudgetMB)
	}

	// (b) Both leases gone (fenced), the reservations not released yet.
	h.mgr.Fence(je, "lease_fenced")
	h.mgr.Fence(proto.JobEpoch{JobID: "gate-declared-cost-01", LeaseEpoch: 1}, "lease_fenced")
	eventually(t, 5*time.Second, "the leases gone", func() bool { r, _ := h.mgr.Snapshot(); return len(r) == 0 })
	used.Store(16384 + 20480)
	if hb, _, _ := h.builtBeat(); hb.TmpfsBudgetMB != (proto.FreeTotal{Free: total - 36864, Total: total}) {
		t.Fatalf("fenced, unreleased: tmpfs %+v", hb.TmpfsBudgetMB)
	}
	if h.loop.fits(map[string]int64{"tmpfs_mb": 36864}) {
		t.Fatal("fits ignores reservations of fenced jobs")
	}
	// More held than the total: nothing free, never negative.
	used.Store(total + 1)
	if hb, _, _ := h.builtBeat(); hb.TmpfsBudgetMB != (proto.FreeTotal{Free: 0, Total: total}) {
		t.Fatalf("over-committed: tmpfs %+v", hb.TmpfsBudgetMB)
	}
	used.Store(0)
	if hb, _, _ := h.builtBeat(); hb.TmpfsBudgetMB != (proto.FreeTotal{Free: total, Total: total}) {
		t.Fatalf("released: tmpfs %+v", hb.TmpfsBudgetMB)
	}
}

// The same for a reservation with no lease behind it (a fenced job whose
// namespace is not gone yet): no running lease finishing shows the growth,
// so BeatFitsTmpfs sizes the free count at its widest.
func TestBeatFitsTmpfsCountsReleaseWithoutLease(t *testing.T) {
	const total = 20480
	var used atomic.Int64
	used.Store(total)
	h := newHarness(t, opts{cfg: func(c *Config) { c.TmpfsTotalMB, c.TmpfsUsed = total, used.Load }})
	spec := h.loop.Spec()
	pad := func(k int) proto.Pools {
		return proto.Pools{{Name: "gate_sandbox", Free: 4, Total: 4}, {Name: "p" + strings.Repeat("a", k), Free: 1, Total: 1}}
	}
	k := -1
	for i := 3000; i < 4096; i++ {
		h.loop.SetSpecPoolsTmpfs(spec, pad(i), total)
		if _, _, ok := h.builtBeat(); !ok {
			break
		}
		k = i
	}
	if k < 0 {
		t.Fatal("setup: no padding fits")
	}
	h.loop.SetSpecPoolsTmpfs(spec, pad(k), total)
	if hb, _, ok := h.builtBeat(); !ok || hb.TmpfsBudgetMB.Free != 0 {
		t.Fatalf("setup: fits %v, tmpfs %+v", ok, hb.TmpfsBudgetMB)
	}
	if h.loop.BeatFitsTmpfs(spec, pad(k), total, nil) {
		t.Fatal("BeatFitsTmpfs accepted a beat that grows when the reservation is released")
	}
	used.Store(0)
	if _, size, ok := h.builtBeat(); ok {
		t.Fatalf("the beat after the release fits (%d bytes): the check was not needed", size)
	}
}

// worstPools is the pools a BeatFits check sizes, as the beat carries them.
func (h *harness) worstPools(pools proto.Pools) proto.Pools {
	h.t.Helper()
	in := h.loop.quietInputs()
	in.worstFree = true
	body, _, err := h.loop.encodeBeat(proto.EdgeCompleted, h.loop.Spec(), append(proto.Pools(nil), pools...), h.loop.TmpfsTotalMB(), in)
	if err != nil {
		h.t.Fatal(err)
	}
	var hb proto.Heartbeat
	if err := json.Unmarshal(body, &hb); err != nil {
		h.t.Fatal(err)
	}
	return hb.Capacities
}

func freeOf(pools proto.Pools, name string) int64 {
	for _, p := range pools {
		if p.Name == name {
			return p.Free
		}
	}
	return 0
}

// Pool free counts are always clamped to [0, max(total, 0)] — matching the
// Rust gateway's unsigned Pool { free: u64, total: u64 } wire contract — so
// lowering a pool's total below currently running leases (e.g. gate_sandbox
// downgraded to 0 on SIGHUP or missing sandbox probe) reports free=0 instead
// of a negative integer that causes 400 bad_request rejections.
func TestBeatFitsSizesPartialReleaseOfSignedCosts(t *testing.T) {
	h := newHarness(t, opts{})
	pools := proto.Pools{{Name: "gate_sandbox", Free: 5, Total: 5}, {Name: "batch_cpu", Free: 16, Total: 16}}
	h.loop.SetSpecPools(h.loop.Spec(), pools)
	h.holdLease("gate-signed-cost-pos-1", map[string]int64{"gate_sandbox": 100000, "batch_cpu": math.MaxInt64})
	neg := h.holdLease("gate-signed-cost-neg-1", map[string]int64{"gate_sandbox": -100000, "batch_cpu": math.MinInt64})

	hb, _, _ := h.builtBeat()
	if g, b := freeOf(hb.Capacities, "gate_sandbox"), freeOf(hb.Capacities, "batch_cpu"); g != 5 || b != 16 {
		t.Fatalf("now: gate_sandbox free %d, batch_cpu free %d, want 5 and 16 (clamped to [0, total])", g, b)
	}
	if err := proto.ValidateHeartbeat(hb); err != nil {
		t.Fatalf("ValidateHeartbeat failed: %v", err)
	}
	worst := h.worstPools(pools)
	if g := freeOf(worst, "gate_sandbox"); g != 5 {
		t.Fatalf("worst gate_sandbox free %d, want 5", g)
	}
	if b := freeOf(worst, "batch_cpu"); b != 16 {
		t.Fatalf("worst batch_cpu free %d, want 16", b)
	}
	// Release only the negative lease: both pools clamp cleanly to 0, never negative.
	h.mgr.MarkFinished(neg, 0)
	hb, _, _ = h.builtBeat()
	if g := freeOf(hb.Capacities, "gate_sandbox"); g != 0 {
		t.Fatalf("after partial release gate_sandbox free %d, want 0", g)
	}
	if b := freeOf(hb.Capacities, "batch_cpu"); b != 0 {
		t.Fatalf("after partial release batch_cpu free %d, want 0", b)
	}
	if err := proto.ValidateHeartbeat(hb); err != nil {
		t.Fatalf("ValidateHeartbeat after partial release failed: %v", err)
	}
}

// Downgrading gate_sandbox total to 0 while a lease holds 1 slot must emit
// free=0 (not free=-1) so the Rust gateway never rejects heartbeats with 400.
func TestBeatClampsDowngradedPoolToZero(t *testing.T) {
	h := newHarness(t, opts{})
	h.loop.SetSpecPools(h.loop.Spec(), proto.Pools{{Name: "gate_sandbox", Free: 4, Total: 4}})
	h.holdLease("gate-downgrade-1", map[string]int64{"gate_sandbox": 1})
	h.loop.SetSpecPools(h.loop.Spec(), proto.Pools{{Name: "gate_sandbox", Free: 0, Total: 0}})

	hb, _, ok := h.builtBeat()
	if !ok {
		t.Fatal("beat did not fit")
	}
	if g := freeOf(hb.Capacities, "gate_sandbox"); g != 0 {
		t.Fatalf("downgraded gate_sandbox free = %d, want 0", g)
	}
	if err := proto.ValidateHeartbeat(hb); err != nil {
		t.Fatalf("downgraded heartbeat failed validation: %v", err)
	}
}

func TestFitsPreventsInt64WraparoundAndAlignsTierClamps(t *testing.T) {
	h := newHarness(t, opts{})
	h.loop.SetSpecPools(h.loop.Spec(), proto.Pools{{Name: "gate_sandbox", Free: 4, Total: 4}})
	h.holdLease("gate-overflow-1", map[string]int64{"gate_sandbox": math.MaxInt64})
	if h.loop.fits(map[string]int64{"gate_sandbox": 1}) {
		t.Fatal("fits() wrapped MaxInt64+1 to negative and admitted over-capacity grant")
	}

	// Tier clamping must match encodeBeat: negative l0.Free clamps to 0 (cost=0 fits, cost=1 fails);
	// l1.Total == 0 advertises no scratch budget so positive scratch_mb must fail; l1.Free > l1.Total clamps to l1.Total.
	h2 := newHarness(t, opts{})
	h2.loop.cfg.Tiers = func() (proto.FreeTotal, proto.FreeTotal) {
		return proto.FreeTotal{Free: -10, Total: 1024}, proto.FreeTotal{Free: 500, Total: 0}
	}
	if !h2.loop.fits(map[string]int64{"tmpfs_mb": 0}) {
		t.Fatal("fits() rejected tmpfs_mb=0 under negative l0.Free (diverges from encodeBeat clamp)")
	}
	if h2.loop.fits(map[string]int64{"tmpfs_mb": 1}) {
		t.Fatal("fits() admitted tmpfs_mb=1 under negative l0.Free")
	}
	if h2.loop.fits(map[string]int64{"scratch_mb": 1}) {
		t.Fatal("fits() admitted scratch_mb=1 when l1.Total == 0")
	}
	h2.loop.cfg.Tiers = func() (proto.FreeTotal, proto.FreeTotal) {
		return proto.FreeTotal{Free: 2048, Total: 1024}, proto.FreeTotal{Free: 5000, Total: 1000}
	}
	if h2.loop.fits(map[string]int64{"scratch_mb": 1001}) {
		t.Fatal("fits() admitted scratch_mb above clamped l1.Total")
	}
	if !h2.loop.fits(map[string]int64{"scratch_mb": 1000}) {
		t.Fatal("fits() rejected scratch_mb equal to clamped l1.Total")
	}
}
