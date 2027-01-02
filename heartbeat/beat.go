package heartbeat

import (
	"cmp"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/power"
	"github.com/thinkseek/spawn-node/proto"
)

// beatInputs are what a beat reports besides its spec and pools.
type beatInputs struct {
	running      []leases.Held
	pending      []proto.JobEpoch
	unready      []proto.UnreadyReason
	storage      Storage
	load1Milli   *int64
	cpuPctTenths *int64
	power        *proto.PowerTelemetry
	warmBases    []string
	tmpfsUsed    int64            // the local budget's reservations (see Config.TmpfsUsed)
	tiers        *tierFree        // Config.Tiers' sample (nil: static budget)
	withheld     map[string]int64 // Config.Withheld: held for work no lease lists
	worstFree    bool             // BeatFits: every free count at its widest possible value
}

// tierFree is one sample of the storage tiers.
type tierFree struct{ l0, l1 proto.FreeTotal }

func (l *Loop) sampleTiers() *tierFree {
	if l.cfg.Tiers == nil {
		return nil
	}
	l0, l1 := l.cfg.Tiers()
	return &tierFree{l0, l1}
}

// BuildBeat makes the beat body: the full form, then without the storage
// telemetry, then also without phase and elapsed_s while it passes 4 KiB;
// ok is false when even that does not fit. An unready node beats
// "draining" with its reasons.
func (l *Loop) BuildBeat(edge string) (body []byte, ok bool, err error) {
	specBody, pools, tmpfsTotal := l.specPoolsTmpfs()
	in, err := l.liveInputs()
	if err != nil {
		return nil, false, err
	}
	return l.encodeBeat(edge, specBody, pools, tmpfsTotal, in)
}

// upgradeReport returns the optional auto-upgrade progress block, or nil
// when no reporter is wired (older callers/tests).
func (l *Loop) upgradeReport() *proto.Upgrade {
	if l.cfg.UpgradeReport == nil {
		return nil
	}
	return l.cfg.UpgradeReport()
}

// hotReloadReport returns the optional PR-C2 handover/adoption block, or
// nil when no reporter is wired.
func (l *Loop) hotReloadReport() *proto.HotReloadState {
	if l.cfg.HotReloadReport == nil {
		return nil
	}
	return l.cfg.HotReloadReport()
}

// guardianReport returns the optional per-node Guardian status block, or
// nil when no reporter is wired.
func (l *Loop) guardianReport() *proto.GuardianBeat {
	if l.cfg.GuardianReport == nil {
		return nil
	}
	return l.cfg.GuardianReport()
}

// gateToolchainReport returns the optional Gate Toolchain status block, or
// nil when no reporter is wired.
func (l *Loop) gateToolchainReport() *proto.GateToolchainBeat {
	if l.cfg.GateToolchainReport == nil {
		return nil
	}
	return l.cfg.GateToolchainReport()
}

// localQuotasReport returns optional cached local subscription quota summaries.
func (l *Loop) localQuotasReport() []proto.LocalQuotaBeat {
	if l.cfg.LocalQuotasReport == nil {
		return nil
	}
	items := l.cfg.LocalQuotasReport()
	if len(items) == 0 || proto.ValidateLocalQuotas(items) != nil {
		return nil
	}
	return items
}

// BeatFits reports whether the next beat would fit the 4 KiB budget if
// it named specBody, advertised pools and reported unready (the readiness
// verdict the caller expects, e.g. under new floors), built and trimmed
// exactly as BuildBeat builds it on the longest edge, from what the node
// would report now: its leases, the power sample the next beat sends
// (one queued, else a fresh one), storage telemetry, warm bases. It
// changes nothing: a queued power sample stays queued, no readiness check
// runs. The tmpfs budget total is the one in force (see BeatFitsTmpfs).
func (l *Loop) BeatFits(specBody []byte, pools proto.Pools, unready []proto.UnreadyReason) bool {
	return l.BeatFitsTmpfs(specBody, pools, l.TmpfsTotalMB(), unready)
}

// BeatFitsTmpfs is BeatFits with the tmpfs budget total the beat would
// advertise. A config reload asks it before committing. It answers for
// every beat the leases now held can lead to: each free count (tmpfs and
// every pool) is sized at its widest possible value (a lease finishing
// frees what it held: 0 can become the whole total), and the beat is
// built both with the leases running and with all of them finished
// (moved to lease_results_pending).
func (l *Loop) BeatFitsTmpfs(specBody []byte, pools proto.Pools, tmpfsTotalMB int64, unready []proto.UnreadyReason) bool {
	in := l.quietInputs()
	in.unready = slices.Compact(slices.Sorted(slices.Values(unready)))
	in.worstFree = true
	finished := in
	finished.running = nil
	finished.pending = slices.Clone(in.pending)
	for _, h := range in.running {
		finished.pending = append(finished.pending, h.JobEpoch)
	}
	slices.SortFunc(finished.pending, func(a, b proto.JobEpoch) int {
		if c := strings.Compare(a.JobID, b.JobID); c != 0 {
			return c
		}
		return cmp.Compare(a.LeaseEpoch, b.LeaseEpoch)
	})
	for _, v := range []beatInputs{in, finished} {
		_, ok, err := l.encodeBeat(proto.EdgeCompleted, specBody, append(proto.Pools(nil), pools...), tmpfsTotalMB, v)
		if err != nil || !ok {
			return false
		}
	}
	return true
}

// widest is whichever of vs serializes longest in decimal.
func widest(vs ...int64) int64 {
	w := vs[0]
	for _, v := range vs[1:] {
		if len(strconv.FormatInt(v, 10)) > len(strconv.FormatInt(w, 10)) {
			w = v
		}
	}
	return w
}

// clampInt64 is v held within int64.
func clampInt64(v *big.Int) int64 {
	switch {
	case v.IsInt64():
		return v.Int64()
	case v.Sign() > 0:
		return math.MaxInt64
	}
	return math.MinInt64
}

// liveInputs measures readiness (kept for Snapshot), takes any pending
// power sample and records it as the last one sent.
func (l *Loop) liveInputs() (beatInputs, error) {
	var in beatInputs
	in.running, in.pending = l.cfg.Leases.Snapshot()
	in.withheld = l.withheld(in.running)
	in.unready = l.checkReadiness()
	in.storage = l.storage()
	in.load1Milli = l.sampleLoad1()
	in.cpuPctTenths = l.sampleCPUPctTenths()
	if l.cfg.Power != nil {
		l.mu.Lock()
		usePending := l.hasPendingPower
		var curPower *proto.PowerTelemetry
		if usePending {
			curPower = power.Clone(l.pendingPower)
			l.hasPendingPower = false
			l.pendingPower = nil
		}
		l.mu.Unlock()
		if !usePending {
			curPower = power.Clone(l.cfg.Power())
		}
		if err := proto.ValidatePower(curPower); err != nil {
			return in, err
		}
		l.mu.Lock()
		l.lastPower = power.Clone(curPower)
		l.hasLastPower = true
		l.mu.Unlock()
		in.power = curPower
	}
	in.warmBases = l.warmBases()
	in.tmpfsUsed = l.tmpfsUsed()
	in.tiers = l.sampleTiers()
	return in, nil
}

// quietInputs are liveInputs without their effects and without readiness:
// the power sample liveInputs would send (the queued one, peeked and left
// queued, else a fresh one), telemetry that fails validation left out
// silently.
func (l *Loop) quietInputs() beatInputs {
	var in beatInputs
	in.running, in.pending = l.cfg.Leases.Snapshot()
	in.withheld = l.withheld(in.running)
	queued := false
	if l.cfg.Power != nil {
		l.mu.Lock()
		if queued = l.hasPendingPower; queued {
			in.power = power.Clone(l.pendingPower)
		}
		l.mu.Unlock()
	}
	if l.cfg.Storage != nil {
		st := l.cfg.Storage()
		if proto.ValidateMemory(st.Memory) != nil {
			st.Memory = nil
		}
		if proto.ValidateDisks(st.Disks) != nil {
			st.Disks = nil
		}
		if proto.ValidateRootDiskMisuse(st.RootDiskMisuse) != nil {
			st.RootDiskMisuse = nil
		}
		in.storage = st
	}
	if l.cfg.Power != nil && !queued {
		in.power = power.Clone(l.cfg.Power())
	}
	if proto.ValidatePower(in.power) != nil {
		in.power = nil
	}
	in.load1Milli = l.sampleLoad1()
	in.cpuPctTenths = l.sampleCPUPctTenths()
	in.warmBases = l.warmBases()
	in.tmpfsUsed = l.tmpfsUsed()
	in.tiers = l.sampleTiers()
	return in
}

func (l *Loop) sampleLoad1() *int64 {
	if l.cfg.Load1 == nil {
		return nil
	}
	v, err := l.cfg.Load1()
	if err != nil || v < 0 || v > proto.MaxWireSize {
		return nil
	}
	return &v
}

func (l *Loop) sampleCPUPctTenths() *int64 {
	if l.cfg.CPUPctTenths == nil {
		return nil
	}
	v, err := l.cfg.CPUPctTenths()
	if err != nil || v < 0 || v > proto.MaxCPUPctTenths {
		return nil
	}
	return &v
}

func (l *Loop) warmBases() []string {
	if l.cfg.WarmBases == nil {
		return nil
	}
	wb := l.cfg.WarmBases()
	if len(wb) > 4 {
		wb = wb[:4]
	}
	return wb
}

// encodeBeat builds the beat from its parts and trims it to the budget.
// pools is the caller's own copy (its Free is reduced by running leases).
// The tmpfs reserved is the larger of the running leases' declared
// tmpfs_mb and what the local budget holds (in.tmpfsUsed), and its Free
// is held within [0, tmpfsTotal]: after a reload lowered the total under
// what running jobs hold, the beat says nothing is free rather than a
// negative amount.
func (l *Loop) encodeBeat(edge string, specBody []byte, pools proto.Pools, tmpfsTotal int64, in beatInputs) (body []byte, ok bool, err error) {
	// Sums are exact (math/big) and clamped to int64 only at the end, so
	// no order of the costs changes them. held[name] keeps the positive
	// and the negative costs the running leases hold in a pool apart:
	// releasing any subset of them moves the pool's free count anywhere
	// between base-pos (only the negative ones released) and base-neg
	// (only the positive ones).
	type held struct{ pos, neg big.Int }
	holds := map[string]*held{}
	var declaredTmpfs big.Int
	costs := make([]map[string]int64, 0, len(in.running)+1)
	for _, h := range in.running {
		costs = append(costs, h.Cost)
	}
	if len(in.withheld) > 0 {
		costs = append(costs, in.withheld) // held like a running lease's
	}
	for _, cost := range costs {
		for name, n := range cost {
			if in.tiers != nil && name == "scratch_mb" {
				continue // the tiers' free is net of it
			}
			if name == "tmpfs_mb" {
				declaredTmpfs.Add(&declaredTmpfs, big.NewInt(n))
				continue
			}
			hd := holds[name]
			if hd == nil {
				hd = &held{}
				holds[name] = hd
			}
			if n > 0 {
				hd.pos.Add(&hd.pos, big.NewInt(n))
			} else {
				hd.neg.Add(&hd.neg, big.NewInt(n))
			}
		}
	}
	var zero held
	ends := make([][2]int64, len(pools)) // base-pos, base-neg (each clamped to [0, max(total, 0)])
	for i := range pools {
		hd := holds[pools[i].Name]
		if hd == nil {
			hd = &zero
		}
		base := big.NewInt(pools[i].Free)
		lo := new(big.Int).Sub(base, &hd.pos)
		hi := new(big.Int).Sub(base, &hd.neg)
		hiBound := max(pools[i].Total, 0)
		rawFree := clampInt64(new(big.Int).Sub(lo, &hd.neg))
		pools[i].Free = min(max(rawFree, 0), hiBound)
		ends[i] = [2]int64{
			min(max(clampInt64(lo), 0), hiBound),
			min(max(clampInt64(hi), 0), hiBound),
		}
	}
	reserved := clampInt64(&declaredTmpfs)
	free := new(big.Int).Sub(big.NewInt(tmpfsTotal), big.NewInt(max(reserved, in.tmpfsUsed)))
	tmpfsFree := min(max(clampInt64(free), 0), max(tmpfsTotal, 0))
	var scratch *proto.FreeTotal
	if in.tiers != nil {
		// Dynamic (§1.2): the tiers' L0 free is already net of what every
		// lease holds and bounded by the ephemeral RAM budget.
		tmpfsFree = min(max(in.tiers.l0.Free, 0), tmpfsFree)
		if in.tiers.l1.Total > 0 {
			l1 := in.tiers.l1
			l1.Free = min(max(l1.Free, 0), l1.Total)
			scratch = &l1
		}
	}
	if in.worstFree {
		// The widest each free count can be once any subset of what is
		// held is released: tmpfs is held within [0, total], so its total;
		// a pool's anywhere between its two ends, with the total and the
		// current value in between.
		tmpfsFree = max(tmpfsTotal, 0)
		if scratch != nil {
			scratch.Free = scratch.Total
		}
		for i := range pools {
			pools[i].Free = widest(pools[i].Free, pools[i].Total, ends[i][0], ends[i][1])
		}
	}
	state := "idle"
	if len(in.running)+len(in.pending) > 0 {
		state = "active"
	}
	if l.isDraining() || len(in.unready) > 0 {
		state = "draining"
	}
	st := in.storage
	hb := proto.Heartbeat{
		V: 1, CellID: l.cfg.CellID, State: state, SpecSHA256: proto.SHA256Hex(specBody),
		Capacities: pools, TmpfsBudgetMB: proto.FreeTotal{Free: tmpfsFree, Total: tmpfsTotal},
		ScratchBudgetMB:     scratch,
		LeaseResultsPending: in.pending, Edge: edge,
		Load1Milli: in.load1Milli, CPUPctTenths: in.cpuPctTenths,
		BuildSHA: l.cfg.BuildSHA, NodeVersion: l.cfg.NodeVersion,
		UnreadyReasons: in.unready, Memory: st.Memory, Disks: st.Disks, RootDiskMisuse: st.RootDiskMisuse,
		Power: in.power, WarmBases: in.warmBases,
		Upgrade: l.upgradeReport(), HotReload: l.hotReloadReport(),
		Guardian:      l.guardianReport(),
		GateToolchain: l.gateToolchainReport(),
		LocalQuotas:   l.localQuotasReport(),
	}
	for _, h := range in.running {
		el := int64(h.Elapsed / time.Second)
		phase := h.Phase
		if !proto.ValidLeasePhase(phase) {
			phase = proto.PhaseRunning
		}
		hb.Leases = append(hb.Leases, proto.BeatLease{JobID: h.JobID, LeaseEpoch: h.LeaseEpoch, Phase: phase, ElapsedS: &el})
	}
	if body, err = hb.Marshal(); err != nil || len(body) <= proto.MaxHeartbeatBody {
		return body, err == nil, err
	}
	// Over budget: trim progress detail first, then guardian screen preview
	// and display-only candidate names (before evicting disk/quota telemetry),
	// then disks and quotas, and finally guardian text diagnostics.
	for i := range hb.Leases {
		hb.Leases[i].Phase, hb.Leases[i].ElapsedS = "", nil
	}
	if body, err = hb.Marshal(); err != nil || len(body) <= proto.MaxHeartbeatBody {
		return body, err == nil, err
	}
	if hb.Guardian != nil && hb.Guardian.ScreenPreview != nil {
		trimmed := *hb.Guardian
		trimmed.ScreenPreview = nil
		hb.Guardian = &trimmed
		if body, err = hb.Marshal(); err != nil || len(body) <= proto.MaxHeartbeatBody {
			return body, err == nil, err
		}
	}
	if hb.Guardian != nil && len(hb.Guardian.Candidates) > 0 {
		trimmed := *hb.Guardian
		trimmed.Candidates = nil
		hb.Guardian = &trimmed
		if body, err = hb.Marshal(); err != nil || len(body) <= proto.MaxHeartbeatBody {
			return body, err == nil, err
		}
	}
	hb.Disks, hb.RootDiskMisuse = nil, nil
	if body, err = hb.Marshal(); err != nil || len(body) <= proto.MaxHeartbeatBody {
		return body, err == nil, err
	}
	if len(hb.WarmBases) > 0 {
		hb.WarmBases = nil
		if body, err = hb.Marshal(); err != nil || len(body) <= proto.MaxHeartbeatBody {
			return body, err == nil, err
		}
	}
	if hb.Guardian != nil && (hb.Guardian.Activity != "" || hb.Guardian.LastError != "") {
		trimmed := *hb.Guardian
		trimmed.Activity, trimmed.LastError = "", ""
		hb.Guardian = &trimmed
		if body, err = hb.Marshal(); err != nil || len(body) <= proto.MaxHeartbeatBody {
			return body, err == nil, err
		}
	}
	if len(hb.LocalQuotas) > 0 {
		hb.LocalQuotas = nil
		if body, err = hb.Marshal(); err != nil || len(body) <= proto.MaxHeartbeatBody {
			return body, err == nil, err
		}
	}
	return body, len(body) <= proto.MaxHeartbeatBody, nil
}
