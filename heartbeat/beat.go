package heartbeat

import (
	"cmp"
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
	running    []leases.Held
	pending    []proto.JobEpoch
	unready    []proto.UnreadyReason
	storage    Storage
	load1Milli *int64
	power      *proto.PowerTelemetry
	warmBases  []string
	tmpfsUsed  int64 // the local budget's reservations (see Config.TmpfsUsed)
	worstFree  bool  // BeatFits: every free count at its widest possible value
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

// widest is whichever value a free count can take from now on serializes
// longest: free only grows (leases finishing) up to its total, and a
// negative free (a pool over-committed by a reload) is widest now.
func widest(free, total int64) int64 {
	if len(strconv.FormatInt(free, 10)) > len(strconv.FormatInt(total, 10)) {
		return free
	}
	return total
}

// liveInputs measures readiness (kept for Snapshot), takes any pending
// power sample and records it as the last one sent.
func (l *Loop) liveInputs() (beatInputs, error) {
	var in beatInputs
	in.running, in.pending = l.cfg.Leases.Snapshot()
	in.unready = l.checkReadiness()
	in.storage = l.storage()
	in.load1Milli = l.sampleLoad1()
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
	return in, nil
}

// quietInputs are liveInputs without their effects and without readiness:
// the power sample liveInputs would send (the queued one, peeked and left
// queued, else a fresh one), telemetry that fails validation left out
// silently.
func (l *Loop) quietInputs() beatInputs {
	var in beatInputs
	in.running, in.pending = l.cfg.Leases.Snapshot()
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
	in.warmBases = l.warmBases()
	in.tmpfsUsed = l.tmpfsUsed()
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
	var declaredTmpfs int64
	for _, h := range in.running {
		for name, n := range h.Cost {
			if name == "tmpfs_mb" {
				declaredTmpfs += n
				continue
			}
			for i := range pools {
				if pools[i].Name == name {
					pools[i].Free -= n
				}
			}
		}
	}
	tmpfsFree := min(max(tmpfsTotal-max(declaredTmpfs, in.tmpfsUsed), 0), max(tmpfsTotal, 0))
	if in.worstFree {
		tmpfsFree = max(tmpfsTotal, 0)
		for i := range pools {
			pools[i].Free = widest(pools[i].Free, pools[i].Total)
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
	var memAvailMB *int64
	if st.Memory != nil && st.Memory.MemAvailBytes >= 0 {
		mb := st.Memory.MemAvailBytes >> 20
		memAvailMB = &mb
	}
	hb := proto.Heartbeat{
		V: 1, CellID: l.cfg.CellID, State: state, SpecSHA256: proto.SHA256Hex(specBody),
		Capacities: pools, TmpfsBudgetMB: proto.FreeTotal{Free: tmpfsFree, Total: tmpfsTotal},
		LeaseResultsPending: in.pending, Edge: edge,
		Load1Milli: in.load1Milli, MemAvailableMB: memAvailMB,
		BuildSHA: l.cfg.BuildSHA, NodeVersion: l.cfg.NodeVersion,
		UnreadyReasons: in.unready, Memory: st.Memory, Disks: st.Disks, RootDiskMisuse: st.RootDiskMisuse,
		Power: in.power, WarmBases: in.warmBases,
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
	hb.Disks, hb.RootDiskMisuse = nil, nil
	if body, err = hb.Marshal(); err != nil || len(body) <= proto.MaxHeartbeatBody {
		return body, err == nil, err
	}
	for i := range hb.Leases {
		hb.Leases[i].Phase, hb.Leases[i].ElapsedS = "", nil
	}
	if body, err = hb.Marshal(); err != nil {
		return nil, false, err
	}
	return body, len(body) <= proto.MaxHeartbeatBody, nil
}
