package watchdog

import "github.com/thinkseek/spawn-node/proto"

// ReasonScratch is the wrapper_error of an L1 job the watchdog kills (D2).
const ReasonScratch = "scratch_budget_exceeded"

// Tiers is what the storage-tier rules read (tiers.Tiers through
// tiers.Watch): whether W3 holds, which L1 roots D2 holds on, and the
// jobs on L0 or on given L1 roots, newest first.
type Tiers interface {
	PreOOM() bool          // W3: available memory under max(2 GiB, T/32)
	L1Pressured() []string // D2: the L1 roots jobs hold that are under F_L1/2
	L0ByAge() []string
	L1ByAgeOn(roots []string) []string // the jobs on one of roots
}

// watched is a job the tier rules see that the Shmem rule does not
// supervise by its slot (an agent): its tmpfs charge still counts in what
// the host's Shmem may grow by.
type watched struct {
	charge int64
	kill   func(reason string)
}

// Watch registers kill for job id under the tier rules, with chargeBytes
// of L0 tmpfs it may fill (0 for an L1 job): an agent's own tmpfs grows the
// host's Shmem as a gate's does, and is allowed for. A nil kill is a
// charge with nothing to kill (the tier rules pass over it). Unwatch
// forgets it.
func (w *Watchdog) Watch(id string, chargeBytes int64, kill func(reason string)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.killers == nil {
		w.killers = map[string]watched{}
	}
	w.killers[id] = watched{charge: min(max(chargeBytes, 0), int64(proto.MaxTmpfsBudgetMB)<<20), kill: kill}
}

// Unwatch forgets id (its namespace is gone); its charge still counts for
// the post-exit grace, as Remove's does.
func (w *Watchdog) Unwatch(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if k, ok := w.killers[id]; ok {
		delete(w.killers, id)
		if k.charge > 0 {
			w.exits = append(w.exits, exited{k.charge, w.Now(), w.victims[id]})
		}
	}
	delete(w.victims, id)
}

type tierVictim struct {
	id   string
	kill func(string)
	job  *entry
}

// tierTick applies W3 then D2: the newest job of the tier (for D2, on a
// pressured root only) that can be killed is, one victim at a time per
// rule (none while that job, an earlier victim, still dies). A reservation
// with no kill registered yet is passed over, never waited on.
func (w *Watchdog) tierTick() string {
	if w.Tiers == nil {
		return ""
	}
	preOOM := w.Tiers.PreOOM()
	var l0IDs []string
	if preOOM {
		l0IDs = w.Tiers.L0ByAge()
	}
	roots := w.Tiers.L1Pressured()
	var l1IDs []string
	if len(roots) > 0 {
		l1IDs = w.Tiers.L1ByAgeOn(roots)
	}

	w.mu.Lock()
	l0Dying, l0Victim := w.pickTierVictimLocked(l0IDs)
	l1Dying, l1Victim := w.pickTierVictimLocked(l1IDs)
	action := SpawnWatchdogPolicyDecideTierAction(
		preOOM, l0Dying, l0Victim.kill != nil,
		len(roots) > 0, l1Dying, l1Victim.kill != nil,
	)
	var (
		chosen tierVictim
		reason string
		what   string
	)
	switch action {
	case SpawnWatchdogPolicyTierActionKillL0PreOOM:
		chosen = l0Victim
		reason = Reason
		what = "W3 pre-OOM: available memory under max(2 GiB, T/32)"
	case SpawnWatchdogPolicyTierActionKillL1Scratch:
		chosen = l1Victim
		reason = ReasonScratch
		what = "D2: its L1 data mount is under half its floor"
	default:
		w.mu.Unlock()
		return ""
	}
	if w.victims == nil {
		w.victims = map[string]bool{}
	}
	w.victims[chosen.id] = true
	if chosen.job != nil {
		chosen.job.killed = true
	}
	w.mu.Unlock()
	w.Logf("watchdog: %s: killing the newest job of the tier, %s", what, chosen.id)
	chosen.kill(reason)
	return chosen.id
}

// pickTierVictimLocked reports whether any candidate in ids is already dying
// and, if not, returns the newest candidate with a kill callback registered.
func (w *Watchdog) pickTierVictimLocked(ids []string) (bool, tierVictim) {
	for _, c := range ids {
		if e, ok := w.jobs[c]; w.victims[c] || (ok && e.killed) {
			return true, tierVictim{}
		}
	}
	for _, c := range ids {
		if k, ok := w.killers[c]; ok && k.kill != nil {
			return false, tierVictim{id: c, kill: k.kill}
		}
		if e, ok := w.jobs[c]; ok && e.Kill != nil {
			return false, tierVictim{id: c, kill: e.Kill, job: e}
		}
	}
	return false, tierVictim{}
}
