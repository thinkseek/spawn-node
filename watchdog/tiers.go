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

// tierTick applies W3 then D2: the newest job of the tier (for D2, on a
// pressured root only) that can be killed is, one victim at a time per
// rule (none while that job, an earlier victim, still dies). A reservation
// with no kill registered yet is passed over, never waited on.
func (w *Watchdog) tierTick() string {
	if w.Tiers == nil {
		return ""
	}
	if w.Tiers.PreOOM() {
		if id := w.killTier(w.Tiers.L0ByAge(), Reason, "W3 pre-OOM: available memory under max(2 GiB, T/32)"); id != "" {
			return id
		}
	}
	if roots := w.Tiers.L1Pressured(); len(roots) > 0 {
		if id := w.killTier(w.Tiers.L1ByAgeOn(roots), ReasonScratch, "D2: its L1 data mount is under half its floor"); id != "" {
			return id
		}
	}
	return ""
}

// killTier kills the first of ids (newest first) with a kill registered,
// unless a victim anywhere in ids is still dying.
func (w *Watchdog) killTier(ids []string, reason, what string) string {
	w.mu.Lock()
	for _, c := range ids {
		if e, ok := w.jobs[c]; w.victims[c] || (ok && e.killed) {
			w.mu.Unlock()
			return ""
		}
	}
	if w.victims == nil {
		w.victims = map[string]bool{}
	}
	var (
		id   string
		kill func(string)
		job  *entry
	)
	for _, c := range ids {
		if k, ok := w.killers[c]; ok && k.kill != nil {
			id, kill = c, k.kill
		} else if e, ok := w.jobs[c]; ok && e.Kill != nil {
			id, kill, job = c, e.Kill, e
		} else {
			continue // no kill (yet, or ever: a recovered charge): not this one
		}
		break
	}
	if kill == nil {
		w.mu.Unlock()
		return ""
	}
	w.victims[id] = true
	if job != nil {
		job.killed = true
	}
	w.mu.Unlock()
	w.Logf("watchdog: %s: killing the newest job of the tier, %s", what, id)
	kill(reason)
	return id
}
