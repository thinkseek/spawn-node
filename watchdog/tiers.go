package watchdog

import "github.com/thinkseek/spawn-node/proto"

// ReasonScratch is the wrapper_error of an L1 job the watchdog kills (D2).
const ReasonScratch = "scratch_budget_exceeded"

// Tiers is what the storage-tier rules read (tiers.Tiers through
// tiers.Watch): whether W3 holds, which L1 roots D2 holds on, and the
// newest job on L0 or on given L1 roots.
type Tiers interface {
	PreOOM() bool          // W3: available memory under max(2 GiB, T/32)
	L1Pressured() []string // D2: the L1 roots jobs hold that are under F_L1/2
	NewestL0() (id string, ok bool)
	NewestL1On(roots []string) (id string, ok bool) // the newest job on one of roots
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
// host's Shmem as a gate's does, and is allowed for. Unwatch forgets it.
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
// pressured root only) is killed, one victim at a time per rule (none while
// an earlier victim still runs).
func (w *Watchdog) tierTick() string {
	if w.Tiers == nil {
		return ""
	}
	if w.Tiers.PreOOM() {
		if id, ok := w.Tiers.NewestL0(); ok {
			if w.killTier(id, Reason, "W3 pre-OOM: available memory under max(2 GiB, T/32)") {
				return id
			}
		}
	}
	if roots := w.Tiers.L1Pressured(); len(roots) > 0 {
		if id, ok := w.Tiers.NewestL1On(roots); ok {
			if w.killTier(id, ReasonScratch, "D2: its L1 data mount is under half its floor") {
				return id
			}
		}
	}
	return ""
}

func (w *Watchdog) killTier(id, reason, what string) bool {
	w.mu.Lock()
	if w.victims == nil {
		w.victims = map[string]bool{}
	}
	var kill func(string)
	if k, ok := w.killers[id]; ok {
		kill = k.kill
	} else if e, ok := w.jobs[id]; ok {
		kill = e.Kill
		e.killed = true
	}
	dying := w.victims[id]
	if kill != nil && !dying {
		w.victims[id] = true
	}
	w.mu.Unlock()
	if kill == nil || dying {
		return false
	}
	w.Logf("watchdog: %s: killing the newest job of the tier, %s", what, id)
	kill(reason)
	return true
}
