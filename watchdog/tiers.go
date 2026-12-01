package watchdog

// ReasonScratch is the wrapper_error of an L1 job the watchdog kills (D2).
const ReasonScratch = "scratch_budget_exceeded"

// Tiers is what the storage-tier rules read (tiers.Tiers through
// tiers.Watch): whether W3 or D2 holds, and the newest job on each tier.
type Tiers interface {
	PreOOM() bool // W3: available memory under max(2 GiB, T/32)
	L1Kill() bool // D2: an L1 root a job holds under F_L1/2
	NewestL0() (id string, ok bool)
	NewestL1() (id string, ok bool)
}

// Watch registers kill for job id under the tier rules (a job the Shmem
// rule does not watch: an agent). Unwatch forgets it.
func (w *Watchdog) Watch(id string, kill func(reason string)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.killers == nil {
		w.killers = map[string]func(string){}
	}
	w.killers[id] = kill
}

// Unwatch forgets id (its namespace is gone).
func (w *Watchdog) Unwatch(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.killers, id)
	delete(w.victims, id)
}

// tierTick applies W3 then D2: the newest job of the tier is killed, one
// victim per tier at a time (none while an earlier victim still runs).
func (w *Watchdog) tierTick() string {
	if w.Tiers == nil {
		return ""
	}
	for _, rule := range []struct {
		hit    func() bool
		newest func() (string, bool)
		reason string
		what   string
	}{
		{w.Tiers.PreOOM, w.Tiers.NewestL0, Reason, "W3 pre-OOM: available memory under max(2 GiB, T/32)"},
		{w.Tiers.L1Kill, w.Tiers.NewestL1, ReasonScratch, "D2: an L1 data mount under half its floor"},
	} {
		if !rule.hit() {
			continue
		}
		id, ok := rule.newest()
		if !ok {
			continue
		}
		w.mu.Lock()
		if w.victims == nil {
			w.victims = map[string]bool{}
		}
		kill := w.killers[id]
		if e, ok := w.jobs[id]; ok && kill == nil {
			kill = e.Kill
			e.killed = true
		}
		dying := w.victims[id]
		if kill != nil && !dying {
			w.victims[id] = true
		}
		w.mu.Unlock()
		if kill == nil || dying {
			continue
		}
		w.Logf("watchdog: %s: killing the newest job of the tier, %s", rule.what, id)
		kill(rule.reason)
		return id
	}
	return ""
}
