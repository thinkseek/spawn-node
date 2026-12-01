package agentexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

// LaunchesFile records, in the state directory, every agent launch whose
// exit is not confirmed yet: written before terminal.run, kept while the
// pane may run (tainted ones included), dropped only once its exit is
// confirmed. A restart reconciles what it lists (ReconcileDetached).
const LaunchesFile = "agent-launches.json"

// ReconcileTimeout bounds one startup reconciliation of a detached launch.
const ReconcileTimeout = 5 * time.Second

// launchRecord is one launch in LaunchesFile.
type launchRecord struct {
	JobID        string           `json:"job_id"`
	LeaseEpoch   uint64           `json:"lease_epoch"`
	Launch       string           `json:"launch"`
	HerdrAddr    string           `json:"herdr_addr,omitempty"`
	HerdrPID     int              `json:"herdr_pid,omitempty"`
	HerdrStartID string           `json:"herdr_start_id,omitempty"`
	MinStartTick uint64           `json:"min_start_tick,omitempty"`
	Charges      map[string]int64 `json:"charges,omitempty"`
	JobDir       string           `json:"job_dir,omitempty"`
	ScratchTier  string           `json:"scratch_tier,omitempty"` // "l0", "l1"; "" without a scratch ask
	ScratchMB    int64            `json:"scratch_mb,omitempty"`
	ShmemBytes   int64            `json:"shmem_bytes,omitempty"` // the watchdog charge
	Tainted      bool             `json:"tainted,omitempty"`
}

func (r launchRecord) key() proto.JobEpoch {
	return proto.JobEpoch{JobID: r.JobID, LeaseEpoch: r.LeaseEpoch}
}

func (r launchRecord) id() string { return r.JobID + "." + strconv.FormatUint(r.LeaseEpoch, 10) }

func (r launchRecord) markers() []string {
	return []string{
		"SPAWN_JOB_ID=" + r.JobID,
		"SPAWN_JOB_EPOCH=" + strconv.FormatUint(r.LeaseEpoch, 10),
		"SPAWN_LAUNCH=" + r.Launch,
	}
}

// owns reports a pane labelled with this very launch.
func (r launchRecord) owns(l map[string]string) bool {
	return l["spawn_job_id"] == r.JobID && l["spawn_job_epoch"] == strconv.FormatUint(r.LeaseEpoch, 10) &&
		l["spawn_launch"] == r.Launch
}

// record is the job's launch as LaunchesFile keeps it.
func (j *Job) record() launchRecord {
	j.mu.Lock()
	r := launchRecord{
		JobID: j.g.JobID, LeaseEpoch: j.g.LeaseEpoch, Launch: j.launch,
		HerdrAddr: j.herdrAddr, HerdrPID: j.herdrPID, HerdrStartID: j.herdrStartID,
		MinStartTick: j.minStartTick, Charges: maps.Clone(j.charges),
	}
	j.mu.Unlock()
	if st := j.r2; st != nil {
		r.JobDir = st.dir
		if st.ask.MB > 0 {
			r.ScratchTier, r.ScratchMB = st.ask.Tier.String(), st.ask.MB
			if st.ask.Tier == tiers.L0 {
				r.ShmemBytes = st.ask.MB << 20
			}
		}
	}
	return r
}

// persistLaunch records the job's launch as it stands (Config.LaunchesPath
// unset: nothing is kept).
func (j *Job) persistLaunch() error {
	r := j.record()
	j.e.mu.Lock()
	r.Tainted = j.tainted
	j.e.mu.Unlock()
	return j.e.saveLaunch(r)
}

// notePersist persists the job's launch after a change, logging a failure
// (the record written before terminal.run stands).
func (j *Job) notePersist() {
	if err := j.persistLaunch(); err != nil {
		j.logf("record the launch: %v", err)
	}
}

func (e *Executor) saveLaunch(r launchRecord) error {
	if e.cfg.LaunchesPath == "" {
		return nil
	}
	e.launchMu.Lock()
	defer e.launchMu.Unlock()
	e.launches[r.key()] = r
	return e.writeLaunchesLocked()
}

func (e *Executor) dropLaunch(je proto.JobEpoch) {
	if e.cfg.LaunchesPath == "" {
		return
	}
	e.launchMu.Lock()
	defer e.launchMu.Unlock()
	if _, ok := e.launches[je]; !ok {
		return
	}
	delete(e.launches, je)
	if err := e.writeLaunchesLocked(); err != nil {
		e.cfg.Logf("agent %s@%d: drop the launch record: %v", je.JobID, je.LeaseEpoch, err)
	}
}

// writeLaunchesLocked writes LaunchesFile durably: a fresh temporary file,
// fsynced, renamed into place, the directory fsynced (launchMu held).
func (e *Executor) writeLaunchesLocked() error {
	recs := slices.SortedFunc(maps.Values(e.launches), func(a, b launchRecord) int {
		return strings.Compare(a.id(), b.id())
	})
	if recs == nil {
		recs = []launchRecord{}
	}
	b, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	path := e.cfg.LaunchesPath
	tmp := path + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// loadLaunches reads LaunchesFile (none: no launch).
func loadLaunches(path string) (map[proto.JobEpoch]launchRecord, error) {
	out := map[proto.JobEpoch]launchRecord{}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	var recs []launchRecord
	if err := json.Unmarshal(b, &recs); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	for _, r := range recs {
		out[r.key()] = r
	}
	return out, nil
}

// ReconcileDetached settles, at startup and before any sweep or beat, every
// launch a previous run of the node left behind: those LaunchesFile lists
// and any spawn-hc pane labelled with a launch it does not. leased reports
// a lease still running (left alone). Each is killed and its exit
// confirmed within ReconcileTimeout (and ctx): then its record goes. A
// launch whose exit is not confirmed is held as tainted until the next
// restart: its charges, scratch reservation and Shmem charge withheld, a
// fault reported, its job directory never swept (HeldJobDirs).
func (e *Executor) ReconcileDetached(ctx context.Context, leased func(proto.JobEpoch) bool) error {
	if e.cfg.LaunchesPath == "" {
		return nil
	}
	recs, err := loadLaunches(e.cfg.LaunchesPath)
	if err != nil {
		return err
	}
	client, _ := e.herdrClient() // unreachable: nothing can be confirmed through it
	if lister, ok := client.(LabeledLister); ok {
		lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		panes, err := lister.ListTerminalLabels(lctx)
		cancel()
		if err != nil {
			e.cfg.Logf("startup: list spawn-hc panes: %v", err)
		}
		for _, p := range panes {
			epoch, perr := strconv.ParseUint(p.Labels["spawn_job_epoch"], 10, 64)
			r := launchRecord{JobID: p.Labels["spawn_job_id"], LeaseEpoch: epoch, Launch: p.Labels["spawn_launch"], HerdrAddr: p.Address}
			if r.JobID == "" || r.Launch == "" || perr != nil {
				continue
			}
			if _, known := recs[r.key()]; !known {
				recs[r.key()] = r // a launch no record names (a crash before the write)
			}
		}
	}
	for _, je := range slices.SortedFunc(maps.Keys(recs), func(a, b proto.JobEpoch) int {
		return strings.Compare(fmt.Sprint(a), fmt.Sprint(b))
	}) {
		r := recs[je]
		if leased != nil && leased(je) {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, ReconcileTimeout)
		confirmed := e.reconcileOne(rctx, client, r)
		cancel()
		if confirmed {
			if rm, ok := client.(TerminalRemover); ok && r.HerdrAddr != "" {
				rmctx, rmcancel := context.WithTimeout(ctx, 2*time.Second)
				_ = rm.RemoveTerminal(rmctx, r.HerdrAddr)
				rmcancel()
			}
			e.cfg.Logf("startup: agent %s@%d left by the last run: stopped", r.JobID, r.LeaseEpoch)
			delete(recs, je)
			continue
		}
		recs[je] = e.holdTainted(r)
	}
	e.launchMu.Lock()
	defer e.launchMu.Unlock()
	maps.Copy(e.launches, recs)
	for je := range e.launches {
		if _, ok := recs[je]; !ok {
			delete(e.launches, je)
		}
	}
	return e.writeLaunchesLocked()
}

// reconcileOne kills a detached launch and reports its exit confirmed: no
// live process carries its identity (where the host can scan), its
// recorded pid is gone, and spawn-hc shows no live pane of it.
func (e *Executor) reconcileOne(ctx context.Context, client HerdrAPI, r launchRecord) bool {
	for {
		if client != nil && r.HerdrAddr != "" {
			kctx, cancel := context.WithTimeout(ctx, time.Second)
			_ = client.KillTerminal(kctx, r.HerdrAddr)
			cancel()
		}
		pidAlive := false
		if r.HerdrPID > 1 && r.HerdrStartID != "" {
			if cur, ok := e.cfg.ProcessStartID(r.HerdrPID); ok && cur == r.HerdrStartID && e.cfg.ProcessAlive(r.HerdrPID) {
				pidAlive = true
				_ = e.cfg.KillProcessGroup(r.HerdrPID, r.HerdrStartID, syscall.SIGKILL)
			}
		}
		found, err := e.cfg.ReapJobProcesses(ReapQuery{Markers: r.markers(), MinStartTick: r.MinStartTick})
		procsGone := (err == nil && found == 0) || errors.Is(err, ErrNoProcessScan)
		if procsGone && !pidAlive && paneAbsent(ctx, client, r) {
			return true
		}
		if !sleepCtx(ctx, 200*time.Millisecond) {
			return false
		}
	}
}

// paneAbsent reports spawn-hc confirming no live pane of the launch: its
// recorded pane finished, or neither its record nor a labelled pane of it
// remains (every pane's labels known).
func paneAbsent(ctx context.Context, client HerdrAPI, r launchRecord) bool {
	if client == nil {
		return false
	}
	if r.HerdrAddr != "" {
		gctx, cancel := context.WithTimeout(ctx, time.Second)
		info, err := client.GetTerminal(gctx, r.HerdrAddr)
		cancel()
		switch {
		case err == nil && !info.Alive:
			return true
		case err == nil, !IsNotFound(err):
			return false
		}
	}
	lister, ok := client.(LabeledLister)
	if !ok {
		return false
	}
	lctx, cancel := context.WithTimeout(ctx, time.Second)
	panes, err := lister.ListTerminalLabels(lctx)
	cancel()
	if err != nil {
		return false
	}
	for _, p := range panes {
		if p.Labels == nil || r.owns(p.Labels) {
			return false
		}
	}
	return true
}

// holdTainted keeps an unconfirmed detached launch's resources withheld
// until the next restart and reports it as a fault.
func (e *Executor) holdTainted(r launchRecord) launchRecord {
	r.Tainted = true
	id := r.id()
	j := &Job{e: e, g: &proto.Grant{JobID: r.JobID, LeaseEpoch: r.LeaseEpoch}, launch: r.Launch,
		charges: maps.Clone(r.Charges), tainted: true, done: make(chan struct{})}
	close(j.done)
	f := fmt.Sprintf("agent %s@%d: left running by the last run, exit not confirmed; its charges are withheld until restart", r.JobID, r.LeaseEpoch)
	e.mu.Lock()
	e.live[r.key()] = j
	for k, v := range r.Charges {
		e.used[k] += v
	}
	e.faults = append(e.faults, f)
	e.mu.Unlock()
	if t := e.cfg.Tiers; t != nil {
		var err error
		if r.ScratchMB > 0 {
			tier := tiers.L0
			if r.ScratchTier == tiers.L1.String() {
				tier = tiers.L1
			}
			_, err = t.Reserve(id, tiers.Ask{Tier: tier, MB: r.ScratchMB})
		}
		if (r.ScratchMB == 0 || err != nil) && len(t.Roots()) > 0 {
			_, err = t.Admit(id) // at least its job directory stays held
		}
		if err != nil {
			e.cfg.Logf("agent %s: hold its scratch: %v", id, err)
		}
	}
	if e.cfg.Watchdog != nil && r.ShmemBytes > 0 {
		e.cfg.Watchdog.Watch(id, r.ShmemBytes, func(string) {})
	}
	e.cfg.Logf("%s", f)
	e.cfg.OnFault()
	return r
}

// HeldJobDirs names (<job>.<epoch>) the job directories of every launch
// the executor holds, tainted ones included: a sweep never removes them.
func (e *Executor) HeldJobDirs() map[string]bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]bool, len(e.live))
	for je := range e.live {
		out[je.JobID+"."+strconv.FormatUint(je.LeaseEpoch, 10)] = true
	}
	return out
}
