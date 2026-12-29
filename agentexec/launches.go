package agentexec

import (
	"bytes"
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

// ReconcileTimeout bounds one startup reconciliation of a detached launch
// (room for a full HerdrListTimeout listing, the kill and its proof).
const ReconcileTimeout = 10 * time.Second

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
	ScratchRoot  string           `json:"scratch_root,omitempty"` // the L1 root of its directory
	ShmemBytes   int64            `json:"shmem_bytes,omitempty"`  // the watchdog charge
	Tainted      bool             `json:"tainted,omitempty"`
	// Jailed, JailComm: the launch ran under bwrap (see ReapQuery), so a
	// scan after a restart reads the process table as the first did.
	Jailed   bool   `json:"jailed,omitempty"`
	JailComm string `json:"jail_comm,omitempty"`
	// CreatedAtMs is when the launch was recorded, before terminal.run
	// (UTC unix ms; 0: unknown, taken as within the pending window).
	CreatedAtMs int64 `json:"created_at_ms,omitempty"`
}

func (r launchRecord) key() proto.JobEpoch {
	return proto.JobEpoch{JobID: r.JobID, LeaseEpoch: r.LeaseEpoch}
}

func (r launchRecord) id() string { return r.JobID + "." + strconv.FormatUint(r.LeaseEpoch, 10) }

// validLaunch bounds a launch nonce to a plain token: pane labels are
// untrusted, and a record persisted from one must never make the next
// boot's loadLaunches fail.
func validLaunch(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// reapQuery is the scan for this launch (Job.reapQuery, as recorded).
func (r launchRecord) reapQuery() ReapQuery {
	return ReapQuery{Markers: r.markers(), MinStartTick: r.MinStartTick, Jailed: r.Jailed, JailComm: r.JailComm}
}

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
		MinStartTick: j.minStartTick, Charges: maps.Clone(j.charges), CreatedAtMs: j.launchedMs,
	}
	j.mu.Unlock()
	q := j.reapQuery()
	r.Jailed, r.JailComm = q.Jailed, q.JailComm
	if st := j.r2; st != nil {
		r.JobDir, r.ScratchRoot = st.dir, st.root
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
	// Structurally checked before any of it is believed: an array of
	// objects, each naming a valid job, a lease epoch and its launch,
	// each job epoch once, a job directory only its own
	// (ValidRecordedJobDir).
	name := filepath.Base(path)
	var raws []json.RawMessage
	if err := json.Unmarshal(b, &raws); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if raws == nil { // null: never what the node writes ([] for none)
		return nil, fmt.Errorf("%s: expected JSON array, got null", name)
	}
	for i, raw := range raws {
		if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			return nil, fmt.Errorf("%s: record %d is not an object", name, i)
		}
		var r launchRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("%s: record %d: %w", name, i, err)
		}
		if !proto.ValidJobID(r.JobID) || r.LeaseEpoch == 0 || !validLaunch(r.Launch) {
			return nil, fmt.Errorf("%s: record %d: no valid job_id, lease_epoch or launch", name, i)
		}
		if r.JobDir != "" && !ValidRecordedJobDir(r.JobID, r.LeaseEpoch, r.JobDir) {
			return nil, fmt.Errorf("%s: %s@%d: job_dir %q is not its own", name, r.JobID, r.LeaseEpoch, r.JobDir)
		}
		if _, dup := out[r.key()]; dup {
			return nil, fmt.Errorf("%s: %s@%d recorded twice", name, r.JobID, r.LeaseEpoch)
		}
		out[r.key()] = r
	}
	return out, nil
}

// LaunchJobDirs reads the job directory each launch recorded in the
// launches file at path (none: none; one that cannot be read or decoded:
// an error): a restart looks there for a lease's usage acknowledgement,
// its root possibly no longer in l1_roots, before the lease itself
// recorded its directory.
func LaunchJobDirs(path string) (map[proto.JobEpoch]string, error) {
	recs, err := loadLaunches(path)
	if err != nil {
		return nil, err
	}
	out := map[proto.JobEpoch]string{}
	for je, r := range recs {
		if r.JobDir != "" {
			out[je] = r.JobDir
		}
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
	client, _ := e.herdrClient()                 // unreachable: nothing can be confirmed through it
	initialSeen := map[proto.JobEpoch][]string{} // each launch's panes in the first listing
	if lister, ok := client.(LabeledLister); ok {
		lctx, cancel := context.WithTimeout(ctx, HerdrListTimeout)
		panes, err := lister.ListTerminalLabels(lctx)
		cancel()
		if err != nil {
			e.cfg.Logf("startup: list spawn-hc panes: %v", err)
		}
		for _, p := range panes {
			if !isLocalTerminalAddr(p.Address) {
				continue // another machine's pane
			}
			if owner := p.Labels["spawn_node_id"]; owner != "" && e.cfg.NodeID != "" && owner != e.cfg.NodeID {
				continue // another spawn-node's pane on this spawn-hc
			}
			epoch, perr := strconv.ParseUint(p.Labels["spawn_job_epoch"], 10, 64)
			r := launchRecord{JobID: p.Labels["spawn_job_id"], LeaseEpoch: epoch, Launch: p.Labels["spawn_launch"], HerdrAddr: p.Address}
			if perr != nil || epoch == 0 || !proto.ValidJobID(r.JobID) || !validLaunch(r.Launch) {
				continue // malformed pane label: never persisted as a launch record
			}
			known, ok := recs[r.key()]
			switch {
			case !ok && leased != nil && leased(r.key()):
				// a lease still held: not a launch left behind
			case !ok:
				recs[r.key()] = r // a launch no record names (a crash before the write)
				initialSeen[r.key()] = append(initialSeen[r.key()], p.Address)
			case known.owns(p.Labels):
				if known.HerdrAddr == "" {
					known.HerdrAddr = p.Address // the pane terminal.run never reported
					recs[r.key()] = known
				}
				initialSeen[r.key()] = append(initialSeen[r.key()], p.Address)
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
		r, panes, confirmed := e.reconcileOne(rctx, client, r, initialSeen[je])
		cancel()
		if confirmed {
			if rm, ok := client.(TerminalRemover); ok {
				for _, a := range panes { // verified panes of this launch only
					rmctx, rmcancel := context.WithTimeout(ctx, 2*time.Second)
					_ = rm.RemoveTerminal(rmctx, a)
					rmcancel()
				}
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
// recorded pid is gone, and spawn-hc lists, every label known, no live
// pane of it. Only panes of this endpoint labelled with this very launch
// are killed: a recorded address now naming another pane (reused) or
// another machine's is let go, and the launch's pane looked for by label.
// Within its pending window (terminal.run may still start a pane, or a
// pane spawn-hc registered then dropped may still spawn) a launch is
// confirmed only by a pane of it seen and positively reported finished;
// none seen, or one gone from spawn-hc (not_found), is no proof. It returns the
// record (its pane address as found) and the panes of the launch seen.
func (e *Executor) reconcileOne(ctx context.Context, client HerdrAPI, r launchRecord, initial []string) (launchRecord, []string, bool) {
	lister, _ := client.(LabeledLister)
	// Every pane of the launch ever seen, the first listing's included: one
	// gone since proves nothing within the pending window.
	seen := slices.Compact(slices.Sorted(slices.Values(initial)))
	if !isLocalTerminalAddr(r.HerdrAddr) {
		r.HerdrAddr = ""
	}
	for {
		mine, clean := e.launchPanes(ctx, lister, &r)
		for _, a := range mine {
			if !slices.Contains(seen, a) {
				seen = append(seen, a)
			}
			kctx, cancel := context.WithTimeout(ctx, time.Second)
			_ = client.KillTerminal(kctx, a)
			cancel()
		}
		pidAlive := false
		if r.HerdrPID > 1 && r.HerdrStartID != "" {
			if cur, ok := e.cfg.ProcessStartID(r.HerdrPID); ok && cur == r.HerdrStartID && e.cfg.ProcessAlive(r.HerdrPID) {
				pidAlive = true
				_ = e.cfg.KillProcessGroup(r.HerdrPID, r.HerdrStartID, syscall.SIGKILL)
			}
		}
		found, err := e.cfg.ReapJobProcesses(r.reapQuery())
		procsGone := (err == nil && found == 0) || errors.Is(err, ErrNoProcessScan)
		inWindow := e.inPendingWindow(r)
		pending := len(seen) == 0 && inWindow
		if procsGone && !pidAlive && clean && !pending && panesEnded(ctx, client, seen, inWindow) {
			return r, seen, true
		}
		if !sleepCtx(ctx, 200*time.Millisecond) {
			return r, seen, false
		}
	}
}

// inPendingWindow reports a launch recorded less than PendingLaunchWindow
// ago (or at an unknown time).
func (e *Executor) inPendingWindow(r launchRecord) bool {
	if r.CreatedAtMs <= 0 {
		return true
	}
	return e.cfg.Now().Sub(time.UnixMilli(r.CreatedAtMs)) < e.cfg.PendingLaunchWindow
}

// launchPanes lists spawn-hc's panes and returns those of this endpoint
// labelled with r's launch, and whether the listing is clean: it
// succeeded and every local pane's labels are known. r.HerdrAddr is kept
// only while it names one of them (else cleared: reused, or gone), and set
// to the first found when empty.
func (e *Executor) launchPanes(ctx context.Context, lister LabeledLister, r *launchRecord) ([]string, bool) {
	if lister == nil {
		return nil, false // nothing can be verified: no kill by address, no confirmation
	}
	lctx, cancel := context.WithTimeout(ctx, HerdrListTimeout)
	panes, err := lister.ListTerminalLabels(lctx)
	cancel()
	if err != nil {
		return nil, false
	}
	var mine []string
	clean, addrSeen := true, false
	for _, p := range panes {
		if !isLocalTerminalAddr(p.Address) {
			continue
		}
		switch {
		case p.Labels == nil:
			clean = false
			addrSeen = addrSeen || p.Address == r.HerdrAddr // unverified: kept, never killed
		case r.owns(p.Labels):
			mine = append(mine, p.Address)
			addrSeen = addrSeen || p.Address == r.HerdrAddr
		case p.Address == r.HerdrAddr:
			e.cfg.Logf("startup: agent %s: pane %s now carries another launch: left alone", r.id(), p.Address)
		}
	}
	if !addrSeen {
		r.HerdrAddr = ""
	}
	if r.HerdrAddr == "" && len(mine) > 0 {
		r.HerdrAddr = mine[0]
	}
	return mine, clean
}

// panesEnded reports every one of addrs finished in spawn-hc, or (past
// the pending window only: strict) gone from it.
func panesEnded(ctx context.Context, client HerdrAPI, addrs []string, strict bool) bool {
	for _, a := range addrs {
		gctx, cancel := context.WithTimeout(ctx, time.Second)
		info, err := client.GetTerminal(gctx, a)
		cancel()
		switch {
		case err == nil && !info.Alive:
		case IsNotFound(err) && !strict:
		default:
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
		// Unconditionally, its full size, on its own root: it may still
		// use them, whatever the caps or the pressure now.
		ask := tiers.Ask{Tier: tiers.L1, MB: r.ScratchMB}
		if r.ScratchTier == tiers.L0.String() && r.ScratchMB > 0 {
			ask.Tier = tiers.L0
		}
		// Its job directory's L1 root (an L0 job's out and ws sit on one
		// too): a record from before scratch_root, or an L0 one.
		root := r.ScratchRoot
		if root == "" && r.JobDir != "" {
			root = t.RootForPath(r.JobDir)
		}
		t.ForceHold(id, ask, root)
	}
	if e.cfg.Watchdog != nil && r.ShmemBytes > 0 {
		// Its tmpfs still counts in the host's Shmem; there is nothing to
		// kill (no kill: the tier rules pass over it).
		e.cfg.Watchdog.Watch(id, r.ShmemBytes, nil)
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

// ValidRecordedJobDir reports dir a recorded job directory of jobID's
// lease epoch can be: absolute, clean, named <job>.<epoch> (a state file
// never points recovery or a sweep elsewhere).
func ValidRecordedJobDir(jobID string, epoch uint64, dir string) bool {
	return proto.ValidJobID(jobID) && epoch > 0 && filepath.IsAbs(dir) && filepath.Clean(dir) == dir &&
		filepath.Base(dir) == fmt.Sprintf("%s.%d", jobID, epoch)
}
