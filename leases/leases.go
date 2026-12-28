// Package leases is the node's lease table (section 1): what it holds,
// persisted crash-only in state/leases.json (rewritten whole through a
// temporary file and a rename, never fsynced: a lost write costs at most a
// lease the next boot's beat fences anyway), and the self-fence that kills
// a job before the primary's lease can expire.
//
// Self-fence deadline, per lease, on the monotonic clock: the send time of
// the last heartbeat acknowledged with the lease in `renewed` (or the beat
// whose answer granted it) + lease_ttl_s - EffectiveSelfFenceMargin(lease_ttl_s).
// Send precedes the primary's receive, so the node always gives up first: for
// process-group jobs, SIGTERM->SIGKILL grace (EffectiveSelfFenceGrace) fits inside
// that margin so the group is SIGKILLed strictly before primary lease expiry.
// For JobKind::Agent jobs detached under spawn-hc, Cancel retries terminal.kill
// and falls back to signaling the observed PTY PID/process group before expiry.
package leases

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/proto"
)

// FileName is the lease table in the state directory.
const FileName = "leases.json"

// SelfFenceMargin is subtracted from lease_ttl_s (section 1).
const SelfFenceMargin = 10 * time.Second

// SelfFenceGrace is the longest SIGTERM→SIGKILL grace of a self-fence: the
// SIGKILL lands at most this long after the deadline, still inside
// SelfFenceMargin (half of it is left for the timer, the signal and the
// exit).
const SelfFenceGrace = SelfFenceMargin / 2

// DrainAbortGrace bounds the SIGTERM->SIGKILL grace when a worker's drain
// timeout expires with running jobs still open.
const DrainAbortGrace = 5 * time.Second

// EffectiveSelfFenceMargin returns the adaptive self-fence safety margin for
// a lease TTL: `min(SelfFenceMargin, ttl/3)` when `ttl > 0`, evaluated by the
// Cairn-verified kernel shared with `thinkseek/spawn` (`spec/cairn/lease_fence.ca`).
func EffectiveSelfFenceMargin(ttl time.Duration) time.Duration {
	return time.Duration(SpawnLeaseFenceEffectiveSelfFenceMarginNs(int64(ttl)))
}

// EffectiveSelfFenceGrace returns the maximum SIGTERM->SIGKILL grace for a
// self-fence under ttl (`EffectiveSelfFenceMargin(ttl) / 2`), fitting strictly
// inside the adaptive safety margin before primary lease expiration.
func EffectiveSelfFenceGrace(ttl time.Duration) time.Duration {
	return time.Duration(SpawnLeaseFenceEffectiveSelfFenceGraceNs(int64(ttl)))
}

// ClassifyKillReason maps a wire kill-reason string onto its Cairn-verified
// closed enum discriminant.
func ClassifyKillReason(reason string) SpawnLeaseFenceKillReason {
	switch reason {
	case KillSelfFenced:
		return SpawnLeaseFenceKillReasonSelfFenced
	case KillFenced:
		return SpawnLeaseFenceKillReasonFenced
	case KillRevoked:
		return SpawnLeaseFenceKillReasonRevoked
	case KillDrainTimeout:
		return SpawnLeaseFenceKillReasonDrainTimeout
	default:
		return SpawnLeaseFenceKillReasonUnknown
	}
}

// KillGrace is the SIGTERM→SIGKILL grace for a kill of reason, given the
// configured grace: a self-fence's never exceeds SelfFenceGrace, and a drain
// timeout abort never exceeds DrainAbortGrace.
func KillGrace(reason string, configured time.Duration) time.Duration {
	return KillGraceForTTL(reason, configured, 0)
}

// KillGraceForTTL returns the bounded SIGTERM->SIGKILL grace for reason under ttl.
func KillGraceForTTL(reason string, configured, ttl time.Duration) time.Duration {
	return time.Duration(SpawnLeaseFenceKillGraceNs(ClassifyKillReason(reason), int64(configured), int64(ttl)))
}

// Entry states.
const (
	Running  = "running"  // held, the job's process group may be alive
	Finished = "finished" // the job ended; its result is kept and advertised
)

// Entry is one lease as persisted.
type Entry struct {
	JobID      string           `json:"job_id"`
	LeaseEpoch uint64           `json:"lease_epoch"`
	Kind       string           `json:"kind"`
	Cost       map[string]int64 `json:"cost,omitempty"`
	State      string           `json:"state"`
	BootID     string           `json:"boot_id"`
	Grant      string           `json:"grant"` // base64url grant bytes, re-verifiable after a crash
	GrantSig   string           `json:"grant_sig"`
	StartedMs  int64            `json:"started_ms"`
	FinishedMs int64            `json:"finished_ms,omitempty"`
	ExitCode   *int             `json:"exit_code,omitempty"`
	// JobDir is the job's own directory, where it keeps state a restart
	// recovers from (an agent's usage acknowledgement), "" when none.
	JobDir string `json:"job_dir,omitempty"`
}

// JobDirOwner is a Job with a directory of its own (JobDir, "" when
// none): Add records it with the lease.
type JobDirOwner interface {
	JobDir() string
}

type file struct {
	V      int              `json:"v"`
	Leases []Entry          `json:"leases"`
	GC     []proto.JobEpoch `json:"gc"` // result directories kept only until GC
}

type key struct {
	job   string
	epoch uint64
}

type lease struct {
	Entry
	job      Job
	ttl      time.Duration
	deadline time.Time // monotonic; zero for a finished entry
	started  time.Time
	killing  bool
}

// Options tune a Manager.
type Options struct {
	// Grace between SIGTERM and SIGKILL (default 10 s).
	Grace time.Duration
	// Edge is called with "slot_free" when a self-fence frees a slot and
	// "completed" when a job ends.
	Edge func(edge string)
	// Logf logs (default: nothing).
	Logf func(format string, a ...any)
	// Recover, when set, is offered each entry a previous process left
	// running, before it is dropped: a job whose work completed before the
	// crash (an agent's hand-back) can rebuild its result in resultDir and
	// report its exit code; the entry is then kept as finished (and
	// advertised in lease_results_pending) instead of dropped.
	Recover func(e Entry, resultDir string) (exitCode int, ok bool)
}

// Manager is the lease table.
type Manager struct {
	path       string
	resultsDir string
	opt        Options

	mu      sync.Mutex
	closed  bool // after Close nothing is written (a crashed process writes nothing)
	leases  map[key]*lease
	gc      []proto.JobEpoch
	wake    chan struct{}
	stop    chan struct{}
	stopped chan struct{}
	kills   sync.WaitGroup
}

// Open loads stateDir/leases.json. Entries a previous process left running
// are dropped with their work (that process is gone, and this boot's first
// beat fences them in the ledger), unless Options.Recover rebuilds their
// result first; finished ones are kept and advertised in
// lease_results_pending until acknowledged or fenced.
func Open(stateDir, resultsDir string, opt Options) (*Manager, error) {
	if opt.Grace == 0 {
		opt.Grace = 10 * time.Second
	}
	if opt.Edge == nil {
		opt.Edge = func(string) {}
	}
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	if err := os.MkdirAll(resultsDir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{
		path: filepath.Join(stateDir, FileName), resultsDir: resultsDir, opt: opt,
		leases: map[key]*lease{}, wake: make(chan struct{}, 1),
		stop: make(chan struct{}), stopped: make(chan struct{}),
	}
	b, err := os.ReadFile(m.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var f file
		if err := json.Unmarshal(b, &f); err != nil {
			// Crash-only: an unreadable table is treated as empty; the
			// ledger fences whatever it held at this boot's first beat.
			opt.Logf("leases: %s unreadable (%v); starting empty", m.path, err)
		}
		for _, e := range f.Leases {
			switch e.State {
			case Finished:
				m.leases[key{e.JobID, e.LeaseEpoch}] = &lease{Entry: e}
			default:
				dir := m.ResultDir(e.JobID, e.LeaseEpoch)
				if opt.Recover != nil {
					if code, ok := opt.Recover(e, dir); ok {
						opt.Logf("leases: %s@%d was running in boot %s; its result was recovered", e.JobID, e.LeaseEpoch, e.BootID)
						e.State, e.ExitCode, e.FinishedMs = Finished, &code, time.Now().UnixMilli()
						m.leases[key{e.JobID, e.LeaseEpoch}] = &lease{Entry: e}
						continue
					}
				}
				opt.Logf("leases: %s@%d was running in boot %s; dropped", e.JobID, e.LeaseEpoch, e.BootID)
				_ = safedir.RemovePath(dir, nil)
			}
		}
		m.gc = f.GC
	}
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	go m.fenceLoop()
	return m, nil
}

// Outstanding counts, without opening the table or changing anything, the
// leases stateDir/leases.json still holds: running ones (a process that
// stopped uncleanly; the next boot fences them with the node's key) and
// finished ones whose result the primary has not acknowledged (uploaded
// and signed with the node's key). Both belong to the node's current
// identity, so a re-enrollment must not replace it while either is left.
// No table is none; an unreadable one is an error (the caller cannot
// know).
func Outstanding(stateDir string) (running, finished int, err error) {
	b, err := os.ReadFile(filepath.Join(stateDir, FileName))
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	// Exactly the table this package writes: one strict JSON object (no
	// duplicate keys) whose keys are exactly "v" (1), "leases" and "gc".
	// Go's decoder matches keys case-insensitively, so the keys are checked
	// as written: "V" or "Leases" is not understood, never ignored.
	if !bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
		return 0, 0, fmt.Errorf("%s: not a JSON object", FileName)
	}
	if err := proto.ValidateJSON(b); err != nil {
		return 0, 0, fmt.Errorf("%s: not strict JSON", FileName)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		return 0, 0, fmt.Errorf("%s: unreadable", FileName)
	}
	for k := range top {
		if k != "v" && k != "leases" && k != "gc" {
			return 0, 0, fmt.Errorf("%s: unexpected key", FileName)
		}
	}
	if v, ok := top["v"]; !ok || string(bytes.TrimSpace(v)) != "1" {
		return 0, 0, fmt.Errorf("%s: not a version 1 lease table", FileName)
	}
	// leases is a JSON array, always written; gc is an array too, or null
	// or absent in tables written before it was always "[]".
	isArray := func(raw json.RawMessage) bool { return bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) }
	raw, ok := top["leases"]
	if !ok || !isArray(raw) {
		return 0, 0, fmt.Errorf("%s: leases is not an array", FileName)
	}
	var entries []Entry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return 0, 0, fmt.Errorf("%s: unreadable leases", FileName)
	}
	if gc, ok := top["gc"]; ok {
		var gcEntries []proto.JobEpoch // null decodes as none; anything but an array of entries fails
		if err := json.Unmarshal(gc, &gcEntries); err != nil {
			return 0, 0, fmt.Errorf("%s: gc is not an array of entries", FileName)
		}
	}
	for _, e := range entries {
		if e.State == Finished {
			finished++
		} else {
			running++
		}
	}
	return running, finished, nil
}

// ResultDir is results/<job>.<epoch>/.
func (m *Manager) ResultDir(job string, epoch uint64) string {
	return filepath.Join(m.resultsDir, job+"."+strconv.FormatUint(epoch, 10))
}

// Close stops the self-fence timer and every later write; running jobs
// are left alone.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	select {
	case <-m.stop:
	default:
		close(m.stop)
	}
	<-m.stopped
	m.kills.Wait()
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// saveLocked rewrites leases.json whole: temporary file, rename, no fsync.
func (m *Manager) saveLocked() error {
	if m.closed {
		return nil
	}
	f := file{V: 1, Leases: []Entry{}, GC: m.gc}
	for _, l := range m.leases {
		f.Leases = append(f.Leases, l.Entry)
	}
	sort.Slice(f.Leases, func(i, j int) bool {
		a, b := f.Leases[i], f.Leases[j]
		return a.JobID < b.JobID || a.JobID == b.JobID && a.LeaseEpoch < b.LeaseEpoch
	})
	if f.GC == nil {
		f.GC = []proto.JobEpoch{}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.path), "."+FileName+".tmp*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(append(b, '\n'))
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		os.Remove(tmp.Name())
		return errors.Join(werr, cerr)
	}
	if err := os.Rename(tmp.Name(), m.path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

func (m *Manager) save() {
	if err := m.saveLocked(); err != nil {
		m.opt.Logf("leases: save: %v", err)
	}
}

// Holds reports whether the node holds job at epoch (running or finished).
func (m *Manager) Holds(je proto.JobEpoch) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.leases[key{je.JobID, je.LeaseEpoch}]
	return ok
}

// SignedGrants returns the reconstructable signed grant of every running
// lease, keyed by epoch. The PR-C2 handover manifest persists these so the
// restarted process's Executor.Adopt can re-register the same lease
// epochs after re-attaching the detached sessions.
func (m *Manager) SignedGrants() map[proto.JobEpoch]proto.SignedGrant {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[proto.JobEpoch]proto.SignedGrant, len(m.leases))
	for _, l := range m.leases {
		if l.State == Running && l.Grant != "" {
			out[proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch}] = proto.SignedGrant{
				Grant: l.Grant, Sig: l.GrantSig,
			}
		}
	}
	return out
}

// Add records a granted lease whose job has been started. beatSent is the
// send time of the beat whose answer carried the grant.
func (m *Manager) Add(g *proto.Grant, signed proto.SignedGrant, bootID string, job Job, beatSent time.Time, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key{g.JobID, g.LeaseEpoch}
	if _, ok := m.leases[k]; ok {
		return fmt.Errorf("lease %s@%d already held", g.JobID, g.LeaseEpoch)
	}
	l := &lease{
		Entry: Entry{JobID: g.JobID, LeaseEpoch: g.LeaseEpoch, Kind: g.Kind, Cost: g.Cost, State: Running,
			BootID: bootID, Grant: signed.Grant, GrantSig: signed.Sig, StartedMs: time.Now().UnixMilli()},
		job: job, ttl: ttl, deadline: beatSent.Add(ttl - EffectiveSelfFenceMargin(ttl)), started: time.Now(),
	}
	if o, ok := job.(JobDirOwner); ok {
		l.JobDir = o.JobDir()
	}
	m.leases[k] = l
	m.save()
	m.poke()
	if job != nil {
		go m.watch(k, l, job)
	}
	return nil
}

// MarkFinished records a job that ended without a process (for example a
// wrapper error before start).
func (m *Manager) MarkFinished(je proto.JobEpoch, exitCode int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.leases[key{je.JobID, je.LeaseEpoch}]; ok && l.State == Running && !l.killing {
		m.finishLocked(l, exitCode)
	}
}

func (m *Manager) finishLocked(l *lease, code int) {
	l.State, l.FinishedMs, l.ExitCode = Finished, time.Now().UnixMilli(), &code
	l.deadline, l.job = time.Time{}, nil
	m.save()
}

func (m *Manager) watch(k key, l *lease, job Job) {
	<-job.Done()
	m.mu.Lock()
	cur, ok := m.leases[k]
	finished := ok && cur == l && l.State == Running && !l.killing
	if finished {
		m.finishLocked(l, job.ExitCode())
	}
	m.mu.Unlock()
	if finished {
		m.opt.Edge(proto.EdgeCompleted)
	}
}

// Renew moves the self-fence deadline of a lease listed in `renewed`.
func (m *Manager) Renew(je proto.JobEpoch, beatSent time.Time, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.leases[key{je.JobID, je.LeaseEpoch}]; ok && l.State == Running && !l.killing {
		l.ttl = ttl
		// The latest renewal replaces the prior TTL, even when it expires sooner.
		l.deadline = beatSent.Add(ttl - EffectiveSelfFenceMargin(ttl))
		m.poke()
	}
}

// Fence handles an entry of a signed answer's `fenced`: a running job is
// killed and its work deleted; a finished one stops being advertised and
// its result directory is left to GC.
func (m *Manager) Fence(je proto.JobEpoch, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[key{je.JobID, je.LeaseEpoch}]
	if !ok {
		return
	}
	m.opt.Logf("leases: %s@%d fenced by the primary (%s)", je.JobID, je.LeaseEpoch, reason)
	if l.State == Running {
		m.killLocked(l, true, KillFenced)
		return
	}
	m.dropToGCLocked(l)
}

// ResultFenced handles a signed 409 lease_fenced for a result upload.
func (m *Manager) ResultFenced(je proto.JobEpoch) { m.Fence(je, "lease_fenced") }

// AbandonResult handles a permanently unsendable finished result (e.g.
// self-fenced, NUL in meta.json, size mismatch, or signed 400/413): the
// finished lease stops being advertised in `lease_results_pending` immediately
// instead of extending the primary's grace timer, while its directory stays on
// disk for the standard 24 h GC window.
func (m *Manager) AbandonResult(je proto.JobEpoch, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.leases[key{je.JobID, je.LeaseEpoch}]; ok && l.State == Finished {
		m.opt.Logf("leases: %s@%d result abandoned (%s); dropped from pending", je.JobID, je.LeaseEpoch, reason)
		m.dropToGCLocked(l)
	}
}

// AckResult handles an entry of `acked_results`: the job is completed in
// the ledger; the result directory is kept for GC (24 h).
func (m *Manager) AckResult(je proto.JobEpoch) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.leases[key{je.JobID, je.LeaseEpoch}]; ok && l.State == Finished {
		m.dropToGCLocked(l)
	}
}

func (m *Manager) dropToGCLocked(l *lease) {
	delete(m.leases, key{l.JobID, l.LeaseEpoch})
	m.gc = append(m.gc, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
	if !m.closed {
		// The marker's mtime starts the 24 h the directory is kept.
		_ = os.WriteFile(filepath.Join(m.ResultDir(l.JobID, l.LeaseEpoch), ".acked"), nil, 0o600)
	}
	m.save()
}

// PruneGC forgets GC entries whose result directory no longer exists.
func (m *Manager) PruneGC() {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.gc[:0]
	for _, je := range m.gc {
		if _, err := os.Stat(m.ResultDir(je.JobID, je.LeaseEpoch)); err == nil {
			kept = append(kept, je)
		}
	}
	if len(kept) != len(m.gc) {
		m.gc = kept
		m.save()
	}
}

// Kill reasons a Canceler is told.
const (
	KillSelfFenced   = "self_fenced"   // the node's own deadline passed
	KillFenced       = "fenced"        // the primary fenced the lease
	KillRevoked      = "revoked"       // the node was revoked
	KillDrainTimeout = "drain_timeout" // graceful drain exceeded its deadline
)

// Canceler is a Job that wants to know why it is being killed, before its
// group is signalled (it may still be fetching, with no group yet).
type Canceler interface {
	Cancel(reason string)
}

// PhaseProvider is an optional interface implemented by jobs that report a live
// execution phase mapped to the closed wire enum (`fetching`, `running`, `collecting`)
// for BeatLease advertising.
type PhaseProvider interface {
	Phase() proto.LeasePhase
}

// Drainer is an optional interface implemented by cooperative long-running
// jobs (e.g. JobKind::Agent) that wind down cleanly at a Turn boundary before
// DrainTimeout expires and record handoff metadata rather than being killed.
type Drainer interface {
	RequestDrain(deadline time.Time)
}

// killLocked removes a running lease and kills its group in the
// background; with deleteWork its result directory goes too.
func (m *Manager) killLocked(l *lease, deleteWork bool, reason string) {
	l.killing = true
	delete(m.leases, key{l.JobID, l.LeaseEpoch})
	m.save()
	job, leaseTTL, dir := l.job, l.ttl, m.ResultDir(l.JobID, l.LeaseEpoch)
	m.kills.Add(1)
	go func() {
		defer m.kills.Done()
		if job != nil {
			if c, ok := job.(Canceler); ok {
				c.Cancel(reason)
			}
			KillGroup(job, KillGraceForTTL(reason, m.opt.Grace, leaseTTL))
		}
		if deleteWork {
			_ = safedir.RemovePath(dir, nil)
		}
		m.opt.Edge(proto.EdgeSlotFree)
	}()
}

// RequestDrain notifies every running job implementing Drainer to wind down
// cleanly at a Turn boundary before deadline.
func (m *Manager) RequestDrain(deadline time.Time) {
	m.mu.Lock()
	var drainers []Drainer
	for _, l := range m.leases {
		if l.State == Running && !l.killing && l.job != nil {
			if d, ok := l.job.(Drainer); ok {
				drainers = append(drainers, d)
			}
		}
	}
	m.mu.Unlock()
	for _, d := range drainers {
		d.RequestDrain(deadline)
	}
}

// StopAll kills every running job and waits (a revoked node).
func (m *Manager) StopAll() {
	m.StopAllWithReason(KillRevoked)
}

// StopAllWithReason kills every running job for reason and waits for all
// process groups and cleanups to finish. Non-revoked aborts delete unfinished
// result directories so aborted epochs leave zero incomplete directories behind.
func (m *Manager) StopAllWithReason(reason string) {
	deleteWork := reason != KillRevoked
	m.mu.Lock()
	for _, l := range m.leases {
		if l.State == Running && !l.killing {
			m.killLocked(l, deleteWork, reason)
		}
	}
	m.mu.Unlock()
	m.kills.Wait()
}

// fenceLoop enforces the self-fence deadlines.
func (m *Manager) fenceLoop() {
	defer close(m.stopped)
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	for {
		m.mu.Lock()
		now := time.Now()
		var next time.Time
		for _, l := range m.leases {
			if l.State != Running || l.killing || l.deadline.IsZero() {
				continue
			}
			if !now.Before(l.deadline) {
				m.opt.Logf("leases: %s@%d self-fenced (no renewal before the deadline)", l.JobID, l.LeaseEpoch)
				m.killLocked(l, true, KillSelfFenced)
				continue
			}
			if next.IsZero() || l.deadline.Before(next) {
				next = l.deadline
			}
		}
		m.mu.Unlock()
		wait := time.Hour
		if !next.IsZero() {
			wait = time.Until(next)
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		t.Reset(wait)
		select {
		case <-m.stop:
			return
		case <-m.wake:
		case <-t.C:
		}
	}
}

// Held is one running lease as a beat reports it.
type Held struct {
	proto.JobEpoch
	Kind     string
	Cost     map[string]int64
	Phase    proto.LeasePhase
	Elapsed  time.Duration
	Deadline time.Time
}

// Snapshot returns the running leases (for `leases`) and the finished,
// unacknowledged ones (for `lease_results_pending`), sorted.
func (m *Manager) Snapshot() (running []Held, pending []proto.JobEpoch) {
	type heldJob struct {
		held Held
		job  Job
	}
	m.mu.Lock()
	var items []heldJob
	for _, l := range m.leases {
		je := proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch}
		if l.State == Running {
			items = append(items, heldJob{
				held: Held{JobEpoch: je, Kind: l.Kind, Cost: l.Cost, Elapsed: time.Since(l.started), Deadline: l.deadline},
				job:  l.job,
			})
		} else {
			pending = append(pending, je)
		}
	}
	m.mu.Unlock()

	running = make([]Held, len(items))
	for i, it := range items {
		phase := proto.PhaseRunning
		if it.job != nil {
			if pp, ok := it.job.(PhaseProvider); ok {
				if p := pp.Phase(); proto.ValidLeasePhase(p) {
					phase = p
				}
			}
		}
		it.held.Phase = phase
		running[i] = it.held
	}
	sort.Slice(running, func(i, j int) bool { return less(running[i].JobEpoch, running[j].JobEpoch) })
	sort.Slice(pending, func(i, j int) bool { return less(pending[i], pending[j]) })
	return running, pending
}

// JobDirs is the job directory of every lease held, running or finished
// and not yet acknowledged (non-empty ones), sorted, once each: a job's
// directory (its out/, for a result recovered after a restart) stays
// until its lease is acknowledged.
func (m *Manager) JobDirs() []string {
	m.mu.Lock()
	var out []string
	for _, l := range m.leases {
		if l.JobDir != "" {
			out = append(out, l.JobDir)
		}
	}
	m.mu.Unlock()
	slices.Sort(out)
	return slices.Compact(out)
}

// GCList is the result directories waiting for GC.
func (m *Manager) GCList() []proto.JobEpoch {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]proto.JobEpoch(nil), m.gc...)
}

func less(a, b proto.JobEpoch) bool {
	return a.JobID < b.JobID || a.JobID == b.JobID && a.LeaseEpoch < b.LeaseEpoch
}

// Job is a running job: a process group the manager can signal.
type Job interface {
	Pgid() int
	Done() <-chan struct{}
	// ExitCode is valid after Done: the exit status, or -1 for a signal.
	ExitCode() int
}

// KillGroup sends SIGTERM to the job's process group, waits up to grace
// for the leader to exit, then sends SIGKILL to whatever is left of the
// group. It returns when the leader has been reaped (or after a further
// grace if it never is).
func KillGroup(j Job, grace time.Duration) {
	pgid := j.Pgid()
	if pgid <= 1 {
		// No group (yet): a Canceler stops by itself; wait for it.
		if _, ok := j.(Canceler); ok {
			select {
			case <-j.Done():
			case <-time.After(2*grace + time.Second):
			}
		}
		return // never signal init's group or "every process"
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	select {
	case <-j.Done():
	case <-time.After(grace):
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL) // ESRCH when the group is gone
	select {
	case <-j.Done():
	case <-time.After(grace + time.Second):
	}
}
