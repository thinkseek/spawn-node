package agentexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/proto"
)

// checkpointPushTimeout bounds a best-effort boundary checkpoint so a slow
// CAS push never holds the job's completion/lease release indefinitely.
const checkpointPushTimeout = 2 * time.Minute

// SnapshotMaterializer pulls (via cassync) and materializes a grant's
// snapshot_digest workspace tree into destDir before the engine starts.
// The daemon wires the cassync-backed implementation; tests inject a fake.
type SnapshotMaterializer interface {
	MaterializeSnapshot(ctx context.Context, lease proto.JobEpoch, digest, destDir string) error
}

// CheckpointPusher captures a quiesced workspace and pushes its delta at a
// job/turn boundary (cassync.CaptureAndPushDelta). It returns the new
// snapshot digest. Implementations must be safe for one call per boundary.
type CheckpointPusher interface {
	PushCheckpoint(ctx context.Context, jobID string, leaseEpoch uint64, workDir string) (string, error)
}

// PrepareHandover persists the PR-C2 manifest of every session this process
// currently owns or adopted, then marks the executor as handing over so the
// next beats report hot_reload.phase=handing_over. It is called from the
// SIGUSR2 handover path before the old process exits; the detached
// spawn-hc panes (hc-* cgroups) keep running.
func (e *Executor) PrepareHandover(reason, nodeID, bootID string) (*hotreload.Manifest, error) {
	// e.live is guarded by e.mu (job completion forgets/taints under it);
	// snapshot the job pointers before taking the adoption lock.
	e.mu.Lock()
	jobs := make([]*Job, 0, len(e.live))
	for _, j := range e.live {
		jobs = append(jobs, j)
	}
	e.mu.Unlock()

	e.adoptMu.Lock()
	e.handoverSeq++
	seq := e.handoverSeq
	e.handingOver = true
	adopted := make(map[proto.JobEpoch]hotreload.AdoptedSession, len(e.adopted))
	for k, v := range e.adopted {
		adopted[k] = v
	}
	e.adoptMu.Unlock()

	now := e.cfg.Now().UnixMilli()
	m := &hotreload.Manifest{
		Version:     hotreload.ManifestVersion,
		Seq:         seq,
		CreatedAtMs: now,
		NodeID:      nodeID,
		BootID:      bootID,
		Reason:      reason,
		Sessions:    []hotreload.Session{},
	}
	addCursor := func(s *hotreload.Session, terminal string) {
		if e.cfg.Cursors == nil || terminal == "" {
			return
		}
		if c, ok := e.cfg.Cursors.Get(terminal); ok {
			s.CursorTerminal = terminal
			s.CursorOffset = c.TranscriptOffset
		}
	}
	for _, j := range jobs {
		r := j.record()
		if r.JobID == "" || r.LeaseEpoch == 0 {
			continue
		}
		s := hotreload.Session{
			JobID: r.JobID, LeaseEpoch: r.LeaseEpoch, Launch: r.Launch,
			HerdrAddr: r.HerdrAddr, HerdrPID: r.HerdrPID, HerdrStartID: r.HerdrStartID,
			// Runtime-2 agent panes are served by the resident spawn-hc
			// (the hc-* detached units); the C1 placement log records the
			// exact cgroup when it is outside the worker unit.
			CgroupScope:     hotreload.ScopeHC,
			NativeSessionID: j.nativeSessID,
			WorkDir:         j.r2Workspace(),
		}
		addCursor(&s, j.localTerm)
		m.Sessions = append(m.Sessions, s)
	}
	for _, a := range adopted {
		s := a.Session
		if s.CursorTerminal == "" {
			s.CursorTerminal = a.PaneAddress
		}
		if s.HerdrAddr == "" {
			s.HerdrAddr = a.PaneAddress
		}
		m.Sessions = append(m.Sessions, s)
	}

	if e.cfg.HandoverPath != "" {
		if err := hotreload.WriteManifest(e.cfg.HandoverPath, m); err != nil {
			return m, fmt.Errorf("write handover manifest: %w", err)
		}
	}
	e.cfg.Logf("hot-reload: handover seq=%d reason=%s persisted %d detached session(s)",
		seq, reason, len(m.Sessions))
	return m, nil
}

// AdoptDetached is Executor.Adopt: at startup it reads the handover
// manifest, lists spawn-hc's live labelled panes and the persisted
// observation cursors, and plans the adoption against the leases the lease
// table still holds. Adopted sessions are recorded for the heartbeat
// report; nothing is killed or respawned and active turns are untouched.
// Sessions whose pane ended are left to ReconcileDetached's settlement.
func (e *Executor) AdoptDetached(ctx context.Context, held map[proto.JobEpoch]bool) (*hotreload.Report, error) {
	var manifest *hotreload.Manifest
	listingOK := false
	if e.cfg.HandoverPath != "" {
		m, err := hotreload.ReadManifest(e.cfg.HandoverPath)
		switch {
		case err == nil:
			manifest = m
		case errors.Is(err, os.ErrNotExist):
			// No handover: adoption still discovers live labelled panes
			// for held leases (crash before any manifest write).
		default:
			return nil, fmt.Errorf("read handover manifest: %w", err)
		}
	}

	panes := []hotreload.LivePane{}
	client, _ := e.herdrClient()
	if lister, ok := client.(LabeledLister); ok {
		lctx, cancel := context.WithTimeout(ctx, HerdrListTimeout)
		listed, err := lister.ListTerminalLabels(lctx)
		cancel()
		if err != nil {
			e.cfg.Logf("adopt: list spawn-hc panes: %v", err)
		} else {
			listingOK = true
			for _, p := range listed {
				if !isLocalTerminalAddr(p.Address) {
					continue // another machine's pane
				}
				lp := hotreload.LivePane{Address: p.Address, Alive: true, Labels: p.Labels}
				gctx, gcancel := context.WithTimeout(ctx, time.Second)
				gi, gerr := client.GetTerminal(gctx, p.Address)
				gcancel()
				if gerr == nil {
					lp.Alive = gi.Alive
				} else if IsNotFound(gerr) {
					lp.Alive = false
				}
				panes = append(panes, lp)
			}
		}
	}

	cursors := map[string]hotreload.Cursor{}
	if e.cfg.Cursors != nil {
		for term, c := range e.cfg.Cursors.Snapshot() {
			cursors[term] = hotreload.Cursor{LatestKey: c.LatestKey, Seq: c.Seq, Offset: c.TranscriptOffset}
		}
	}
	if held == nil {
		held = map[proto.JobEpoch]bool{}
	}
	rep := hotreload.Plan(manifest, panes, held, cursors)

	e.adoptMu.Lock()
	e.adoption = rep
	e.adopted = make(map[proto.JobEpoch]hotreload.AdoptedSession, rep.AdoptedCount())
	for _, a := range rep.Adopted {
		e.adopted[a.Key()] = a
	}
	for _, a := range rep.Discovered {
		e.adopted[a.Key()] = a
	}
	e.adoptMu.Unlock()

	// A successfully planned manifest is consumed: the launches file and
	// the next handover own subsequent state. If the pane listing failed,
	// keep the manifest for the next boot.
	if listingOK && e.cfg.HandoverPath != "" && manifest != nil {
		if err := os.Remove(e.cfg.HandoverPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			e.cfg.Logf("adopt: remove consumed manifest: %v", err)
		}
	}
	e.cfg.Logf("hot-reload: adopted %d detached session(s) (hc outside=%d; ended=%d missing=%d discovered=%d)",
		rep.AdoptedCount(), rep.HCOutside, len(rep.Ended), len(rep.Missing), len(rep.Discovered))
	return rep, nil
}

// HotReloadState returns the beat's optional hot_reload block:
// handing_over while a handover is in progress, otherwise the adoption
// report from this boot when at least one session was adopted. Nil on a
// steady node with nothing to report.
func (e *Executor) HotReloadState() *proto.HotReloadState {
	e.adoptMu.Lock()
	rep := e.adoption
	seq := e.handoverSeq
	handing := e.handingOver
	e.adoptMu.Unlock()
	if handing {
		st := &proto.HotReloadState{Phase: proto.HotReloadPhaseHandingOver, HandoverSeq: seq}
		if rep != nil {
			w := rep.ToWireState(proto.HotReloadPhaseHandingOver, seq)
			st.Adopted = w.Adopted
			st.Sessions = w.Sessions
		}
		return st
	}
	if rep != nil && rep.AdoptedCount() > 0 {
		return rep.ToWireState(proto.HotReloadPhaseAdopted, seq)
	}
	return nil
}

// MaterializeSnapshot runs the configured snapshot materializer for a
// grant that names snapshot_digest, before the engine starts. A nil
// materializer is a refusal (the node cannot honor the checkpoint).
func (e *Executor) MaterializeSnapshot(ctx context.Context, g *proto.Grant, in proto.AgentGrantInputs, destDir string) error {
	if in.SnapshotDigest == "" {
		return nil
	}
	if e.cfg.SnapshotMaterializer == nil {
		return errors.New("snapshot_digest requires the cassync snapshot materializer")
	}
	return e.cfg.SnapshotMaterializer.MaterializeSnapshot(ctx, proto.JobEpoch{JobID: g.JobID, LeaseEpoch: g.LeaseEpoch},
		in.SnapshotDigest, destDir)
}

// pushBoundaryCheckpoint pushes the runtime-2 workspace delta at the job
// boundary (r2Done, before scratch/context cleanup). Best-effort: a
// failure is logged and never changes the job's outcome; the next boundary
// or restart retries from the persisted workspace.
func (j *Job) pushBoundaryCheckpoint() {
	pusher := j.e.cfg.CheckpointPusher
	st := j.r2
	if pusher == nil || st == nil {
		return
	}
	ws := filepath.Join(st.dir, "ws")
	if fi, err := os.Stat(ws); err != nil || !fi.IsDir() {
		return // no materialized workspace (e.g. runtime layout without ws)
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkpointPushTimeout)
	defer cancel()
	digest, err := pusher.PushCheckpoint(ctx, j.g.JobID, j.g.LeaseEpoch, ws)
	if err != nil {
		j.logf("checkpoint: push workspace delta: %v", err)
		return
	}
	j.mu.Lock()
	j.lastSnapshotDigest = digest
	j.mu.Unlock()
	j.logf("checkpoint: pushed workspace delta %s", digest)
}

// r2Workspace returns the runtime-2 workspace directory the engine ran in
// (<job dir>/ws), or "" for runtime-1 jobs.
func (j *Job) r2Workspace() string {
	if j.r2 == nil {
		return ""
	}
	return filepath.Join(j.r2.dir, "ws")
}
