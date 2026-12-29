package agentexec

import (
	"cmp"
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
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

// SnapshotMaterializer pulls (via cassync) and materializes a grant's
// snapshot_digest workspace tree into destDir before the engine starts.
// The daemon wires the cassync-backed implementation; tests inject a fake.
type SnapshotMaterializer interface {
	MaterializeSnapshot(ctx context.Context, lease proto.JobEpoch, digest, destDir string) error
}

// CheckpointPusher captures a quiesced workspace and pushes its delta at a
// real turn boundary (cassync.CaptureAndPushDelta). turnSeq is the job's
// monotonic, per-job TurnSeq (>= 1, continuing across handover) and
// sourceEventID is the usage event that completed the turn; both pass the
// checkpoint identity validation. It returns the new snapshot digest.
// Implementations must be safe for serial calls per job (the executor's
// per-job worker serializes them).
type CheckpointPusher interface {
	PushCheckpoint(ctx context.Context, jobID string, leaseEpoch uint64, workDir string, turnSeq uint64, sourceEventID string) (string, error)
}

// PrepareHandover persists the PR-C2 manifest of every session this process
// currently owns or adopted, then marks the executor as handing over so the
// next beats report hot_reload.phase=handing_over. It is called from the
// SIGUSR2 handover path before the old process exits; the detached
// spawn-hc panes (hc-* cgroups) keep running. Each session carries the
// full resume state (tail cursor offset, config/session/dirs, checkpoint
// TurnSeq/digest, the signed grant) so the restarted process's Adopt can
// re-attach observation and re-register the lease.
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
	seq := e.handoverSeq + 1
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
	for _, j := range jobs {
		s := j.handoverSession(e)
		if s.JobID == "" || s.LeaseEpoch == 0 {
			continue
		}
		m.Sessions = append(m.Sessions, s)
	}

	if e.cfg.HandoverPath != "" {
		if err := hotreload.WriteManifest(e.cfg.HandoverPath, m); err != nil {
			return nil, fmt.Errorf("write handover manifest: %w", err)
		}
	}
	e.adoptMu.Lock()
	if seq > e.handoverSeq {
		e.handoverSeq = seq
	}
	e.handingOver = true
	e.adoptMu.Unlock()
	e.cfg.Logf("hot-reload: handover seq=%d reason=%s persisted %d detached session(s)",
		seq, reason, len(m.Sessions))
	return m, nil
}

// handoverSession builds the durable manifest descriptor for a live job:
// launch/pane identity, the observation cursor, the workspace/checkpoint
// state and the signed grant needed to resume in the next process.
func (j *Job) handoverSession(e *Executor) hotreload.Session {
	r := j.record()
	j.mu.Lock()
	native := j.nativeSessID
	digest := j.lastSnapshotDigest
	snapDir := ""
	if j.r2 != nil {
		snapDir = j.r2.snapshotDir
	}
	j.mu.Unlock()
	if native == "" && j.r2 != nil {
		native = j.r2.session
	}
	seq, lastEvent, atMs, cpDigest := j.checkpointState()
	if digest == "" {
		digest = cpDigest
	}
	s := hotreload.Session{
		JobID: r.JobID, LeaseEpoch: r.LeaseEpoch, Launch: r.Launch,
		HerdrAddr: r.HerdrAddr, HerdrPID: r.HerdrPID, HerdrStartID: r.HerdrStartID,
		// Runtime-2 agent panes are served by the resident spawn-hc
		// (the hc-* detached units); the C1 placement log records the
		// exact cgroup when it is outside the worker unit.
		CgroupScope:           hotreload.ScopeHC,
		NativeSessionID:       native,
		CursorTerminal:        j.localTerm,
		SnapshotDigest:        digest,
		WorkDir:               j.checkpointDir(),
		Engine:                j.in.Engine,
		ResultDir:             j.dir,
		Charges:               maps.Clone(j.charges),
		CheckpointTurnSeq:     seq,
		LastCheckpointEventID: lastEvent,
		CheckpointAtMs:        atMs,
	}
	if st := j.r2; st != nil {
		s.JobDir = st.dir
		s.ConfigDir = st.configDir
		if st.configDir == "" {
			s.ConfigDir = st.tailDir
		}
		s.AgyHome = st.agyHome
		s.SnapshotDir = snapDir
		s.Tier = st.ask.Tier.String()
		s.ScratchMB = st.ask.MB
		s.ScratchRoot = st.root
	}
	if !j.started.IsZero() {
		s.StartedAtMs = j.started.UnixMilli()
	}
	// The observation loop persists the tail offset to the cursor store
	// every tick; it is the freshest line-aligned position. The tailer's
	// own offset is only read on the polling goroutine.
	if e.cfg.Cursors != nil && j.localTerm != "" {
		if c, ok := e.cfg.Cursors.Get(j.localTerm); ok && c.TranscriptOffset > 0 {
			s.CursorOffset = c.TranscriptOffset
		}
	}
	if b, err := json.Marshal(j.in); err == nil {
		s.GrantInputs = string(b)
	}
	if e.cfg.HandoverGrants != nil {
		if sg, ok := e.cfg.HandoverGrants()[proto.JobEpoch{JobID: r.JobID, LeaseEpoch: r.LeaseEpoch}]; ok {
			s.Grant, s.GrantSig = sg.Grant, sg.Sig
		}
	}
	return s
}

// Adopt is the PR-C2 entry point required by spawn-node#32: at startup it
// reads the handover manifest, lists spawn-hc's live labelled panes and the
// persisted observation cursors, plans the adoption against the leases the
// lease table still holds (plus manifest sessions the previous boot handed
// over), and re-connects each surviving session as a real live Job in
// e.live: a fresh SessionTailer seeks from CursorOffset (with the tailer's
// own shrink/identity reset as the clean unseekable fallback), the real
// tailUsage path feeds the Pusher and advances cursors, and the turn
// checkpoint worker continues the persisted TurnSeq. Nothing is killed or
// respawned and active turns are untouched. Sessions whose pane ended are
// left to ReconcileDetached's settlement.
func (e *Executor) Adopt(ctx context.Context, held map[proto.JobEpoch]bool) (*hotreload.Report, error) {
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
	var listErr error
	if lister, ok := client.(LabeledLister); ok {
		lctx, cancel := context.WithTimeout(ctx, HerdrListTimeout)
		listed, err := lister.ListTerminalLabels(lctx)
		cancel()
		if err != nil {
			listErr = err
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
	manifestSessions := 0
	if manifest != nil {
		manifestSessions = len(manifest.Sessions)
	}
	if !listingOK && (len(held) > 0 || manifestSessions > 0) {
		if listErr == nil {
			listErr = errors.New("herdr client does not support terminal label listing")
		}
		sessCount := max(len(held), manifestSessions)
		return nil, fmt.Errorf("list spawn-hc panes for %d handover/held session(s): %w", sessCount, listErr)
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

	// Genuine re-attachment: real Jobs in e.live with the observation loop
	// and checkpoint worker running. Fail closed before removing the
	// handover manifest if any attachment fails so recovery state and live
	// job directories are preserved.
	all := make([]hotreload.AdoptedSession, 0, rep.AdoptedCount())
	all = append(all, rep.Adopted...)
	all = append(all, rep.Discovered...)
	// Attach in original start order so Tiers.ForceHold assigns ascending seq
	// values and the watchdog still cancels the newest job under pressure.
	slices.SortFunc(all, func(x, y hotreload.AdoptedSession) int {
		if c := cmp.Compare(x.StartedAtMs, y.StartedAtMs); c != 0 {
			return c
		}
		if c := cmp.Compare(x.JobID, y.JobID); c != 0 {
			return c
		}
		return cmp.Compare(x.LeaseEpoch, y.LeaseEpoch)
	})
	var attachErrs []error
	for _, a := range all {
		if err := e.attachAdoptedJob(client, a); err != nil {
			e.cfg.Logf("adopt: attach %s@%d (%s): %v", a.JobID, a.LeaseEpoch, a.PaneAddress, err)
			attachErrs = append(attachErrs, fmt.Errorf("attach %s@%d (%s): %w", a.JobID, a.LeaseEpoch, a.PaneAddress, err))
		}
	}
	if len(attachErrs) > 0 {
		return rep, errors.Join(attachErrs...)
	}

	// A successfully planned manifest is consumed: the launches file and
	// the next handover own subsequent state. If the pane listing failed,
	// keep the manifest for the next boot.
	if listingOK && e.cfg.HandoverPath != "" && manifest != nil {
		if err := os.Remove(e.cfg.HandoverPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			e.cfg.Logf("adopt: remove consumed manifest: %v", err)
		}
	}
	e.cfg.Logf("hot-reload: adopted %d detached session(s) with live observation (hc outside=%d; ended=%d missing=%d discovered=%d)",
		rep.AdoptedCount(), rep.HCOutside, len(rep.Ended), len(rep.Missing), len(rep.Discovered))
	return rep, nil
}

// AdoptedJob returns the live Job Adopt registered for a lease epoch, or
// nil when the session was not attached. The daemon uses it to re-register
// the lease with the lease manager (the Job implements leases.Job).
func (e *Executor) AdoptedJob(je proto.JobEpoch) *Job {
	e.mu.Lock()
	defer e.mu.Unlock()
	j := e.live[je]
	if j != nil && j.adopted {
		return j
	}
	return nil
}

// validateAdoptedSnapshotDir requires an adopted session's SnapshotDir
// (when non-empty) to be a clean absolute path strictly beneath its JobDir.
func validateAdoptedSnapshotDir(jobDir, snapshotDir string) error {
	if snapshotDir == "" {
		return nil
	}
	if !filepath.IsAbs(jobDir) || filepath.Clean(jobDir) != jobDir || jobDir == "/" {
		return fmt.Errorf("adopt: job dir %q must be a clean absolute path below /", jobDir)
	}
	jd := jobDir
	if !filepath.IsAbs(snapshotDir) || filepath.Clean(snapshotDir) != snapshotDir || snapshotDir == "/" {
		return fmt.Errorf("adopt: snapshot dir %q must be a clean absolute path below /", snapshotDir)
	}
	if snapshotDir == jd || !withinDir(jd, snapshotDir) {
		return fmt.Errorf("adopt: snapshot dir %q must be strictly beneath job dir %q", snapshotDir, jobDir)
	}
	realJob, err := resolveAdoptPath(jd)
	if err != nil {
		return fmt.Errorf("adopt: job dir %q: %w", jobDir, err)
	}
	realSnap, err := resolveAdoptPath(snapshotDir)
	if err != nil {
		return fmt.Errorf("adopt: snapshot dir %q: %w", snapshotDir, err)
	}
	if realSnap == realJob || !withinDir(realJob, realSnap) {
		return fmt.Errorf("adopt: snapshot dir %q escapes job dir %q through a symlink", snapshotDir, jobDir)
	}
	return nil
}

// resolveAdoptPath resolves symlinks for p component by component with
// os.Lstat: only genuinely non-existent, non-symlink components are treated
// as uncreated (kept lexically below the resolved prefix). A dangling,
// looping or unreadable symlink fails closed.
func resolveAdoptPath(p string) (string, error) {
	p = filepath.Clean(p)
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("path %q must be absolute", p)
	}
	if p == "/" {
		return "/", nil
	}
	const maxLinks = 40
	links := 0
	var walk func(resolved string, comps []string, inLink bool) (string, error)
	walk = func(resolved string, comps []string, inLink bool) (string, error) {
		for i := 0; i < len(comps); i++ {
			comp := comps[i]
			if comp == "" || comp == "." {
				continue
			}
			if comp == ".." {
				resolved = filepath.Dir(resolved)
				continue
			}
			cand := filepath.Join(resolved, comp)
			fi, err := os.Lstat(cand)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) && !inLink {
					rest := append([]string{comp}, comps[i+1:]...)
					return filepath.Join(resolved, filepath.Join(rest...)), nil
				}
				return "", fmt.Errorf("resolve %s: %w", cand, err)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				links++
				if links > maxLinks {
					return "", fmt.Errorf("resolve %s: too many levels of symbolic links", cand)
				}
				target, err := os.Readlink(cand)
				if err != nil {
					return "", fmt.Errorf("readlink %s: %w", cand, err)
				}
				var next string
				if filepath.IsAbs(target) {
					next, err = walk("/", splitAdoptPath(target), true)
				} else {
					next, err = walk(resolved, splitAdoptPath(target), true)
				}
				if err != nil {
					return "", err
				}
				resolved = next
				continue
			}
			resolved = cand
		}
		return resolved, nil
	}
	return walk("/", splitAdoptPath(p), false)
}

func splitAdoptPath(p string) []string {
	p = strings.TrimPrefix(filepath.Clean(p), "/")
	if p == "" || p == "." {
		return nil
	}
	return strings.Split(p, "/")
}

// attachAdoptedJob constructs the real supervised Job for one planned
// adoption and starts runAdopted. It re-accounts the reserved charges so
// the in-process admission gate stays consistent with the surviving turn.
func (e *Executor) attachAdoptedJob(client HerdrAPI, a hotreload.AdoptedSession) error {
	if err := validateAdoptedSnapshotDir(a.JobDir, a.SnapshotDir); err != nil {
		return err
	}
	je := a.Key()
	e.mu.Lock()
	if _, exists := e.live[je]; exists {
		e.mu.Unlock()
		return nil // already attached this boot
	}
	e.mu.Unlock()

	g, in, err := reconstructAdoptedGrant(a.Session)
	if err != nil {
		return err
	}
	if a.ResultDir != "" {
		if err := os.MkdirAll(a.ResultDir, 0o700); err != nil {
			return fmt.Errorf("create adopted result dir: %w", err)
		}
	}
	localTerm := a.CursorTerminal
	if !proto.ValidNodeLocalTerminal(localTerm) {
		localTerm = LocalTerminalName(a.JobID)
	}
	ask := tiers.Ask{Tier: tiers.L1, MB: a.ScratchMB}
	if a.Tier == tiers.L0.String() && a.ScratchMB > 0 {
		ask.Tier = tiers.L0
	}
	agyHome := strings.TrimSpace(a.AgyHome)
	if agyHome == "" && agyEngine(in.Engine) {
		if a.JobDir != "" {
			cand := filepath.Join(a.JobDir, "home")
			if fi, statErr := os.Stat(cand); statErr == nil && fi.IsDir() {
				agyHome = cand
			}
		}
		if agyHome == "" {
			_, agyHome, _ = resolveEngineHome(e.EngineHomes(), nil, in.Engine, in.ExecutionProfile)
		}
	}
	if agyHome != "" {
		if resolved, rerr := filepath.EvalSymlinks(agyHome); rerr == nil {
			agyHome = resolved
		}
	}
	started := e.cfg.Now()
	if a.StartedAtMs > 0 {
		started = time.UnixMilli(a.StartedAtMs)
	}
	st := &r2{
		ask:         ask,
		home:        "", // the engine home belongs to the surviving process's launch; observation only needs configDir/agyHome
		dir:         a.JobDir,
		configDir:   a.ConfigDir,
		tailDir:     a.ConfigDir,
		agyHome:     agyHome,
		session:     a.NativeSessionID,
		snapshotDir: a.SnapshotDir,
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &Job{
		launch:             a.Launch,
		adopted:            true,
		e:                  e,
		g:                  g,
		in:                 in,
		client:             client,
		dir:                a.ResultDir,
		workDir:            ScratchDir(a.JobDir, ask.Tier),
		localTerm:          localTerm,
		charges:            maps.Clone(a.Charges),
		r2:                 st,
		ctx:                ctx,
		cancel:             cancel,
		drainCh:            make(chan struct{}),
		done:               make(chan struct{}),
		started:            started,
		wrap:               newWrapUpGate(),
		code:               -1,
		phase:              proto.PhaseRunning,
		logBuf:             boundedTailBuffer{max: e.cfg.MaxLogBytes},
		herdrAddr:          a.PaneAddress,
		nativeSessID:       a.NativeSessionID,
		lastSnapshotDigest: a.SnapshotDigest,
		cpSeq:              a.CheckpointTurnSeq,
		cpLastEventID:      a.LastCheckpointEventID,
		cpAtMs:             a.CheckpointAtMs,
	}
	if j.charges == nil {
		j.charges = map[string]int64{"agent_" + in.Engine: 1}
	}
	// Seek the fresh tailer from the persisted CursorOffset, preferring a
	// newer offset the cursor store persisted in the old boot's last ticks.
	seek := a.CursorOffset
	if e.cfg.Cursors != nil {
		if c, ok := e.cfg.Cursors.Get(localTerm); ok && c.TranscriptOffset > seek {
			seek = c.TranscriptOffset
		}
	}
	st.restored = seek
	if st.agyHome != "" && e.cfg.Pusher != nil {
		resumeID := in.ResumeNativeSessionID
		if resumeID == "" {
			resumeID = st.session
		}
		agyTailer := agentobs.NewAgyTranscriptTailer(st.agyHome, started, resumeID)
		agyTailer.SeekOffset(seek)
		st.agyTailer = agyTailer
	} else if st.configDir != "" && st.session != "" && e.cfg.Pusher != nil {
		tailer := agentobs.NewSessionTailer(st.tailDir, st.session, j.usageKey)
		tailer.SeekOffset(seek)
		st.tailer = tailer
	}
	// Restore scratch tier reservation and watchdog registration matching
	// runtime2 admission/forget so L0/L1 capacity cannot be double-booked
	// while the adopted pane lives.
	id := a.JobID + "." + strconv.FormatUint(a.LeaseEpoch, 10)
	if t := e.cfg.Tiers; t != nil && (ask.MB > 0 || a.JobDir != "" || len(t.Roots()) > 0) {
		root := a.ScratchRoot
		if root == "" && a.JobDir != "" {
			root = t.RootForPath(a.JobDir)
		}
		lease := t.ForceHold(id, ask, root)
		st.reserved = true
		st.root = lease.Root
	}
	if e.cfg.Watchdog != nil && ask.MB > 0 {
		var charge int64
		if ask.Tier == tiers.L0 {
			charge = ask.MB << 20
		}
		e.cfg.Watchdog.Watch(id, charge, j.Cancel)
	}
	// Re-account the charges the surviving turn holds (mirrors newJob's
	// registration); forget releases them when the adopted turn settles.
	e.mu.Lock()
	e.live[je] = j
	for k, n := range j.charges {
		e.used[k] += n
	}
	e.mu.Unlock()
	// Fill the pane's pid/start identity for kill fallback and confirm it
	// is still alive (Plan already probed; this is the attachment record).
	if client != nil && a.PaneAddress != "" {
		pctx, pcancel := context.WithTimeout(context.Background(), time.Second)
		info, gerr := client.GetTerminal(pctx, a.PaneAddress)
		pcancel()
		if gerr == nil && info.Alive {
			j.mu.Lock()
			j.herdrPID = info.PID
			j.mu.Unlock()
			if info.PID > 1 {
				if sid, ok := e.cfg.ProcessStartID(info.PID); ok {
					j.mu.Lock()
					j.herdrStartID = sid
					j.mu.Unlock()
				}
			}
		}
	}
	j.startCheckpointWorker()
	go j.runAdopted()
	e.cfg.Logf("hot-reload: attached adopted job %s@%d terminal=%s pane=%s cursorOffset=%d turnSeq=%d",
		a.JobID, a.LeaseEpoch, localTerm, a.PaneAddress, seek, a.CheckpointTurnSeq)
	return nil
}

// reconstructAdoptedGrant rebuilds the Grant and AgentGrantInputs an adopted
// Job needs from the manifest. The signed grant is decoded without
// re-verification (the manifest is mode-0600 in the node state dir and the
// previous boot's lease table verified it); the inputs JSON is the
// canonical form the original Start parsed.
func reconstructAdoptedGrant(s hotreload.Session) (*proto.Grant, proto.AgentGrantInputs, error) {
	g := &proto.Grant{JobID: s.JobID, LeaseEpoch: s.LeaseEpoch, Kind: proto.JobKindAgent}
	var in proto.AgentGrantInputs
	if s.Grant != "" {
		raw, err := proto.DecodeB64U(s.Grant)
		if err != nil {
			return nil, in, fmt.Errorf("decode persisted grant: %w", err)
		}
		if err := json.Unmarshal(raw, g); err != nil {
			return nil, in, fmt.Errorf("parse persisted grant: %w", err)
		}
	}
	if s.GrantInputs != "" {
		parsed, err := proto.ParseAgentGrantInputs([]byte(s.GrantInputs))
		if err != nil {
			return nil, in, fmt.Errorf("parse persisted grant inputs: %w", err)
		}
		in = parsed
	} else if len(g.Inputs) > 0 {
		parsed, err := proto.ParseAgentGrantInputs(g.Inputs)
		if err != nil {
			return nil, in, fmt.Errorf("parse persisted grant.inputs: %w", err)
		}
		in = parsed
	}
	if in.Engine == "" {
		in.Engine = strings.TrimSpace(s.Engine)
	}
	if in.Engine == "" {
		in.Engine = "claude"
	}
	if in.ResumeNativeSessionID == "" {
		in.ResumeNativeSessionID = s.NativeSessionID
	}
	return g, in, nil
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
