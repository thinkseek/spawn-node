package agentexec

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// checkpointPushTimeout bounds one boundary checkpoint so a slow CAS push
// never holds the observation loop or the job's completion indefinitely.
const checkpointPushTimeout = 2 * time.Minute

// cpBoundary is one real turn boundary the observation loop observed:
// seq is the job's monotonic TurnSeq (>= 1, continuing across handover via
// the manifest), eventID is the source_event_id of the usage event that
// completed the turn (a valid proto event key the checkpoint identity
// validation accepts).
type cpBoundary struct {
	seq     uint64
	eventID string
}

// checkpointDir is the workspace tree a boundary checkpoint captures:
// the materialized snapshot directory for a snapshot-resume run (the
// engine's actual cwd), else the git wrap workspace <scratch>/ws
// (j.workDir is the tier scratch ScratchDir(st.dir, tier)).
func (j *Job) checkpointDir() string {
	st := j.r2
	if st == nil {
		return ""
	}
	if st.snapshotDir != "" {
		return st.snapshotDir
	}
	if j.workDir != "" {
		return filepath.Join(j.workDir, "ws")
	}
	return filepath.Join(st.dir, "ws")
}

// startCheckpointWorker starts the serial per-job checkpoint worker once.
// Boundaries are pushed in TurnSeq order; a slow CAS push never blocks the
// transcript observation (the queue buffers the turn boundaries).
func (j *Job) startCheckpointWorker() {
	j.cpOnce.Do(func() {
		j.cpCh = make(chan cpBoundary, 64)
		j.cpWG.Add(1)
		go func() {
			defer j.cpWG.Done()
			for b := range j.cpCh {
				j.pushBoundaryCheckpoint(b.seq, b.eventID)
			}
		}()
	})
}

// closeCheckpointWorker drains every queued turn boundary and waits for the
// worker to finish. It is called from r2Done after observation and usage
// drain are complete, before the final quiesced job-end checkpoint.
func (j *Job) closeCheckpointWorker() {
	if j.cpCh == nil {
		return
	}
	close(j.cpCh)
	j.cpWG.Wait()
	j.cpCh = nil
}

// noteTurnBoundary records a real turn boundary (one queued model_usage
// event) and assigns the next monotonic TurnSeq. It is safe to call from
// the single observation goroutine; the checkpoint push itself runs on the
// worker. With no CheckpointPusher wired this is a no-op.
func (j *Job) noteTurnBoundary(sourceEventID string) {
	if j.e.cfg.CheckpointPusher == nil || j.r2 == nil || sourceEventID == "" {
		return
	}
	j.startCheckpointWorker()
	j.cpMu.Lock()
	j.cpSeq++
	seq := j.cpSeq
	j.cpMu.Unlock()
	select {
	case j.cpCh <- cpBoundary{seq: seq, eventID: sourceEventID}:
	default:
		// The buffer is full because CAS pushes are slow: never stall the
		// observation loop. The next boundary still carries its real seq;
		// the final drain/close pushes the queued prefix.
		j.logf("checkpoint: boundary queue full; turn seq %d deferred", seq)
	}
}

// nextCheckpointSeq reserves and returns the next TurnSeq for the final
// quiesced job-end checkpoint.
func (j *Job) nextCheckpointSeq() uint64 {
	j.cpMu.Lock()
	defer j.cpMu.Unlock()
	j.cpSeq++
	return j.cpSeq
}

// checkpointState returns the persisted checkpoint state for the handover
// manifest.
func (j *Job) checkpointState() (seq uint64, lastEventID string, atMs int64, digest string) {
	j.cpMu.Lock()
	seq, lastEventID, atMs = j.cpSeq, j.cpLastEventID, j.cpAtMs
	j.cpMu.Unlock()
	j.mu.Lock()
	digest = j.lastSnapshotDigest
	j.mu.Unlock()
	return
}

// pushBoundaryCheckpoint captures the current workspace at one turn
// boundary and pushes its CAS delta with the real TurnSeq and originating
// event id. Best-effort: a failure is logged and never changes the job's
// outcome; the next boundary or the job-end flush retries from the workspace.
// On success the digest and checkpoint state are recorded for the manifest.
func (j *Job) pushBoundaryCheckpoint(turnSeq uint64, sourceEventID string) {
	pusher := j.e.cfg.CheckpointPusher
	st := j.r2
	if pusher == nil || st == nil || turnSeq == 0 || sourceEventID == "" {
		return
	}
	ws := j.checkpointDir()
	if fi, err := os.Stat(ws); err != nil || !fi.IsDir() {
		return // no workspace tree (layout without a checkpointable dir)
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkpointPushTimeout)
	defer cancel()
	digest, err := pusher.PushCheckpoint(ctx, j.g.JobID, j.g.LeaseEpoch, ws, turnSeq, sourceEventID)
	if err != nil {
		j.logf("checkpoint: push turn %d (%s): %v", turnSeq, sourceEventID, err)
		return
	}
	now := j.e.cfg.Now().UnixMilli()
	j.mu.Lock()
	j.lastSnapshotDigest = digest
	j.mu.Unlock()
	j.cpMu.Lock()
	j.cpLastEventID = sourceEventID
	j.cpAtMs = now
	// cpSeq already equals turnSeq for worker-assigned boundaries; keep the
	// high-water mark correct for a directly-invoked final push.
	if turnSeq > j.cpSeq {
		j.cpSeq = turnSeq
	}
	j.cpMu.Unlock()
	j.logf("checkpoint: turn %d pushed workspace delta %s", turnSeq, digest)
}

// pushFinalCheckpoint drains the turn worker and pushes one last quiesced
// boundary at job end with a continuing TurnSeq and the last observed
// event key (or a deterministic job-end key). This is the closing
// checkpoint; turn boundaries during the run already pushed real seq>1
// checkpoints, so this is never the only checkpoint and never hardcoded.
func (j *Job) pushFinalCheckpoint() {
	if j.e.cfg.CheckpointPusher == nil || j.r2 == nil {
		return
	}
	j.closeCheckpointWorker()
	seq := j.nextCheckpointSeq()
	_, lastEvent, _, _ := j.checkpointState()
	eventID := lastEvent
	if eventID == "" {
		// Deterministic, valid event key for a job that produced no usage
		// turn (e.g. an immediate wrapper failure): names the boundary.
		eventID = "spawn-job-end:" + j.g.JobID + ":" + strconv.FormatUint(j.g.LeaseEpoch, 10)
	}
	j.pushBoundaryCheckpoint(seq, eventID)
}
