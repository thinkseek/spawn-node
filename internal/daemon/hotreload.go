package daemon

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/cassync"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/proto"
)

// cassyncSnapshotMaterializer adapts the cassync client (PullSnapshot to
// fill the local D6 store, then Materialize the tree) to
// agentexec.SnapshotMaterializer for a grant's snapshot_digest.
type cassyncSnapshotMaterializer struct{ c *cassync.Client }

func (m cassyncSnapshotMaterializer) MaterializeSnapshot(ctx context.Context, lease proto.JobEpoch, digest, destDir string) error {
	d, err := d6cas.ParseDigest(digest)
	if err != nil {
		return err
	}
	if err := m.c.PullSnapshot(ctx, lease, d); err != nil {
		return fmt.Errorf("pull snapshot %s: %w", digest, err)
	}
	if _, err := m.c.Materialize(d, destDir); err != nil {
		return fmt.Errorf("materialize snapshot %s: %w", digest, err)
	}
	return nil
}

// cassyncCheckpointPusher adapts cassync.CaptureAndPushDelta to
// agentexec.CheckpointPusher at real turn boundaries. TurnSeq is the job's
// monotonic per-job sequence (continued across handover from the
// manifest) and sourceEventID is the observed usage event that completed
// the turn; the idempotency key is deterministic per job/epoch/turn so a
// retried boundary is idempotent.
type cassyncCheckpointPusher struct{ c *cassync.Client }

func (p cassyncCheckpointPusher) PushCheckpoint(ctx context.Context, jobID string, leaseEpoch uint64, workDir string, turnSeq uint64, sourceEventID string) (string, error) {
	key := fmt.Sprintf("spawn-checkpoint:%s:%d:turn-%d", jobID, leaseEpoch, turnSeq)
	d, err := p.c.CaptureAndPushDelta(ctx, jobID, leaseEpoch, workDir, nil, cassync.CheckpointMeta{
		TurnSeq:        turnSeq,
		SourceEventID:  sourceEventID,
		IdempotencyKey: key,
	})
	if err != nil {
		return "", err
	}
	return d.String(), nil
}

// newHotReloadAdapters builds the cassync-backed snapshot/checkpoint seams.
// It never fails daemon startup: if the D6 store or CAS client cannot be
// built (for example a test gateway without an HTTP client), the seams are
// nil and a grant naming snapshot_digest is refused by the executor.
func newHotReloadAdapters(o Options, n *Node, primary ed25519.PublicKey, logf func(format string, a ...any)) (agentexec.SnapshotMaterializer, agentexec.CheckpointPusher) {
	if n.Loop == nil || o.Gateway == nil {
		return nil, nil
	}
	// A dedicated node-local D6 cache keeps the snapshot/checkpoint CAS
	// layout separate from the v1 artifact CAS under <root>/cas.
	d6, err := d6cas.Open(filepath.Join(o.Root, "d6-cas"))
	if err != nil {
		logf("hot-reload: open d6 snapshot cas: %v", err)
		return nil, nil
	}
	c, err := cassync.New(cassync.Config{
		Store:          d6,
		Gateway:        o.Gateway,
		Signer:         n.Loop,
		Primary:        primary,
		RequestTimeout: 60 * time.Second,
	})
	if err != nil {
		logf("hot-reload: build cassync client: %v", err)
		return nil, nil
	}
	return cassyncSnapshotMaterializer{c: c}, cassyncCheckpointPusher{c: c}
}

// adoptedLeaseTTL is the lease TTL used when re-registering a handover
// lease at startup; the first signed beat's ack renews it with the
// control plane's current LeaseTTLS (heartbeat default is 90s).
const adoptedLeaseTTL = 90 * time.Second

// reregisterAdoptedLeases re-adds, to this boot's lease table, every
// adopted session whose manifest carried the original signed grant. The
// lease table's Open dropped the running entries (it only auto-recovers
// completed hand-backs); without re-registration the re-attached Job's
// completion could not publish through the submitter and the first beat
// would not list the epoch. Add wires the Job's Done to the lease watcher
// exactly as a fresh grant does. A missing grant (crash-discovered pane)
// or an already-held epoch is logged and skipped.
func (n *Node) reregisterAdoptedLeases(rep *hotreload.Report) {
	if rep == nil || n.Leases == nil || n.AgentExecutor == nil {
		return
	}
	all := make([]hotreload.AdoptedSession, 0, rep.AdoptedCount())
	all = append(all, rep.Adopted...)
	all = append(all, rep.Discovered...)
	for _, a := range all {
		if a.Grant == "" || a.GrantSig == "" {
			continue
		}
		sg := proto.SignedGrant{Grant: a.Grant, Sig: a.GrantSig}
		g, err := proto.DecodeSignedGrant(sg)
		if err != nil {
			n.logf("hot-reload: re-register %s@%d: decode grant: %v", a.JobID, a.LeaseEpoch, err)
			continue
		}
		job := n.AgentExecutor.AdoptedJob(a.Key())
		if job == nil {
			n.logf("hot-reload: re-register %s@%d: no attached live job", a.JobID, a.LeaseEpoch)
			continue
		}
		if err := n.Leases.Add(g, sg, n.bootID, job, time.Now(), adoptedLeaseTTL); err != nil {
			// Already held (e.g. the lease survived Open via recovery) is
			// benign; anything else is logged but adoption still runs.
			n.logf("hot-reload: re-register lease %s@%d: %v", a.JobID, a.LeaseEpoch, err)
		} else {
			n.logf("hot-reload: re-registered adopted lease %s@%d in boot %s", a.JobID, a.LeaseEpoch, n.bootID)
		}
	}
}

// handoverLoop services SIGUSR2 handover requests: persist the detached
// lease manifest from the live/adopted sessions, then invoke OnHandover
// (the command cancels the run context so the process exits 0 and
// systemd Restart=always boots the new image, whose AdoptDetached
// reconnects the hc-* sessions).
func (n *Node) handoverLoop(ctx context.Context, handover <-chan struct{}, onHandover func()) {
	if handover == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-handover:
			if !ok {
				return
			}
			if n.AgentExecutor == nil {
				if onHandover != nil {
					onHandover()
				}
				continue
			}
			if _, err := n.AgentExecutor.PrepareHandover(hotreload.ReasonSIGUSR2, n.nodeID, n.bootID); err != nil {
				n.logf("hot-reload: prepare handover: %v; staying alive", err)
				continue
			}
			if onHandover != nil {
				onHandover()
			}
		}
	}
}
