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
// agentexec.CheckpointPusher at a job boundary. The identity keys are
// deterministic per job/epoch/boundary so a retry is idempotent.
type cassyncCheckpointPusher struct{ c *cassync.Client }

func (p cassyncCheckpointPusher) PushCheckpoint(ctx context.Context, jobID string, leaseEpoch uint64, workDir string) (string, error) {
	key := fmt.Sprintf("spawn-checkpoint:%s:%d:job-boundary", jobID, leaseEpoch)
	d, err := p.c.CaptureAndPushDelta(ctx, jobID, leaseEpoch, workDir, nil, cassync.CheckpointMeta{
		TurnSeq:        1,
		SourceEventID:  key,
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
				n.logf("hot-reload: prepare handover: %v", err)
			}
			if onHandover != nil {
				onHandover()
			}
		}
	}
}
