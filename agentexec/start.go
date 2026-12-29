package agentexec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func (e *Executor) Start(g *proto.Grant, resultDir string) (leases.Job, error) {
	return e.StartContext(e.ctx, g, resultDir)
}

// StartContext bounds slow runtime-2 provisioning (Keep lease RPC) by ctx.
func (e *Executor) StartContext(ctx context.Context, g *proto.Grant, resultDir string) (leases.Job, error) {
	if g == nil || g.Kind != proto.JobKindAgent {
		return nil, fmt.Errorf("%w: unsupported kind %q", heartbeat.ErrRefused, g.Kind)
	}
	in, err := proto.ParseAgentGrantInputs(g.Inputs)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	if err := proto.CheckGrantEnvForKind(proto.JobKindAgent, g.Env); err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	// An unattended (oneshot) grant runs only in a workspace, jailed:
	// never in runtime 1, whatever the jail's state (a failed rebuild
	// leaves none). A snapshot_digest grant restores its workspace via
	// cassync and is runtime 2 even without a git workspace spec.
	if in.StructuredDriver && in.Workspace == nil && in.SnapshotDigest == "" {
		return nil, refuse("structured agents require a workspace or snapshot")
	}
	if in.PromptMode == "oneshot" &&
		((in.Workspace == nil && in.SnapshotDigest == "") || e.Jail() == nil) {
		return nil, refuse("%s: an unattended (oneshot) grant needs a workspace/snapshot and the agent jail", proto.UnreadyExecutorMissing)
	}
	if in.Workspace != nil || in.SnapshotDigest != "" {
		// Resolve the herdr endpoint before admitting the runtime-2 job, so
		// an unavailable spawn-hc leaks no slot, tier, job dir, or Keep lease.
		var client HerdrAPI
		var sock string
		if !in.StructuredDriver {
			// Human-interactive runtime-2 jobs keep the herdr PTY path.
			// Structured jobs are supervised over direct pipes with no
			// spawn-hc dependency (j.client stays nil).
			var err error
			client, sock, err = e.herdrEndpoint()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
			}
		}
		j, err := e.startRuntime2Ctx(ctx, g, in, resultDir)
		if err != nil {
			return nil, err
		}
		if !in.StructuredDriver {
			j.client = client
			j.r2.herdrSock = sock
		}
		go j.run()
		return j, nil
	}
	if e.Jail() != nil {
		// Runtime 1 runs the engine in place, unjailed: never on a node
		// that jails its engines.
		return nil, fmt.Errorf("%w: a jailed node runs agent grants with a workspace only", heartbeat.ErrRefused)
	}
	workDir, err := e.resolveWorkDir(g, in)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	client, err := e.herdrClient()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	charges, bin, err := e.reserve(g.Cost, in.Engine)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(resultDir, 0o700); err != nil {
		e.release(charges)
		return nil, err
	}
	j := e.newJob(g, in, resultDir, workDir, charges, bin)
	j.client = client
	go j.run()
	return j, nil
}

func (e *Executor) newJob(g *proto.Grant, in proto.AgentGrantInputs, resultDir, workDir string, charges map[string]int64, bin string) *Job {
	localTerm := in.Terminal
	if localTerm == "" {
		localTerm = LocalTerminalName(g.JobID)
	}
	baseCtx := e.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	var lost0 uint64
	if e.cfg.Pusher != nil {
		lost0 = e.cfg.Pusher.UsageLost(localTerm)
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:]) // crypto/rand never fails (Go 1.24+)
	j := &Job{
		launch:     hex.EncodeToString(nonce[:]),
		usageLost0: lost0,
		e:          e,
		g:          g,
		in:         in,
		dir:        resultDir,
		workDir:    workDir,
		localTerm:  localTerm,
		charges:    charges,
		engineBin:  bin,
		ctx:        ctx,
		cancel:     cancel,
		drainCh:    make(chan struct{}),
		done:       make(chan struct{}),
		started:    e.cfg.Now(),
		wrap:       newWrapUpGate(),
		code:       -1,
		phase:      proto.PhaseFetching,
		logBuf:     boundedTailBuffer{max: e.cfg.MaxLogBytes},
	}
	e.mu.Lock()
	e.live[proto.JobEpoch{JobID: g.JobID, LeaseEpoch: g.LeaseEpoch}] = j
	e.mu.Unlock()
	return j
}

// discardLive unregisters a job that never started (its admission refused)
// from the live registry and releases its context.
func (e *Executor) discardLive(j *Job) {
	je := proto.JobEpoch{JobID: j.g.JobID, LeaseEpoch: j.g.LeaseEpoch}
	e.mu.Lock()
	if e.live[je] == j {
		delete(e.live, je)
	}
	e.mu.Unlock()
	if j.cancel != nil {
		j.cancel()
	}
}

func (e *Executor) startRuntime2(g *proto.Grant, in proto.AgentGrantInputs, resultDir string) (*Job, error) {
	return e.startRuntime2Ctx(e.ctx, g, in, resultDir)
}

const snapshotMaterializeTimeout = 10 * time.Minute

func (j *Job) prepareSnapshot() error {
	st := j.r2
	if st == nil || j.in.SnapshotDigest == "" || st.snapshotDir != "" || st.quotaS != "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(j.ctx, snapshotMaterializeTimeout)
	defer cancel()
	dest := filepath.Join(st.dir, "snapshot")
	if err := j.e.MaterializeSnapshot(ctx, j.g, j.in, dest); err != nil {
		return fmt.Errorf("materialize snapshot %s: %w", j.in.SnapshotDigest, err)
	}
	j.mu.Lock()
	st.snapshotDir = dest
	j.mu.Unlock()
	return nil
}
