package heartbeat

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

type cycleJob struct{ done chan struct{} }

func (j *cycleJob) Pgid() int             { return 0 }
func (j *cycleJob) Done() <-chan struct{} { return j.done }
func (j *cycleJob) ExitCode() int         { return 0 }

type cycleRunner struct {
	started, release chan struct{}
	ctxCh            chan context.Context
	once             sync.Once
}

func (r *cycleRunner) Start(*proto.Grant, string) (leases.Job, error) {
	return r.run(context.Background())
}
func (r *cycleRunner) StartContext(ctx context.Context, _ *proto.Grant, _ string) (leases.Job, error) {
	return r.run(ctx)
}
func (r *cycleRunner) run(ctx context.Context) (leases.Job, error) {
	r.once.Do(func() { close(r.started) })
	select {
	case r.ctxCh <- ctx:
	default:
	}
	<-r.release
	return &cycleJob{done: make(chan struct{})}, nil
}

func TestHeartbeatReleasesCycleMuDuringSlowStart(t *testing.T) {
	h := newHarness(t, opts{})
	defer h.mgr.StopAll()
	br := &cycleRunner{started: make(chan struct{}), release: make(chan struct{}), ctxCh: make(chan context.Context, 1)}
	h.loop.cfg.Runner = br
	h.gw.OnBeat = func(proto.Envelope, proto.Heartbeat, []byte) fakegw.Reply {
		return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, Grants: []proto.SignedGrant{h.grant("gate-cyclemu-001", 1, "")}})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cycleDone := make(chan outcome, 1)
	go func() { cycleDone <- h.loop.cycle(ctx, proto.EdgeTimer) }()
	<-br.started
	between := make(chan struct{})
	go func() { h.loop.Between(func() { close(between) }) }()
	select {
	case <-between:
	case <-time.After(time.Second):
		t.Fatal("Between blocked behind Runner.Start holding cycleMu")
	}
	if <-br.ctxCh != ctx {
		t.Fatal("StartContext did not receive cycle context")
	}
	cancel()
	close(br.release)
	select {
	case out := <-cycleDone:
		if out.kind != beatOK {
			t.Fatalf("cycle = %v", out.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cycle did not finish")
	}
	if running, _ := h.mgr.Snapshot(); len(running) != 1 {
		t.Fatalf("running leases = %d", len(running))
	}
}
