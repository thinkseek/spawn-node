package daemon

import (
	"fmt"
	"sync"

	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

// KindRouter dispatches accepted grants by JobKind to either the isolated
// gate executor or the spawn-hc agent executor.
type KindRouter struct {
	Gate  heartbeat.Runner
	Agent heartbeat.Runner // set before the beat loop starts; later via SetAgent

	mu sync.RWMutex
}

// SetAgent routes agent grants to a (config reload enabling agents on a
// node that booted without any).
func (r *KindRouter) SetAgent(a heartbeat.Runner) {
	r.mu.Lock()
	r.Agent = a
	r.mu.Unlock()
}

func (r *KindRouter) runners() (gate, agent heartbeat.Runner) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.Gate, r.Agent
}

// Start routes g to the configured runner for g.Kind or refuses unsupported kinds.
func (r *KindRouter) Start(g *proto.Grant, resultDir string) (leases.Job, error) {
	if g == nil {
		return nil, fmt.Errorf("%w: nil grant", heartbeat.ErrRefused)
	}
	gate, agent := r.runners()
	switch g.Kind {
	case proto.JobKindGate, proto.JobKindGateShadow:
		if gate == nil {
			return nil, fmt.Errorf("%w: no gate executor", heartbeat.ErrRefused)
		}
		return gate.Start(g, resultDir)
	case proto.JobKindAgent:
		if agent == nil {
			return nil, fmt.Errorf("%w: no agent executor", heartbeat.ErrRefused)
		}
		return agent.Start(g, resultDir)
	default:
		return nil, fmt.Errorf("%w: unsupported kind %q", heartbeat.ErrRefused, g.Kind)
	}
}
