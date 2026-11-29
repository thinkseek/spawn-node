package daemon

import (
	"fmt"

	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

// KindRouter dispatches accepted grants by JobKind to either the isolated
// gate executor or the spawn-hc agent executor.
type KindRouter struct {
	Gate  heartbeat.Runner
	Agent heartbeat.Runner
}

// Start routes g to the configured runner for g.Kind or refuses unsupported kinds.
func (r *KindRouter) Start(g *proto.Grant, resultDir string) (leases.Job, error) {
	if g == nil {
		return nil, fmt.Errorf("%w: nil grant", heartbeat.ErrRefused)
	}
	switch g.Kind {
	case proto.JobKindGate, proto.JobKindGateShadow:
		if r.Gate == nil {
			return nil, fmt.Errorf("%w: no gate executor", heartbeat.ErrRefused)
		}
		return r.Gate.Start(g, resultDir)
	case proto.JobKindAgent:
		if r.Agent == nil {
			return nil, fmt.Errorf("%w: no agent executor", heartbeat.ErrRefused)
		}
		return r.Agent.Start(g, resultDir)
	default:
		return nil, fmt.Errorf("%w: unsupported kind %q", heartbeat.ErrRefused, g.Kind)
	}
}
