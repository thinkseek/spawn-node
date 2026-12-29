package daemon

import (
	"github.com/thinkseek/spawn-node/agentbackend/builtins"
	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
)

func (n *Node) initBackends(obsBackend agentobs.BridgeBackend) {
	obs, ok := obsBackend.(*agentexec.ObserveBackend)
	if !ok || obs == nil {
		return
	}
	reg, err := builtins.NewRegistry(builtins.Deps{Observe: obs})
	if err != nil {
		if n.logf != nil {
			n.logf("backends: init failed: %v", err)
		}
		return
	}
	n.Backends = reg
}
