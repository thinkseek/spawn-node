package main

import (
	"fmt"
	"io"

	"github.com/thinkseek/spawn-node/agentexec"
)

func init() {
	extraUsage = append(extraUsage, `  spawn-node agent-wrap --dir <scratch> --out <out> --mirror <mirror> --base <commit> -- <engine argv>
      (internal: run inside the agent jail by the agent executor)
`)
	commands["agent-wrap"] = cmdAgentWrap
}

// cmdAgentWrap is the in-jail wrapper of an agent job (AR-5C §4.2): clone
// the workspace, run the engine in this process group on the PTY, then
// commit, bundle and hand back its work; its status is the engine's.
func cmdAgentWrap(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	o, err := agentexec.ParseWrapArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node agent-wrap:", err)
		return exitUsage
	}
	o.Stdin, o.Stdout, o.Stderr = stdin, stdout, stderr
	return agentexec.Wrap(o)
}
