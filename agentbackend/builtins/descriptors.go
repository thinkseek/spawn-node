// Package builtins registers the five real spawn-node agent backends
// (claude, codex, acp, t3, pty) with the declarative agentbackend contract,
// wiring thin adapters onto the live agentexec/proto/agentobs seams.
package builtins

import (
	"time"

	"github.com/thinkseek/spawn-node/agentbackend"
)

// Canonical built-in backend identifiers.
const (
	ClaudeID agentbackend.BackendID = "claude"
	CodexID  agentbackend.BackendID = "codex"
	ACPID    agentbackend.BackendID = "acp"
	T3ID     agentbackend.BackendID = "t3"
	PTYID    agentbackend.BackendID = "pty"

	builtinFreshnessTTL    = 30 * time.Second
	builtinPTYFreshnessTTL = 15 * time.Second
	builtinArchiveMaxBytes = 4 << 20
)

func tier1Capabilities() []agentbackend.Capability {
	return []agentbackend.Capability{
		agentbackend.CapLaunch, agentbackend.CapResume, agentbackend.CapStream,
		agentbackend.CapDiscover, agentbackend.CapObservePhase, agentbackend.CapObserveActivity,
		agentbackend.CapInterrupt, agentbackend.CapForceStop, agentbackend.CapSend,
		agentbackend.CapRespondApproval, agentbackend.CapRespondQuestion,
		agentbackend.CapUsage, agentbackend.CapArchiveRaw,
	}
}

func tier1Descriptor(id agentbackend.BackendID, name string, aliases []string, exec agentbackend.ExecSpec, probes []agentbackend.ProbeSource, usageSource string) agentbackend.Descriptor {
	return agentbackend.Descriptor{
		ID: id, DisplayName: name, Aliases: aliases,
		Tier: agentbackend.Tier1Full, Certification: agentbackend.CertPartial,
		Capabilities: tier1Capabilities(), Exec: exec,
		Probe:   agentbackend.ProbeSpec{Sources: probes, FreshnessTTL: builtinFreshnessTTL},
		Control: agentbackend.ControlSpec{Mode: agentbackend.ControlProtocol},
		Archive: agentbackend.ArchiveSpec{Enabled: true, Format: "srw1", MaxBytes: builtinArchiveMaxBytes, RedactSecrets: true},
		Usage:   agentbackend.UsageSpec{Enabled: true, Source: usageSource},
	}
}

func sandboxedExec(kind agentbackend.ExecKind) agentbackend.ExecSpec {
	return agentbackend.ExecSpec{Kind: kind, SpawnSandbox: true, CredentialMask: true, KeepFailover: true, MCPInjection: true}
}

func jsonlProbes() []agentbackend.ProbeSource {
	return []agentbackend.ProbeSource{agentbackend.ProbeProtocolDaemon, agentbackend.ProbeJSONLTail, agentbackend.ProbeProcessAndScreen}
}

// Descriptors returns fresh descriptors for all five built-in backends.
func Descriptors() []agentbackend.Descriptor {
	return []agentbackend.Descriptor{ClaudeDescriptor(), CodexDescriptor(), ACPDescriptor(), T3Descriptor(), PTYDescriptor()}
}

// ClaudeDescriptor declares the Claude Code structured-pipe backend.
func ClaudeDescriptor() agentbackend.Descriptor {
	return tier1Descriptor(ClaudeID, "Claude Code", []string{"claude-code", "claude-cli", "claude_stream"},
		sandboxedExec(agentbackend.ExecStructuredPipe), jsonlProbes(), "protocol")
}

// CodexDescriptor declares the Codex app-server RPC daemon backend.
func CodexDescriptor() agentbackend.Descriptor {
	return tier1Descriptor(CodexID, "Codex", []string{"codex-cli", "codex_appserver", "codex_app_server"},
		sandboxedExec(agentbackend.ExecRPCDaemon), jsonlProbes(), "protocol")
}

// ACPDescriptor declares the Antigravity / Gemini CLI ACP RPC daemon backend.
func ACPDescriptor() agentbackend.Descriptor {
	return tier1Descriptor(ACPID, "ACP (Antigravity / Gemini CLI)", []string{"agy", "gemini-cli", "antigravity"},
		sandboxedExec(agentbackend.ExecRPCDaemon), jsonlProbes(), "protocol")
}

// T3Descriptor declares the T3 Code protocol-control backend; archive and
// usage are enabled because rawarchive/usage cover T3 session logs.
func T3Descriptor() agentbackend.Descriptor {
	probes := []agentbackend.ProbeSource{agentbackend.ProbeProtocolDaemon, agentbackend.ProbeSQLiteROCLI, agentbackend.ProbeProcessAndScreen}
	return tier1Descriptor(T3ID, "T3 Code", []string{"t3_code", "t3-code"}, agentbackend.ExecSpec{Kind: agentbackend.ExecRPCDaemon}, probes, "session_log")
}

// PTYDescriptor declares the tier-2 monitored raw terminal backend (tmux/herdr/shell).
func PTYDescriptor() agentbackend.Descriptor {
	return agentbackend.Descriptor{
		ID: PTYID, DisplayName: "PTY Terminal", Aliases: []string{"herdr", "tmux", "shell"},
		Tier: agentbackend.Tier2Monitored, Certification: agentbackend.CertObserved,
		Capabilities: []agentbackend.Capability{
			agentbackend.CapDiscover, agentbackend.CapObservePhase, agentbackend.CapObserveActivity,
			agentbackend.CapSend, agentbackend.CapInterrupt,
		},
		Exec:    agentbackend.ExecSpec{Kind: agentbackend.ExecNone},
		Probe:   agentbackend.ProbeSpec{Sources: []agentbackend.ProbeSource{agentbackend.ProbeProcessAndScreen}, FreshnessTTL: builtinPTYFreshnessTTL},
		Control: agentbackend.ControlSpec{Mode: agentbackend.ControlPTY},
		Archive: agentbackend.ArchiveSpec{}, Usage: agentbackend.UsageSpec{},
	}
}
