// Package agentbackend defines the declarative 4-pillar agent backend contract,
// closed 7-state AgentPhase model, thread-safe registry, and certification manifest.
package agentbackend

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
)

func unmarshalEnum[T ~string](b []byte, dst *T, valid func(T) bool, kind string) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if v := T(s); valid(v) {
		*dst = v
		return nil
	}
	return fmt.Errorf("agentbackend: invalid %s %q", kind, s)
}

func validIdent(s string, allowUpper bool) bool {
	if len(s) == 0 || len(s) > 64 || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		alnum := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || (allowUpper && b >= 'A' && b <= 'Z')
		if !alnum && (i == 0 || (b != '.' && b != '_' && b != '-')) {
			return false
		}
	}
	return true
}

type BackendID string

func (id BackendID) Valid() bool { return validIdent(string(id), false) }

type (
	SupportTier        string
	CertificationLevel string
	Pillar             string
	Capability         string
	ExecKind           string
	ProbeSource        string
	ControlMode        string
)

const (
	Tier1Full, Tier2Monitored SupportTier = "tier1_full", "tier2_monitored"

	CertFull, CertPartial, CertObserved, CertExperimental CertificationLevel = "full", "partial", "observed", "experimental"

	PillarExecutor, PillarMonitor, PillarController, PillarArchivist Pillar = "executor", "monitor", "controller", "archivist"

	CapLaunch, CapResume, CapStream                              Capability = "launch", "resume", "stream"
	CapDiscover, CapObservePhase, CapObserveActivity             Capability = "discover", "observe_phase", "observe_activity"
	CapInterrupt, CapForceStop, CapSend                          Capability = "interrupt", "force_stop", "send"
	CapRespondApproval, CapRespondQuestion, CapSwitchModel       Capability = "respond_approval", "respond_question", "switch_model"
	CapCreate, CapSettle, CapArchive, CapPin, CapFork, CapAttach Capability = "create", "settle", "archive", "pin", "fork", "attach"
	CapUsage, CapArchiveRaw                                      Capability = "usage", "archive_raw"

	ExecNone, ExecStructuredPipe, ExecRPCDaemon, ExecPTYOnly ExecKind = "none", "structured_pipe", "rpc_daemon", "pty_only"

	ProbeProtocolDaemon, ProbeSQLiteROCLI, ProbeJSONLTail, ProbeProcessAndScreen ProbeSource = "protocol_daemon", "sqlite_ro_cli", "jsonl_tail", "process_and_screen"

	ControlNone, ControlProtocol, ControlCLI, ControlPTY ControlMode = "none", "protocol", "cli", "pty"
)

var capPillar = map[Capability]Pillar{
	CapLaunch: PillarExecutor, CapResume: PillarExecutor, CapStream: PillarExecutor,
	CapDiscover: PillarMonitor, CapObservePhase: PillarMonitor, CapObserveActivity: PillarMonitor,
	CapInterrupt: PillarController, CapForceStop: PillarController, CapSend: PillarController,
	CapRespondApproval: PillarController, CapRespondQuestion: PillarController, CapSwitchModel: PillarController,
	CapCreate: PillarController, CapSettle: PillarController, CapArchive: PillarController,
	CapPin: PillarController, CapFork: PillarController, CapAttach: PillarController,
	CapUsage: PillarArchivist, CapArchiveRaw: PillarArchivist,
}

var probeEvidence = map[ProbeSource]EvidenceSource{
	ProbeProtocolDaemon: EvidenceProtocol, ProbeSQLiteROCLI: EvidenceBoundLog,
	ProbeJSONLTail: EvidenceBoundLog, ProbeProcessAndScreen: EvidenceProcessScreen,
}

func AllCapabilities() []Capability { return slices.Sorted(maps.Keys(capPillar)) }
func (t SupportTier) Valid() bool   { return t == Tier1Full || t == Tier2Monitored }
func (t *SupportTier) UnmarshalJSON(b []byte) error {
	return unmarshalEnum(b, t, SupportTier.Valid, "support tier")
}
func (c CertificationLevel) Valid() bool {
	return c == CertFull || c == CertPartial || c == CertObserved || c == CertExperimental
}
func (c *CertificationLevel) UnmarshalJSON(b []byte) error {
	return unmarshalEnum(b, c, CertificationLevel.Valid, "certification level")
}
func (c Capability) Pillar() Pillar { return capPillar[c] }
func (c Capability) Valid() bool    { return capPillar[c] != "" }
func (c *Capability) UnmarshalJSON(b []byte) error {
	return unmarshalEnum(b, c, Capability.Valid, "capability")
}
func (k ExecKind) Valid() bool {
	return k == ExecNone || k == ExecStructuredPipe || k == ExecRPCDaemon || k == ExecPTYOnly
}
func (k *ExecKind) UnmarshalJSON(b []byte) error {
	return unmarshalEnum(b, k, ExecKind.Valid, "exec kind")
}
func (p ProbeSource) Valid() bool                    { return probeEvidence[p] != "" }
func (p ProbeSource) EvidenceSource() EvidenceSource { return probeEvidence[p] }
func (p *ProbeSource) UnmarshalJSON(b []byte) error {
	return unmarshalEnum(b, p, ProbeSource.Valid, "probe source")
}
func (m ControlMode) Valid() bool {
	return m == ControlNone || m == ControlProtocol || m == ControlCLI || m == ControlPTY
}
func (m *ControlMode) UnmarshalJSON(b []byte) error {
	return unmarshalEnum(b, m, ControlMode.Valid, "control mode")
}

type ExecSpec struct {
	Kind           ExecKind `json:"kind"`
	SpawnSandbox   bool     `json:"spawn_sandbox,omitempty"`
	CredentialMask bool     `json:"credential_mask,omitempty"`
	KeepFailover   bool     `json:"keep_failover,omitempty"`
	MCPInjection   bool     `json:"mcp_injection,omitempty"`
}
type ProbeSpec struct {
	Sources      []ProbeSource `json:"sources,omitempty"`
	FreshnessTTL time.Duration `json:"freshness_ttl,omitempty"`
}
type ControlSpec struct {
	Mode ControlMode `json:"mode"`
}
type ArchiveSpec struct {
	Enabled       bool   `json:"enabled"`
	Format        string `json:"format,omitempty"`
	MaxBytes      int64  `json:"max_bytes,omitempty"`
	RedactSecrets bool   `json:"redact_secrets,omitempty"`
}
type UsageSpec struct {
	Enabled bool   `json:"enabled"`
	Source  string `json:"source,omitempty"`
}
type Descriptor struct {
	ID            BackendID          `json:"id"`
	DisplayName   string             `json:"display_name"`
	Aliases       []string           `json:"aliases,omitempty"`
	Tier          SupportTier        `json:"tier"`
	Certification CertificationLevel `json:"certification"`
	Capabilities  []Capability       `json:"capabilities"`
	Exec          ExecSpec           `json:"exec"`
	Probe         ProbeSpec          `json:"probe"`
	Control       ControlSpec        `json:"control"`
	Archive       ArchiveSpec        `json:"archive"`
	Usage         UsageSpec          `json:"usage"`
}

func (d Descriptor) HasCapability(c Capability) bool { return slices.Contains(d.Capabilities, c) }
func (d Descriptor) RequiresPillar(p Pillar) bool {
	return slices.ContainsFunc(d.Capabilities, func(c Capability) bool { return c.Pillar() == p })
}

// Validate rejects malformed IDs, duplicate/invalid capabilities, and illegal
// Cartesian-product combinations across declared capabilities and specs.
func (d Descriptor) Validate() error {
	if !d.ID.Valid() || strings.TrimSpace(d.DisplayName) == "" || strings.IndexFunc(d.DisplayName, unicode.IsControl) >= 0 {
		return fmt.Errorf("agentbackend(%s): invalid id or display_name", d.ID)
	}
	if !d.Tier.Valid() || !d.Certification.Valid() || (d.Tier == Tier2Monitored && d.Certification == CertFull) {
		return fmt.Errorf("agentbackend(%s): invalid tier %q / certification %q", d.ID, d.Tier, d.Certification)
	}
	seenAlias := map[string]bool{strings.ToLower(string(d.ID)): true}
	for _, a := range d.Aliases {
		if k := strings.ToLower(a); !validIdent(a, true) || seenAlias[k] {
			return fmt.Errorf("agentbackend(%s): invalid or duplicate alias %q", d.ID, a)
		}
		seenAlias[strings.ToLower(a)] = true
	}
	if len(d.Capabilities) == 0 {
		return fmt.Errorf("agentbackend(%s): empty capabilities", d.ID)
	}
	seenCap, pillars := make(map[Capability]bool, len(d.Capabilities)), make(map[Pillar]bool, 4)
	for _, c := range d.Capabilities {
		if !c.Valid() || seenCap[c] {
			return fmt.Errorf("agentbackend(%s): invalid or duplicate capability %q", d.ID, c)
		}
		seenCap[c], pillars[c.Pillar()] = true, true
	}
	if d.Certification == CertFull && len(pillars) < 4 {
		return fmt.Errorf("agentbackend(%s): full certification requires all 4 pillars", d.ID)
	}
	hasExecFlags := d.Exec.SpawnSandbox || d.Exec.CredentialMask || d.Exec.KeepFailover || d.Exec.MCPInjection
	if !d.Exec.Kind.Valid() || (d.Tier == Tier1Full && d.Exec.Kind == ExecNone) ||
		(d.Exec.Kind == ExecNone) == pillars[PillarExecutor] || (d.Exec.Kind == ExecNone && hasExecFlags) {
		return fmt.Errorf("agentbackend(%s): exec spec mismatches tier/capabilities", d.ID)
	}
	if d.Probe.FreshnessTTL < 0 || (!pillars[PillarMonitor] && d.Probe.FreshnessTTL != 0) || pillars[PillarMonitor] != (len(d.Probe.Sources) > 0) {
		return fmt.Errorf("agentbackend(%s): probe spec mismatches monitor capabilities", d.ID)
	}
	seenProbe, prevPrio := make(map[ProbeSource]bool, len(d.Probe.Sources)), 99
	for _, s := range d.Probe.Sources {
		if prio := s.EvidenceSource().Priority(); !s.Valid() || seenProbe[s] || prio > prevPrio {
			return fmt.Errorf("agentbackend(%s): invalid, duplicate, or misordered probe source %q", d.ID, s)
		} else {
			seenProbe[s], prevPrio = true, prio
		}
	}
	if !d.Control.Mode.Valid() || pillars[PillarController] != (d.Control.Mode != ControlNone) {
		return fmt.Errorf("agentbackend(%s): control mode %q mismatches controller capabilities", d.ID, d.Control.Mode)
	}
	if d.Archive.MaxBytes < 0 || seenCap[CapArchiveRaw] != d.Archive.Enabled ||
		(d.Archive.Enabled && (strings.TrimSpace(d.Archive.Format) == "" || d.Archive.MaxBytes <= 0)) ||
		(!d.Archive.Enabled && (d.Archive.Format != "" || d.Archive.MaxBytes != 0 || d.Archive.RedactSecrets)) {
		return fmt.Errorf("agentbackend(%s): archive spec mismatches archive_raw capability", d.ID)
	}
	if seenCap[CapUsage] != d.Usage.Enabled || (d.Usage.Enabled && strings.TrimSpace(d.Usage.Source) == "") ||
		(!d.Usage.Enabled && d.Usage.Source != "") {
		return fmt.Errorf("agentbackend(%s): usage spec mismatches usage capability", d.ID)
	}
	return nil
}
