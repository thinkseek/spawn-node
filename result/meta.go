package result

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/proto"
)

// MaxVerdict is the most of the verdict file the metadata carries.
const MaxVerdict = 64 << 10

// Wrapper errors (the gate never started, or the node killed it for a
// reason of its own): a node fault by definition, never a verdict.
const (
	WrapFetchFailed           = "fetch_failed"
	WrapDigestMismatch        = "digest_mismatch"
	WrapInputsMissing         = "inputs_missing"
	WrapScenariosMismatch     = "scenarios_mismatch"
	WrapRequiresNotHeld       = "requires_not_held"
	WrapFloorOverCap          = "floor_over_cap"
	WrapMountFailed           = "mount_failed"
	WrapForbiddenPathReadable = "forbidden_path_readable"
	WrapCapDropFailed         = "cap_drop_failed"
	WrapPopulateFailed        = "populate_failed"
	WrapSandboxFailed         = "sandbox_failed"
	WrapTmpfsBudgetExceeded   = "tmpfs_budget_exceeded"
	WrapUnsupported           = "unsupported_kind"
	// WrapAgentDrained marks a JobKind::Agent lease interrupted by cooperative Epoch Drain for handoff.
	// Experimental Wave 2 (AR-5B) node-side outcome code.
	WrapAgentDrained = "agent_drained"
)

// Inputs are the five input fields the primary compares (shadow.rs
// `unequal`); scenarios_sha256 is the node's own recomputation.
type Inputs struct {
	Base            string  `json:"base"`
	Candidate       string  `json:"candidate"`
	Controller      string  `json:"controller"`
	ScenariosSHA256 string  `json:"scenarios_sha256"`
	Scenario        *string `json:"scenario"`
}

// Env describes where the job ran.
type Env struct {
	Host      string `json:"host"`
	Toolchain string `json:"toolchain"`
	Node      string `json:"node"`
	Tier      string `json:"tier"`
}

// AgentHandoff carries optional Epoch Drain graceful-handoff state for JobKind::Agent
// so the primary can resume the native session and workspace on another node.
//
// Experimental Wave 2 (AR-5B) node-side forward contract: upstream
// spawn-node-proto@6462c993 ResultMeta ignores unknown fields until Wave 2 lands.
type AgentHandoff struct {
	HandoffReason           string `json:"handoff_reason,omitempty"`
	Terminal                string `json:"terminal,omitempty"`
	Engine                  string `json:"engine,omitempty"`
	NativeSessionID         string `json:"native_session_id,omitempty"`
	WorkspaceSnapshotDigest string `json:"workspace_snapshot_digest,omitempty"`
	LatestKey               string `json:"latest_key,omitempty"`
}

// Meta is the metadata line, fields in the order of section 3.5 (the
// golden fixture result.meta.json). The four trailing fields are omitted
// when empty, which is how the fixture carries them.
type Meta struct {
	V            int           `json:"v"`
	JobID        string        `json:"job_id"`
	LeaseEpoch   uint64        `json:"lease_epoch"`
	ExitCode     *int          `json:"exit_code"`
	Signal       *int          `json:"signal"`
	TimedOut     bool          `json:"timed_out"`
	SelfFenced   bool          `json:"self_fenced"`
	Seconds      int64         `json:"seconds"`
	VerdictRaw   *string       `json:"verdict_raw"`
	StdoutBytes  int64         `json:"stdout_bytes"`
	LogBytes     int64         `json:"log_bytes"`
	LogSHA256    string        `json:"log_sha256"`
	Truncated    bool          `json:"truncated,omitempty"`
	Inputs       *Inputs       `json:"inputs,omitempty"`
	Env          *Env          `json:"env,omitempty"`
	WrapperError string        `json:"wrapper_error,omitempty"`
	Telemetry    *Telemetry    `json:"telemetry,omitempty"`
	AgentHandoff *AgentHandoff `json:"agent_handoff,omitempty"`
}

// Marshal is the single metadata line (no newline): compact, no HTML
// escaping, every JSON rule of section 2.2, under 256 KiB.
func (m Meta) Marshal() ([]byte, error) {
	m.V = 1
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	line := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	if bytes.IndexByte(line, '\n') >= 0 {
		return nil, errors.New("result: metadata is not one line")
	}
	if len(line) > proto.MaxResultMeta {
		return nil, errors.New("result: metadata over 256 KiB")
	}
	if err := proto.ValidateJSON(line); err != nil {
		return nil, err
	}
	return line, nil
}

// VerdictString keeps the verdict file's bytes as the JSON string
// verdict_raw (nil when there was none). Bytes that are not UTF-8 cannot be
// carried in a JSON string: they are reported as no verdict, which
// gate.rs::decide reads as "wrote no verdict".
func VerdictString(b []byte, present bool) *string {
	if !present || len(b) > MaxVerdict {
		return nil
	}
	s := string(b)
	if !utf8.ValidString(s) {
		return nil
	}
	return &s
}

// MetaFile is the metadata line in a result directory.
const MetaFile = "meta.json"

// WriteMeta writes <dir>/meta.json (tmp + rename, no fsync: Class B).
func WriteMeta(dir string, line []byte) error {
	tmp := filepath.Join(dir, MetaFile+".part")
	if err := os.WriteFile(tmp, line, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, MetaFile))
}
