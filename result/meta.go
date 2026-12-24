package result

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	// WrapPaneKilled: an agent pane an external terminal.kill ended
	// (spawn-hc's "killed" reason) without handing work back. Not a sandbox
	// fault: the kill stays distinct from one. (Rust
	// spawn_core::node_proto::result::PANE_KILLED.)
	WrapPaneKilled = "pane_killed"
	// WrapScratchBudgetExceeded: the watchdog killed an L1 job because its
	// data mount fell under half its floor (D2); it is requeued elsewhere.
	WrapScratchBudgetExceeded = "scratch_budget_exceeded"
	WrapUnsupported           = "unsupported_kind"
	// WrapAgentDrained marks a JobKind::Agent lease interrupted by cooperative Epoch Drain for handoff.
	// Experimental Wave 2 (AR-5B) node-side outcome code.
	WrapAgentDrained = "agent_drained"
	// WrapQuotaExhausted: every Keep entry of the job's route was exhausted,
	// cooling, broken or disabled, so no engine ran (a verdict, not a fault).
	WrapQuotaExhausted = "quota_exhausted"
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
	// Agent attribution stays in v1's string-valued env. Gate results omit it.
	Engine         string `json:"engine,omitempty"`
	RequestedModel string `json:"requested_model,omitempty"`
	ReportedModel  string `json:"reported_model,omitempty"`
	UsageSource    string `json:"usage_source,omitempty"`
	UsageReason    string `json:"usage_reason,omitempty"`
	// QuotaRetryAfterS: the seconds a quota_exhausted result asks the gateway
	// to wait (spawn's spawn_node_admits reads env["quota_retry_after_s"]).
	QuotaRetryAfterS string `json:"quota_retry_after_s,omitempty"`
}

// AgentHandoff carries optional Epoch Drain graceful-handoff state for JobKind::Agent
// so the primary can resume the native session and workspace on another node.
//
// Experimental Wave 2 (AR-5B) node-side forward contract: upstream
// spawn-node-proto@6462c993 ResultMeta ignores unknown fields until Wave 2 lands.
type AgentHandoff struct {
	HandoffReason   string `json:"handoff_reason,omitempty"`
	Terminal        string `json:"terminal,omitempty"`
	Engine          string `json:"engine,omitempty"`
	NativeSessionID string `json:"native_session_id,omitempty"`
	LatestKey       string `json:"latest_key,omitempty"`
}

// AgentReturn is what a runtime-2 agent hands back (AR-5C §2.9): the
// commit it started from, the commit it ended on, the git bundle
// base..head that carries the work (0 bytes and the empty file's SHA-256
// when head == base), and its report (.spawn/report.md, at most 64 KiB).
// The bundle follows the log in the result body.
type AgentReturn struct {
	Base         string `json:"base"`
	Head         string `json:"head"`
	BundleBytes  int64  `json:"bundle_bytes"`
	BundleSHA256 string `json:"bundle_sha256"`
	Report       string `json:"report"`
}

// Validate checks the contract's bounds.
func (a *AgentReturn) Validate() error {
	if !proto.IsLowerHex(a.Base, 40) || !proto.IsLowerHex(a.Head, 40) {
		return errors.New("agent_return: base and head must be 40 lowercase hex")
	}
	if a.BundleBytes < 0 || a.BundleBytes > proto.MaxResultBundle || (a.Head == a.Base) != (a.BundleBytes == 0) {
		return errors.New("agent_return: bundle_bytes out of bounds (0 exactly when head == base)")
	}
	if !proto.IsLowerHex(a.BundleSHA256, 64) {
		return errors.New("agent_return: bundle_sha256 must be 64 lowercase hex")
	}
	if a.BundleBytes == 0 && a.BundleSHA256 != proto.EmptySHA256Hex {
		return errors.New("agent_return: an empty bundle's bundle_sha256 is the empty file's")
	}
	if len(a.Report) > proto.MaxAgentReport || !utf8.ValidString(a.Report) {
		return errors.New("agent_return: report over 64 KiB or not UTF-8")
	}
	// The ledger stores the metadata as PostgreSQL jsonb, which refuses
	// \u0000 (22P05): a NUL would wedge the lease's result delivery.
	if strings.IndexByte(a.Report, 0) >= 0 {
		return errors.New("agent_return: report contains a NUL byte")
	}
	return nil
}

// NativeSessionCandidate reports an unverified native session captured from a
// clean unattended run's isolated HOME. Only the control plane decides whether
// to accept and confirm it for subsequent grants; the node never auto-trusts it.
type NativeSessionCandidate struct {
	SessionID     string `json:"session_id"`
	ContentSHA256 string `json:"content_sha256"`
	Bytes         int64  `json:"bytes"`
	Engine        string `json:"engine"`
	Model         string `json:"model,omitempty"`
	Scope         string `json:"scope"`
	JobID         string `json:"job_id"`
	LeaseEpoch    uint64 `json:"lease_epoch"`
}

// Validate checks a NativeSessionCandidate's bounds.
func (c *NativeSessionCandidate) Validate() error {
	if c.SessionID == "" || len(c.SessionID) > 128 || strings.ContainsAny(c.SessionID, "/\x00") || strings.Contains(c.SessionID, "..") {
		return errors.New("native_session: invalid session_id")
	}
	if !proto.ValidContextDigest(c.ContentSHA256) {
		return errors.New("native_session: content_sha256 must be sha256:<64 lowercase hex>")
	}
	if c.Bytes <= 0 {
		return errors.New("native_session: bytes must be positive")
	}
	if !proto.ValidEngine(c.Engine) {
		return errors.New("native_session: invalid engine")
	}
	if c.Scope == "" || len(c.Scope) > 128 || strings.IndexByte(c.Scope, 0) >= 0 {
		return errors.New("native_session: invalid scope")
	}
	if !isUpstreamJobID(c.JobID) {
		return errors.New("native_session: invalid job_id")
	}
	return nil
}

// BundleFile is the agent's bundle in a result directory.
const BundleFile = "bundle"

// Meta is the metadata line, fields in the order of section 3.5 (the
// golden fixture result.meta.json). The four trailing fields are omitted
// when empty, which is how the fixture carries them.
type Meta struct {
	V             int                     `json:"v"`
	JobID         string                  `json:"job_id"`
	LeaseEpoch    uint64                  `json:"lease_epoch"`
	ExitCode      *int                    `json:"exit_code"`
	Signal        *int                    `json:"signal"`
	TimedOut      bool                    `json:"timed_out"`
	SelfFenced    bool                    `json:"self_fenced"`
	Seconds       int64                   `json:"seconds"`
	VerdictRaw    *string                 `json:"verdict_raw"`
	StdoutBytes   int64                   `json:"stdout_bytes"`
	LogBytes      int64                   `json:"log_bytes"`
	LogSHA256     string                  `json:"log_sha256"`
	Truncated     bool                    `json:"truncated,omitempty"`
	Inputs        *Inputs                 `json:"inputs,omitempty"`
	Env           *Env                    `json:"env,omitempty"`
	WrapperError  string                  `json:"wrapper_error,omitempty"`
	Telemetry     *Telemetry              `json:"telemetry,omitempty"`
	TmpfsPeakMB   int64                   `json:"tmpfs_peak_mb,omitempty"`
	AgentHandoff  *AgentHandoff           `json:"agent_handoff,omitempty"`
	NativeSession *NativeSessionCandidate `json:"native_session,omitempty"`
	AgentReturn   *AgentReturn            `json:"agent_return,omitempty"`
}

// OutcomeKind classifies m's §6.2 wire outcome through the Cairn-verified
// kernel shared with `thinkseek/spawn` (`spec/cairn/result_outcome.ca`).
func (m Meta) OutcomeKind() SpawnResultOutcomeOutcomeKind {
	wrapperField := SpawnResultOutcomeWrapperFieldAbsent
	if m.WrapperError != "" {
		wrapperField = SpawnResultOutcomeWrapperFieldPresent
	}
	processStatus := SpawnResultOutcomeProcessStatusNeither
	switch {
	case m.ExitCode != nil && m.Signal != nil:
		processStatus = SpawnResultOutcomeProcessStatusBoth
	case m.ExitCode != nil:
		processStatus = SpawnResultOutcomeProcessStatusExited
	case m.Signal != nil:
		processStatus = SpawnResultOutcomeProcessStatusSignalled
	}
	var exitCode int64
	if m.ExitCode != nil {
		exitCode = int64(*m.ExitCode)
	}
	return SpawnResultOutcomeClassifyWireOutcome(SpawnResultOutcomeResultWireInput{
		TimedOut:      m.TimedOut,
		SelfFenced:    m.SelfFenced,
		WrapperField:  wrapperField,
		ProcessStatus: processStatus,
		ExitCode:      exitCode,
	})
}

// ClassifyWrapperKind maps a wire `wrapper_error` token onto its Cairn-verified
// closed enum discriminant (exact parity with Rust `WrapperErrorKind::classify`).
func ClassifyWrapperKind(code string) SpawnResultOutcomeWrapperKind {
	switch code {
	case WrapTmpfsBudgetExceeded:
		return SpawnResultOutcomeWrapperKindTmpfsBudgetExceeded
	case WrapScratchBudgetExceeded:
		return SpawnResultOutcomeWrapperKindScratchBudgetExceeded
	case WrapAgentDrained:
		return SpawnResultOutcomeWrapperKindAgentDrained
	case WrapPaneKilled:
		return SpawnResultOutcomeWrapperKindPaneKilled
	case WrapFetchFailed:
		return SpawnResultOutcomeWrapperKindFetchFailed
	case WrapDigestMismatch:
		return SpawnResultOutcomeWrapperKindDigestMismatch
	case WrapInputsMissing:
		return SpawnResultOutcomeWrapperKindInputsMissing
	case WrapScenariosMismatch:
		return SpawnResultOutcomeWrapperKindScenariosMismatch
	case WrapRequiresNotHeld:
		return SpawnResultOutcomeWrapperKindRequiresNotHeld
	case WrapFloorOverCap:
		return SpawnResultOutcomeWrapperKindFloorOverCap
	case WrapMountFailed:
		return SpawnResultOutcomeWrapperKindMountFailed
	case WrapForbiddenPathReadable:
		return SpawnResultOutcomeWrapperKindForbiddenPathReadable
	case WrapCapDropFailed:
		return SpawnResultOutcomeWrapperKindCapDropFailed
	case WrapPopulateFailed:
		return SpawnResultOutcomeWrapperKindPopulateFailed
	case WrapSandboxFailed:
		return SpawnResultOutcomeWrapperKindSandboxFailed
	case WrapUnsupported:
		return SpawnResultOutcomeWrapperKindUnsupportedKind
	case WrapQuotaExhausted:
		return SpawnResultOutcomeWrapperKindQuotaExhausted
	case "rate_limited":
		return SpawnResultOutcomeWrapperKindRateLimited
	case "auth_failure":
		return SpawnResultOutcomeWrapperKindAuthFailure
	case "auth_revoked":
		return SpawnResultOutcomeWrapperKindAuthRevoked
	default:
		return SpawnResultOutcomeWrapperKindUnknown
	}
}

// Validate is upstream's ResultMeta::validate on a metadata line already
// decoded: v 1; a job_id of upstream's form (isUpstreamJobID); a
// verdict_raw of at most MaxVerdict bytes; seconds, stdout_bytes and log_bytes not negative,
// log_bytes at most proto.MaxResultLog and stdout_bytes at most
// log_bytes; log_sha256 64 lowercase hex; not both an exit code and a
// signal, an exit code 0..255, a signal 1..128; not both timed_out and
// self_fenced; at least one outcome (self_fenced, a wrapper error,
// timed_out, a signal or an exit code); a valid agent_return when there
// is one. (An explicit "wrapper_error": "" is caught on the raw line:
// ValidateRawMeta.)
func (m Meta) Validate() error {
	switch {
	case m.V != 1:
		return errors.New("meta: v is not 1")
	case !isUpstreamJobID(m.JobID):
		return errors.New("meta: job_id is not a job id")
	case m.VerdictRaw != nil && len(*m.VerdictRaw) > MaxVerdict:
		return errors.New("meta: verdict_raw over 64 KiB")
	case m.Seconds < 0 || m.StdoutBytes < 0 || m.LogBytes < 0:
		return errors.New("meta: a negative size or duration")
	case m.LogBytes > proto.MaxResultLog || m.StdoutBytes > m.LogBytes:
		return errors.New("meta: log_bytes over the limit, or stdout_bytes over log_bytes")
	case !proto.IsLowerHex(m.LogSHA256, 64):
		return errors.New("meta: log_sha256 is not 64 lowercase hex")
	case m.Signal != nil && (*m.Signal < 1 || *m.Signal > 128):
		return errors.New("meta: signal out of 1..128")
	case m.TmpfsPeakMB < 0 || m.TmpfsPeakMB > proto.MaxTmpfsBudgetMB:
		return errors.New("meta: tmpfs_peak_mb out of bounds")
	}
	switch m.OutcomeKind() {
	case SpawnResultOutcomeOutcomeKindInvalidTimedOutAndSelfFenced:
		return errors.New("meta: both timed_out and self_fenced")
	case SpawnResultOutcomeOutcomeKindInvalidExitAndSignal:
		return errors.New("meta: both exit_code and signal")
	case SpawnResultOutcomeOutcomeKindInvalidExitCode:
		return errors.New("meta: exit_code out of 0..255")
	case SpawnResultOutcomeOutcomeKindInvalidWrapperError:
		return errors.New(`meta: an empty "wrapper_error"`)
	case SpawnResultOutcomeOutcomeKindInvalidNoOutcome:
		return errors.New("meta: no outcome")
	}
	if m.NativeSession != nil {
		if err := m.NativeSession.Validate(); err != nil {
			return err
		}
		if m.NativeSession.JobID != m.JobID || m.NativeSession.LeaseEpoch != m.LeaseEpoch {
			return errors.New("meta: native_session job_id/lease_epoch mismatch")
		}
	}
	if m.AgentReturn != nil {
		return m.AgentReturn.Validate()
	}
	return nil
}

// isUpstreamJobID is upstream's is_job_id (node_proto/target.rs): 1 to
// 128 bytes of A-Z a-z 0-9 . _ -, neither "." nor "..".
func isUpstreamJobID(id string) bool {
	if len(id) < 1 || len(id) > 128 || id == "." || id == ".." {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ValidateRawMeta checks what decoding loses: a "wrapper_error" present
// but empty (upstream refuses it; Meta reads it as absent).
func ValidateRawMeta(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if w, ok := raw["wrapper_error"]; ok && string(bytes.TrimSpace(w)) == `""` {
		return errors.New(`meta: an empty "wrapper_error"`)
	}
	return nil
}

// Marshal is the single metadata line (no newline): compact, no HTML
// escaping, every JSON rule of section 2.2, under 256 KiB. An agent's
// report (at most 64 KiB raw, no NUL: see AgentReturn.Validate) can escape
// to six times that (\u001f per other control byte): when it would push
// the line over 256 KiB the report is
// cut on a UTF-8 boundary and ends in ReportTruncated; a gate's verdict
// (64 KiB raw, escaping alike) that still pushes it over is dropped (no
// verdict): a finished result always has its metadata.
func (m Meta) Marshal() ([]byte, error) {
	line, err := m.fit()
	if err != nil {
		return nil, err
	}
	if HasJSONNUL(line) {
		return nil, ErrMetaNUL
	}
	return line, nil
}

// ErrMetaNUL is metadata carrying a NUL in a string (a value or a key):
// the ledger's jsonb refuses \u0000 (22P05), which would wedge the
// lease's result delivery.
var ErrMetaNUL = errors.New("result: metadata contains NUL (incompatible with jsonb)")

// HasJSONNUL reports whether any string of the JSON document raw, an
// object key or a value at any depth, holds a NUL once decoded. A document
// that does not decode is no answer here (false): its own parse refuses
// it.
func HasJSONNUL(raw []byte) bool {
	if !bytes.Contains(raw, []byte(`\u0000`)) && bytes.IndexByte(raw, 0) < 0 {
		return false // no way to spell one
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if s, ok := tok.(string); ok && strings.IndexByte(s, 0) >= 0 {
			return true
		}
	}
}

func (m Meta) fit() ([]byte, error) {
	line, err := m.marshal()
	if !errors.Is(err, errMetaTooBig) {
		return line, err
	}
	if m.AgentReturn != nil && m.AgentReturn.Report != "" {
		ret := *m.AgentReturn
		m.AgentReturn = &ret
		report := ret.Report
		for over := len(line) - proto.MaxResultMeta; over > 0 && report != ""; over = len(line) - proto.MaxResultMeta {
			keep := max(len(report)-over-len(ReportTruncated), 0)
			for keep > 0 && !utf8.RuneStart(report[keep]) {
				keep--
			}
			report = report[:keep]
			ret.Report = report + ReportTruncated
			if line, err = m.marshal(); !errors.Is(err, errMetaTooBig) {
				return line, err
			}
		}
	}
	// A verdict of control bytes escapes to up to six times its 64 KiB:
	// over the limit it is carried as none ("wrote no verdict"), never at
	// the cost of the status and the log.
	if m.VerdictRaw != nil {
		m.VerdictRaw = nil
		return m.marshal()
	}
	return line, err
}

// ReportTruncated ends a report cut to keep the metadata under 256 KiB.
const ReportTruncated = "\n[report truncated: the metadata line is at most 256 KiB]\n"

var errMetaTooBig = errors.New("result: metadata over 256 KiB")

func (m Meta) marshal() ([]byte, error) {
	m.V = 1
	if m.NativeSession != nil {
		if err := m.NativeSession.Validate(); err != nil {
			return nil, err
		}
		if m.NativeSession.JobID != m.JobID || m.NativeSession.LeaseEpoch != m.LeaseEpoch {
			return nil, errors.New("meta: native_session job_id/lease_epoch mismatch")
		}
	}
	if m.AgentReturn != nil {
		if err := m.AgentReturn.Validate(); err != nil {
			return nil, err
		}
	}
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
		return line, errMetaTooBig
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
	if !present || len(b) > MaxVerdict || bytes.IndexByte(b, 0) >= 0 {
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

// ReadMeta reads <dir>/meta.json: one line under the cap, parsed, v1.
func ReadMeta(dir string) (Meta, error) {
	var m Meta
	b, err := readMeta(dir)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	if err := ValidateRawMeta(b); err != nil {
		return m, err
	}
	if m.V != 1 {
		return m, errors.New("meta.json is not v1")
	}
	return m, nil
}

// WriteMeta writes <dir>/meta.json (tmp + rename, no fsync: Class B).
func WriteMeta(dir string, line []byte) error {
	tmp := filepath.Join(dir, MetaFile+".part")
	if err := os.WriteFile(tmp, line, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, MetaFile))
}
