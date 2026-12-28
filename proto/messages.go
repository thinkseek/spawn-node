package proto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Canonical JobKind values carried in signed grants.
//
// Experimental forward contract: JobKindAgent is aligned with upstream Wave 2
// AR-5B; upstream spawn@6462c993 only persists gate, gate_shadow, build, and de_batch.
const (
	JobKindGate       = "gate"
	JobKindGateShadow = "gate_shadow"
	JobKindBuild      = "build"
	JobKindDeBatch    = "de_batch"
	JobKindAgent      = "agent"
)

// Edges: why a heartbeat is sent now (section 3.1).
const (
	EdgeBoot      = "boot"
	EdgeTimer     = "timer"
	EdgeSlotFree  = "slot_free"
	EdgeCompleted = "completed"
	EdgeGrant     = "grant"
	// EdgeCompleted .. EdgeSync are the six protocol edges.
	EdgeSync = "sync"

	// MaxBatteryPct and MaxRemainingMins bound PowerTelemetry fields.
	MaxBatteryPct    uint8  = 100
	MaxRemainingMins uint32 = 999_999_999
	// MaxCPUPctTenths bounds Heartbeat.CPUPctTenths (1000 == 100.0%).
	MaxCPUPctTenths int64 = 1000
)

// ValidEdge reports whether e is one of the six edges.
func ValidEdge(e string) bool {
	switch e {
	case EdgeBoot, EdgeTimer, EdgeSlotFree, EdgeCompleted, EdgeGrant, EdgeSync:
		return true
	}
	return false
}

// Pool is one named capacity: what is free after every lease, and the total.
type Pool struct {
	Name  string
	Free  int64
	Total int64
}

// Pools marshals as an object whose keys keep the slice's order, so a beat
// is byte-for-byte reproducible (the fixture lists gate_sandbox first).
type Pools []Pool

// MarshalJSON writes {"<name>":{"free":F,"total":T},…} in slice order.
func (p Pools) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, pool := range p {
		if i > 0 {
			b.WriteByte(',')
		}
		name, err := json.Marshal(pool.Name)
		if err != nil {
			return nil, err
		}
		b.Write(name)
		fmt.Fprintf(&b, `:{"free":%d,"total":%d}`, pool.Free, pool.Total)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// UnmarshalJSON reads {"<name>":{"free":F,"total":T},…}, keeping key order.
func (p *Pools) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("capacities: want an object")
	}
	out := Pools{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		var ft FreeTotal
		if err := dec.Decode(&ft); err != nil {
			return fmt.Errorf("capacities.%v: %w", t, err)
		}
		out = append(out, Pool{Name: t.(string), Free: ft.Free, Total: ft.Total})
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	*p = out
	return nil
}

// FreeTotal is the tmpfs budget of a beat.
type FreeTotal struct {
	Free  int64 `json:"free"`
	Total int64 `json:"total"`
}

// LeasePhase is the closed wire enum for BeatLease.Phase (`fetching`, `running`, `collecting`),
// matching spawn-node-proto/src/heartbeat.rs::Phase.
type LeasePhase string

const (
	PhaseFetching   LeasePhase = "fetching"
	PhaseRunning    LeasePhase = "running"
	PhaseCollecting LeasePhase = "collecting"
)

// ValidLeasePhase reports whether p is one of the closed wire Phase values.
func ValidLeasePhase(p LeasePhase) bool {
	switch p {
	case PhaseFetching, PhaseRunning, PhaseCollecting:
		return true
	}
	return false
}

// BeatLease is one entry of a beat's `leases`. Phase and ElapsedS are
// informational: the first thing dropped when a beat nears 4 KiB (before
// the disk telemetry).
type BeatLease struct {
	JobID      string     `json:"job_id"`
	LeaseEpoch uint64     `json:"lease_epoch"`
	Phase      LeasePhase `json:"phase,omitempty"`
	ElapsedS   *int64     `json:"elapsed_s,omitempty"`
}

// JobEpoch names one lease: a job at one epoch.
type JobEpoch struct {
	JobID      string `json:"job_id"`
	LeaseEpoch uint64 `json:"lease_epoch"`
}

// PowerTelemetry reports optional AC/battery state on Heartbeat, matching
// Rust `PowerTelemetry` wire fields (`null` left explicit on optional values).
type PowerTelemetry struct {
	OnAC          bool    `json:"on_ac"`
	BatteryPct    *uint8  `json:"battery_pct"`
	Charging      bool    `json:"charging"`
	RemainingMins *uint32 `json:"remaining_mins"`
}

// GuardianState closed wire values for GuardianBeat.State.
const (
	GuardianStateLive       = "live"
	GuardianStateStarting   = "starting"
	GuardianStateRestarting = "restarting"
	GuardianStateDegraded   = "degraded"
	GuardianStateDisabled   = "disabled"
	GuardianStateStandby    = "standby"
)

// GuardianFallbackReason closed wire values for GuardianBeat.FallbackReason
// and BridgeRpcResult.FallbackReason (1:1 lockstep with spawn-node-proto).
const (
	GuardianFallbackReasonAPIError       = "api_error"
	GuardianFallbackReasonRateLimited    = "rate_limited"
	GuardianFallbackReasonQuotaExhausted = "quota_exhausted"
	GuardianFallbackReasonAuthError      = "auth_error"
	GuardianFallbackReasonLaunchFailed   = "launch_failed"
	GuardianFallbackReasonProcessCrashed = "process_crashed"
)

// GuardianMode closed wire values for GuardianBeat.Mode and GuardianConfig.Mode.
const (
	GuardianModeResident = "resident"
	GuardianModeOnDemand = "on_demand"
)

// GuardianBeat reports the optional per-node Guardian agent status on Heartbeat.
type GuardianBeat struct {
	Enabled           bool      `json:"enabled"`
	State             string    `json:"state"` // "live" | "starting" | "restarting" | "degraded" | "disabled" | "standby"
	Mode              string    `json:"mode,omitempty"`
	AgentID           string    `json:"agent_id,omitempty"`
	SessionID         string    `json:"session_id,omitempty"`
	TerminalLocal     string    `json:"terminal_local,omitempty"`
	Engine            string    `json:"engine,omitempty"`
	Model             string    `json:"model,omitempty"`
	PrimaryEngine     string    `json:"primary_engine,omitempty"`
	PrimaryModel      string    `json:"primary_model,omitempty"`
	Fallback          bool      `json:"fallback,omitempty"`
	FallbackReason    string    `json:"fallback_reason,omitempty"`
	Switches          uint32    `json:"switches,omitempty"`
	PoolSize          uint16    `json:"pool_size,omitempty"`
	HealthyCandidates uint16    `json:"healthy_candidates,omitempty"`
	Candidates        []string  `json:"candidates,omitempty"`
	PID               *uint32   `json:"pid,omitempty"`
	Restarts          uint32    `json:"restarts,omitempty"`
	LastError         string    `json:"last_error,omitempty"`
	Activity          string    `json:"activity,omitempty"`
	ScreenPreview     *[]string `json:"screen_preview,omitempty"`
	UpdatedAtMs       int64     `json:"updated_at_ms,omitempty"`
}

// Heartbeat is the request body of POST /node/v1/heartbeat, fields in the
// order of section 3.1.
type Heartbeat struct {
	V             int       `json:"v"`
	CellID        string    `json:"cell_id"`
	State         string    `json:"state"`
	SpecSHA256    string    `json:"spec_sha256"`
	Capacities    Pools     `json:"capacities"`
	TmpfsBudgetMB FreeTotal `json:"tmpfs_budget_mb"`
	// ScratchBudgetMB is the L1 tier (scratch_mb): free and total MiB.
	// Beat only, never the spec, so the spec SHA does not move with it;
	// nil omits it (a node with no L1 tier).
	ScratchBudgetMB     *FreeTotal      `json:"scratch_budget_mb,omitempty"`
	Leases              []BeatLease     `json:"leases"`
	LeaseResultsPending []JobEpoch      `json:"lease_results_pending"`
	WarmBases           []string        `json:"warm_bases"`
	Load1Milli          *int64          `json:"load1_milli,omitempty"`
	CPUPctTenths        *int64          `json:"cpu_pct_tenths,omitempty"`
	Power               *PowerTelemetry `json:"power,omitempty"`
	Edge                string          `json:"edge"`
	// BuildSHA is the commit the daemon was built at (7-64 lowercase hex);
	// omitted when unknown, so v1 beats without it stay byte-identical.
	BuildSHA string `json:"build_sha,omitempty"`
	// NodeVersion is the daemon's version string (printable ASCII, at most
	// MaxNodeVersionLen bytes); omitted when unknown.
	NodeVersion string `json:"node_version,omitempty"`
	// UnreadyReasons, sorted, say why a running node takes no new grant;
	// the state is then "draining". Omitted while the node is ready.
	UnreadyReasons []UnreadyReason `json:"unready_reasons,omitempty"`
	// Memory puts mem_total_bytes, mem_avail_bytes and
	// ephemeral_ram_budget_bytes flat in the beat; nil omits all three
	// (check it before reading them).
	*Memory
	// Disks and RootDiskMisuse are the host's storage telemetry, dropped
	// when a beat nears 4 KiB after the leases' phase and elapsed_s.
	Disks          []Disk          `json:"disks,omitempty"`
	RootDiskMisuse *RootDiskMisuse `json:"root_disk_misuse,omitempty"`
	// Upgrade reports this daemon's auto-upgrade progress on the active
	// fleet release (spawn-node#26, thinkseek/spawn PR #464); nil omits it
	// so steady beats stay byte-identical to older builds.
	Upgrade *Upgrade `json:"upgrade,omitempty"`
	// HotReload reports PR-C2 handover/adoption state (spawn-node#32);
	// nil omits it so steady beats stay byte-identical to older builds.
	HotReload *HotReloadState `json:"hot_reload,omitempty"`
	// Guardian reports the optional per-node Guardian agent lifecycle state;
	// nil omits it so nodes without Guardian stay byte-identical.
	Guardian *GuardianBeat `json:"guardian,omitempty"`
	// GateToolchain reports the node's managed Gate Toolchain state;
	// nil omits it so nodes without a managed toolchain stay byte-identical.
	GateToolchain *GateToolchainBeat `json:"gate_toolchain,omitempty"`
	// LocalQuotas reports zero-secret remaining quota summaries probed from
	// locally signed-in CLI subscriptions (e.g. `agy usage --json`); omitted
	// when empty so beats without local quota probes stay byte-identical.
	LocalQuotas []LocalQuotaBeat `json:"local_quotas,omitempty"`
}

// Marshal encodes the beat compactly, without HTML escaping, with empty
// lists as [] (never null), enforcing closed wire enums such as LeasePhase.
func (h Heartbeat) Marshal() ([]byte, error) {
	for _, l := range h.Leases {
		if l.Phase != "" && !ValidLeasePhase(l.Phase) {
			return nil, fmt.Errorf("heartbeat: invalid lease phase %q", l.Phase)
		}
	}
	if h.Leases == nil {
		h.Leases = []BeatLease{}
	}
	if h.LeaseResultsPending == nil {
		h.LeaseResultsPending = []JobEpoch{}
	}
	if h.WarmBases == nil {
		h.WarmBases = []string{}
	}
	if h.Capacities == nil {
		h.Capacities = Pools{}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(h); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Fenced is one entry of an answer's `fenced`.
type Fenced struct {
	JobID      string `json:"job_id"`
	LeaseEpoch uint64 `json:"lease_epoch"`
	Reason     string `json:"reason"`
}

// SignedGrant is one entry of an answer's `grants`.
type SignedGrant struct {
	Grant string `json:"grant"` // base64url of the grant's exact JSON bytes
	Sig   string `json:"sig"`
}

// Ack is the answer body of a heartbeat (and the common fields of every
// signed answer). Unknown keys are ignored.
type Ack struct {
	V            int               `json:"v"`
	ServerTimeMs uint64            `json:"server_time_ms"`
	Error        string            `json:"error,omitempty"`
	NextBeatMs   int64             `json:"next_beat_ms"`
	LeaseTTLS    int64             `json:"lease_ttl_s"`
	NeedSpec     bool              `json:"need_spec"`
	NeedSync     map[string]string `json:"need_sync"`
	Renewed      []JobEpoch        `json:"renewed"`
	Fenced       []Fenced          `json:"fenced"`
	AckedResults []JobEpoch        `json:"acked_results"`
	Grants       []SignedGrant     `json:"grants"`
	Drain        bool              `json:"drain"`
	// Release is the optional fleet-release offer (spawn-node#26 /
	// thinkseek/spawn PR #464); nil means no offer. Unknown keys are
	// ignored by older nodes, and omitempty keeps old answers byte-identical.
	Release *Release `json:"release,omitempty"`
	// Features is the gateway's optional capability map: an extension this
	// answer advertises as supported (key -> version). A node sends an
	// extension only after it sees the key here, so a gateway rolled back
	// to a build without it never receives the extension; older nodes
	// ignore the unknown key and omitempty keeps old answers byte-identical.
	Features map[string]int64 `json:"features,omitempty"`
	// GateToolchain is the optional control-plane Gate Toolchain push offer;
	// nil means no offer.
	GateToolchain *GateToolchainOffer `json:"gate_toolchain,omitempty"`
	// RawArchivePubKey is the optional non-secret SRW1 X25519 recipient public
	// key ("srw1pub_...") for source-encrypted verbatim raw session archival.
	RawArchivePubKey string `json:"raw_archive_pubkey,omitempty"`
}

// ArtifactURL is one input a grant names.
type ArtifactURL struct {
	Role   string `json:"role"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	URL    string `json:"url"`
}

// ArtifactRoleContextPack is the role of an agent grant's context pack: a
// plain tar the node unpacks under the workspace's .spawn/context, named
// by its inputs' context_digest (Grant.ContextPack).
const ArtifactRoleContextPack = "context_pack"

// MaxContextPackBytes bounds a context pack: its declared size, so its
// download, and its unpacked files (a plain tar).
const MaxContextPackBytes = 64 << 20

// Grant is a lease the primary signed (section 3.1).
type Grant struct {
	V            int               `json:"v"`
	JobID        string            `json:"job_id"`
	LeaseEpoch   uint64            `json:"lease_epoch"`
	NodeID       string            `json:"node_id"`
	Kind         string            `json:"kind"`
	ExpiresMs    uint64            `json:"expires_ms"`
	Attempt      int64             `json:"attempt"`
	Cost         map[string]int64  `json:"cost"`
	TimeoutS     int64             `json:"timeout_s"`
	Inputs       json.RawMessage   `json:"inputs"`
	Env          map[string]string `json:"env"`
	Requires     map[string]string `json:"requires"`
	ArtifactURLs []ArtifactURL     `json:"artifact_urls"`
}

// ContextPack checks the grant's context pack against contextDigest (its
// agent inputs' context_digest, "" for none) and returns it. An agent
// grant with a context_digest names exactly one ArtifactRoleContextPack
// artifact, of that digest and of a declared size in 1..MaxContextPackBytes
// (which bounds its download); any other grant names none. ok is false
// when the grant has no context pack.
func (g *Grant) ContextPack(contextDigest string) (a ArtifactURL, ok bool, err error) {
	n := 0
	for _, u := range g.ArtifactURLs {
		if u.Role == ArtifactRoleContextPack {
			a, n = u, n+1
		}
	}
	switch {
	case n > 1:
		return ArtifactURL{}, false, fmt.Errorf("grant: %d %s artifacts, want at most one", n, ArtifactRoleContextPack)
	case n == 1 && g.Kind != JobKindAgent:
		return ArtifactURL{}, false, fmt.Errorf("grant: a %s grant names a %s", g.Kind, ArtifactRoleContextPack)
	case n == 1 && contextDigest == "":
		return ArtifactURL{}, false, fmt.Errorf("grant: a %s without inputs.context_digest", ArtifactRoleContextPack)
	case n == 0 && contextDigest != "":
		return ArtifactURL{}, false, fmt.Errorf("grant: inputs.context_digest %s without a %s", contextDigest, ArtifactRoleContextPack)
	case n == 1 && a.Digest != contextDigest:
		return ArtifactURL{}, false, fmt.Errorf("grant: %s %s differs from inputs.context_digest %s", ArtifactRoleContextPack, a.Digest, contextDigest)
	case n == 1 && (a.Size <= 0 || a.Size > MaxContextPackBytes):
		return ArtifactURL{}, false, fmt.Errorf("grant: %s size %d, want 1..%d", ArtifactRoleContextPack, a.Size, MaxContextPackBytes)
	}
	return a, n == 1, nil
}

// ForbiddenGrantEnv are GATE_ENV variables the node sets itself; a grant
// that names one is refused.
var ForbiddenGrantEnv = []string{
	"PATH", "HOME", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME",
	"SPAWN_TEST_DATABASE_URL", "SPAWN_GATE_PG_IMAGE", "SPAWN_GATE_PG_BIN",
}

// AllowedGrantEnv is gate.rs GATE_ENV minus ForbiddenGrantEnv, plus the
// integrator's GATE_FLAGS (AR-5C §3.1), each checked by CheckGateFlag.
var AllowedGrantEnv = []string{
	"LANG", "SPAWN_GATE_MIN_FREE_GB", "SPAWN_GATE_JOBS", "SPAWN_GATE_HOST_JOBS",
	"SPAWN_GATE_BUILD_JOBS", "SPAWN_GATE_IMPACTED_CRATES", "SUPPLY_PA_DEPS",
	GateBaseCheck, GateRedUnsolved, GateOwnerCandidate,
}

// The integrator's gate flags a grant may carry (remote.rs GATE_FLAGS).
const (
	// GateBaseCheck names the check main is red on: a check file name
	// check-<name>.sh of the gate's scenarios (gate.sh).
	GateBaseCheck = "SPAWN_GATE_BASE_CHECK"
	// GateRedUnsolved and GateOwnerCandidate are "1" when set.
	GateRedUnsolved    = "SPAWN_GATE_RED_UNSOLVED"
	GateOwnerCandidate = "SPAWN_GATE_OWNER_CANDIDATE"
)

var baseCheckRE = regexp.MustCompile(`^check-[A-Za-z0-9][A-Za-z0-9._-]{0,62}\.sh$`)

// CheckGateFlag checks the value of one of the gate flags (nil for any
// other variable): SPAWN_GATE_BASE_CHECK a check file name, never a path;
// the other two exactly "1".
func CheckGateFlag(name, value string) error {
	switch name {
	case GateBaseCheck:
		if !baseCheckRE.MatchString(value) || strings.Contains(value, "..") {
			return fmt.Errorf("grant: env %s %q is not a check-<name>.sh file name", name, value)
		}
	case GateRedUnsolved, GateOwnerCandidate:
		if value != "1" {
			return fmt.Errorf("grant: env %s must be \"1\"", name)
		}
	}
	return nil
}

// AllowedAgentGrantEnv lists environment variables permitted in JobKind::Agent grants.
// Experimental Wave 2 (AR-5B) node-side forward contract.
var AllowedAgentGrantEnv = []string{
	"LANG", "TERM", "NO_COLOR", "SPAWN_AGENT_MODEL", "SPAWN_EXECUTION_ID",
	"SPAWN_SESSION_ID", "SPAWN_TASK_ID", "SPAWN_MISSION_ID", "CLAUDE_MODEL",
	"ANTHROPIC_MODEL", "OPENAI_MODEL",
}

var jobIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{7,63}$`)

// ValidJobID reports whether id is a job id of spawn_remote_jobs.
func ValidJobID(id string) bool { return jobIDRE.MatchString(id) }

// DecodeSignedGrant decodes and parses a persisted signed grant without
// verifying its signature or expiry. It is used by the PR-C2 handover
// adoption path: the manifest is mode-0600 in the node state directory and
// the previous boot's lease table already verified the grant when it was
// accepted; the new process re-registers the same lease epoch.
func DecodeSignedGrant(sg SignedGrant) (*Grant, error) {
	raw, err := DecodeB64U(sg.Grant)
	if err != nil {
		return nil, fmt.Errorf("grant: %w", err)
	}
	if len(raw) > MaxGrantBytes {
		return nil, fmt.Errorf("grant: over %d KiB", MaxGrantBytes/1024)
	}
	if err := ValidateJSON(raw); err != nil {
		return nil, fmt.Errorf("grant: %w", err)
	}
	var g Grant
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, fmt.Errorf("grant: %w", err)
	}
	if g.V != 1 {
		return nil, fmt.Errorf("grant: version %d", g.V)
	}
	return &g, nil
}

// VerifyGrant decodes, verifies and parses one signed grant: the primary's
// signature over the exact bytes first, then the JSON rules, then the
// grant's own checks (its node, its expiry against the node's clock, its
// env). It returns the grant and its exact bytes.
func VerifyGrant(primary ed25519.PublicKey, sg SignedGrant, nodeID string, nowMs uint64) (*Grant, []byte, error) {
	raw, err := DecodeB64U(sg.Grant)
	if err != nil {
		return nil, nil, fmt.Errorf("grant: %w", err)
	}
	if len(raw) > MaxGrantBytes {
		return nil, nil, fmt.Errorf("grant: over %d KiB", MaxGrantBytes/1024)
	}
	if err := verifyB64(primary, GrantSigningInput(raw), sg.Sig); err != nil {
		return nil, nil, fmt.Errorf("grant: %w", err)
	}
	if err := ValidateJSON(raw); err != nil {
		return nil, nil, fmt.Errorf("grant: %w", err)
	}
	var g Grant
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, nil, fmt.Errorf("grant: %w", err)
	}
	if g.V != 1 {
		return nil, nil, fmt.Errorf("grant: version %d", g.V)
	}
	if g.NodeID != nodeID {
		return nil, nil, errors.New("grant: for another node")
	}
	if g.ExpiresMs <= nowMs {
		return nil, nil, errors.New("grant: expired")
	}
	if !ValidJobID(g.JobID) || g.LeaseEpoch == 0 {
		return nil, nil, errors.New("grant: bad job_id or lease_epoch")
	}
	for k, v := range g.Cost {
		if v < 0 || v > MaxWireSize || (k == "tmpfs_mb" && v > MaxTmpfsBudgetMB) {
			return nil, nil, errors.New("grant: a cost is negative or out of bounds")
		}
	}
	switch g.Kind {
	case JobKindGate, JobKindGateShadow, JobKindBuild, JobKindDeBatch, JobKindAgent:
	default:
		return nil, nil, fmt.Errorf("grant: kind %q", g.Kind)
	}
	if err := CheckGrantEnvForKind(g.Kind, g.Env); err != nil {
		return nil, nil, err
	}
	var in AgentGrantInputs // zero: not an agent grant, or one without inputs
	if g.Kind == JobKindAgent && len(bytes.TrimSpace(g.Inputs)) > 0 && string(bytes.TrimSpace(g.Inputs)) != "null" {
		if in, err = ParseAgentGrantInputs(g.Inputs); err != nil {
			return nil, nil, fmt.Errorf("grant: %w", err)
		}
	}
	if _, _, err := g.ContextPack(in.ContextDigest); err != nil {
		return nil, nil, err
	}
	return &g, raw, nil
}

// CheckGrantEnv refuses a forbidden or unknown variable for gate grants.
func CheckGrantEnv(env map[string]string) error {
	for k := range env {
		for _, f := range ForbiddenGrantEnv {
			if k == f {
				return fmt.Errorf("grant: env names %s, which the node sets itself", k)
			}
		}
		allowed := false
		for _, a := range AllowedGrantEnv {
			allowed = allowed || k == a
		}
		if !allowed {
			return fmt.Errorf("grant: env names %s, which is not in GATE_ENV", k)
		}
		if err := CheckGateFlag(k, env[k]); err != nil {
			return err
		}
	}
	return nil
}

// CheckGrantEnvForKind validates grant environment variables according to kind.
func CheckGrantEnvForKind(kind string, env map[string]string) error {
	if kind != JobKindAgent {
		return CheckGrantEnv(env)
	}
	for k := range env {
		upper := strings.ToUpper(k)
		if strings.Contains(upper, "DATABASE_URL") || upper == "PGPASSWORD" || upper == "PGPASSFILE" {
			return fmt.Errorf("grant: env names forbidden database variable %s", k)
		}
		for _, f := range ForbiddenGrantEnv {
			if k == f {
				return fmt.Errorf("grant: env names %s, which the node sets itself", k)
			}
		}
		allowed := false
		for _, a := range AllowedAgentGrantEnv {
			allowed = allowed || k == a
		}
		if !allowed {
			return fmt.Errorf("grant: env names %s, which is not in AGENT_ENV", k)
		}
	}
	return nil
}

// VerifyResponse is the node's zero-trust check of a gateway answer
// (section 2.3): exactly one Spawn-Primary-Key equal to the pinned key id,
// a body that passes the JSON rules and carries server_time_ms, and a
// signature over the seven lines bound to the request's node, boot and seq.
// It returns server_time_ms. Any error means: transport failure, believe
// nothing in the body.
func VerifyResponse(primary ed25519.PublicKey, req Envelope, status int, h http.Header, body []byte) (uint64, error) {
	keys, sigs := h.Values(HeaderPrimaryKey), h.Values(HeaderPrimarySig)
	if len(keys) != 1 || len(sigs) != 1 {
		return 0, errors.New("response: unsigned (want one Spawn-Primary-Key and one Spawn-Primary-Sig)")
	}
	if keys[0] != KeyID(primary) {
		return 0, errors.New("response: signed by a key that is not the pinned primary")
	}
	if len(body) > MaxResponseBody {
		return 0, errors.New("response: body over cap")
	}
	if err := ValidateJSON(body); err != nil {
		return 0, fmt.Errorf("response: %w", err)
	}
	var common struct {
		ServerTimeMs *json.Number `json:"server_time_ms"`
	}
	if err := json.Unmarshal(body, &common); err != nil || common.ServerTimeMs == nil {
		return 0, errors.New("response: no server_time_ms")
	}
	st, err := ParseDecimal(common.ServerTimeMs.String())
	if err != nil {
		return 0, fmt.Errorf("response: server_time_ms: %w", err)
	}
	in := RespInput{status, req.NodeID, req.BootID, req.Seq, st, SHA256Hex(body)}
	if err := in.Verify(primary, sigs[0]); err != nil {
		return 0, fmt.Errorf("response: %w", err)
	}
	return st, nil
}

// SignResponse is the gateway side of VerifyResponse, used by the fake
// gateway in tests and by fixture generation.
func SignResponse(priv ed25519.PrivateKey, req Envelope, status int, serverTimeMs uint64, body []byte) (http.Header, error) {
	sig, err := RespInput{status, req.NodeID, req.BootID, req.Seq, serverTimeMs, SHA256Hex(body)}.Sign(priv)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set(HeaderPrimaryKey, KeyID(priv.Public().(ed25519.PublicKey)))
	h.Set(HeaderPrimarySig, sig)
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	return h, nil
}
