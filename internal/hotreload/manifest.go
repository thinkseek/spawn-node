// Package hotreload implements the PR-C2 detached-lease handover and
// adoption state machine for spawn-node#32.
//
// When the worker daemon hands over (SIGUSR2 / a hot restart while
// spawn-hc runs agents in its own long-lived `hc-*` cgroup units), the
// live agent terminals and their transcript cursors survive the old
// process. Before exiting the old process persists a versioned handover
// manifest naming every detached session; the new process reads it at
// startup and, together with spawn-hc's live pane labels and the lease
// table, plans an Adoption: sessions whose pane is still live and whose
// lease is still held are re-connected (bookkept and reported) without
// killing or respawning anything; sessions that ended are left to the
// existing ReconcileDetached settlement path.
//
// The package is pure standard library plus the proto wire vocabulary;
// filesystem I/O and the herdr/agentobs adapters live in the caller
// (agentexec), which keeps this logic unit-testable with plain inputs.
package hotreload

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/thinkseek/spawn-node/proto"
)

// ManifestFile is the handover manifest inside the node state directory
// (next to agent-launches.json and agent_obs_cursors.json).
const ManifestFile = "hot-reload-handover.json"

// ManifestVersion is the only manifest shape this build reads/writes.
const ManifestVersion = 1

// Handover reasons recorded in a manifest.
const (
	ReasonSIGUSR2  = "sigusr2"
	ReasonDrain    = "drain"
	ReasonShutdown = "shutdown"
)

// Cgroup scopes a detached session may live in.
const (
	// ScopeHC means the terminal runs under spawn-hc's own resident unit
	// (a transient hc-* cgroup), outside the spawn-node unit cgroup, so a
	// worker restart or handover never signals it.
	ScopeHC = "hc"
	// ScopeNode means the pane is still attributed to the worker's own
	// cgroup (the C1 placement); such a session does not survive a
	// control-group kill but does survive a plain daemon exit.
	ScopeNode = "node"
)

// Session is one detached agent lease descriptor persisted for adoption.
type Session struct {
	JobID           string `json:"job_id"`
	LeaseEpoch      uint64 `json:"lease_epoch"`
	Launch          string `json:"launch,omitempty"`
	HerdrAddr       string `json:"herdr_addr,omitempty"`
	HerdrPID        int    `json:"herdr_pid,omitempty"`
	HerdrStartID    string `json:"herdr_start_id,omitempty"`
	CgroupScope     string `json:"cgroup_scope,omitempty"`
	CgroupPath      string `json:"cgroup_path,omitempty"`
	NativeSessionID string `json:"native_session_id,omitempty"`
	// CursorTerminal is the agentobs cursor key (the node-local terminal
	// address/name) whose persisted offset lets the new process resume
	// observation without replaying or losing transcript lines.
	CursorTerminal string `json:"cursor_terminal,omitempty"`
	CursorOffset   int64  `json:"cursor_offset,omitempty"`
	// SnapshotDigest is the workspace checkpoint the session last pushed
	// (spawn-tree-v1 sha256), used for cross-host resume and as the
	// restored Job's lastSnapshotDigest.
	SnapshotDigest string `json:"snapshot_digest,omitempty"`
	WorkDir        string `json:"work_dir,omitempty"`

	// Genuine resume state the adopting process needs to re-attach the
	// observation loop and continue the turn-checkpoint sequence.
	// Engine is the agent engine id ("claude", "codex", "agy") for event building.
	Engine string `json:"engine,omitempty"`
	// ConfigDir is the Claude config/tail directory the surviving engine's
	// transcript lives under (the r2 configDir/tailDir).
	ConfigDir string `json:"config_dir,omitempty"`
	// AgyHome is the agy engine HOME directory whose
	// .gemini/antigravity-cli/brain/<conv-uuid>/.system_generated/logs/transcript.jsonl
	// the surviving agy engine writes to.
	AgyHome string `json:"agy_home,omitempty"`
	// StartedAtMs is the original job start timestamp (Unix ms) preserved
	// across handover so agy transcript discovery cutoff never drops a
	// transcript created before the reload.
	StartedAtMs int64 `json:"started_at_ms,omitempty"`
	// JobDir is the runtime-2 job directory (<agentRoot>/<job>.<epoch>);
	// its <tier>/ws is the engine workspace and out/ holds the hand-back.
	JobDir string `json:"job_dir,omitempty"`
	// SnapshotDir is the materialized snapshot_digest workspace the engine
	// actually ran in for a snapshot-resume grant ("": the git checkout
	// under <JobDir>/<tier>/ws).
	SnapshotDir string `json:"snapshot_dir,omitempty"`
	// ResultDir is the lease result directory the adopted Job writes meta/log
	// into (leases.Manager.ResultDir).
	ResultDir string `json:"result_dir,omitempty"`
	// Tier, ScratchMB and ScratchRoot reconstruct the runtime-2 tier ask
	// and pinned L1 root for reservation restoration, cleanup and
	// checkpoint path resolution.
	Tier        string `json:"tier,omitempty"`
	ScratchMB   int64  `json:"scratch_mb,omitempty"`
	ScratchRoot string `json:"scratch_root,omitempty"`
	// Charges are the reserved capacity costs (e.g. agent_claude:1) the
	// adopting executor re-accounts so new grants never over-admit.
	Charges map[string]int64 `json:"charges,omitempty"`
	// GrantInputs is the canonical JSON of the original
	// proto.AgentGrantInputs, so the adopted Job builds identical usage
	// events and result metadata.
	GrantInputs string `json:"grant_inputs,omitempty"`
	// Grant/GrantSig are the base64url signed grant the lease table held,
	// letting the new process re-register the same lease epoch with the
	// lease manager after adoption (transparent hot reload).
	Grant    string `json:"grant,omitempty"`
	GrantSig string `json:"grant_sig,omitempty"`

	// Checkpoint state at handover: the monotonic per-job TurnSeq the next
	// turn checkpoint must continue from, the source event id of the last
	// checkpointed turn and when it was pushed.
	CheckpointTurnSeq     uint64 `json:"checkpoint_turn_seq,omitempty"`
	LastCheckpointEventID string `json:"last_checkpoint_event_id,omitempty"`
	CheckpointAtMs        int64  `json:"checkpoint_at_ms,omitempty"`
}

// Key returns the lease epoch identity.
func (s Session) Key() proto.JobEpoch {
	return proto.JobEpoch{JobID: s.JobID, LeaseEpoch: s.LeaseEpoch}
}

// Manifest is the crash-safe handover document.
type Manifest struct {
	Version     int       `json:"v"`
	Seq         int64     `json:"seq"`
	CreatedAtMs int64     `json:"created_at_ms"`
	NodeID      string    `json:"node_id,omitempty"`
	BootID      string    `json:"boot_id,omitempty"`
	Reason      string    `json:"reason"`
	Sessions    []Session `json:"sessions"`
}

// Validate checks the manifest shape and every session's identity.
func (m *Manifest) Validate() error {
	if m == nil {
		return errors.New("hotreload: nil manifest")
	}
	if m.Version != ManifestVersion {
		return fmt.Errorf("hotreload: unsupported manifest version %d", m.Version)
	}
	if m.Reason != ReasonSIGUSR2 && m.Reason != ReasonDrain && m.Reason != ReasonShutdown {
		return fmt.Errorf("hotreload: invalid reason %q", m.Reason)
	}
	seen := map[proto.JobEpoch]bool{}
	for i, s := range m.Sessions {
		if !proto.ValidJobID(s.JobID) || s.LeaseEpoch == 0 {
			return fmt.Errorf("hotreload: session %d has no valid job_id/lease_epoch", i)
		}
		k := s.Key()
		if seen[k] {
			return fmt.Errorf("hotreload: session %s@%d recorded twice", s.JobID, s.LeaseEpoch)
		}
		seen[k] = true
		if s.CgroupScope != "" && s.CgroupScope != ScopeHC && s.CgroupScope != ScopeNode {
			return fmt.Errorf("hotreload: session %s has invalid cgroup_scope %q", s.JobID, s.CgroupScope)
		}
		if s.SnapshotDigest != "" && !proto.ValidSnapshotDigest(s.SnapshotDigest) {
			return fmt.Errorf("hotreload: session %s snapshot_digest %q invalid", s.JobID, s.SnapshotDigest)
		}
	}
	return nil
}

// WriteManifest atomically persists m at path (temp + fsync + rename +
// directory fsync), mode 0600.
func WriteManifest(path string, m *Manifest) error {
	if err := m.Validate(); err != nil {
		return err
	}
	if m.Sessions == nil {
		m.Sessions = []Session{}
	}
	// Stable order makes the file reproducible and diff-friendly.
	sort.Slice(m.Sessions, func(i, j int) bool {
		if m.Sessions[i].JobID != m.Sessions[j].JobID {
			return m.Sessions[i].JobID < m.Sessions[j].JobID
		}
		return m.Sessions[i].LeaseEpoch < m.Sessions[j].LeaseEpoch
	})
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".hot-reload-handover-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ReadManifest reads and validates the manifest at path. A missing file
// returns os.ErrNotExist (wrapped); an invalid document is an error.
func ReadManifest(path string) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Cursor is the observation cursor position for one terminal, as the
// agentobs CursorStore exposes it (adapted by the caller to avoid an
// import cycle in this pure package).
type Cursor struct {
	LatestKey string
	Seq       uint64
	Offset    int64
}

// LivePane is one spawn-hc terminal label listing the adopter sees.
type LivePane struct {
	Address string
	Alive   bool
	Labels  map[string]string
}

// AdoptedSession is a manifest (or discovered) session re-connected at
// startup.
type AdoptedSession struct {
	Session
	PaneAddress string `json:"pane_address"`
	// CursorResumed reports whether a persisted observation cursor exists
	// for the pane's terminal, so tailing can continue at the offset.
	CursorResumed bool `json:"cursor_resumed"`
}

// Report is the deterministic result of an adoption plan.
type Report struct {
	// Adopted are held leases whose live labelled pane was re-connected.
	Adopted []AdoptedSession `json:"adopted"`
	// Ended are manifest sessions whose pane is gone / not alive.
	Ended []Session `json:"ended"`
	// Missing are manifest sessions for which no live pane was listed at
	// all (the listing may have failed; callers log and let reconcile settle).
	Missing []Session `json:"missing"`
	// Discovered are live labelled panes for held leases the manifest did
	// not name (a crash before the manifest write).
	Discovered []AdoptedSession `json:"discovered"`
	// HCOutside counts adopted sessions attributed to a detached hc-* scope.
	HCOutside int `json:"hc_outside"`
}

// AdoptedCount is the total number of sessions this boot adopted
// (manifest matches plus crash-discovered).
func (r *Report) AdoptedCount() int {
	if r == nil {
		return 0
	}
	return len(r.Adopted) + len(r.Discovered)
}

// Plan computes the adoption report from a manifest, the live pane listing,
// the set of lease epochs the lease table still holds, and the persisted
// cursors keyed by terminal address. It never kills or spawns anything.
func Plan(m *Manifest, panes []LivePane, held map[proto.JobEpoch]bool, cursors map[string]Cursor) *Report {
	r := &Report{Adopted: []AdoptedSession{}, Ended: []Session{}, Missing: []Session{}, Discovered: []AdoptedSession{}}
	if held == nil {
		held = map[proto.JobEpoch]bool{}
	}
	cursorFor := func(addr, terminal string) (Cursor, bool) {
		if c, ok := cursors[addr]; ok {
			return c, true
		}
		if terminal != "" {
			if c, ok := cursors[terminal]; ok {
				return c, true
			}
		}
		return Cursor{}, false
	}
	// Index live panes by the launch identity their labels carry and by
	// address.
	byLaunch := map[proto.JobEpoch]map[string]LivePane{}
	byAddr := map[string]LivePane{}
	for _, p := range panes {
		if p.Address == "" {
			continue
		}
		byAddr[p.Address] = p
		if p.Labels == nil {
			continue
		}
		je, ok := labelEpoch(p.Labels)
		if !ok || p.Labels["spawn_job_id"] == "" || p.Labels["spawn_launch"] == "" {
			continue
		}
		if byLaunch[je] == nil {
			byLaunch[je] = map[string]LivePane{}
		}
		byLaunch[je][p.Labels["spawn_launch"]] = p
	}

	adopt := func(s Session, p LivePane, discovered bool) {
		scope := s.CgroupScope
		if scope == "" {
			scope = ScopeHC // a pane reached through spawn-hc is the detached resident path
		}
		s.CgroupScope = scope
		// The cursor/usage key is the node-local terminal name the launch
		// labelled (spawn_terminal), not necessarily the spawn-hc address.
		if s.CursorTerminal == "" {
			if t := strings.TrimSpace(p.Labels["spawn_terminal"]); t != "" {
				s.CursorTerminal = t
			} else {
				s.CursorTerminal = p.Address
			}
		}
		_, hasCursor := cursorFor(p.Address, s.CursorTerminal)
		a := AdoptedSession{Session: s, PaneAddress: p.Address, CursorResumed: hasCursor}
		if scope == ScopeHC {
			r.HCOutside++
		}
		if discovered {
			r.Discovered = append(r.Discovered, a)
		} else {
			r.Adopted = append(r.Adopted, a)
		}
	}

	claimed := map[string]bool{} // pane addresses claimed by manifest sessions
	if m != nil {
		for _, s := range m.Sessions {
			je := s.Key()
			p, found := findPane(s, byLaunch, byAddr)
			if !found {
				r.Missing = append(r.Missing, s)
				continue
			}
			claimed[p.Address] = true
			if !p.Alive {
				r.Ended = append(r.Ended, s)
				continue
			}
			// The lease must still be held by the persisted lease table;
			// otherwise ReconcileDetached owns settlement (kill/confirm).
			if !held[je] {
				r.Ended = append(r.Ended, s)
				continue
			}
			if s.HerdrAddr == "" {
				s.HerdrAddr = p.Address
			}
			adopt(s, p, false)
		}
	}

	// Crash-discovered: live labelled panes for held leases that no
	// manifest session claimed.
	for je, launches := range byLaunch {
		if !held[je] {
			continue
		}
		for launch, p := range launches {
			if claimed[p.Address] {
				continue
			}
			if !p.Alive {
				continue
			}
			s := Session{
				JobID: je.JobID, LeaseEpoch: je.LeaseEpoch, Launch: launch,
				HerdrAddr: p.Address, CgroupScope: ScopeHC,
				Engine: strings.TrimSpace(p.Labels["spawn_engine"]),
			}
			adopt(s, p, true)
		}
	}
	sortAdopted(r.Adopted)
	sortAdopted(r.Discovered)
	sortSessions(r.Ended)
	sortSessions(r.Missing)
	return r
}

func findPane(s Session, byLaunch map[proto.JobEpoch]map[string]LivePane, byAddr map[string]LivePane) (LivePane, bool) {
	if s.Launch != "" {
		if p, ok := byLaunch[s.Key()][s.Launch]; ok {
			return p, true
		}
	}
	if s.HerdrAddr != "" {
		if p, ok := byAddr[s.HerdrAddr]; ok {
			return p, true
		}
	}
	// Last resort: any live pane labelled with this lease epoch.
	if launches, ok := byLaunch[s.Key()]; ok && len(launches) > 0 {
		for _, p := range launches {
			return p, true
		}
	}
	return LivePane{}, false
}

func labelEpoch(labels map[string]string) (proto.JobEpoch, bool) {
	raw := strings.TrimSpace(labels["spawn_job_epoch"])
	if raw == "" {
		return proto.JobEpoch{}, false
	}
	var n uint64
	for _, c := range raw {
		if c < '0' || c > '9' {
			return proto.JobEpoch{}, false
		}
		n = n*10 + uint64(c-'0')
	}
	if n == 0 {
		return proto.JobEpoch{}, false
	}
	return proto.JobEpoch{JobID: labels["spawn_job_id"], LeaseEpoch: n}, true
}

func sortAdopted(xs []AdoptedSession) {
	sort.Slice(xs, func(i, j int) bool {
		if xs[i].JobID != xs[j].JobID {
			return xs[i].JobID < xs[j].JobID
		}
		return xs[i].LeaseEpoch < xs[j].LeaseEpoch
	})
}

func sortSessions(xs []Session) {
	sort.Slice(xs, func(i, j int) bool {
		if xs[i].JobID != xs[j].JobID {
			return xs[i].JobID < xs[j].JobID
		}
		return xs[i].LeaseEpoch < xs[j].LeaseEpoch
	})
}

// ToWireState projects the report into the heartbeat's optional
// hot_reload block (capped to MaxHotReloadSessions refs). phase is
// proto.HotReloadPhaseAdopted for a startup adoption report; the caller
// overrides phase to handing_over while a handover is in progress.
func (r *Report) ToWireState(phase string, seq int64) *proto.HotReloadState {
	if r == nil {
		return nil
	}
	st := &proto.HotReloadState{Phase: phase, Adopted: r.AdoptedCount(), HandoverSeq: seq}
	all := make([]AdoptedSession, 0, r.AdoptedCount())
	all = append(all, r.Adopted...)
	all = append(all, r.Discovered...)
	for i, a := range all {
		if i >= proto.MaxHotReloadSessions {
			break
		}
		st.Sessions = append(st.Sessions, proto.HotReloadSessionRef{
			JobID:           a.JobID,
			LeaseEpoch:      a.LeaseEpoch,
			HerdrAddr:       a.PaneAddress,
			Cgroup:          a.CgroupScope,
			NativeSessionID: a.NativeSessionID,
		})
	}
	return st
}
