package proto

import (
	"errors"
	"fmt"
	"regexp"
)

// Hot Reload PR-C2 wire contract (spawn-node#32). The control plane at
// thinkseek/spawn main does not yet project these node-side fields; the
// Rust gateway and the Go front both ignore unknown beat keys (serde
// ignores unknown fields; the Go front forwards the raw beat to the core),
// so the node can report handover/adoption state ahead of the core. The
// shapes below are deliberately small and closed so a future core field
// can adopt them unchanged.

// Closed hot-reload phases reported in a beat's optional `hot_reload`
// block.
const (
	// HotReloadPhaseHandingOver marks the old process persisting its
	// detached lease manifest and about to hand the sessions to a new image.
	HotReloadPhaseHandingOver = "handing_over"
	// HotReloadPhaseAdopted marks a startup that re-connected detached
	// spawn-hc sessions from the handover manifest / live pane labels.
	HotReloadPhaseAdopted = "adopted"
)

// MaxHotReloadSessions bounds the session refs carried in one beat so the
// block never threatens the 4 KiB beat budget.
const MaxHotReloadSessions = 16

var snapshotDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ValidSnapshotDigest reports whether d is a workspace snapshot tree
// digest ("sha256:" + 64 lowercase hex), the same content-address shape as
// a context pack / D6 spawn-tree digest.
func ValidSnapshotDigest(d string) bool { return snapshotDigestRE.MatchString(d) }

// HotReloadSessionRef is one adopted/handed-over detached session named
// in a beat.
type HotReloadSessionRef struct {
	JobID      string `json:"job_id"`
	LeaseEpoch uint64 `json:"lease_epoch"`
	// HerdrAddr is the node-local spawn-hc terminal address.
	HerdrAddr string `json:"herdr_addr,omitempty"`
	// Cgroup is the placement scope: "hc" (detached hc-* unit outside the
	// worker cgroup) or "node" (the worker's own cgroup).
	Cgroup string `json:"cgroup,omitempty"`
	// NativeSessionID is the engine's native resume session id when known.
	NativeSessionID string `json:"native_session_id,omitempty"`
}

// HotReloadState is the optional beat `hot_reload` block. Nil omits it on
// steady beats of builds without C2.
type HotReloadState struct {
	// Phase is the closed HotReloadPhase* word.
	Phase string `json:"phase,omitempty"`
	// Adopted is the number of detached sessions re-connected at this boot.
	Adopted int `json:"adopted,omitempty"`
	// HandoverSeq is the monotonic handover sequence this state belongs to.
	HandoverSeq int64 `json:"handover_seq,omitempty"`
	// Sessions is a capped list of the adopted/handed-over session refs.
	Sessions []HotReloadSessionRef `json:"sessions,omitempty"`
}

// ValidateHotReload checks the block's closed vocabulary and bounds.
func ValidateHotReload(h *HotReloadState) error {
	if h == nil {
		return nil
	}
	switch h.Phase {
	case "", HotReloadPhaseHandingOver, HotReloadPhaseAdopted:
	default:
		return fmt.Errorf("hot_reload.phase %q not in {handing_over, adopted}", h.Phase)
	}
	if h.Adopted < 0 || h.Adopted > MaxWireSize {
		return fmt.Errorf("hot_reload.adopted %d out of bounds", h.Adopted)
	}
	if h.HandoverSeq < 0 {
		return errors.New("hot_reload.handover_seq must be non-negative")
	}
	if len(h.Sessions) > MaxHotReloadSessions {
		return fmt.Errorf("hot_reload.sessions has %d entries, max %d", len(h.Sessions), MaxHotReloadSessions)
	}
	for i, s := range h.Sessions {
		if !ValidJobID(s.JobID) || s.LeaseEpoch == 0 {
			return fmt.Errorf("hot_reload.sessions[%d] has no valid job_id/lease_epoch", i)
		}
		if s.Cgroup != "" && s.Cgroup != "hc" && s.Cgroup != "node" {
			return fmt.Errorf("hot_reload.sessions[%d].cgroup %q invalid", i, s.Cgroup)
		}
	}
	return nil
}
