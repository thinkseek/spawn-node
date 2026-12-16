package proto

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
)

// GateToolchainState closed wire values for GateToolchainBeat.State.
const (
	GateToolchainStateReady   = "ready"
	GateToolchainStateSyncing = "syncing"
	GateToolchainStateFailed  = "failed"
)

// GateToolchainReason closed wire values for GateToolchainBeat.Reason.
const (
	GateToolchainReasonDownloadFailed = "download_failed"
	GateToolchainReasonHashMismatch   = "hash_mismatch"
	GateToolchainReasonExtractFailed  = "extract_failed"
	GateToolchainReasonProbeFailed    = "probe_failed"
	GateToolchainReasonDriftDetected  = "drift_detected"
)

// MaxGateToolchainSize bounds an offered Gate Toolchain bundle archive (4 GiB).
const MaxGateToolchainSize int64 = 4 << 30

var gateToolchainVersionRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// GateToolchainBeat reports the node's managed Gate Toolchain status on Heartbeat.
type GateToolchainBeat struct {
	Version     string `json:"version,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	State       string `json:"state"` // "ready" | "syncing" | "failed"
	Seq         uint64 `json:"seq,omitempty"`
	ProbeSHA256 string `json:"probe_sha256,omitempty"`
	Reason      string `json:"reason,omitempty"` // "download_failed" | "hash_mismatch" | "extract_failed" | "probe_failed" | "drift_detected"
	Attempts    uint64 `json:"attempts"`
}

// GateToolchainOffer carries a control-plane Gate Toolchain push offer on Ack.
type GateToolchainOffer struct {
	Seq     uint64 `json:"seq"`
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

// ValidGateToolchainState reports whether s is a closed GateToolchainBeat.State value.
func ValidGateToolchainState(s string) bool {
	switch s {
	case GateToolchainStateReady, GateToolchainStateSyncing, GateToolchainStateFailed:
		return true
	}
	return false
}

// ValidGateToolchainReason reports whether r is a closed GateToolchainBeat.Reason value.
func ValidGateToolchainReason(r string) bool {
	switch r {
	case GateToolchainReasonDownloadFailed, GateToolchainReasonHashMismatch,
		GateToolchainReasonExtractFailed, GateToolchainReasonProbeFailed,
		GateToolchainReasonDriftDetected:
		return true
	}
	return false
}

func validGateToolchainVersion(v string) bool {
	return v != "." && v != ".." && gateToolchainVersionRE.MatchString(v)
}

// ValidateGateToolchainBeat enforces closed state/reason vocabulary and bounds on GateToolchainBeat.
func ValidateGateToolchainBeat(b *GateToolchainBeat) error {
	if b == nil {
		return nil
	}
	if !ValidGateToolchainState(b.State) {
		return fmt.Errorf("gate_toolchain.state %q invalid", b.State)
	}
	if b.Reason != "" && !ValidGateToolchainReason(b.Reason) {
		return fmt.Errorf("gate_toolchain.reason %q invalid", b.Reason)
	}
	if b.State == GateToolchainStateFailed && b.Reason == "" {
		return errors.New("gate_toolchain.reason is required when state is failed")
	}
	if b.Version != "" && !validGateToolchainVersion(b.Version) {
		return fmt.Errorf("gate_toolchain.version %q invalid", b.Version)
	}
	if b.SHA256 != "" && !IsLowerHex(b.SHA256, 64) {
		return errors.New("gate_toolchain.sha256 must be 64 lowercase hex digits")
	}
	if b.ProbeSHA256 != "" && !ValidNodeVersion(b.ProbeSHA256) {
		return errors.New("gate_toolchain.probe_sha256 invalid")
	}
	if b.Seq > MaxWireSize || b.Attempts > MaxWireSize {
		return errors.New("gate_toolchain integer field out of bounds")
	}
	return nil
}

// ValidateGateToolchainOffer enforces strict shape and bounds on an Ack's GateToolchainOffer.
func ValidateGateToolchainOffer(o *GateToolchainOffer) error {
	if o == nil {
		return nil
	}
	if o.Seq < 1 || o.Seq > MaxWireSize {
		return fmt.Errorf("gate_toolchain.seq %d out of 1..%d", o.Seq, MaxWireSize)
	}
	if !validGateToolchainVersion(o.Version) {
		return fmt.Errorf("gate_toolchain.version %q invalid", o.Version)
	}
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("gate_toolchain.url %q must be http:// or https:// with host", o.URL)
	}
	if !IsLowerHex(o.SHA256, 64) {
		return errors.New("gate_toolchain.sha256 must be 64 lowercase hex digits")
	}
	if o.Size < 0 || o.Size > MaxGateToolchainSize {
		return fmt.Errorf("gate_toolchain.size %d out of range 0..%d", o.Size, MaxGateToolchainSize)
	}
	return nil
}
