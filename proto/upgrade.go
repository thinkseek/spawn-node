package proto

import (
	"errors"
	"fmt"
	"strings"
)

// Auto-upgrade wire contract for spawn-node#26, matching the control-plane
// half shipped in thinkseek/spawn PR #464:
//
//   - the signed heartbeat Ack gains an optional `release` offer object
//     (Rust `spawn_node_proto::heartbeat::Release`);
//   - the heartbeat request gains an optional `upgrade` progress block
//     (Rust `Upgrade` / `UpgradeState` / `UpgradeReason`);
//   - the Postgres grammar in `spawn_node_beat_valid` and the ledger setter
//     `spawn_node_set_release` pin the same bounds and closed vocabularies.
//
// Unknown keys are ignored by both sides' JSON unmarshalers, so an old node
// ignores `release` and a new node's `upgrade` block is tolerated by older
// fronts.

// Closed wire vocabularies. The words are snake_case on the wire and must
// stay byte-identical to the Rust enums.
const (
	UpgradeStateUpgrading  = "upgrading"
	UpgradeStateRolledBack = "rolled_back"

	UpgradeReasonFetchFailed  = "fetch_failed"
	UpgradeReasonVerifyFailed = "verify_failed"
	UpgradeReasonCrashLoop    = "crash_loop"
	UpgradeReasonNoBeat       = "no_beat"
)

// Bounds mirror `MAX_UPGRADE_SEQ` (2^53 - 1), `MAX_RELEASE_TAG_LEN` and
// `MAX_RELEASE_ASSETS` in spawn-node-proto/src/heartbeat.rs and the SQL
// `c_max` / tag / assets checks.
const (
	MaxUpgradeSeq    int64 = 9007199254740991 // 2^53 - 1
	MaxReleaseTagLen       = 64
	MaxReleaseAssets       = 16

	// AssetDigestPrefix prefixes a content-addressed release asset digest.
	AssetDigestPrefix = "sha256:"
)

// Upgrade is a beat's optional `upgrade` block: the node's progress on
// release Seq. It is absent on daemons that do not follow releases.
type Upgrade struct {
	// Seq is the monotonic release sequence this upgrade belongs to
	// (1..=MaxUpgradeSeq).
	Seq int64 `json:"seq"`
	// State is the closed phase: upgrading | rolled_back.
	State string `json:"state"`
	// BuildSHA is the target release's commit: 7..=64 lowercase hex.
	BuildSHA string `json:"build_sha"`
	// Reason is the closed failure word. Required for rolled_back; omitted
	// (or empty) while upgrading.
	Reason string `json:"reason,omitempty"`
}

// Release is the optional `release` object carried by a signed heartbeat
// answer: the fleet release the control plane offers this node.
type Release struct {
	// Seq is the monotonic release sequence (never reused, even after off).
	Seq int64 `json:"seq"`
	// Tag is the release tag: an optional single leading 'v' plus 1..=64 of
	// [A-Za-z0-9._-].
	Tag string `json:"tag"`
	// BuildSHA is the release's embedded commit: 7..=64 lowercase hex.
	BuildSHA string `json:"build_sha"`
	// Assets maps a canonical platform key (linux/amd64, linux/arm64) to a
	// staged asset digest ("sha256:" + 64 lowercase hex).
	Assets map[string]string `json:"assets"`
}

// ValidUpgradeState reports whether s is a closed UpgradeState wire word.
func ValidUpgradeState(s string) bool {
	return s == UpgradeStateUpgrading || s == UpgradeStateRolledBack
}

// ValidUpgradeReason reports whether s is a closed UpgradeReason wire word.
func ValidUpgradeReason(s string) bool {
	switch s {
	case UpgradeReasonFetchFailed, UpgradeReasonVerifyFailed,
		UpgradeReasonCrashLoop, UpgradeReasonNoBeat:
		return true
	}
	return false
}

// ValidateUpgrade checks the exact grammar the gateway and ledger apply to
// a beat's upgrade block. A nil block is valid (field absent).
func ValidateUpgrade(u *Upgrade) error {
	if u == nil {
		return nil
	}
	if u.Seq < 1 || u.Seq > MaxUpgradeSeq {
		return fmt.Errorf("upgrade.seq %d out of 1..%d", u.Seq, MaxUpgradeSeq)
	}
	if !ValidUpgradeState(u.State) {
		return fmt.Errorf("upgrade.state %q not in {upgrading, rolled_back}", u.State)
	}
	if !ValidBuildSHA(u.BuildSHA) {
		return errors.New("upgrade.build_sha must be 7-64 lowercase hex digits")
	}
	if u.Reason != "" && !ValidUpgradeReason(u.Reason) {
		return fmt.Errorf("upgrade.reason %q not in the closed vocabulary", u.Reason)
	}
	if u.State == UpgradeStateRolledBack && u.Reason == "" {
		return errors.New("upgrade.reason is required for rolled_back")
	}
	return nil
}

// ValidReleaseTag mirrors the Rust `is_release_tag` / ledger tag check:
// an optional single leading 'v' counted outside a 1..=64 body of
// ASCII alphanumerics, '.', '_' and '-'.
func ValidReleaseTag(tag string) bool {
	body := strings.TrimPrefix(tag, "v")
	if len(body) < 1 || len(body) > MaxReleaseTagLen {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '.' || c == '_' || c == '-' {
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

// ValidPlatformKey reports whether key is a canonical GOOS/GOARCH pair of
// two 1..=64 tokens from [A-Za-z0-9._-] separated by exactly one '/'.
func ValidPlatformKey(key string) bool {
	osName, arch, ok := strings.Cut(key, "/")
	if !ok || arch == "" {
		return false
	}
	// Cut leaves any further slash inside arch; reject it via the token
	// grammar ( '/' is not an allowed token byte).
	token := func(p string) bool {
		if len(p) < 1 || len(p) > MaxReleaseTagLen {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if c == '.' || c == '_' || c == '-' {
				continue
			}
			if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				return false
			}
		}
		return true
	}
	return token(osName) && token(arch)
}

// ValidAssetDigest reports whether d is "sha256:" followed by exactly 64
// lowercase hex digits.
func ValidAssetDigest(d string) bool {
	hex, ok := strings.CutPrefix(d, AssetDigestPrefix)
	if !ok || len(hex) != 64 {
		return false
	}
	return IsLowerHex(hex, 64)
}

// ValidateRelease checks an offer's strict shape and bounds, mirroring
// `Release::validate` and `spawn_node_set_release`.
func ValidateRelease(r *Release) error {
	if r == nil {
		return nil
	}
	if r.Seq < 1 || r.Seq > MaxUpgradeSeq {
		return fmt.Errorf("release.seq %d out of 1..%d", r.Seq, MaxUpgradeSeq)
	}
	if !ValidReleaseTag(r.Tag) {
		return fmt.Errorf("release.tag %q is not a valid tag", r.Tag)
	}
	if !ValidBuildSHA(r.BuildSHA) {
		return errors.New("release.build_sha must be 7-64 lowercase hex digits")
	}
	if len(r.Assets) == 0 || len(r.Assets) > MaxReleaseAssets {
		return fmt.Errorf("release.assets must have 1..%d entries", MaxReleaseAssets)
	}
	for platform, digest := range r.Assets {
		if !ValidPlatformKey(platform) {
			return fmt.Errorf("release.assets platform key %q invalid", platform)
		}
		if !ValidAssetDigest(digest) {
			return fmt.Errorf("release.assets[%q] digest %q invalid", platform, digest)
		}
	}
	return nil
}

// BuildSHASame mirrors the SQL `spawn_build_sha_same`: both values are
// 7..=64 lowercase hex and they are equal or a prefix of one another in
// either direction (a daemon reporting a short prefix still counts as the
// target build).
func BuildSHASame(reported, target string) bool {
	if !ValidBuildSHA(reported) || !ValidBuildSHA(target) {
		return false
	}
	return reported == target ||
		strings.HasPrefix(target, reported) ||
		strings.HasPrefix(reported, target)
}

// NormalizeTag returns the tag's version body: one optional leading 'v' is
// removed (so "v0.1.7" and "0.1.7" both become "0.1.7").
func NormalizeTag(tag string) string {
	return strings.TrimPrefix(tag, "v")
}
