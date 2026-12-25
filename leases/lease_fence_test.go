package leases

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

// Pinned go_sha256 from thinkseek/spawn `spec/cairn/lease_fence.proof.json`.
const expectedLeaseFenceGoSHA256 = "86540ca3809d11be99064bc4d3decba8416400e4773023aee8b6bccb686e5c50"

func TestCairnLeaseFenceArtifactSHA256(t *testing.T) {
	data, err := os.ReadFile("lease_fence_verified.go")
	if err != nil {
		t.Fatalf("read lease_fence_verified.go: %v", err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != expectedLeaseFenceGoSHA256 {
		t.Fatalf("lease_fence_verified.go drifted: got %s, want %s (from spec/cairn/lease_fence.proof.json)", got, expectedLeaseFenceGoSHA256)
	}
}

func TestCairnLeaseFenceKillReasonsAndPolicyBounds(t *testing.T) {
	if got := KillGraceForTTL(KillSelfFenced, 10*time.Second, 15*time.Second); got != 2500*time.Millisecond {
		t.Fatalf("self_fenced 15s grace = %v, want 2.5s", got)
	}
	if got := KillGraceForTTL(KillSelfFenced, 10*time.Second, 0); got != SelfFenceGrace {
		t.Fatalf("self_fenced fallback grace = %v, want %v", got, SelfFenceGrace)
	}
	if got := KillGraceForTTL(KillDrainTimeout, 10*time.Second, 90*time.Second); got != DrainAbortGrace {
		t.Fatalf("drain_timeout grace = %v, want %v", got, DrainAbortGrace)
	}
	if got := KillGraceForTTL(KillFenced, 10*time.Second, 15*time.Second); got != 10*time.Second {
		t.Fatalf("fenced grace = %v, want 10s", got)
	}
	if got := KillGraceForTTL(KillRevoked, 10*time.Second, 15*time.Second); got != 10*time.Second {
		t.Fatalf("revoked grace = %v, want 10s", got)
	}

	// Exhaustive discriminant check over all 5 KillReason variants (0..4)
	for code := int32(0); code <= 4; code++ {
		if _, ok := SpawnLeaseFenceKillReasonFromI32(code); !ok {
			t.Fatalf("KillReasonFromI32(%d) returned !ok", code)
		}
	}
	if _, ok := SpawnLeaseFenceKillReasonFromI32(5); ok {
		t.Fatal("KillReasonFromI32(5) unexpectedly succeeded")
	}

	// Shared primary failover bounds match Spawn remote_jobs.rs
	if got := SpawnLeaseFenceValidateFailoverPolicy(10_000, 15_000, 5_000); got != SpawnLeaseFenceFailoverPolicyStatusValid {
		t.Fatalf("valid bounds = %d, want Valid", got)
	}
	if got := SpawnLeaseFenceValidateFailoverPolicy(30_000, 14_999, 5_000); got != SpawnLeaseFenceFailoverPolicyStatusInvalidLeaseTtlMs {
		t.Fatalf("14999ms ttl = %d, want InvalidLeaseTtlMs", got)
	}
}
