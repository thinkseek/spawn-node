package agentexec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestCairnUsageFaultArtifactSHA256(t *testing.T) {
	proofBytes, err := os.ReadFile(filepath.Join("..", "spec", "cairn", "usage_fault.proof.json"))
	if err != nil {
		t.Fatalf("read usage_fault.proof.json: %v", err)
	}
	var proof struct {
		Sources       []struct{ Path, SHA256 string } `json:"sources"`
		GoSHA256      string                          `json:"go_sha256"`
		VerifiedCases int                             `json:"verified_cases"`
	}
	if err := json.Unmarshal(proofBytes, &proof); err != nil {
		t.Fatalf("parse usage_fault.proof.json: %v", err)
	}
	caBytes, err := os.ReadFile(filepath.Join("..", "spec", "cairn", "usage_fault.ca"))
	if err != nil {
		t.Fatalf("read usage_fault.ca: %v", err)
	}
	goBytes, err := os.ReadFile("usage_fault_verified.go")
	if err != nil {
		t.Fatalf("read usage_fault_verified.go: %v", err)
	}
	caSum := sha256.Sum256(caBytes)
	goSum := sha256.Sum256(goBytes)
	if len(proof.Sources) == 0 || proof.Sources[0].SHA256 != hex.EncodeToString(caSum[:]) {
		t.Fatalf("usage_fault.ca SHA-256 drift vs proof.json")
	}
	if proof.GoSHA256 != hex.EncodeToString(goSum[:]) {
		t.Fatalf("usage_fault_verified.go SHA-256 drift: got %s, want %s", hex.EncodeToString(goSum[:]), proof.GoSHA256)
	}
	if proof.VerifiedCases <= 0 {
		t.Fatalf("expected positive verified_cases, got %d", proof.VerifiedCases)
	}
}

func TestCairnUsageFaultPriorityAndOverflowSafety(t *testing.T) {
	// WrapRateLimited wins over quota and Keep outcomes and never returns reset_at_ms.
	r := SpawnUsageFaultDecideUsageFault(
		SpawnUsageFaultWrapFaultKindWrapRateLimited,
		true, 60, true,
		true, SpawnUsageFaultKeepFaultKindKeepQuotaExhausted, 120, true,
		false, true, 1000,
	)
	if r.Fault != SpawnUsageFaultUsageFaultKindFaultRateLimited || r.ResetAtMs != 0 {
		t.Fatalf("unexpected WrapRateLimited result: %+v", r)
	}

	// Overflowing sampled_at_ms + retry_s*1000 fails closed to reset_at_ms=0.
	ovf := SpawnUsageFaultDecideUsageFault(
		SpawnUsageFaultWrapFaultKindWrapNone,
		true, math.MaxInt64/500, true,
		false, SpawnUsageFaultKeepFaultKindKeepNone, 0, false,
		false, false, math.MaxInt64-500,
	)
	if ovf.Fault != SpawnUsageFaultUsageFaultKindFaultQuotaExhausted || ovf.ResetAtMs != 0 {
		t.Fatalf("expected overflow guard to zero reset_at_ms, got %+v", ovf)
	}

	// Valid trusted quota retry computes exact reset timestamp.
	ok := SpawnUsageFaultDecideUsageFault(
		SpawnUsageFaultWrapFaultKindWrapNone,
		true, 12, true,
		false, SpawnUsageFaultKeepFaultKindKeepNone, 0, false,
		false, false, 10_000,
	)
	if ok.Fault != SpawnUsageFaultUsageFaultKindFaultQuotaExhausted || ok.ResetAtMs != 22_000 {
		t.Fatalf("expected FaultQuotaExhausted reset=22000, got %+v", ok)
	}

	// Non-zero exit with no explicit fault or cancel reason yields FaultUnknownExit.
	unk := SpawnUsageFaultDecideUsageFault(
		SpawnUsageFaultWrapFaultKindWrapNone,
		false, 0, false,
		false, SpawnUsageFaultKeepFaultKindKeepNone, 0, false,
		false, true, 10_000,
	)
	if unk.Fault != SpawnUsageFaultUsageFaultKindFaultUnknownExit || unk.ResetAtMs != 0 {
		t.Fatalf("expected FaultUnknownExit, got %+v", unk)
	}
}
