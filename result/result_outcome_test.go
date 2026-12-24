package result

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// Pinned go_sha256 from thinkseek/spawn `spec/cairn/result_outcome.proof.json`.
const expectedResultOutcomeGoSHA256 = "f39bf0ced7bd0ecada3b796efed73ca78947b2b0381b386e22f4d521e091fe56"

func TestCairnResultOutcomeArtifactSHA256(t *testing.T) {
	data, err := os.ReadFile("result_outcome_verified.go")
	if err != nil {
		t.Fatalf("read result_outcome_verified.go: %v", err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != expectedResultOutcomeGoSHA256 {
		t.Fatalf("result_outcome_verified.go drifted: got %s, want %s (from spec/cairn/result_outcome.proof.json)", got, expectedResultOutcomeGoSHA256)
	}
}

func TestCairnResultOutcomePrecedenceAndAll21Wrappers(t *testing.T) {
	exit0 := 0
	exit125 := 125
	exitBad := 256
	sig9 := 9

	base := Meta{
		V:         1,
		JobID:     "job-1",
		LogSHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}

	if got := base.OutcomeKind(); got != SpawnResultOutcomeOutcomeKindInvalidNoOutcome {
		t.Fatalf("empty meta outcome = %d, want InvalidNoOutcome", got)
	}
	if err := base.Validate(); err == nil {
		t.Fatal("empty meta unexpectedly validated")
	}

	bothTerm := base
	bothTerm.TimedOut = true
	bothTerm.SelfFenced = true
	if got := bothTerm.OutcomeKind(); got != SpawnResultOutcomeOutcomeKindInvalidTimedOutAndSelfFenced {
		t.Fatalf("bothTerm = %d, want InvalidTimedOutAndSelfFenced", got)
	}

	bothStatus := base
	bothStatus.ExitCode = &exit0
	bothStatus.Signal = &sig9
	if got := bothStatus.OutcomeKind(); got != SpawnResultOutcomeOutcomeKindInvalidExitAndSignal {
		t.Fatalf("bothStatus = %d, want InvalidExitAndSignal", got)
	}

	badExit := base
	badExit.ExitCode = &exitBad
	if got := badExit.OutcomeKind(); got != SpawnResultOutcomeOutcomeKindInvalidExitCode {
		t.Fatalf("badExit = %d, want InvalidExitCode", got)
	}

	// §6.2 precedence: SelfFenced > WrapperError > TimedOut > Signalled > Exited
	sf := base
	sf.SelfFenced = true
	sf.WrapperError = WrapSandboxFailed
	sf.ExitCode = &exit125
	if got := sf.OutcomeKind(); got != SpawnResultOutcomeOutcomeKindSelfFenced {
		t.Fatalf("self_fenced precedence = %d, want SelfFenced", got)
	}

	we := base
	we.TimedOut = true
	we.WrapperError = WrapSandboxFailed
	we.ExitCode = &exit125
	if got := we.OutcomeKind(); got != SpawnResultOutcomeOutcomeKindWrapperError {
		t.Fatalf("wrapper precedence = %d, want WrapperError", got)
	}

	to := base
	to.TimedOut = true
	to.Signal = &sig9
	if got := to.OutcomeKind(); got != SpawnResultOutcomeOutcomeKindTimedOut {
		t.Fatalf("timed_out precedence = %d, want TimedOut", got)
	}

	// Handback boundary (59s vs 60s)
	if SpawnResultOutcomeIsPostRunHandbackFailure(SpawnResultOutcomeWrapperKindSandboxFailed, true, 125, 59) {
		t.Fatal("sandbox_failed exit 125 at 59s must not be handback")
	}
	if !SpawnResultOutcomeIsPostRunHandbackFailure(SpawnResultOutcomeWrapperKindSandboxFailed, true, 125, 60) {
		t.Fatal("sandbox_failed exit 125 at 60s must be handback")
	}
	if got := SpawnResultOutcomeClassifyWrapperDisposition(SpawnResultOutcomeWrapperKindSandboxFailed, true, 125, 60); got != SpawnResultOutcomeWrapperDispositionHandbackRequeue {
		t.Fatalf("sandbox_failed 60s disp = %d, want HandbackRequeue", got)
	}

	// Exhaustive verification of all 21 wrapper discriminants (0..20)
	for code := int32(0); code <= 20; code++ {
		wk, ok := SpawnResultOutcomeWrapperKindFromI32(code)
		if !ok {
			t.Fatalf("WrapperKindFromI32(%d) returned !ok", code)
		}
		disp := SpawnResultOutcomeClassifyWrapperDisposition(wk, false, 0, 0)
		switch wk {
		case SpawnResultOutcomeWrapperKindTmpfsBudgetExceeded, SpawnResultOutcomeWrapperKindAgentDrained:
			if disp != SpawnResultOutcomeWrapperDispositionRequeue {
				t.Fatalf("wk %d disp = %d, want Requeue", wk, disp)
			}
		case SpawnResultOutcomeWrapperKindQuotaExhausted, SpawnResultOutcomeWrapperKindRateLimited,
			SpawnResultOutcomeWrapperKindAuthFailure, SpawnResultOutcomeWrapperKindAuthRevoked:
			if disp != SpawnResultOutcomeWrapperDispositionDead {
				t.Fatalf("wk %d disp = %d, want Dead", wk, disp)
			}
		default:
			if disp != SpawnResultOutcomeWrapperDispositionNodeFault {
				t.Fatalf("wk %d disp = %d, want NodeFault", wk, disp)
			}
		}
	}
	if _, ok := SpawnResultOutcomeWrapperKindFromI32(21); ok {
		t.Fatal("WrapperKindFromI32(21) unexpectedly returned ok")
	}
	if got := ClassifyWrapperKind(WrapQuotaExhausted); got != SpawnResultOutcomeWrapperKindQuotaExhausted {
		t.Fatalf("ClassifyWrapperKind(quota_exhausted) = %d", got)
	}
}
