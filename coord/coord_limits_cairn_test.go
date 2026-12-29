package coord

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// Pinned go_sha256 from spec/cairn/coord_limits.proof.json.
const expectedCoordLimitsGoSHA256 = "3b4f1b0b8e8f62e4c6ec0f452e0168f13dd8ac9f22500ba61281dc5999eebde4"

// Pinned source sha256 from spec/cairn/coord_limits.proof.json.
const expectedCoordLimitsSourceSHA256 = "3ae600e1d1b8618f27ab99a00bc0ad15e12a51c6ea85504153743046c2552004"

func TestCairnCoordLimitsArtifactSHA256(t *testing.T) {
	data, err := os.ReadFile("coord_limits_verified.go")
	if err != nil {
		t.Fatalf("read coord_limits_verified.go: %v", err)
	}
	goSum := sha256.Sum256(data)
	gotGo := hex.EncodeToString(goSum[:])
	if gotGo != expectedCoordLimitsGoSHA256 {
		t.Fatalf("coord_limits_verified.go drifted: got %s, want %s", gotGo, expectedCoordLimitsGoSHA256)
	}

	proofRaw, err := os.ReadFile(filepath.Join("..", "spec", "cairn", "coord_limits.proof.json"))
	if err != nil {
		t.Fatalf("read spec/cairn/coord_limits.proof.json: %v", err)
	}
	var proof struct {
		GoPackage      string   `json:"go_package"`
		GoSHA256       string   `json:"go_sha256"`
		EmittedTargets []string `json:"emitted_targets"`
		VerifiedCases  int      `json:"verified_cases"`
		Sources        []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(proofRaw, &proof); err != nil {
		t.Fatalf("unmarshal coord_limits.proof.json: %v", err)
	}
	if proof.GoSHA256 != gotGo {
		t.Fatalf("proof go_sha256 = %s, want %s", proof.GoSHA256, gotGo)
	}
	if proof.GoPackage != "coord" {
		t.Fatalf("proof go_package = %q, want coord", proof.GoPackage)
	}
	if len(proof.EmittedTargets) != 1 || proof.EmittedTargets[0] != "go" {
		t.Fatalf("unexpected emitted_targets: %+v", proof.EmittedTargets)
	}
	if proof.VerifiedCases <= 0 {
		t.Fatalf("verified_cases = %d, want positive", proof.VerifiedCases)
	}
	if len(proof.Sources) != 1 || proof.Sources[0].Path != "coord_limits.ca" {
		t.Fatalf("unexpected proof sources: %+v", proof.Sources)
	}
	sourceRaw, err := os.ReadFile(filepath.Join("..", "spec", "cairn", "coord_limits.ca"))
	if err != nil {
		t.Fatalf("read spec/cairn/coord_limits.ca: %v", err)
	}
	sourceSum := sha256.Sum256(sourceRaw)
	gotSource := hex.EncodeToString(sourceSum[:])
	if gotSource != expectedCoordLimitsSourceSHA256 {
		t.Fatalf("coord_limits.ca drifted: got %s, want %s", gotSource, expectedCoordLimitsSourceSHA256)
	}
	if proof.Sources[0].SHA256 != gotSource {
		t.Fatalf("proof source sha256 = %s, want %s", proof.Sources[0].SHA256, gotSource)
	}
}

func TestCairnCoordWaiterAdmissionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		global, maxGlobal, per, maxPer int64
		want                           SpawnCoordLimitsWaiterAdmission
	}{
		{"allow zero", 0, 1024, 0, 16, SpawnCoordLimitsWaiterAdmissionAllow},
		{"allow below caps", 1023, 1024, 15, 16, SpawnCoordLimitsWaiterAdmissionAllow},
		{"reject target at cap", 0, 1024, 16, 16, SpawnCoordLimitsWaiterAdmissionRejectTargetCap},
		{"reject target above cap", 0, 1024, 17, 16, SpawnCoordLimitsWaiterAdmissionRejectTargetCap},
		{"reject target negative", 0, 1024, -1, 16, SpawnCoordLimitsWaiterAdmissionRejectTargetCap},
		{"reject target non-positive cap", 0, 1024, 0, 0, SpawnCoordLimitsWaiterAdmissionRejectTargetCap},
		{"reject global at cap", 1024, 1024, 0, 16, SpawnCoordLimitsWaiterAdmissionRejectGlobalCap},
		{"reject global above cap", 1025, 1024, 0, 16, SpawnCoordLimitsWaiterAdmissionRejectGlobalCap},
		{"reject global negative", -1, 1024, 0, 16, SpawnCoordLimitsWaiterAdmissionRejectGlobalCap},
		{"reject global non-positive cap", 0, 0, 0, 16, SpawnCoordLimitsWaiterAdmissionRejectGlobalCap},
		{"target cap precedence", 1024, 1024, 16, 16, SpawnCoordLimitsWaiterAdmissionRejectTargetCap},
		{"max int below caps no overflow", math.MaxInt64 - 1, math.MaxInt64, math.MaxInt64 - 1, math.MaxInt64, SpawnCoordLimitsWaiterAdmissionAllow},
		{"max int target at cap", 0, math.MaxInt64, math.MaxInt64, math.MaxInt64, SpawnCoordLimitsWaiterAdmissionRejectTargetCap},
		{"min int target", 0, 1024, math.MinInt64, 16, SpawnCoordLimitsWaiterAdmissionRejectTargetCap},
		{"min int global", math.MinInt64, 1024, 0, 16, SpawnCoordLimitsWaiterAdmissionRejectGlobalCap},
	} {
		got := SpawnCoordLimitsDecideWaiterAdmission(tc.global, tc.maxGlobal, tc.per, tc.maxPer)
		if got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}

	// Exhaustive small-domain property: Allow iff both counts are non-negative
	// and strictly below positive caps.
	for global := int64(-2); global <= 4; global++ {
		for maxGlobal := int64(-1); maxGlobal <= 4; maxGlobal++ {
			for per := int64(-2); per <= 4; per++ {
				for maxPer := int64(-1); maxPer <= 4; maxPer++ {
					got := SpawnCoordLimitsDecideWaiterAdmission(global, maxGlobal, per, maxPer)
					wantAllow := per >= 0 && maxPer > 0 && per < maxPer && global >= 0 && maxGlobal > 0 && global < maxGlobal
					if (got == SpawnCoordLimitsWaiterAdmissionAllow) != wantAllow {
						t.Fatalf("admission(%d,%d,%d,%d) = %d, wantAllow=%v", global, maxGlobal, per, maxPer, got, wantAllow)
					}
					targetReject := per < 0 || maxPer <= 0 || per >= maxPer
					if targetReject && got != SpawnCoordLimitsWaiterAdmissionRejectTargetCap {
						t.Fatalf("admission(%d,%d,%d,%d) = %d, want RejectTargetCap", global, maxGlobal, per, maxPer, got)
					}
				}
			}
		}
	}
}

func TestCairnCoordEnqueueBudgetBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                                                  string
		qLen, maxQLen, qBytes, payload, maxQBytes, maxPayload int64
		want                                                  SpawnCoordLimitsEnqueueDecision
	}{
		{"allow exact cap", 0, 1, 0, 1, 1, 1, SpawnCoordLimitsEnqueueDecisionEnqueueAllow},
		{"allow zero payload", 0, 1, 0, 0, 1, 1, SpawnCoordLimitsEnqueueDecisionEnqueueAllow},
		{"reject payload negative", 0, 1, 0, -1, 1, 1, SpawnCoordLimitsEnqueueDecisionRejectPayloadTooLarge},
		{"reject max payload non-positive", 0, 1, 0, 0, 1, 0, SpawnCoordLimitsEnqueueDecisionRejectPayloadTooLarge},
		{"reject payload above max", 0, 1, 0, 2, 1, 1, SpawnCoordLimitsEnqueueDecisionRejectPayloadTooLarge},
		{"payload checked before queue len", 1, 1, 0, 2, 1, 1, SpawnCoordLimitsEnqueueDecisionRejectPayloadTooLarge},
		{"reject queue len negative", -1, 1, 0, 1, 1, 1, SpawnCoordLimitsEnqueueDecisionRejectQueueLen},
		{"reject max queue len non-positive", 0, 0, 0, 1, 1, 1, SpawnCoordLimitsEnqueueDecisionRejectQueueLen},
		{"reject queue len at cap", 1, 1, 0, 1, 1, 1, SpawnCoordLimitsEnqueueDecisionRejectQueueLen},
		{"reject queue bytes negative", 0, 1, -1, 1, 1, 1, SpawnCoordLimitsEnqueueDecisionRejectByteOverflow},
		{"reject max queue bytes non-positive", 0, 1, 0, 1, 0, 1, SpawnCoordLimitsEnqueueDecisionRejectByteOverflow},
		{"reject byte sum overflow", 0, 1, math.MaxInt64, 1, math.MaxInt64, 1, SpawnCoordLimitsEnqueueDecisionRejectByteOverflow},
		{"allow max int sum exact", 0, 1, math.MaxInt64 - 1, 1, math.MaxInt64, 1, SpawnCoordLimitsEnqueueDecisionEnqueueAllow},
		{"allow max int zero payload", 0, 1, math.MaxInt64, 0, math.MaxInt64, 1, SpawnCoordLimitsEnqueueDecisionEnqueueAllow},
		{"reject queue bytes cap", 0, 1, 6, 5, 10, 5, SpawnCoordLimitsEnqueueDecisionRejectQueueBytes},
		{"allow queue bytes cap", 0, 1, 5, 5, 10, 5, SpawnCoordLimitsEnqueueDecisionEnqueueAllow},
		{"allow max int queue len", math.MaxInt64 - 1, math.MaxInt64, 0, 1, 1, 1, SpawnCoordLimitsEnqueueDecisionEnqueueAllow},
		{"reject min int queue len", math.MinInt64, math.MaxInt64, 0, 1, 1, 1, SpawnCoordLimitsEnqueueDecisionRejectQueueLen},
	} {
		got := SpawnCoordLimitsDecideEnqueueBudget(tc.qLen, tc.maxQLen, tc.qBytes, tc.payload, tc.maxQBytes, tc.maxPayload)
		if got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestCairnCoordByteBudgetBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		offline, sse, payload, max int64
		want                       SpawnCoordLimitsBudgetDecision
	}{
		{"hub allow", 0, 0, 0, 1, SpawnCoordLimitsBudgetDecisionBudgetAllow},
		{"hub allow exact cap", 4, 4, 2, 10, SpawnCoordLimitsBudgetDecisionBudgetAllow},
		{"hub reject negative offline", -1, 0, 1, 10, SpawnCoordLimitsBudgetDecisionRejectByteOverflow},
		{"hub reject negative sse", 0, -1, 1, 10, SpawnCoordLimitsBudgetDecisionRejectByteOverflow},
		{"hub reject negative payload", 0, 0, -1, 10, SpawnCoordLimitsBudgetDecisionRejectByteOverflow},
		{"hub reject non-positive cap", 0, 0, 0, 0, SpawnCoordLimitsBudgetDecisionRejectBudgetCap},
		{"hub reject cap exceeded", 4, 4, 3, 10, SpawnCoordLimitsBudgetDecisionRejectBudgetCap},
		{"hub reject first add overflow", math.MaxInt64, 1, 0, math.MaxInt64, SpawnCoordLimitsBudgetDecisionRejectByteOverflow},
		{"hub reject second add overflow", math.MaxInt64 - 1, 1, 1, math.MaxInt64, SpawnCoordLimitsBudgetDecisionRejectByteOverflow},
		{"hub allow max int exact", math.MaxInt64 - 2, 1, 1, math.MaxInt64, SpawnCoordLimitsBudgetDecisionBudgetAllow},
	} {
		got := SpawnCoordLimitsDecideHubBudget(tc.offline, tc.sse, tc.payload, tc.max)
		if got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}

	for _, tc := range []struct {
		name               string
		used, payload, max int64
		want               SpawnCoordLimitsBudgetDecision
	}{
		{"sub allow", 0, 0, 1, SpawnCoordLimitsBudgetDecisionBudgetAllow},
		{"sub allow exact cap", 5, 5, 10, SpawnCoordLimitsBudgetDecisionBudgetAllow},
		{"sub reject negative used", -1, 1, 10, SpawnCoordLimitsBudgetDecisionRejectByteOverflow},
		{"sub reject negative payload", 0, -1, 10, SpawnCoordLimitsBudgetDecisionRejectByteOverflow},
		{"sub reject non-positive cap", 0, 0, 0, SpawnCoordLimitsBudgetDecisionRejectBudgetCap},
		{"sub reject cap exceeded", 6, 5, 10, SpawnCoordLimitsBudgetDecisionRejectBudgetCap},
		{"sub reject overflow", math.MaxInt64, 1, math.MaxInt64, SpawnCoordLimitsBudgetDecisionRejectByteOverflow},
		{"sub allow max int exact", math.MaxInt64 - 1, 1, math.MaxInt64, SpawnCoordLimitsBudgetDecisionBudgetAllow},
	} {
		got := SpawnCoordLimitsDecideByteBudget(tc.used, tc.payload, tc.max)
		if got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestCairnCoordClampBoundaries(t *testing.T) {
	refSweep := func(ttlNs int64) int64 {
		interval := ttlNs / 2
		if interval < 50_000_000 {
			interval = 50_000_000
		}
		if interval > 5_000_000_000 {
			interval = 5_000_000_000
		}
		return interval
	}
	ttlSamples := []int64{
		math.MinInt64, -1, 0, 1,
		49_999_999, 50_000_000, 99_999_998, 99_999_999, 100_000_000, 100_000_001,
		9_999_999_997, 9_999_999_998, 9_999_999_999, 10_000_000_000, 10_000_000_001,
		10_000_000_002, 10_000_000_003, math.MaxInt64,
	}
	for _, ttl := range ttlSamples {
		got := SpawnCoordLimitsClampTtlSweepNs(ttl)
		want := refSweep(ttl)
		if got != want {
			t.Errorf("clamp_ttl_sweep_ns(%d) = %d, want %d", ttl, got, want)
		}
		if got < 50_000_000 || got > 5_000_000_000 {
			t.Errorf("clamp_ttl_sweep_ns(%d) = %d out of [50ms, 5s]", ttl, got)
		}
	}
	if got := SpawnCoordLimitsClampTtlSweepNs(120_000_000_000); got != 5_000_000_000 {
		t.Errorf("clamp_ttl_sweep_ns(120s) = %d, want 5s", got)
	}

	waitSamples := []int64{math.MinInt64, -1, 0, 1, 15_000, 29_999, 30_000, 30_001, math.MaxInt64}
	for _, ms := range waitSamples {
		got := SpawnCoordLimitsClampWaitMs(ms)
		want := ms
		if want < 0 {
			want = 0
		}
		if want > 30_000 {
			want = 30_000
		}
		if got != want {
			t.Errorf("clamp_wait_ms(%d) = %d, want %d", ms, got, want)
		}
		if got < 0 || got > 30_000 {
			t.Errorf("clamp_wait_ms(%d) = %d out of [0, 30000]", ms, got)
		}
	}
	for _, tc := range []struct {
		raw  string
		want int64
		ok   bool
	}{
		{"", 0, true},
		{"0", 0, true},
		{"+5", 5, true},
		{"30000", 30000, true},
		{"-1", 0, false},
		{"30001", 0, false},
		{"abc", 0, false},
		{"9223372036854775808", 0, false},
	} {
		got, ok := parseWaitMs(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseWaitMs(%q) = (%d, %v), want (%d, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}

	byteSamples := []int64{math.MinInt64, -1, 0, 1, math.MaxInt64}
	for _, b := range byteSamples {
		got := SpawnCoordLimitsClampQueuedBytes(b)
		want := b
		if want < 0 {
			want = 0
		}
		if got != want {
			t.Errorf("clamp_queued_bytes(%d) = %d, want %d", b, got, want)
		}
		if got < 0 {
			t.Errorf("clamp_queued_bytes(%d) = %d is negative", b, got)
		}
	}
}
