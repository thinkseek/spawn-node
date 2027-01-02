package watchdog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func TestCairnWatchdogPolicyArtifactSHA256(t *testing.T) {
	proofBytes, err := os.ReadFile(filepath.Join("..", "spec", "cairn", "watchdog_policy.proof.json"))
	if err != nil {
		t.Fatalf("read watchdog_policy.proof.json: %v", err)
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
	if err := json.Unmarshal(proofBytes, &proof); err != nil {
		t.Fatalf("parse watchdog_policy.proof.json: %v", err)
	}
	caBytes, err := os.ReadFile(filepath.Join("..", "spec", "cairn", "watchdog_policy.ca"))
	if err != nil {
		t.Fatalf("read watchdog_policy.ca: %v", err)
	}
	goBytes, err := os.ReadFile("watchdog_policy_verified.go")
	if err != nil {
		t.Fatalf("read watchdog_policy_verified.go: %v", err)
	}
	caSum := sha256.Sum256(caBytes)
	goSum := sha256.Sum256(goBytes)
	if len(proof.Sources) != 1 || proof.Sources[0].Path != "watchdog_policy.ca" {
		t.Fatalf("unexpected proof sources: %+v", proof.Sources)
	}
	if proof.Sources[0].SHA256 != hex.EncodeToString(caSum[:]) {
		t.Fatalf("watchdog_policy.ca SHA-256 drift: got %s, want %s", hex.EncodeToString(caSum[:]), proof.Sources[0].SHA256)
	}
	if proof.GoPackage != "watchdog" {
		t.Fatalf("proof go_package = %q, want watchdog", proof.GoPackage)
	}
	if len(proof.EmittedTargets) != 1 || proof.EmittedTargets[0] != "go" {
		t.Fatalf("unexpected emitted_targets: %+v", proof.EmittedTargets)
	}
	if proof.GoSHA256 != hex.EncodeToString(goSum[:]) {
		t.Fatalf("watchdog_policy_verified.go SHA-256 drift: got %s, want %s", hex.EncodeToString(goSum[:]), proof.GoSHA256)
	}
	if proof.VerifiedCases <= 0 {
		t.Fatalf("expected positive verified_cases, got %d", proof.VerifiedCases)
	}
}

func TestCairnWatchdogBudgetOpsBoundaries(t *testing.T) {
	const maxMB = int64(proto.MaxTmpfsBudgetMB)
	if maxMB != 8_796_093_022_207 {
		t.Fatalf("MaxTmpfsBudgetMB = %d, want 8796093022207", maxMB)
	}

	// clamp_budget_mb
	for _, tc := range []struct {
		in, want int64
	}{
		{math.MinInt64, 0},
		{-1, 0},
		{0, 0},
		{1, 1},
		{20480, 20480},
		{maxMB, maxMB},
		{maxMB + 1, maxMB},
		{math.MaxInt64, maxMB},
	} {
		if got := SpawnWatchdogPolicyClampBudgetMb(tc.in); got != tc.want {
			t.Errorf("clamp_budget_mb(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}

	// decide_reserve precedence & overflow safety across 2^64 boundaries
	for _, tc := range []struct {
		name               string
		total, used, reqMB int64
		held               bool
		want               SpawnWatchdogPolicyReserveVerdict
	}{
		{"negative req beats held", 100, 0, -1, true, SpawnWatchdogPolicyReserveVerdictOutOfBounds},
		{"min int req", 100, 0, math.MinInt64, false, SpawnWatchdogPolicyReserveVerdictOutOfBounds},
		{"over max req beats held", maxMB, 0, maxMB + 1, true, SpawnWatchdogPolicyReserveVerdictOutOfBounds},
		{"max int req", maxMB, 0, math.MaxInt64, false, SpawnWatchdogPolicyReserveVerdictOutOfBounds},
		{"already held beats insufficient", 0, maxMB, 1, true, SpawnWatchdogPolicyReserveVerdictAlreadyHeld},
		{"negative total insufficient", -1, 0, 0, false, SpawnWatchdogPolicyReserveVerdictInsufficient},
		{"negative used insufficient", 100, -1, 1, false, SpawnWatchdogPolicyReserveVerdictInsufficient},
		{"min int used no sub overflow", math.MaxInt64, math.MinInt64, 1, false, SpawnWatchdogPolicyReserveVerdictInsufficient},
		{"used above total insufficient", 10, 11, 0, false, SpawnWatchdogPolicyReserveVerdictInsufficient},
		{"used above maxMB insufficient", math.MaxInt64, maxMB + 1, 0, false, SpawnWatchdogPolicyReserveVerdictInsufficient},
		{"used at maxInt64 insufficient", maxMB, math.MaxInt64, 1, false, SpawnWatchdogPolicyReserveVerdictInsufficient},
		{"req exceeds free", 100, 80, 21, false, SpawnWatchdogPolicyReserveVerdictInsufficient},
		{"req exceeds maxMB headroom", math.MaxInt64, maxMB - 1, 2, false, SpawnWatchdogPolicyReserveVerdictInsufficient},
		{"allow exact free", 100, 80, 20, false, SpawnWatchdogPolicyReserveVerdictAllow},
		{"allow exact maxMB", maxMB, 0, maxMB, false, SpawnWatchdogPolicyReserveVerdictAllow},
		{"allow zero at full cap", maxMB, maxMB, 0, false, SpawnWatchdogPolicyReserveVerdictAllow},
	} {
		if got := SpawnWatchdogPolicyDecideReserve(tc.total, tc.used, tc.reqMB, tc.held); got != tc.want {
			t.Errorf("decide_reserve(%s): got %d, want %d", tc.name, got, tc.want)
		}
	}

	// add_bytes_sat
	for _, tc := range []struct {
		a, b, want int64
	}{
		{0, 0, 0},
		{3, 4, 7},
		{-5, -7, 0},
		{-1, 42, 42},
		{42, -1, 42},
		{math.MinInt64, math.MinInt64, 0},
		{math.MinInt64, math.MaxInt64, math.MaxInt64},
		{math.MaxInt64 - 1, 1, math.MaxInt64},
		{math.MaxInt64 - 1, 2, math.MaxInt64},
		{math.MaxInt64, math.MaxInt64, math.MaxInt64},
	} {
		if got := SpawnWatchdogPolicyAddBytesSat(tc.a, tc.b); got != tc.want {
			t.Errorf("add_bytes_sat(%d, %d) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	// budget_free_mb
	for _, tc := range []struct {
		total, used, want int64
	}{
		{100, 40, 60},
		{100, 100, 0},
		{100, 101, 0},
		{0, 0, 0},
		{-10, -20, 0},
		{100, -5, 100},
		{math.MaxInt64, math.MinInt64, math.MaxInt64},
		{math.MinInt64, math.MinInt64, 0},
		{maxMB, math.MaxInt64, 0},
	} {
		got := SpawnWatchdogPolicyBudgetFreeMb(tc.total, tc.used)
		if got != tc.want || got < 0 || (tc.used >= tc.total && got != 0) {
			t.Errorf("budget_free_mb(%d, %d) = %d, want %d", tc.total, tc.used, got, tc.want)
		}
	}
}

func TestCairnWatchdogPeakAndSlotParity(t *testing.T) {
	const mib = int64(1) << 20
	refPeakUsedMB := func(peakBytes int64) int64 {
		if peakBytes <= 0 {
			return 0
		}
		if peakBytes > math.MaxInt64-(mib-1) {
			return math.MaxInt64 >> 20
		}
		return (peakBytes + mib - 1) >> 20
	}
	for _, peak := range []int64{
		math.MinInt64, -mib, -1, 0, 1, 2, mib - 1, mib, mib + 1,
		512*mib + 1,
		math.MaxInt64 - mib,
		math.MaxInt64 - (mib - 1),
		math.MaxInt64 - (mib - 1) + 1,
		math.MaxInt64 - 1,
		math.MaxInt64,
	} {
		got := SpawnWatchdogPolicyPeakUsedMb(peak)
		want := refPeakUsedMB(peak)
		if got != want {
			t.Errorf("peak_used_mb(%d) = %d, want %d", peak, got, want)
		}
	}

	refSlotPct := func(used, size int64) int32 {
		if used <= 0 || size <= 0 {
			return 0
		}
		if used >= size {
			return 100
		}
		hi, lo := bits.Mul64(uint64(used), 100)
		pct, _ := bits.Div64(hi, lo, uint64(size))
		return int32(pct)
	}
	refSlotOver95 := func(used, size int64) bool {
		if used <= 0 || size <= 0 {
			return false
		}
		hi, lo := bits.Mul64(uint64(size), 95)
		limit, _ := bits.Div64(hi, lo, 100)
		return uint64(used) > limit
	}

	const unit = math.MaxInt64 / 100
	samples := []int64{
		math.MinInt64, -1, 0, 1, 2, 95, 96, 99, 100, 101,
		95 * unit, 95*unit + 1, 100 * unit,
		math.MaxInt64 - 1, math.MaxInt64,
	}
	for _, used := range samples {
		for _, size := range samples {
			gotPct := SpawnWatchdogPolicySlotPct(used, size)
			wantPct := refSlotPct(used, size)
			if gotPct != wantPct {
				t.Errorf("slot_pct(%d, %d) = %d, want %d", used, size, gotPct, wantPct)
			}
			gotOver := SpawnWatchdogPolicySlotOver95(used, size)
			wantOver := refSlotOver95(used, size)
			if gotOver != wantOver {
				t.Errorf("slot_over_95(%d, %d) = %v, want %v", used, size, gotOver, wantOver)
			}
		}
	}
}

func TestCairnWatchdogDecisionInvariants(t *testing.T) {
	// Exhaustive Shmem decision invariant matrix across key counts and booleans.
	bools := []bool{false, true}
	counts := []int32{0, 1}
	pairs := [][2]int64{
		{math.MinInt64, math.MaxInt64},
		{10, 10},
		{11, 10},
		{math.MaxInt64, math.MaxInt64 - 1},
	}
	for _, haveBase := range bools {
		for _, jobs := range counts {
			for _, exits := range counts {
				for _, killers := range counts {
					for _, p := range pairs {
						growth, allowed := p[0], p[1]
						for _, hasNewest := range bools {
							for _, dying := range bools {
								got := SpawnWatchdogPolicyDecideShmemAction(
									haveBase, jobs, exits, killers, growth, allowed, hasNewest, dying,
								)
								wantRebase := !haveBase || (jobs == 0 && exits == 0 && killers == 0)
								if (got == SpawnWatchdogPolicyShmemActionRebaseline) != wantRebase {
									t.Fatalf("rebaseline mismatch: got=%d wantRebase=%v", got, wantRebase)
								}
								if dying && got == SpawnWatchdogPolicyShmemActionKillNewest {
									t.Fatalf("anti-cascade violated: killed while dying")
								}
								wantKill := !wantRebase && growth > allowed && hasNewest && !dying
								if (got == SpawnWatchdogPolicyShmemActionKillNewest) != wantKill {
									t.Fatalf("kill mismatch: got=%d wantKill=%v", got, wantKill)
								}
							}
						}
					}
				}
			}
		}
	}

	// Exhaustive 2^6 = 64 combinations for decide_tier_action: W3 (L0) > D2 (L1) + anti-cascade.
	for _, preOOM := range bools {
		for _, l0Dying := range bools {
			for _, hasL0 := range bools {
				for _, l1Pressured := range bools {
					for _, l1Dying := range bools {
						for _, hasL1 := range bools {
							got := SpawnWatchdogPolicyDecideTierAction(preOOM, l0Dying, hasL0, l1Pressured, l1Dying, hasL1)
							if l0Dying && got == SpawnWatchdogPolicyTierActionKillL0PreOOM {
								t.Fatalf("L0 anti-cascade violated")
							}
							if l1Dying && got == SpawnWatchdogPolicyTierActionKillL1Scratch {
								t.Fatalf("L1 anti-cascade violated")
							}
							want := SpawnWatchdogPolicyTierActionNoKill
							if preOOM && !l0Dying && hasL0 {
								want = SpawnWatchdogPolicyTierActionKillL0PreOOM
							} else if l1Pressured && !l1Dying && hasL1 {
								want = SpawnWatchdogPolicyTierActionKillL1Scratch
							}
							if got != want {
								t.Fatalf("decide_tier_action(%v,%v,%v,%v,%v,%v) = %d, want %d",
									preOOM, l0Dying, hasL0, l1Pressured, l1Dying, hasL1, got, want)
							}
						}
					}
				}
			}
		}
	}

	// Live watchdog integration: W3 takes strict precedence over D2 when both are
	// pressured, and D2 acts on the next tick while the L0 victim is still dying.
	ft := &fakeTiers{
		preOOM:  true,
		l0:      "l0.1",
		l1Roots: []string{"/data00"},
		l1:      map[string]string{"/data00": "l1.1"},
	}
	w := New(&shmem{})
	w.Tiers = ft
	w.Now = func() time.Time { return time.Unix(0, 0) }
	kills := map[string]string{}
	w.Watch("l0.1", 0, func(r string) { kills["l0.1"] = r })
	w.Watch("l1.1", 0, func(r string) { kills["l1.1"] = r })
	if got := w.Tick(); got != "l0.1" || kills["l0.1"] != Reason || kills["l1.1"] != "" {
		t.Fatalf("W3 > D2 precedence: got=%q kills=%v", got, kills)
	}
	if got := w.Tick(); got != "l1.1" || kills["l1.1"] != ReasonScratch {
		t.Fatalf("D2 fallthrough while L0 victim dies: got=%q kills=%v", got, kills)
	}
	if got := w.Tick(); got != "" {
		t.Fatalf("both tiers dying must not cascade: got=%q", got)
	}
}
