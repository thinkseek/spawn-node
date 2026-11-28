package transport

import (
	"math/rand/v2"
	"net/http"
	"testing"
	"time"
)

func TestBackoffPolicyValidationBoundsAndDeterminism(t *testing.T) {
	for _, valid := range []BackoffPolicy{
		DefaultBackoffPolicy(),
		DefaultFetchBackoffPolicy(),
		{Base: 10 * time.Millisecond, Cap: 80 * time.Millisecond, MaxShift: 3},
	} {
		if err := valid.Validate(); err != nil {
			t.Fatalf("expected valid policy %+v, got %v", valid, err)
		}
	}

	for _, bad := range []BackoffPolicy{
		{},
		{Base: -time.Millisecond, Cap: time.Second},
		{Base: 2 * time.Second, Cap: time.Second},
		{Base: time.Second, Cap: 10 * time.Second, MaxShift: 31},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected invalid policy error for %+v", bad)
		}
	}

	r1 := rand.New(rand.NewPCG(42, 99))
	r2 := rand.New(rand.NewPCG(42, 99))
	pol := BackoffPolicy{
		Base:     100 * time.Millisecond,
		Cap:      800 * time.Millisecond,
		MaxShift: 5,
	}
	for attempt := 0; attempt < 16; attempt++ {
		d1 := pol.Delay(attempt, r1)
		d2 := pol.Delay(attempt, r2)
		if d1 != d2 {
			t.Fatalf("attempt %d not deterministic: %v != %v", attempt, d1, d2)
		}
		ceil := pol.Ceiling(attempt)
		half := ceil / 2
		if d1 < half || d1 > ceil {
			t.Fatalf("attempt %d delay %v outside Equal-Jitter bounds [%v, %v]", attempt, d1, half, ceil)
		}
		if d1 <= 0 {
			t.Fatalf("attempt %d delay %v must be > 0", attempt, d1)
		}
	}
	if got := pol.Ceiling(10); got != 800*time.Millisecond {
		t.Fatalf("Ceiling(10) = %v, want 800ms cap", got)
	}

	// Zero or invalid policy must fall back to DefaultBackoffPolicy Equal-Jitter (never 0ms).
	var zero BackoffPolicy
	d := zero.Delay(0, rand.New(rand.NewPCG(1, 2)))
	if d < 500*time.Millisecond || d > time.Second {
		t.Fatalf("zero policy fallback delay = %v, want [500ms, 1s]", d)
	}
}

func TestDurationMsNonZeroAndCounters(t *testing.T) {
	if got := DurationMsNonZero(0); got != 0 {
		t.Fatalf("DurationMsNonZero(0) = %d, want 0", got)
	}
	if got := DurationMsNonZero(50 * time.Microsecond); got != 1 {
		t.Fatalf("DurationMsNonZero(50us) = %d, want 1", got)
	}
	if got := DurationMsNonZero(250 * time.Millisecond); got != 250 {
		t.Fatalf("DurationMsNonZero(250ms) = %d, want 250", got)
	}

	var a, b Counters
	a.RecordCASHit(120)
	if !a.RecordTransientHTTP(http.StatusBadGateway) {
		t.Fatal("expected 502 to be recorded as transient")
	}
	if a.RecordTransientHTTP(http.StatusBadRequest) {
		t.Fatal("expected 400 not to be transient HTTP")
	}
	ms := a.RecordBackoff(25 * time.Millisecond)
	if ms != 25 {
		t.Fatalf("RecordBackoff ms = %d, want 25", ms)
	}

	b.RecordCASMiss(450)
	b.RecordTransientHTTP(http.StatusServiceUnavailable)
	b.RecordBackoff(75 * time.Millisecond)
	b.BuildErrors = 2
	b.Consecutive502503 = 3

	a.Add(b)
	if a.CASHits != 1 || a.CASMisses != 1 || a.BytesDeduped != 120 || a.BytesFetched != 450 {
		t.Fatalf("CAS counters mismatch: %+v", a)
	}
	if a.TransientRefusals != 2 || a.Gateway502 != 1 || a.Gateway503 != 1 {
		t.Fatalf("HTTP refusal counters mismatch: %+v", a)
	}
	if a.BackoffEvents != 2 || a.TotalBackoffMs != 100 || a.LastBackoffMs != 75 || a.BuildErrors != 2 || a.Consecutive502503 != 3 {
		t.Fatalf("backoff/build counters mismatch: %+v", a)
	}
}
