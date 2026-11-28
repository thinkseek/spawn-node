package transport

import (
	"fmt"
	"math/rand/v2"
	"time"
)

// BackoffPolicy bounds exponential retry delays using Equal-Jitter ([ceil/2, ceil]).
// Equal-Jitter guarantees bounded non-zero delays whenever Base >= 1ns.
type BackoffPolicy struct {
	Base     time.Duration
	Cap      time.Duration
	MaxShift uint8
}

// DefaultBackoffPolicy returns bounded Equal-Jitter [Base/2..Cap] with 1s..60s bounds.
func DefaultBackoffPolicy() BackoffPolicy {
	return BackoffPolicy{
		Base:     time.Second,
		Cap:      60 * time.Second,
		MaxShift: 6,
	}
}

// DefaultFetchBackoffPolicy returns bounded Equal-Jitter [Base/2..Cap] with 1s..30s bounds.
func DefaultFetchBackoffPolicy() BackoffPolicy {
	return BackoffPolicy{
		Base:     time.Second,
		Cap:      30 * time.Second,
		MaxShift: 5,
	}
}

// Validate checks that Base, Cap, and MaxShift define valid positive bounds.
func (p BackoffPolicy) Validate() error {
	if p.Base <= 0 {
		return fmt.Errorf("backoff base must be positive (got %s)", p.Base)
	}
	if p.Cap < p.Base {
		return fmt.Errorf("backoff cap (%s) must be >= base (%s)", p.Cap, p.Base)
	}
	if p.MaxShift > 30 {
		return fmt.Errorf("backoff max_shift (%d) must be <= 30", p.MaxShift)
	}
	return nil
}

// Ceiling computes min(Cap, Base << min(attempt, MaxShift)) without overflow.
func (p BackoffPolicy) Ceiling(attempt int) time.Duration {
	if p.Base <= 0 || p.Cap <= 0 {
		return 0
	}
	capDur := p.Cap
	if capDur < p.Base {
		capDur = p.Base
	}
	if attempt < 0 {
		attempt = 0
	}
	maxShift := int(p.MaxShift)
	if maxShift == 0 {
		maxShift = 6
	}
	if maxShift > 30 {
		maxShift = 30
	}
	shift := attempt
	if shift > maxShift {
		shift = maxShift
	}
	ceil := p.Base
	for i := 0; i < shift; i++ {
		if ceil > capDur/2 {
			return capDur
		}
		ceil *= 2
	}
	if ceil > capDur {
		return capDur
	}
	return ceil
}

// Delay returns a bounded Equal-Jitter delay in [ceil/2, ceil] using r
// (nil falls back to global rand). Invalid or zero policies fall back to
// DefaultBackoffPolicy so 0 ms backoff is never returned.
func (p BackoffPolicy) Delay(attempt int, r *rand.Rand) time.Duration {
	if err := p.Validate(); err != nil {
		return DefaultBackoffPolicy().Delay(attempt, r)
	}
	ceil := p.Ceiling(attempt)
	if ceil <= 0 {
		return 0
	}
	half := ceil / 2
	if half == 0 {
		return ceil
	}
	span := ceil - half
	var n int64
	if span > 0 {
		if r != nil {
			n = r.Int64N(int64(span) + 1)
		} else {
			n = rand.Int64N(int64(span) + 1)
		}
	}
	return half + time.Duration(n)
}

// DurationMsNonZero converts d to milliseconds, rounding positive sub-millisecond
// durations up to 1 ms so non-zero backoff is never recorded as 0 ms.
func DurationMsNonZero(d time.Duration) int64 {
	ms := d.Milliseconds()
	if d > 0 && ms == 0 {
		return 1
	}
	return ms
}
