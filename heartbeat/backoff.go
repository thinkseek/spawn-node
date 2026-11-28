package heartbeat

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"time"
)

// RefusalClass is a closed enumeration classifying heartbeat and gateway refusals.
type RefusalClass string

const (
	RefusalNone               RefusalClass = ""
	RefusalGatewayBadGateway  RefusalClass = "gateway_502"
	RefusalGatewayUnavailable RefusalClass = "gateway_503"
	RefusalTransport          RefusalClass = "transport"
	RefusalUnsignedAnswer     RefusalClass = "unsigned_answer"
	RefusalSignedBackoff      RefusalClass = "signed_backoff"
	RefusalLocalSkip          RefusalClass = "local_skip"
)

// Valid reports whether c belongs to the closed RefusalClass enumeration.
func (c RefusalClass) Valid() bool {
	switch c {
	case RefusalNone,
		RefusalGatewayBadGateway,
		RefusalGatewayUnavailable,
		RefusalTransport,
		RefusalUnsignedAnswer,
		RefusalSignedBackoff,
		RefusalLocalSkip:
		return true
	default:
		return false
	}
}

// IsGatewayTransientHTTP reports whether c is HTTP 502 or 503.
func (c RefusalClass) IsGatewayTransientHTTP() bool {
	return c == RefusalGatewayBadGateway || c == RefusalGatewayUnavailable
}

// IsTransient reports whether c should apply bounded exponential backoff + jitter.
func (c RefusalClass) IsTransient() bool {
	switch c {
	case RefusalGatewayBadGateway,
		RefusalGatewayUnavailable,
		RefusalTransport,
		RefusalUnsignedAnswer,
		RefusalSignedBackoff:
		return true
	default:
		return false
	}
}

// BackoffMode is a closed enumeration of retry jitter algorithms.
type BackoffMode string

const (
	BackoffEqualJitter BackoffMode = "equal_jitter"
	BackoffFullJitter  BackoffMode = "full_jitter"
)

// Valid reports whether m belongs to the closed BackoffMode enumeration.
func (m BackoffMode) Valid() bool {
	return m == BackoffEqualJitter || m == BackoffFullJitter
}

// BackoffPolicy bounds exponential retry delays and selects a jitter strategy.
type BackoffPolicy struct {
	Mode     BackoffMode
	Base     time.Duration
	Cap      time.Duration
	MaxShift uint8
}

// DefaultTransientBackoffPolicy returns bounded Equal-Jitter [Base/2..Cap] with 1s..60s bounds.
func DefaultTransientBackoffPolicy() BackoffPolicy {
	return BackoffPolicy{
		Mode:     BackoffEqualJitter,
		Base:     BackoffBase,
		Cap:      BackoffCap,
		MaxShift: 6,
	}
}

// Validate checks closed-set mode and bounds.
func (p BackoffPolicy) Validate() error {
	if !p.Mode.Valid() {
		return fmt.Errorf("invalid backoff mode %q", p.Mode)
	}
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

// Delay computes a bounded backoff duration for attempt using r (nil falls back to global rand).
// Under BackoffEqualJitter, Delay always lies in [ceil/2, ceil] (never 0ms when Base >= 1ns).
func (p BackoffPolicy) Delay(attempt int, r *rand.Rand) time.Duration {
	if err := p.Validate(); err != nil {
		return Backoff(attempt, r)
	}
	ceil := p.Ceiling(attempt)
	if ceil <= 0 {
		return 0
	}
	int64N := func(n int64) int64 {
		if n <= 1 {
			return 0
		}
		if r != nil {
			return r.Int64N(n)
		}
		return rand.Int64N(n)
	}
	switch p.Mode {
	case BackoffEqualJitter:
		half := ceil / 2
		if half == 0 {
			return ceil
		}
		span := ceil - half
		return half + time.Duration(int64N(int64(span)+1))
	case BackoffFullJitter:
		return time.Duration(int64N(int64(ceil) + 1))
	default:
		return Backoff(attempt, r)
	}
}

// RefusalTelemetry records structured refusal and backoff counters using integers only.
type RefusalTelemetry struct {
	Gateway502        int64 `json:"gateway_502"`
	Gateway503        int64 `json:"gateway_503"`
	Transient5xx      int64 `json:"transient_5xx"`
	TransportErrors   int64 `json:"transport_errors"`
	UnsignedAnswers   int64 `json:"unsigned_answers"`
	SignedBackoffs    int64 `json:"signed_backoffs"`
	LocalSkips        int64 `json:"local_skips"`
	BackoffEvents     int64 `json:"backoff_events"`
	TotalBackoffMs    int64 `json:"total_backoff_ms"`
	LastBackoffMs     int64 `json:"last_backoff_ms"`
	Consecutive502503 int64 `json:"consecutive_502_503"`
}

func classifyUnsignedHTTPStatus(status int) RefusalClass {
	switch status {
	case http.StatusBadGateway:
		return RefusalGatewayBadGateway
	case http.StatusServiceUnavailable:
		return RefusalGatewayUnavailable
	default:
		return RefusalUnsignedAnswer
	}
}

func classifySignedFailureHTTPStatus(status int) RefusalClass {
	switch status {
	case http.StatusBadGateway:
		return RefusalGatewayBadGateway
	case http.StatusServiceUnavailable:
		return RefusalGatewayUnavailable
	default:
		return RefusalSignedBackoff
	}
}
