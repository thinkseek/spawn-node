package heartbeat

import "net/http"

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
	RefusalBuildError         RefusalClass = "build_error"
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
		RefusalLocalSkip,
		RefusalBuildError:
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
