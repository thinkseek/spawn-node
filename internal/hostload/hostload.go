// Package hostload samples the host's 1-minute load average in milli-load
// (1.00 == 1000) using zero-dependency platform probes and pure integer
// fixed-point parsing.
package hostload

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/thinkseek/spawn-node/proto"
)

// ErrUnsupported is ReadMilli's error on a platform without a loadavg probe.
var ErrUnsupported = errors.New("hostload: no loadavg probe on this platform")

// ParseLoadavg parses the 1-minute load average from Linux /proc/loadavg
// ("1.85 1.72 1.60 1/234 5678") or BSD/Darwin sysctl vm.loadavg
// ("{ 1.85 1.72 1.60 }") into milli-load (rounded half-up to 3 decimal
// places, capped at proto.MaxWireSize). Negative or malformed inputs fail.
func ParseLoadavg(b []byte) (int64, error) {
	s := bytes.TrimSpace(b)
	if bytes.HasPrefix(s, []byte{'{'}) {
		s = bytes.TrimSpace(s[1:])
	}
	fields := bytes.Fields(s)
	if len(fields) == 0 {
		return 0, errors.New("hostload: empty loadavg")
	}
	tok := fields[0]
	intPart, fracPart, hasDot := bytes.Cut(tok, []byte{'.'})
	if len(intPart) == 0 || (hasDot && len(fracPart) == 0) {
		return 0, fmt.Errorf("hostload: invalid loadavg %q", tok)
	}

	const maxMilli = uint64(proto.MaxWireSize)
	var intVal uint64
	saturated := false
	for _, c := range intPart {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("hostload: invalid loadavg %q", tok)
		}
		if saturated {
			continue
		}
		if intVal > maxMilli/10 {
			saturated = true
			continue
		}
		intVal = intVal*10 + uint64(c-'0')
		if intVal > maxMilli/1000 {
			saturated = true
		}
	}

	var fracMilli uint64
	if hasDot {
		for _, c := range fracPart {
			if c < '0' || c > '9' {
				return 0, fmt.Errorf("hostload: invalid loadavg %q", tok)
			}
		}
		for i := range 3 {
			fracMilli *= 10
			if i < len(fracPart) {
				fracMilli += uint64(fracPart[i] - '0')
			}
		}
		if len(fracPart) >= 4 && fracPart[3] >= '5' {
			fracMilli++
		}
	}

	if saturated {
		return proto.MaxWireSize, nil
	}
	total := intVal*1000 + fracMilli
	if total > maxMilli {
		return proto.MaxWireSize, nil
	}
	return int64(total), nil
}
