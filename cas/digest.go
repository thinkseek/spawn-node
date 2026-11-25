// Package cas is spawn-cas as the node implements it (section 10): one
// content-addressed store under $HOME/.spawn-node/cas,
//
//	<cas>/.spawn-cas                      marker
//	<cas>/objects/<algo>/<2 hex>/<hex>    one immutable object, mode 0444
//	<cas>/pins/<owner>/<name>             a text file of digests something holds
//	<cas>/access/<ns>/<algo>/<hex>        LRU record: its mtime is the last use
//	<cas>/tmp/                            writes land here, then rename
//
// Class B (section 9.1): nothing is fsynced, any of it may be removed at any
// instant, and the next start reads what is left correctly.
package cas

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// Algorithms a digest may name. The wire emits sha256 in v1; both sides
// parse blake3 (F14), which this node cannot compute with the standard
// library and therefore never accepts as verified.
const (
	SHA256 = "sha256"
	BLAKE3 = "blake3"
)

// ErrAlgoUnavailable means a digest names an algorithm the node parses but
// cannot verify. Unverifiable bytes are never used.
var ErrAlgoUnavailable = errors.New("cas: blake3 verification is not available in v1 (standard library only)")

// Digest is an algorithm-prefixed content address.
type Digest struct {
	Algo string
	Hex  string // 64 lowercase hex
}

// ParseDigest accepts exactly "sha256:<64 hex>" or "blake3:<64 hex>",
// lowercase. An unprefixed digest is refused everywhere.
func ParseDigest(s string) (Digest, error) {
	algo, h, ok := strings.Cut(s, ":")
	if !ok {
		return Digest{}, fmt.Errorf("digest %q: no algorithm prefix", s)
	}
	if algo != SHA256 && algo != BLAKE3 {
		return Digest{}, fmt.Errorf("digest %q: unknown algorithm", s)
	}
	if len(h) != 64 {
		return Digest{}, fmt.Errorf("digest %q: want 64 hex digits", s)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return Digest{}, fmt.Errorf("digest %q: not lowercase hex", s)
		}
	}
	return Digest{algo, h}, nil
}

// MustDigest parses s or panics (constants in tests).
func MustDigest(s string) Digest {
	d, err := ParseDigest(s)
	if err != nil {
		panic(err)
	}
	return d
}

func (d Digest) String() string { return d.Algo + ":" + d.Hex }

// IsZero reports an unset digest.
func (d Digest) IsZero() bool { return d.Algo == "" }

// NewHash returns a hash of the digest's algorithm, or ErrAlgoUnavailable.
func (d Digest) NewHash() (hash.Hash, error) {
	switch d.Algo {
	case SHA256:
		return sha256.New(), nil
	case BLAKE3:
		return nil, ErrAlgoUnavailable
	}
	return nil, fmt.Errorf("cas: algorithm %q", d.Algo)
}

// SHA256Of is the sha256 digest of b.
func SHA256Of(b []byte) Digest {
	s := sha256.Sum256(b)
	return Digest{SHA256, hex.EncodeToString(s[:])}
}

// MismatchError is a content that does not hash to its address.
type MismatchError struct {
	Want Digest
	Got  string
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("cas: content hashes to %s:%s, not %s", e.Want.Algo, e.Got, e.Want)
}

// IsMismatch reports a digest mismatch anywhere in err's chain.
func IsMismatch(err error) bool {
	var m *MismatchError
	return errors.As(err, &m)
}
