package cas

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

const sha256Prefix = "sha256:"

// Digest is a SHA-256 content address formatted canonically as "sha256:<64 hex>".
type Digest struct {
	raw [sha256.Size]byte
}

// FromRawSHA256 constructs a Digest from 32 raw SHA-256 bytes.
func FromRawSHA256(raw [sha256.Size]byte) Digest {
	return Digest{raw: raw}
}

// SHA256Of hashes data and returns its Digest.
func SHA256Of(data []byte) Digest {
	return Digest{raw: sha256.Sum256(data)}
}

// SHA256Reader hashes r until EOF and returns its Digest and total byte count.
func SHA256Reader(r io.Reader) (Digest, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return Digest{}, n, err
	}
	var out Digest
	h.Sum(out.raw[:0])
	return out, n, nil
}

// ParseDigest parses a canonical "sha256:<64 lowercase hex>" string.
func ParseDigest(s string) (Digest, error) {
	hexPart, ok := strings.CutPrefix(s, sha256Prefix)
	if !ok || len(hexPart) != sha256.Size*2 {
		return Digest{}, fmt.Errorf("%w: %q", ErrBadDigest, s)
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return Digest{}, fmt.Errorf("%w: %q", ErrBadDigest, s)
		}
	}
	var out Digest
	if _, err := hex.Decode(out.raw[:], []byte(hexPart)); err != nil {
		return Digest{}, fmt.Errorf("%w: %v", ErrBadDigest, err)
	}
	return out, nil
}

// Algo returns the digest algorithm name ("sha256").
func (d Digest) Algo() string { return "sha256" }

// Hex returns the 64-character lowercase hex digest without prefix.
func (d Digest) Hex() string { return hex.EncodeToString(d.raw[:]) }

// Shard returns the 2-character hex directory shard prefix.
func (d Digest) Shard() string { return d.Hex()[:2] }

// Bytes returns a copy of the 32 raw SHA-256 bytes.
func (d Digest) Bytes() [sha256.Size]byte { return d.raw }

// String returns the canonical "sha256:<64 lowercase hex>" representation.
func (d Digest) String() string { return sha256Prefix + d.Hex() }

// MarshalText implements encoding.TextMarshaler.
func (d Digest) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Digest) UnmarshalText(text []byte) error {
	parsed, err := ParseDigest(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}
