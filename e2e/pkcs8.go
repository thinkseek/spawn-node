// Package e2e implements the pure Go stdlib `spawn-e2e-v2` end-to-end encrypted
// browser/node channel and the `pkcs8-ed25519-v2` cross-language key parser
// specified in `docs/node-protocol-v1.md` §4 (`spawn-e2e-v2`).
package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

var (
	// ErrInvalidPKCS8 indicates malformed or unsupported PKCS#8 Ed25519 DER input.
	ErrInvalidPKCS8 = errors.New("e2e: invalid Ed25519 PKCS#8 DER encoding")
	// ErrInvalidSPKI indicates malformed SubjectPublicKeyInfo Ed25519 DER input.
	ErrInvalidSPKI = errors.New("e2e: invalid Ed25519 SPKI DER encoding")
)

var (
	pkcs8V1Prefix = [16]byte{
		0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
		0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
	}
	pkcs8V2Body = [14]byte{
		0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03,
		0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
	}
	pkcs8V2RingTag   = [3]byte{0x81, 0x21, 0x00}
	pkcs8V2RFCTag    = [5]byte{0xa1, 0x23, 0x03, 0x21, 0x00}
	ed25519SPKIPrefx = [12]byte{
		0x30, 0x2a, 0x30, 0x05, 0x06, 0x03,
		0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
	}
)

// KeyID computes the canonical 64-hex lowercase SHA-256 digest of a raw
// 32-byte public key.
func KeyID(rawPub []byte) string {
	sum := sha256.Sum256(rawPub)
	return hex.EncodeToString(sum[:])
}

// ParseEd25519PKCS8 accepts all three canonical `pkcs8-ed25519-v2` layouts:
//   - v1 (48 bytes): Go / WebCrypto
//   - v2_ring (83 bytes): Rust ring::signature::Ed25519KeyPair
//   - v2_rfc8410 (85 bytes): OpenSSL / RFC 8410 v2
//
// It strictly rejects any other length, prefix, curve OID (such as Ed448), or
// mismatched embedded public key.
func ParseEd25519PKCS8(der []byte) (ed25519.PrivateKey, error) {
	switch len(der) {
	case 48:
		if !bytes.Equal(der[:16], pkcs8V1Prefix[:]) {
			return nil, fmt.Errorf("%w: unexpected v1 header/OID", ErrInvalidPKCS8)
		}
		return ed25519.NewKeyFromSeed(der[16:48]), nil
	case 83:
		if der[0] != 0x30 || der[1] != 0x51 || !bytes.Equal(der[2:16], pkcs8V2Body[:]) {
			return nil, fmt.Errorf("%w: unexpected v2_ring header/OID", ErrInvalidPKCS8)
		}
		if !bytes.Equal(der[48:51], pkcs8V2RingTag[:]) {
			return nil, fmt.Errorf("%w: unexpected v2_ring public key tag", ErrInvalidPKCS8)
		}
		priv := ed25519.NewKeyFromSeed(der[16:48])
		pub := priv.Public().(ed25519.PublicKey)
		if !bytes.Equal(pub, der[51:83]) {
			return nil, fmt.Errorf("%w: v2_ring embedded public key mismatch", ErrInvalidPKCS8)
		}
		return priv, nil
	case 85:
		if der[0] != 0x30 || der[1] != 0x53 || !bytes.Equal(der[2:16], pkcs8V2Body[:]) {
			return nil, fmt.Errorf("%w: unexpected v2_rfc8410 header/OID", ErrInvalidPKCS8)
		}
		if !bytes.Equal(der[48:53], pkcs8V2RFCTag[:]) {
			return nil, fmt.Errorf("%w: unexpected v2_rfc8410 public key tag", ErrInvalidPKCS8)
		}
		priv := ed25519.NewKeyFromSeed(der[16:48])
		pub := priv.Public().(ed25519.PublicKey)
		if !bytes.Equal(pub, der[53:85]) {
			return nil, fmt.Errorf("%w: v2_rfc8410 embedded public key mismatch", ErrInvalidPKCS8)
		}
		return priv, nil
	default:
		return nil, fmt.Errorf("%w: unsupported length %d", ErrInvalidPKCS8, len(der))
	}
}

// MarshalEd25519PKCS8V1 encodes an Ed25519 private key in 48-byte PKCS#8 v1 DER.
func MarshalEd25519PKCS8V1(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: private key size %d", ErrInvalidPKCS8, len(priv))
	}
	out := make([]byte, 48)
	copy(out[:16], pkcs8V1Prefix[:])
	copy(out[16:48], priv.Seed())
	return out, nil
}

// MarshalEd25519PKCS8V2Ring encodes an Ed25519 private key in 83-byte ring v2 DER.
func MarshalEd25519PKCS8V2Ring(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: private key size %d", ErrInvalidPKCS8, len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	out := make([]byte, 83)
	out[0], out[1] = 0x30, 0x51
	copy(out[2:16], pkcs8V2Body[:])
	copy(out[16:48], priv.Seed())
	copy(out[48:51], pkcs8V2RingTag[:])
	copy(out[51:83], pub)
	return out, nil
}

// MarshalEd25519PKCS8V2RFC8410 encodes an Ed25519 private key in 85-byte RFC 8410 v2 DER.
func MarshalEd25519PKCS8V2RFC8410(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: private key size %d", ErrInvalidPKCS8, len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	out := make([]byte, 85)
	out[0], out[1] = 0x30, 0x53
	copy(out[2:16], pkcs8V2Body[:])
	copy(out[16:48], priv.Seed())
	copy(out[48:53], pkcs8V2RFCTag[:])
	copy(out[53:85], pub)
	return out, nil
}

// MarshalEd25519SPKI encodes a 32-byte Ed25519 public key into 44-byte SPKI DER.
func MarshalEd25519SPKI(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: public key size %d", ErrInvalidSPKI, len(pub))
	}
	out := make([]byte, 44)
	copy(out[:12], ed25519SPKIPrefx[:])
	copy(out[12:44], pub)
	return out, nil
}
