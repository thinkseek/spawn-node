// Package rawarchive implements SRW1 source-encrypted verbatim raw session
// sealing, durable local spooling, signed gateway upload, and host-wide
// incremental transcript collection using the Go standard library only.
package rawarchive

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// SRW1Magic is the 4-byte container header prefix.
	SRW1Magic = "SRW1"
	// SRW1HeaderLen is the fixed header length: magic[4]||flags[1]||reserved[3]||key_id[8]||eph_pub[32]||nonce_prefix[4].
	SRW1HeaderLen = 52
	// SRW1ChunkPlainBytes is the plaintext chunk size (64 KiB).
	SRW1ChunkPlainBytes = 64 * 1024
	// PubKeyPrefix prefixes base64url-encoded 32-byte X25519 public keys.
	PubKeyPrefix = "srw1pub_"
	// SecKeyPrefix prefixes base64url-encoded 32-byte X25519 private keys.
	SecKeyPrefix = "srw1sec_"

	hkdfInfo = "spawn-raw-session-v1"
	gcmTag   = 16
)

// PublicKey is a non-secret 32-byte X25519 recipient sealing key.
type PublicKey struct {
	raw [32]byte
	key *ecdh.PublicKey
}

// SecretKey is an Owner-only 32-byte X25519 decryption key (used in tests/tools).
type SecretKey struct {
	raw [32]byte
	key *ecdh.PrivateKey
}

// ParsePublicKey parses "srw1pub_<43 base64url chars>".
func ParsePublicKey(raw string) (*PublicKey, error) {
	enc, ok := strings.CutPrefix(strings.TrimSpace(raw), PubKeyPrefix)
	if !ok {
		return nil, fmt.Errorf("public key must start with %s", PubKeyPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(b) != 32 {
		return nil, errors.New("invalid archive public key")
	}
	k, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}
	pk := &PublicKey{key: k}
	copy(pk.raw[:], b)
	return pk, nil
}

// Encode formats pk as "srw1pub_<43 base64url chars>".
func (pk *PublicKey) Encode() string {
	return PubKeyPrefix + base64.RawURLEncoding.EncodeToString(pk.raw[:])
}

// KeyIDBytes returns sha256(pub)[:8].
func (pk *PublicKey) KeyIDBytes() [8]byte {
	sum := sha256.Sum256(pk.raw[:])
	var id [8]byte
	copy(id[:], sum[:8])
	return id
}

// KeyID returns the 16-char lowercase hex recipient key identifier.
func (pk *PublicKey) KeyID() string {
	id := pk.KeyIDBytes()
	return hex.EncodeToString(id[:])
}

// GenerateKey generates a random X25519 key pair.
func GenerateKey() (*SecretKey, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	return NewSecretKey(raw)
}

// NewSecretKey constructs a SecretKey from 32 raw bytes.
func NewSecretKey(raw [32]byte) (*SecretKey, error) {
	k, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		return nil, err
	}
	return &SecretKey{raw: raw, key: k}, nil
}

// ParseSecretKey parses "srw1sec_<43 base64url chars>".
func ParseSecretKey(raw string) (*SecretKey, error) {
	enc, ok := strings.CutPrefix(strings.TrimSpace(raw), SecKeyPrefix)
	if !ok {
		return nil, fmt.Errorf("secret key must start with %s", SecKeyPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(b) != 32 {
		return nil, errors.New("invalid archive secret key")
	}
	var arr [32]byte
	copy(arr[:], b)
	return NewSecretKey(arr)
}

// PublicKey derives the corresponding recipient PublicKey.
func (sk *SecretKey) PublicKey() *PublicKey {
	pub := sk.key.PublicKey()
	pk := &PublicKey{key: pub}
	copy(pk.raw[:], pub.Bytes())
	return pk
}

// Seal encrypts plaintext verbatim into an SRW1 container for recipient.
func Seal(recipient *PublicKey, plaintext []byte) ([]byte, error) {
	var ephPriv [32]byte
	var noncePrefix [4]byte
	if _, err := rand.Read(ephPriv[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(noncePrefix[:]); err != nil {
		return nil, err
	}
	defer clear(ephPriv[:])
	return SealDeterministic(recipient, plaintext, ephPriv, noncePrefix)
}

// SealDeterministic seals plaintext using explicit ephemeral key and nonce prefix
// (byte-for-byte compatible with Rust spawn-node-proto::raw_archive::seal_deterministic).
func SealDeterministic(recipient *PublicKey, plaintext []byte, ephemeralPriv [32]byte, noncePrefix [4]byte) ([]byte, error) {
	if recipient == nil || recipient.key == nil {
		return nil, errors.New("nil recipient public key")
	}
	ephKey, err := ecdh.X25519().NewPrivateKey(ephemeralPriv[:])
	if err != nil {
		return nil, err
	}
	ephPub := ephKey.PublicKey().Bytes()
	shared, err := ephKey.ECDH(recipient.key)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}
	defer clear(shared)
	cek, err := deriveCEK(shared, ephPub, recipient.raw[:])
	if err != nil {
		return nil, err
	}
	defer clear(cek)
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	var header [SRW1HeaderLen]byte
	copy(header[0:4], SRW1Magic)
	id := recipient.KeyIDBytes()
	copy(header[8:16], id[:])
	copy(header[16:48], ephPub)
	copy(header[48:52], noncePrefix[:])

	chunks := (len(plaintext) + SRW1ChunkPlainBytes - 1) / SRW1ChunkPlainBytes
	if chunks == 0 {
		chunks = 1
	}
	out := make([]byte, 0, SRW1HeaderLen+len(plaintext)+chunks*(4+gcmTag))
	out = append(out, header[:]...)

	var nonce [12]byte
	copy(nonce[0:4], noncePrefix[:])
	var aad [SRW1HeaderLen + 9]byte
	copy(aad[:SRW1HeaderLen], header[:])
	var lenBuf [4]byte

	for idx := 0; idx < chunks; idx++ {
		start := idx * SRW1ChunkPlainBytes
		end := min(start+SRW1ChunkPlainBytes, len(plaintext))
		var isFinal byte
		if idx+1 == chunks {
			isFinal = 1
		}
		binary.BigEndian.PutUint64(nonce[4:12], uint64(idx))
		binary.BigEndian.PutUint64(aad[SRW1HeaderLen:SRW1HeaderLen+8], uint64(idx))
		aad[SRW1HeaderLen+8] = isFinal
		ct := gcm.Seal(nil, nonce[:], plaintext[start:end], aad[:])
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
		out = append(out, lenBuf[:]...)
		out = append(out, ct...)
	}
	return out, nil
}

// Open decrypts and authenticates an SRW1 container using the Owner's secret key.
func Open(secret *SecretKey, ciphertext []byte) ([]byte, error) {
	if secret == nil || secret.key == nil {
		return nil, errors.New("nil secret key")
	}
	if len(ciphertext) < SRW1HeaderLen {
		return nil, errors.New("SRW1 container shorter than header")
	}
	header := ciphertext[:SRW1HeaderLen]
	if string(header[0:4]) != SRW1Magic {
		return nil, errors.New("bad SRW1 magic")
	}
	if header[4] != 0 || header[5] != 0 || header[6] != 0 || header[7] != 0 {
		return nil, errors.New("unsupported SRW1 flags")
	}
	recipientPub := secret.PublicKey()
	wantID := recipientPub.KeyIDBytes()
	if string(header[8:16]) != string(wantID[:]) {
		return nil, fmt.Errorf("recipient key mismatch: payload=%x secret=%x", header[8:16], wantID)
	}
	ephPubKey, err := ecdh.X25519().NewPublicKey(header[16:48])
	if err != nil {
		return nil, fmt.Errorf("invalid ephemeral pubkey: %w", err)
	}
	shared, err := secret.key.ECDH(ephPubKey)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}
	defer clear(shared)
	cek, err := deriveCEK(shared, header[16:48], recipientPub.raw[:])
	if err != nil {
		return nil, err
	}
	defer clear(cek)
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	pos := SRW1HeaderLen
	if pos == len(ciphertext) {
		return nil, errors.New("SRW1 container has no chunks")
	}
	plain := make([]byte, 0, len(ciphertext)-SRW1HeaderLen)
	var nonce [12]byte
	copy(nonce[0:4], header[48:52])
	var aad [SRW1HeaderLen + 9]byte
	copy(aad[:SRW1HeaderLen], header)

	for idx := uint64(0); pos < len(ciphertext); idx++ {
		if len(ciphertext)-pos < 4 {
			return nil, errors.New("SRW1 truncated chunk length")
		}
		ctLen := int(binary.BigEndian.Uint32(ciphertext[pos : pos+4]))
		pos += 4
		if ctLen < gcmTag || ctLen > SRW1ChunkPlainBytes+gcmTag || len(ciphertext)-pos < ctLen {
			return nil, errors.New("SRW1 invalid or truncated chunk")
		}
		var isFinal byte
		if pos+ctLen == len(ciphertext) {
			isFinal = 1
		}
		binary.BigEndian.PutUint64(nonce[4:12], idx)
		binary.BigEndian.PutUint64(aad[SRW1HeaderLen:SRW1HeaderLen+8], idx)
		aad[SRW1HeaderLen+8] = isFinal
		chunk, err := gcm.Open(nil, nonce[:], ciphertext[pos:pos+ctLen], aad[:])
		if err != nil {
			return nil, fmt.Errorf("SRW1 auth failed at chunk %d: %w", idx, err)
		}
		plain = append(plain, chunk...)
		pos += ctLen
	}
	return plain, nil
}

func deriveCEK(shared, ephemeralPub, recipientPub []byte) ([]byte, error) {
	salt := make([]byte, 64)
	copy(salt[0:32], ephemeralPub)
	copy(salt[32:64], recipientPub)
	return hkdf.Key(sha256.New, shared, salt, hkdfInfo, 32)
}
