// Package proto is the wire of spawn-node v1: the request envelope, the
// response and grant signatures, the strict validators that keep the Go node
// and the Rust gateway byte-identical, the size caps, and tree_sha256_v1.
//
// Nothing here is canonicalised: every signature covers bytes exactly as
// sent, and a receiver hashes the bytes it received before parsing them.
package proto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Signing-input prefixes (the first line of each signed text).
const (
	ReqPrefix   = "spawn-node-req-v1"
	RespPrefix  = "spawn-node-resp-v1"
	GrantPrefix = "spawn-node-grant-v1"
)

// Request headers (section 2.2) and response headers (section 2.3).
const (
	HeaderNodeID      = "Spawn-Node-Id"
	HeaderNodeBoot    = "Spawn-Node-Boot"
	HeaderNodeSeq     = "Spawn-Node-Seq"
	HeaderNodeTs      = "Spawn-Node-Ts"
	HeaderNodeSig     = "Spawn-Node-Sig"
	HeaderPrimaryKey  = "Spawn-Primary-Key"
	HeaderPrimarySig  = "Spawn-Primary-Sig"
	EmptySHA256Hex    = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	maxSafeInteger    = uint64(1) << 53 // every seq, ts and JSON integer is below this
	sigB64Len         = 86              // 64 bytes, unpadded base64url
	pubB64Len         = 43              // 32 bytes, unpadded base64url
	hex64Len          = 64
	bootIDLen         = 32
	bootCounterHexLen = 16
)

// Envelope is the eight signed fields of a request, in signing order.
type Envelope struct {
	Method        string // GET, POST, or PUT for CAS objects
	Path          string // path and query, exactly as sent
	NodeID        string // 64 lowercase hex
	BootID        string // 32 lowercase hex
	Seq           uint64 // 0 only for enroll
	TsMs          uint64 // node clock plus learned offset
	BodySHA256Hex string // lowercase hex SHA-256 of the signed body
}

// Validate applies every rule of section 2.2 to the envelope's fields.
func (e Envelope) Validate() error {
	if e.Method != "GET" && e.Method != "POST" {
		if _, ok := CapFor(e.Method, e.Path); !ok {
			return fmt.Errorf("method %q is invalid for target %q", e.Method, e.Path)
		}
	}
	if err := ValidateTarget(e.Path); err != nil {
		return err
	}
	if !IsLowerHex(e.NodeID, hex64Len) {
		return errors.New("node_id: want 64 lowercase hex")
	}
	if !IsLowerHex(e.BootID, bootIDLen) {
		return errors.New("boot_id: want 32 lowercase hex")
	}
	if e.Seq >= maxSafeInteger || e.TsMs >= maxSafeInteger {
		return errors.New("seq and ts_ms must be below 2^53")
	}
	if !IsLowerHex(e.BodySHA256Hex, hex64Len) {
		return errors.New("body sha256: want 64 lowercase hex")
	}
	return nil
}

// SigningInput is the exact eight-line text a node signs.
func (e Envelope) SigningInput() []byte {
	var b strings.Builder
	for _, line := range []string{
		ReqPrefix, e.Method, e.Path, e.NodeID, e.BootID,
		strconv.FormatUint(e.Seq, 10), strconv.FormatUint(e.TsMs, 10), e.BodySHA256Hex,
	} {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// Sign validates the envelope and returns its unpadded base64url signature.
func (e Envelope) Sign(priv ed25519.PrivateKey) (string, error) {
	if err := e.Validate(); err != nil {
		return "", err
	}
	return B64U(ed25519.Sign(priv, e.SigningInput())), nil
}

// Verify checks a base64url signature over the envelope against pub.
func (e Envelope) Verify(pub ed25519.PublicKey, sigB64 string) error {
	if err := e.Validate(); err != nil {
		return err
	}
	return verifyB64(pub, e.SigningInput(), sigB64)
}

// RespInput is the seven signed fields of a gateway response.
type RespInput struct {
	Status        int
	NodeID        string
	BootID        string
	Seq           uint64
	ServerTimeMs  uint64
	BodySHA256Hex string
}

// SigningInput is the exact seven-line text the primary signs.
func (r RespInput) SigningInput() []byte {
	var b strings.Builder
	for _, line := range []string{
		RespPrefix, strconv.Itoa(r.Status), r.NodeID, r.BootID,
		strconv.FormatUint(r.Seq, 10), strconv.FormatUint(r.ServerTimeMs, 10), r.BodySHA256Hex,
	} {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func (r RespInput) validate() error {
	if r.Status < 100 || r.Status > 599 {
		return fmt.Errorf("status %d", r.Status)
	}
	if !IsLowerHex(r.NodeID, hex64Len) || !IsLowerHex(r.BootID, bootIDLen) || !IsLowerHex(r.BodySHA256Hex, hex64Len) {
		return errors.New("response input: bad hex field")
	}
	if r.Seq >= maxSafeInteger || r.ServerTimeMs >= maxSafeInteger {
		return errors.New("response input: integer not below 2^53")
	}
	return nil
}

// Sign returns the primary's base64url signature over the response input.
func (r RespInput) Sign(priv ed25519.PrivateKey) (string, error) {
	if err := r.validate(); err != nil {
		return "", err
	}
	return B64U(ed25519.Sign(priv, r.SigningInput())), nil
}

// Verify checks the primary's signature.
func (r RespInput) Verify(pub ed25519.PublicKey, sigB64 string) error {
	if err := r.validate(); err != nil {
		return err
	}
	return verifyB64(pub, r.SigningInput(), sigB64)
}

// GrantSigningInput is "spawn-node-grant-v1\n" + hex(SHA-256(grant)) + "\n".
func GrantSigningInput(grantBytes []byte) []byte {
	return []byte(GrantPrefix + "\n" + SHA256Hex(grantBytes) + "\n")
}

// SHA256Hex is the lowercase hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// KeyID is the 64-hex SHA-256 of a raw 32-byte Ed25519 public key: a node's
// node_id, or the primary's Spawn-Primary-Key.
func KeyID(pub ed25519.PublicKey) string { return SHA256Hex(pub) }

func verifyB64(pub ed25519.PublicKey, msg []byte, sigB64 string) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("public key: want 32 bytes")
	}
	if len(sigB64) != sigB64Len {
		return errors.New("signature: want 86 base64url characters, no padding")
	}
	sig, err := DecodeB64U(sigB64)
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("signature does not verify")
	}
	return nil
}
