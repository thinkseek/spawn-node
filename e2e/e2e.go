package e2e

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

const (
	// RequestVersion is the wire version tag on `spawn-e2e-v2` requests.
	RequestVersion = "spawn-e2e-v2"
	// ReplyVersion is the wire version tag on `spawn-e2e-reply-v2` replies.
	ReplyVersion = "spawn-e2e-reply-v2"

	requestHeaderPrefix = "spawn-e2e-req-v2"
	requestInfoPrefix   = "spawn-e2e-v2:request\n"
	replyInfoPrefix     = "spawn-e2e-v2:reply\n"

	// MaxSkewMs is the maximum allowed clock skew and replay cache window (120s).
	MaxSkewMs int64 = 120_000
)

var (
	// ErrInvalidEnvelope indicates structurally invalid or unauthenticated input.
	ErrInvalidEnvelope = errors.New("e2e: invalid envelope")
	// ErrUntrustedSender indicates sender key ID mismatch or allowlist refusal.
	ErrUntrustedSender = errors.New("e2e: untrusted sender")
	// ErrBadSignature indicates Ed25519 signature verification failed.
	ErrBadSignature = errors.New("e2e: signature verification failed")
	// ErrClockSkew indicates `|now_ms - at_ms| > MaxSkewMs`.
	ErrClockSkew = errors.New("e2e: envelope timestamp outside skew window")
	// ErrReplay indicates `(from, req_nonce)` was already accepted in window.
	ErrReplay = errors.New("e2e: replayed request nonce")
	// ErrLowOrderPoint indicates an invalid or low-order X25519 peer public key.
	ErrLowOrderPoint = errors.New("e2e: rejected low-order or invalid X25519 key")
	// ErrDecryptFailed indicates AES-256-GCM authentication or decryption failure.
	ErrDecryptFailed = errors.New("e2e: AEAD open failed")
)

var strictB64U = base64.RawURLEncoding.Strict()

// RequestEnvelope matches the JSON schema of `docs/node-protocol-v1.md` §4 (`spawn-e2e-v2`).
type RequestEnvelope struct {
	V         string `json:"v"`
	From      string `json:"from"`
	FromPub   string `json:"from_pub"`
	To        string `json:"to"`
	Epoch     uint64 `json:"epoch"`
	ToX25519  string `json:"to_x25519"`
	ChannelID string `json:"channel_id"`
	AtMs      int64  `json:"at_ms"`
	Eph       string `json:"eph"`
	ReqNonce  string `json:"req_nonce"`
	Salt      string `json:"salt"`
	CT        string `json:"ct"`
	Sig       string `json:"sig"`
}

// ReplyEnvelope matches the JSON schema of `docs/node-protocol-v1.md` §4 (`spawn-e2e-v2`).
type ReplyEnvelope struct {
	V          string `json:"v"`
	From       string `json:"from"`
	To         string `json:"to"`
	ChannelID  string `json:"channel_id"`
	ReqNonce   string `json:"req_nonce"`
	ReplyNonce string `json:"reply_nonce"`
	ReplySalt  string `json:"reply_salt"`
	CT         string `json:"ct"`
}

// ReplayCache tracks `(from, req_nonce)` within `MaxSkewMs` to prevent replay.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[replayKey]int64
}

type replayKey struct {
	from     string
	reqNonce string
}

// NewReplayCache creates a thread-safe replay cache bounded by window expiry.
func NewReplayCache() *ReplayCache {
	return &ReplayCache{seen: make(map[replayKey]int64)}
}

// CheckAndInsert checks `(from, reqNonce)` against `windowMs` around `nowMs`,
// pruning expired entries before inserting cleanly.
func (c *ReplayCache) CheckAndInsert(from, reqNonce string, nowMs, windowMs int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoff := nowMs - windowMs
	for k, seenAt := range c.seen {
		if seenAt < cutoff {
			delete(c.seen, k)
		}
	}
	k := replayKey{from: from, reqNonce: reqNonce}
	if _, dup := c.seen[k]; dup {
		return ErrReplay
	}
	c.seen[k] = nowMs
	return nil
}

// EncodeB64U encodes raw bytes using strict unpadded base64url.
func EncodeB64U(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

// DecodeB64U decodes strict unpadded base64url and verifies exact length when `wantLen >= 0`.
func DecodeB64U(encoded string, wantLen int) ([]byte, error) {
	if encoded == "" || strings.Contains(encoded, "=") {
		return nil, fmt.Errorf("%w: non-canonical base64url field", ErrInvalidEnvelope)
	}
	raw, err := strictB64U.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: base64url decode: %v", ErrInvalidEnvelope, err)
	}
	if wantLen >= 0 && len(raw) != wantLen {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidEnvelope, len(raw), wantLen)
	}
	return raw, nil
}

// FormatRequestHeader builds the exact `\n`-joined request transcript used as
// both the Ed25519 signing input and the AES-GCM AAD (`docs/node-protocol-v1.md` §4).
func FormatRequestHeader(env RequestEnvelope) string {
	return strings.Join([]string{
		requestHeaderPrefix,
		env.From,
		env.To,
		strconv.FormatUint(env.Epoch, 10),
		env.ToX25519,
		env.ChannelID,
		strconv.FormatInt(env.AtMs, 10),
		env.Eph,
		env.ReqNonce,
		env.Salt,
	}, "\n")
}

// FormatReplyInfo builds the exact HKDF-SHA256 `info` string for reply key derivation.
func FormatReplyInfo(req RequestEnvelope, replyNonce string) string {
	return replyInfoPrefix + strings.Join([]string{
		req.From,
		req.To,
		req.ChannelID,
		req.ReqNonce,
		replyNonce,
	}, "\n")
}

// FormatReplyAAD builds the exact `\n`-joined AES-GCM AAD for a reply envelope.
func FormatReplyAAD(reply ReplyEnvelope) string {
	return strings.Join([]string{
		ReplyVersion,
		reply.From,
		reply.To,
		reply.ChannelID,
		reply.ReqNonce,
		reply.ReplyNonce,
		reply.ReplySalt,
	}, "\n")
}

// X25519Agree performs RFC 7748 X25519 agreement and rejects low-order points
// and all-zero shared secrets.
func X25519Agree(priv *ecdh.PrivateKey, peerPubBytes []byte) ([]byte, error) {
	if priv == nil {
		return nil, fmt.Errorf("%w: nil X25519 private key", ErrInvalidEnvelope)
	}
	peerPub, err := ecdh.X25519().NewPublicKey(peerPubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLowOrderPoint, err)
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLowOrderPoint, err)
	}
	var acc byte
	for _, b := range shared {
		acc |= b
	}
	if len(shared) != 32 || acc == 0 {
		return nil, ErrLowOrderPoint
	}
	return shared, nil
}

// DeriveRequestKey derives the 32-byte request CEK via HKDF-SHA256.
func DeriveRequestKey(sharedSecret, salt []byte, reqHeader string) ([]byte, error) {
	if len(salt) != 32 {
		return nil, fmt.Errorf("%w: salt must be 32 bytes", ErrInvalidEnvelope)
	}
	return hkdf.Key(sha256.New, sharedSecret, salt, requestInfoPrefix+reqHeader, 32)
}

// DeriveReplyKey derives the 32-byte reply CEK via HKDF-SHA256.
func DeriveReplyKey(sharedSecret, replySalt []byte, req RequestEnvelope, replyNonce string) ([]byte, error) {
	if len(replySalt) != 32 {
		return nil, fmt.Errorf("%w: reply_salt must be 32 bytes", ErrInvalidEnvelope)
	}
	return hkdf.Key(sha256.New, sharedSecret, replySalt, FormatReplyInfo(req, replyNonce), 32)
}

// SealAESGCM encrypts plaintext with AES-256-GCM returning ciphertext || 16-byte tag.
func SealAESGCM(key, nonce, aad, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

// OpenAESGCM decrypts AES-256-GCM ciphertext || 16-byte tag.
func OpenAESGCM(key, nonce, aad, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 16 {
		return nil, ErrDecryptFailed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

// SealRequest encrypts `plaintext` into a signed `spawn-e2e-v2` RequestEnvelope
// and returns the envelope together with the X25519 shared secret for reply decryption.
func SealRequest(
	senderPriv ed25519.PrivateKey,
	responderID string,
	responderX25519Pub []byte,
	epoch uint64,
	channelID string,
	atMs int64,
	plaintext []byte,
) (RequestEnvelope, []byte, error) {
	if len(senderPriv) != ed25519.PrivateKeySize {
		return RequestEnvelope{}, nil, fmt.Errorf("%w: bad sender Ed25519 key", ErrInvalidEnvelope)
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return RequestEnvelope{}, nil, err
	}
	reqNonce := make([]byte, 12)
	if _, err := rand.Read(reqNonce); err != nil {
		return RequestEnvelope{}, nil, err
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return RequestEnvelope{}, nil, err
	}
	shared, err := X25519Agree(ephPriv, responderX25519Pub)
	if err != nil {
		return RequestEnvelope{}, nil, err
	}
	senderPub := senderPriv.Public().(ed25519.PublicKey)
	env := RequestEnvelope{
		V:         RequestVersion,
		From:      KeyID(senderPub),
		FromPub:   EncodeB64U(senderPub),
		To:        responderID,
		Epoch:     epoch,
		ToX25519:  EncodeB64U(responderX25519Pub),
		ChannelID: channelID,
		AtMs:      atMs,
		Eph:       EncodeB64U(ephPriv.PublicKey().Bytes()),
		ReqNonce:  EncodeB64U(reqNonce),
		Salt:      EncodeB64U(salt),
	}
	header := FormatRequestHeader(env)
	key, err := DeriveRequestKey(shared, salt, header)
	if err != nil {
		return RequestEnvelope{}, nil, err
	}
	ct, err := SealAESGCM(key, reqNonce, []byte(header), plaintext)
	if err != nil {
		return RequestEnvelope{}, nil, err
	}
	env.CT = EncodeB64U(ct)
	env.Sig = EncodeB64U(ed25519.Sign(senderPriv, []byte(header)))
	return env, shared, nil
}

// OpenOptions configures pre-open verification for OpenRequest.
type OpenOptions struct {
	NowMs       int64
	MaxSkewMs   int64 // defaults to MaxSkewMs when <= 0
	Replay      *ReplayCache
	AllowSender func(fromID string) bool
	ResponderID string
}

// OpenRequest performs mandatory pre-open authentication (`from_pub -> from`,
// allowlist, `at_ms` skew window, Ed25519 signature before ECDH/AEAD, replay
// cache, low-order X25519 check), derives the request key, and opens AEAD.
func OpenRequest(env RequestEnvelope, responderPriv *ecdh.PrivateKey, opts OpenOptions) ([]byte, []byte, error) {
	if env.V != RequestVersion {
		return nil, nil, fmt.Errorf("%w: unexpected version %q", ErrInvalidEnvelope, env.V)
	}
	if opts.ResponderID != "" && env.To != opts.ResponderID {
		return nil, nil, fmt.Errorf("%w: target mismatch", ErrInvalidEnvelope)
	}
	fromPubBytes, err := DecodeB64U(env.FromPub, ed25519.PublicKeySize)
	if err != nil {
		return nil, nil, err
	}
	if KeyID(fromPubBytes) != env.From {
		return nil, nil, ErrUntrustedSender
	}
	if opts.AllowSender != nil && !opts.AllowSender(env.From) {
		return nil, nil, ErrUntrustedSender
	}

	maxSkew := opts.MaxSkewMs
	if maxSkew <= 0 {
		maxSkew = MaxSkewMs
	}
	skew := opts.NowMs - env.AtMs
	if skew < 0 {
		skew = -skew
	}
	if skew > maxSkew {
		return nil, nil, ErrClockSkew
	}

	reqNonce, err := DecodeB64U(env.ReqNonce, 12)
	if err != nil {
		return nil, nil, err
	}
	salt, err := DecodeB64U(env.Salt, 32)
	if err != nil {
		return nil, nil, err
	}
	ephBytes, err := DecodeB64U(env.Eph, 32)
	if err != nil {
		return nil, nil, err
	}
	toX25519Bytes, err := DecodeB64U(env.ToX25519, 32)
	if err != nil {
		return nil, nil, err
	}
	sig, err := DecodeB64U(env.Sig, ed25519.SignatureSize)
	if err != nil {
		return nil, nil, err
	}
	ct, err := DecodeB64U(env.CT, -1)
	if err != nil {
		return nil, nil, err
	}

	header := FormatRequestHeader(env)
	if !ed25519.Verify(ed25519.PublicKey(fromPubBytes), []byte(header), sig) {
		return nil, nil, ErrBadSignature
	}
	if opts.Replay != nil {
		if err := opts.Replay.CheckAndInsert(env.From, env.ReqNonce, opts.NowMs, maxSkew); err != nil {
			return nil, nil, err
		}
	}
	if responderPriv != nil && !equalConstantBytes(responderPriv.PublicKey().Bytes(), toX25519Bytes) {
		return nil, nil, fmt.Errorf("%w: responder X25519 key mismatch", ErrInvalidEnvelope)
	}
	shared, err := X25519Agree(responderPriv, ephBytes)
	if err != nil {
		return nil, nil, err
	}
	key, err := DeriveRequestKey(shared, salt, header)
	if err != nil {
		return nil, nil, err
	}
	plain, err := OpenAESGCM(key, reqNonce, []byte(header), ct)
	if err != nil {
		return nil, nil, err
	}
	return plain, shared, nil
}

// SealReply encrypts `plaintext` for `req` using the request's X25519 shared secret
// and fresh random `reply_nonce` (12B) + `reply_salt` (32B).
func SealReply(req RequestEnvelope, sharedSecret, plaintext []byte) (ReplyEnvelope, error) {
	replyNonce := make([]byte, 12)
	if _, err := rand.Read(replyNonce); err != nil {
		return ReplyEnvelope{}, err
	}
	replySalt := make([]byte, 32)
	if _, err := rand.Read(replySalt); err != nil {
		return ReplyEnvelope{}, err
	}
	reply := ReplyEnvelope{
		V:          ReplyVersion,
		From:       req.To,
		To:         req.From,
		ChannelID:  req.ChannelID,
		ReqNonce:   req.ReqNonce,
		ReplyNonce: EncodeB64U(replyNonce),
		ReplySalt:  EncodeB64U(replySalt),
	}
	key, err := DeriveReplyKey(sharedSecret, replySalt, req, reply.ReplyNonce)
	if err != nil {
		return ReplyEnvelope{}, err
	}
	aad := FormatReplyAAD(reply)
	ct, err := SealAESGCM(key, replyNonce, []byte(aad), plaintext)
	if err != nil {
		return ReplyEnvelope{}, err
	}
	reply.CT = EncodeB64U(ct)
	return reply, nil
}

// OpenReply decrypts `reply` bound to `req` and `sharedSecret`.
func OpenReply(req RequestEnvelope, reply ReplyEnvelope, sharedSecret []byte) ([]byte, error) {
	if reply.V != ReplyVersion {
		return nil, fmt.Errorf("%w: unexpected reply version %q", ErrInvalidEnvelope, reply.V)
	}
	if reply.From != req.To || reply.To != req.From || reply.ChannelID != req.ChannelID || reply.ReqNonce != req.ReqNonce {
		return nil, fmt.Errorf("%w: reply binding mismatch", ErrInvalidEnvelope)
	}
	replyNonce, err := DecodeB64U(reply.ReplyNonce, 12)
	if err != nil {
		return nil, err
	}
	replySalt, err := DecodeB64U(reply.ReplySalt, 32)
	if err != nil {
		return nil, err
	}
	ct, err := DecodeB64U(reply.CT, -1)
	if err != nil {
		return nil, err
	}
	key, err := DeriveReplyKey(sharedSecret, replySalt, req, reply.ReplyNonce)
	if err != nil {
		return nil, err
	}
	return OpenAESGCM(key, replyNonce, []byte(FormatReplyAAD(reply)), ct)
}

func equalConstantBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
