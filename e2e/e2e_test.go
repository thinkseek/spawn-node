package e2e

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func e2eFixtureDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "testdata", "spawn-e2e-v2")
}

func TestSpawnE2EV2ManifestAndGoldenVectors(t *testing.T) {
	dir := e2eFixtureDir(t)
	verifyManifest(t, dir)

	var vec struct {
		V                    string          `json:"v"`
		SenderEd25519SeedHex string          `json:"sender_ed25519_seed_hex"`
		SenderEd25519PubB64U string          `json:"sender_ed25519_pub_b64u"`
		SenderID             string          `json:"sender_id"`
		ResponderEd25519Seed string          `json:"responder_ed25519_seed_hex"`
		ResponderEd25519Pub  string          `json:"responder_ed25519_pub_b64u"`
		ResponderID          string          `json:"responder_id"`
		SenderEphSeedHex     string          `json:"sender_eph_x25519_seed_hex"`
		ResponderX25519Seed  string          `json:"responder_x25519_seed_hex"`
		SharedSecretHex      string          `json:"shared_secret_hex"`
		RequestSigningInput  string          `json:"request_signing_input"`
		RequestKeyHex        string          `json:"request_key_hex"`
		RequestPlaintext     string          `json:"request_plaintext"`
		RequestEnvelope      RequestEnvelope `json:"request_envelope"`
		ReplyInfo            string          `json:"reply_info"`
		ReplyAAD             string          `json:"reply_aad"`
		ReplyKeyHex          string          `json:"reply_key_hex"`
		ReplyPlaintext       string          `json:"reply_plaintext"`
		ReplyEnvelope        ReplyEnvelope   `json:"reply_envelope"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	if vec.V != RequestVersion {
		t.Fatalf("unexpected v: %q", vec.V)
	}

	respXSeed, _ := hex.DecodeString(vec.ResponderX25519Seed)
	respXPriv, err := ecdh.X25519().NewPrivateKey(respXSeed)
	if err != nil {
		t.Fatal(err)
	}

	header := FormatRequestHeader(vec.RequestEnvelope)
	if header != vec.RequestSigningInput {
		t.Fatalf("request signing input mismatch:\ngot:  %q\nwant: %q", header, vec.RequestSigningInput)
	}

	replay := NewReplayCache()
	opts := OpenOptions{
		NowMs:       vec.RequestEnvelope.AtMs,
		Replay:      replay,
		ResponderID: vec.ResponderID,
		AllowSender: func(id string) bool { return id == vec.SenderID },
	}
	plain, shared, err := OpenRequest(vec.RequestEnvelope, respXPriv, opts)
	if err != nil {
		t.Fatalf("OpenRequest failed: %v", err)
	}
	if string(plain) != vec.RequestPlaintext {
		t.Fatalf("plaintext mismatch: %q vs %q", plain, vec.RequestPlaintext)
	}
	if hex.EncodeToString(shared) != vec.SharedSecretHex {
		t.Fatalf("shared secret mismatch: %x vs %s", shared, vec.SharedSecretHex)
	}

	reqSalt, _ := DecodeB64U(vec.RequestEnvelope.Salt, 32)
	reqKey, err := DeriveRequestKey(shared, reqSalt, header)
	if err != nil || hex.EncodeToString(reqKey) != vec.RequestKeyHex {
		t.Fatalf("request key mismatch: %x vs %s (%v)", reqKey, vec.RequestKeyHex, err)
	}

	// Replaying the exact golden request envelope must fail with ErrReplay.
	if _, _, err := OpenRequest(vec.RequestEnvelope, respXPriv, opts); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay on duplicate request, got %v", err)
	}

	if info := FormatReplyInfo(vec.RequestEnvelope, vec.ReplyEnvelope.ReplyNonce); info != vec.ReplyInfo {
		t.Fatalf("reply info mismatch")
	}
	if aad := FormatReplyAAD(vec.ReplyEnvelope); aad != vec.ReplyAAD {
		t.Fatalf("reply aad mismatch")
	}
	replySalt, _ := DecodeB64U(vec.ReplyEnvelope.ReplySalt, 32)
	replyKey, err := DeriveReplyKey(shared, replySalt, vec.RequestEnvelope, vec.ReplyEnvelope.ReplyNonce)
	if err != nil || hex.EncodeToString(replyKey) != vec.ReplyKeyHex {
		t.Fatalf("reply key mismatch: %x vs %s (%v)", replyKey, vec.ReplyKeyHex, err)
	}
	replyPlain, err := OpenReply(vec.RequestEnvelope, vec.ReplyEnvelope, shared)
	if err != nil {
		t.Fatalf("OpenReply failed: %v", err)
	}
	if string(replyPlain) != vec.ReplyPlaintext {
		t.Fatalf("reply plaintext mismatch: %q vs %q", replyPlain, vec.ReplyPlaintext)
	}
}

func TestSpawnE2EV2RejectVectorsAndRoundTrip(t *testing.T) {
	dir := e2eFixtureDir(t)
	var vec struct {
		ResponderX25519Seed string `json:"responder_x25519_seed_hex"`
	}
	rawVec, _ := os.ReadFile(filepath.Join(dir, "vectors.json"))
	_ = json.Unmarshal(rawVec, &vec)
	respXSeed, _ := hex.DecodeString(vec.ResponderX25519Seed)
	respXPriv, err := ecdh.X25519().NewPrivateKey(respXSeed)
	if err != nil {
		t.Fatal(err)
	}

	var rejects []struct {
		Case          string          `json:"case"`
		X25519PubB64U string          `json:"x25519_pub_b64u"`
		Envelope      RequestEnvelope `json:"envelope"`
	}
	rawReject, err := os.ReadFile(filepath.Join(dir, "reject.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawReject, &rejects); err != nil {
		t.Fatal(err)
	}
	for _, r := range rejects {
		if r.X25519PubB64U != "" {
			pt, err := DecodeB64U(r.X25519PubB64U, 32)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := X25519Agree(respXPriv, pt); err == nil {
				t.Fatalf("%s: low-order point unexpectedly succeeded", r.Case)
			}
			continue
		}
		if _, _, err := OpenRequest(r.Envelope, respXPriv, OpenOptions{NowMs: r.Envelope.AtMs}); err == nil {
			t.Fatalf("%s: tampered envelope unexpectedly succeeded", r.Case)
		}
	}

	// Clock skew rejection
	_, senderPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	respSignPub, _, _ := ed25519.GenerateKey(rand.Reader)
	responderID := KeyID(respSignPub)
	respEphPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)

	reqMsg := []byte(`{"op":"ping"}`)
	env, reqShared, err := SealRequest(
		senderPriv,
		responderID,
		respEphPriv.PublicKey().Bytes(),
		42,
		"chan-live",
		1_000_000,
		reqMsg,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenRequest(env, respEphPriv, OpenOptions{NowMs: 1_000_000 + MaxSkewMs + 1}); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew, got %v", err)
	}

	openedReq, respShared, err := OpenRequest(env, respEphPriv, OpenOptions{
		NowMs:       1_000_000 + 500,
		Replay:      NewReplayCache(),
		ResponderID: responderID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(openedReq, reqMsg) || !bytes.Equal(reqShared, respShared) {
		t.Fatal("live request roundtrip mismatch")
	}

	replyMsg := []byte(`{"ok":true}`)
	rep, err := SealReply(env, respShared, replyMsg)
	if err != nil {
		t.Fatal(err)
	}
	openedRep, err := OpenReply(env, rep, reqShared)
	if err != nil || !bytes.Equal(openedRep, replyMsg) {
		t.Fatalf("live reply roundtrip failed: %v", err)
	}
}
