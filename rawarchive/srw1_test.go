package rawarchive

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad hex32 %q: %v", s, err)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func TestSRW1RoundTripAndTamper(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	parsed, err := ParsePublicKey(pk.Encode())
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if parsed.KeyID() != pk.KeyID() {
		t.Fatalf("key id mismatch: %s vs %s", parsed.KeyID(), pk.KeyID())
	}

	payload := make([]byte, SRW1ChunkPlainBytes*2+137)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	sealed, err := Seal(pk, payload)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	opened, err := Open(sk, sealed)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(opened, payload) {
		t.Fatal("roundtrip plaintext mismatch")
	}

	// Tamper 1 byte -> must fail
	bad := append([]byte(nil), sealed...)
	bad[len(bad)-1] ^= 0x01
	if _, err := Open(sk, bad); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}

	// Wrong secret key -> must fail
	other, _ := GenerateKey()
	if _, err := Open(other, sealed); err == nil {
		t.Fatal("wrong key decrypted ciphertext")
	}
}

func TestSRW1DeterministicCrossLanguageGoldenVector(t *testing.T) {
	recipientPriv := mustHex32(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	ephPriv := mustHex32(t, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	noncePrefix := [4]byte{0x11, 0x22, 0x33, 0x44}
	sk, err := NewSecretKey(recipientPriv)
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	msg := []byte("{\"role\":\"user\",\"content\":\"secret-token-sk-12345 verbatim\"}\n")
	sealed, err := SealDeterministic(pk, msg, ephPriv, noncePrefix)
	if err != nil {
		t.Fatal(err)
	}
	if pk.KeyID() != "300c9c9603b92a4b" {
		t.Fatalf("key_id = %s, want 300c9c9603b92a4b", pk.KeyID())
	}
	opened, err := Open(sk, sealed)
	if err != nil || !bytes.Equal(opened, msg) {
		t.Fatalf("open failed: %v", err)
	}
	const wantHex = "5352573100000000300c9c9603b92a4bde9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f112233440000004b6b9abb2d38ebff072b6f8b53400c7f60ef557590ef2bf8683410a0972e95cea860a47b026f3fefcac8f1ba190bdb8a88277686ba80809a5efdb6809a861328e5aad081dc44df1a7ff905a5"
	if got := hex.EncodeToString(sealed); got != wantHex {
		t.Fatalf("golden hex mismatch:\n got=%s\nwant=%s", got, wantHex)
	}
}
