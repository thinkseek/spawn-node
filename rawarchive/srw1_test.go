package rawarchive

import (
	"bytes"
	"compress/gzip"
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
	state := uint64(0x9e3779b97f4a7c15)
	for i := range payload {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		payload[i] = byte(state & 0xff)
	}
	sealed, err := Seal(pk, payload)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if sealed[4] != 0 {
		t.Fatalf("incompressible payload flags=%d, want 0", sealed[4])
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
	sk, err := newSecretKey(recipientPriv)
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	msg := []byte("{\"role\":\"user\",\"content\":\"secret-token-sk-12345 verbatim\"}\n")
	sealed, err := sealWithFlagsDeterministic(pk, msg, 0, ephPriv, noncePrefix)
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

func TestSRW1GzipCompressionBombAndTrailingBytes(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()

	line := []byte("{\"role\":\"assistant\",\"content\":\"repeat-for-gzip-golden-vector-0123456789\"}\n")
	plain := bytes.Repeat(line, 64)
	sealed, err := Seal(pk, plain)
	if err != nil {
		t.Fatalf("Seal gzip: %v", err)
	}
	if sealed[4] != SRW1FlagGzip {
		t.Fatalf("expected SRW1FlagGzip, got %d", sealed[4])
	}
	if len(sealed)*3 >= len(plain) {
		t.Fatalf("expected strong compression: sealed=%d plain=%d", len(sealed), len(plain))
	}
	opened, err := Open(sk, sealed)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("Open gzip failed: %v", err)
	}

	tiny := []byte("hi")
	sealedTiny, err := Seal(pk, tiny)
	if err != nil || sealedTiny[4] != 0 {
		t.Fatalf("tiny payload should stay uncompressed: err=%v flags=%v", err, sealedTiny[4])
	}

	// Flag tamper must fail AES-GCM authentication.
	flipped := append([]byte(nil), sealed...)
	flipped[4] = 0
	if _, err := Open(sk, flipped); err == nil {
		t.Fatal("flipped flag byte was accepted")
	}

	// Unknown flag bit must fail closed.
	unknown := append([]byte(nil), sealed...)
	unknown[4] = 0x02
	if _, err := Open(sk, unknown); err == nil {
		t.Fatal("unknown flag byte was accepted")
	}

	// Decompression bomb (> MaxSRW1DecompressedBytes) must be rejected.
	var bombBuf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&bombBuf, gzip.BestSpeed)
	zeros := make([]byte, 64*1024)
	for written := 0; written < MaxSRW1DecompressedBytes+1; {
		take := min(len(zeros), MaxSRW1DecompressedBytes+1-written)
		if _, err := gz.Write(zeros[:take]); err != nil {
			t.Fatal(err)
		}
		written += take
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sealedBomb, err := sealWithFlags(pk, bombBuf.Bytes(), SRW1FlagGzip)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sk, sealedBomb); err == nil {
		t.Fatal("gzip bomb was accepted")
	}

	// Trailing bytes after gzip stream must be rejected.
	gzBytes, _ := hex.DecodeString("1f8b08000000000000ffab562acacf4955b2524a2c2ece2c2e49cc2b51d2514acecf2b4905b2ac948a520b52134b74d3f28b74d3ab320b74d3f3735252f374cb52934b8042068646c626a666e616964ab55cd5a3268d9ac4050025c292c050020000")
	gzBytes = append(gzBytes, []byte("junk")...)
	sealedTrailing, err := sealWithFlags(pk, gzBytes, SRW1FlagGzip)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sk, sealedTrailing); err == nil {
		t.Fatal("trailing bytes after gzip stream were accepted")
	}
}

func TestSRW1GzipDeterministicCrossLanguageGoldenVector(t *testing.T) {
	recipientPriv := mustHex32(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	ephPriv := mustHex32(t, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	noncePrefix := [4]byte{0x11, 0x22, 0x33, 0x44}
	sk, err := newSecretKey(recipientPriv)
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	gzBytes, _ := hex.DecodeString("1f8b08000000000000ffab562acacf4955b2524a2c2ece2c2e49cc2b51d2514acecf2b4905b2ac948a520b52134b74d3f28b74d3ab320b74d3f3735252f374cb52934b8042068646c626a666e616964ab55cd5a3268d9ac4050025c292c050020000")
	sealed, err := sealWithFlagsDeterministic(pk, gzBytes, SRW1FlagGzip, ephPriv, noncePrefix)
	if err != nil {
		t.Fatal(err)
	}
	const wantHex = "5352573101000000300c9c9603b92a4bde9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f11223344000000720f33c142548edd3d09e5536018e49c0bd98849aea66b4266207b1fd91c35fa96831f3f200fe36e2d298e80792ba4cb7ba398800b4ac6f8470c38f91e7d09a507bdcc3974a3299c4e62bbe3128f57df8798067f249fb9c40bd7c7599e9cf94615b613123f61c57e9675cf17784116a71f9a09"
	if got := hex.EncodeToString(sealed); got != wantHex {
		t.Fatalf("gzip golden hex mismatch:\n got=%s\nwant=%s", got, wantHex)
	}
	wantPlain := bytes.Repeat([]byte("{\"role\":\"assistant\",\"content\":\"repeat-for-gzip-golden-vector-0123456789\"}\n"), 8)
	opened, err := Open(sk, sealed)
	if err != nil || !bytes.Equal(opened, wantPlain) {
		t.Fatalf("open gzip golden failed: %v", err)
	}
}
