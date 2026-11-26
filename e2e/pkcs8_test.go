package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func pkcs8FixtureDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "testdata", "pkcs8-ed25519-v2")
}

func verifyManifest(t *testing.T, dir string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "MANIFEST.sha256"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	listed := make([]string, 0)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		wantHex, name, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("malformed manifest line: %q", line)
		}
		listed = append(listed, name)
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read fixture %s: %v", name, err)
		}
		sum := sha256.Sum256(data)
		gotHex := hex.EncodeToString(sum[:])
		if gotHex != wantHex {
			t.Fatalf("%s: sha256 %s, want %s", name, gotHex, wantHex)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	actual := make([]string, 0)
	for _, e := range entries {
		if e.Name() != "MANIFEST.sha256" {
			actual = append(actual, e.Name())
		}
	}
	sort.Strings(listed)
	sort.Strings(actual)
	if !reflect.DeepEqual(listed, actual) {
		t.Fatalf("manifest files %v != actual %v", listed, actual)
	}
}

func TestPKCS8Ed25519V2ManifestAndGoldenVectors(t *testing.T) {
	dir := pkcs8FixtureDir(t)
	verifyManifest(t, dir)

	type formatSpec struct {
		Version   int    `json:"version"`
		Len       int    `json:"len"`
		File      string `json:"file"`
		DerB64U   string `json:"der_b64u"`
		Sha256Hex string `json:"sha256_hex"`
	}
	var vec struct {
		Schema        string                `json:"schema"`
		SeedHex       string                `json:"seed_hex"`
		PubkeyB64U    string                `json:"pubkey_b64u"`
		KeyID         string                `json:"key_id"`
		SpkiDerB64U   string                `json:"spki_der_b64u"`
		Message       string                `json:"message"`
		SignatureB64U string                `json:"signature_b64u"`
		Formats       map[string]formatSpec `json:"formats"`
	}
	rawVec, err := os.ReadFile(filepath.Join(dir, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawVec, &vec); err != nil {
		t.Fatal(err)
	}
	if vec.Schema != "pkcs8-ed25519-v2" {
		t.Fatalf("unexpected schema: %q", vec.Schema)
	}
	seed, err := hex.DecodeString(vec.SeedHex)
	if err != nil || len(seed) != 32 {
		t.Fatalf("bad seed hex: %v", err)
	}
	expectedPriv := ed25519.NewKeyFromSeed(seed)
	expectedPub := expectedPriv.Public().(ed25519.PublicKey)

	if EncodeB64U(expectedPub) != vec.PubkeyB64U {
		t.Fatalf("pubkey mismatch")
	}
	if KeyID(expectedPub) != vec.KeyID {
		t.Fatalf("key_id mismatch")
	}
	spki, err := MarshalEd25519SPKI(expectedPub)
	if err != nil {
		t.Fatal(err)
	}
	if EncodeB64U(spki) != vec.SpkiDerB64U {
		t.Fatalf("spki mismatch")
	}

	v1, err := os.ReadFile(filepath.Join(dir, "key.v1.der"))
	if err != nil {
		t.Fatal(err)
	}
	v2Ring, err := os.ReadFile(filepath.Join(dir, "key.v2-ring.der"))
	if err != nil {
		t.Fatal(err)
	}
	v2RFC, err := os.ReadFile(filepath.Join(dir, "key.v2-rfc8410.der"))
	if err != nil {
		t.Fatal(err)
	}

	mV1, err := MarshalEd25519PKCS8V1(expectedPriv)
	if err != nil || !bytes.Equal(mV1, v1) {
		t.Fatalf("MarshalEd25519PKCS8V1 mismatch: %v", err)
	}
	mRing, err := MarshalEd25519PKCS8V2Ring(expectedPriv)
	if err != nil || !bytes.Equal(mRing, v2Ring) {
		t.Fatalf("MarshalEd25519PKCS8V2Ring mismatch: %v", err)
	}
	mRFC, err := MarshalEd25519PKCS8V2RFC8410(expectedPriv)
	if err != nil || !bytes.Equal(mRFC, v2RFC) {
		t.Fatalf("MarshalEd25519PKCS8V2RFC8410 mismatch: %v", err)
	}

	for _, name := range []string{"v1", "v2_ring", "v2_rfc8410"} {
		spec := vec.Formats[name]
		der, err := os.ReadFile(filepath.Join(dir, spec.File))
		if err != nil {
			t.Fatal(err)
		}
		if len(der) != spec.Len || EncodeB64U(der) != spec.DerB64U {
			t.Fatalf("%s fixture mismatch", name)
		}
		parsed, err := ParseEd25519PKCS8(der)
		if err != nil {
			t.Fatalf("%s ParseEd25519PKCS8: %v", name, err)
		}
		if !bytes.Equal(parsed.Seed(), seed) {
			t.Fatalf("%s seed mismatch", name)
		}
		sig := ed25519.Sign(parsed, []byte(vec.Message))
		if EncodeB64U(sig) != vec.SignatureB64U {
			t.Fatalf("%s signature mismatch: got %s want %s", name, EncodeB64U(sig), vec.SignatureB64U)
		}
	}

	var rejects []struct {
		Case    string `json:"case"`
		DerB64U string `json:"der_b64u"`
	}
	rawReject, err := os.ReadFile(filepath.Join(dir, "reject.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawReject, &rejects); err != nil {
		t.Fatal(err)
	}
	for _, r := range rejects {
		der, err := DecodeB64U(r.DerB64U, -1)
		if err != nil {
			continue
		}
		if _, err := ParseEd25519PKCS8(der); err == nil {
			t.Fatalf("reject case %s unexpectedly parsed", r.Case)
		}
	}
}
