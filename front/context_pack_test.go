package front

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// Phase 2B: the gateway signs an agent grant with a context pack only when
// the node would accept it (proto.Grant.ContextPack); anything else is
// refused before signing.
func TestBuildCanonicalGrantContextPack(t *testing.T) {
	_, primaryPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodeID := proto.KeyID(nodePriv.Public().(ed25519.PublicKey))
	nowMs := uint64(1795600000000)
	d := "sha256:" + strings.Repeat("ab", 32)
	d2 := "sha256:" + strings.Repeat("cd", 32)
	ledger := func(kind, contextDigest string, roles ...[2]string) json.RawMessage {
		inputs := `{"engine":"claude","workspace":{"repo":"spawn","base":"` + strings.Repeat("a", 40) + `"},"prompt_mode":"oneshot"`
		if contextDigest != "" {
			inputs += `,"context_digest":"` + contextDigest + `"`
		}
		inputs += "}"
		var urls []string
		for _, r := range roles {
			urls = append(urls, `{"role":"`+r[0]+`","digest":"`+r[1]+`","size":10,"url":"/node/v1/artifacts/`+r[1]+`"}`)
		}
		return json.RawMessage(`{"job_id":"agent-01234567","lease_epoch":1,"kind":"` + kind + `","cost":{"agent_claude":1},"attempt":1,` +
			`"spec":{"timeout_s":60,"inputs":` + inputs + `,"artifact_urls":[` + strings.Join(urls, ",") + `]}}`)
	}
	built, err := buildCanonicalGrant(ledger("agent", d, [2]string{proto.ArtifactRoleContextPack, d}), nodeID, nowMs+30000)
	if err != nil {
		t.Fatal(err)
	}
	sg := proto.SignedGrant{Grant: proto.B64U(built), Sig: proto.B64U(ed25519.Sign(primaryPriv, proto.GrantSigningInput(built)))}
	g, _, err := proto.VerifyGrant(primaryPriv.Public().(ed25519.PublicKey), sg, nodeID, nowMs)
	if err != nil {
		t.Fatalf("VerifyGrant: %v\n%s", err, built)
	}
	if a, ok, err := g.ContextPack(d); !ok || err != nil || a.Digest != d {
		t.Fatalf("context pack %+v %v %v\n%s", a, ok, err, built)
	}
	for name, raw := range map[string]json.RawMessage{
		"mismatch":  ledger("agent", d, [2]string{proto.ArtifactRoleContextPack, d2}),
		"missing":   ledger("agent", d),
		"orphan":    ledger("agent", "", [2]string{proto.ArtifactRoleContextPack, d}),
		"duplicate": ledger("agent", d, [2]string{proto.ArtifactRoleContextPack, d}, [2]string{proto.ArtifactRoleContextPack, d}),
		"no size":   json.RawMessage(strings.Replace(string(ledger("agent", d, [2]string{proto.ArtifactRoleContextPack, d})), `"size":10`, `"size":0`, 1)),
	} {
		if _, err := buildCanonicalGrant(raw, nodeID, nowMs+30000); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}
