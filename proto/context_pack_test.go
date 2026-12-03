package proto_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// Phase 2B: an agent grant's context pack. inputs.context_digest is
// "sha256:<64 lowercase hex>" and needs a workspace; the grant then names
// exactly one context_pack artifact of that digest, and no grant names
// one otherwise. Grants without either are unchanged (v1 and AR-5C v2).
func TestAgentGrantContextPack(t *testing.T) {
	primPub, primPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := proto.KeyID(nodePub)
	nowMs := uint64(time.Now().UnixMilli())
	verify := func(g proto.Grant) (*proto.Grant, error) {
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		sg := proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(ed25519.Sign(primPriv, proto.GrantSigningInput(raw)))}
		parsed, _, err := proto.VerifyGrant(primPub, sg, nodeID, nowMs)
		return parsed, err
	}
	const base = "5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"
	d := "sha256:" + strings.Repeat("ab", 32)
	d2 := "sha256:" + strings.Repeat("cd", 32)
	url := func(role, digest string) proto.ArtifactURL {
		return proto.ArtifactURL{Role: role, Digest: digest, Size: 10240, URL: "/node/v1/artifacts/" + digest}
	}
	inputs := func(digest string) json.RawMessage {
		b, err := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base},
			PromptMode: "oneshot", ContextDigest: digest})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	grant := func(kind string, in json.RawMessage, urls ...proto.ArtifactURL) proto.Grant {
		return proto.Grant{V: 1, JobID: "agent-0123456789abcdef", LeaseEpoch: 1, NodeID: nodeID, Kind: kind,
			ExpiresMs: nowMs + 30000, Attempt: 1, Cost: map[string]int64{"agent_claude": 1, "tmpfs_mb": 1024},
			TimeoutS: 600, Inputs: in, Env: map[string]string{}, Requires: map[string]string{}, ArtifactURLs: urls}
	}

	// Valid: one context_pack of the inputs' digest, beside other roles.
	g, err := verify(grant(proto.JobKindAgent, inputs(d), url("baseline_bundle", d2), url(proto.ArtifactRoleContextPack, d)))
	if err != nil {
		t.Fatal(err)
	}
	in, err := proto.ParseAgentGrantInputs(g.Inputs)
	if err != nil || in.ContextDigest != d {
		t.Fatalf("inputs %+v %v", in, err)
	}
	if a, ok, err := g.ContextPack(in.ContextDigest); err != nil || !ok || a.Digest != d || a.Role != proto.ArtifactRoleContextPack {
		t.Fatalf("ContextPack: %+v %v %v", a, ok, err)
	}
	if !strings.Contains(string(inputs(d)), `"context_digest":"`+d+`"`) || strings.Contains(string(inputs("")), "context_digest") {
		t.Fatalf("context_digest wire: %s / %s", inputs(d), inputs(""))
	}

	// Backward compatible: neither a context_digest nor a context_pack.
	for name, bg := range map[string]proto.Grant{
		"v2 workspace":       grant(proto.JobKindAgent, inputs(""), url("baseline_bundle", d2)),
		"v1 agent":           grant(proto.JobKindAgent, json.RawMessage(`{"engine":"claude","prompt_mode":"interactive"}`)),
		"agent, null inputs": grant(proto.JobKindAgent, json.RawMessage(`null`)),
		"gate":               grant(proto.JobKindGate, json.RawMessage(`{}`), url("delta_bundle", d2), url("controller_pack", d)),
	} {
		if bg.Kind == proto.JobKindGate {
			bg.Cost = map[string]int64{"gate_sandbox": 1}
		}
		g, err := verify(bg)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, ok, err := g.ContextPack(""); ok || err != nil {
			t.Errorf("%s: ContextPack %v %v", name, ok, err)
		}
	}
	raw, err := os.ReadFile("../testdata/ar5c/agent_grant_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v2 proto.Grant
	if err := json.Unmarshal(raw, &v2); err != nil {
		t.Fatal(err)
	}
	if in, err := proto.ParseAgentGrantInputs(v2.Inputs); err != nil || in.ContextDigest != "" {
		t.Fatalf("AGENT_GRANT_V2 inputs %+v %v", in, err)
	} else if _, ok, err := v2.ContextPack(in.ContextDigest); ok || err != nil {
		t.Fatalf("AGENT_GRANT_V2 ContextPack %v %v", ok, err)
	}

	// Refused: the cross-field invariant.
	for name, bg := range map[string]proto.Grant{
		"missing context_pack":    grant(proto.JobKindAgent, inputs(d), url("baseline_bundle", d)),
		"mismatched context_pack": grant(proto.JobKindAgent, inputs(d), url(proto.ArtifactRoleContextPack, d2)),
		"duplicate context_pack":  grant(proto.JobKindAgent, inputs(d), url(proto.ArtifactRoleContextPack, d), url(proto.ArtifactRoleContextPack, d)),
		"context_pack, no digest": grant(proto.JobKindAgent, inputs(""), url(proto.ArtifactRoleContextPack, d)),
		"context_pack, no inputs": grant(proto.JobKindAgent, json.RawMessage(`null`), url(proto.ArtifactRoleContextPack, d)),
		"context_pack on a gate":  grant(proto.JobKindGate, json.RawMessage(`{}`), url(proto.ArtifactRoleContextPack, d)),
	} {
		if bg.Kind == proto.JobKindGate {
			bg.Cost = map[string]int64{"gate_sandbox": 1}
		}
		if _, err := verify(bg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Refused: a context_digest not sha256:<64 lowercase hex>, or one
	// without a workspace.
	for _, bad := range []string{
		strings.Repeat("ab", 32),                    // no algorithm
		"sha256:" + strings.Repeat("ab", 31) + "a",  // 63 hex
		"sha256:" + strings.Repeat("ab", 32) + "a",  // 65 hex
		"sha256:" + strings.Repeat("AB", 32),        // uppercase
		"SHA256:" + strings.Repeat("ab", 32),        // uppercase algorithm
		"sha512:" + strings.Repeat("ab", 64),        // another algorithm
		"sha256:" + strings.Repeat("ab", 31) + "zz", // not hex
		"sha256:" + strings.Repeat("ab", 32) + "\n", // trailing newline
		" sha256:" + strings.Repeat("ab", 32),       // leading space
		"sha256-" + strings.Repeat("ab", 32),        // another separator
		"sha256:" + strings.Repeat("ab", 32) + ":x", // a suffix
		"blake3:" + strings.Repeat("ab", 32),        // another algorithm, same length
	} {
		if proto.ValidContextDigest(bad) {
			t.Errorf("ValidContextDigest(%q)", bad)
		}
		if _, err := proto.ParseAgentGrantInputs(inputs(bad)); err == nil {
			t.Errorf("inputs with context_digest %q accepted", bad)
		}
		if _, err := verify(grant(proto.JobKindAgent, inputs(bad), url(proto.ArtifactRoleContextPack, bad))); err == nil {
			t.Errorf("grant with context_digest %q accepted", bad)
		}
	}
	noWorkspace := json.RawMessage(`{"engine":"claude","working_dir":"w","context_digest":"` + d + `"}`)
	if _, err := proto.ParseAgentGrantInputs(noWorkspace); err == nil {
		t.Error("a context_digest without a workspace accepted")
	}

	// CR R1 P1-4: the pack's declared size is 1..MaxContextPackBytes (it
	// bounds the download).
	sized := func(size int64) proto.ArtifactURL {
		u := url(proto.ArtifactRoleContextPack, d)
		u.Size = size
		return u
	}
	for _, size := range []int64{0, -1, proto.MaxContextPackBytes + 1, 1 << 62} {
		if _, err := verify(grant(proto.JobKindAgent, inputs(d), sized(size))); err == nil {
			t.Errorf("context_pack of size %d accepted", size)
		}
	}
	for _, size := range []int64{1, proto.MaxContextPackBytes} {
		if _, err := verify(grant(proto.JobKindAgent, inputs(d), sized(size))); err != nil {
			t.Errorf("context_pack of size %d: %v", size, err)
		}
	}
}

// CR R1 P1-1: agent inputs refuse an unknown key (top level or in the
// workspace): a field a node does not know, a context_digest to an older
// one, is never silently dropped.
func TestAgentGrantInputsUnknownField(t *testing.T) {
	const base = "5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"
	for _, bad := range []string{
		`{"engine":"claude","context":"x"}`,
		`{"engine":"claude","workspace":{"repo":"spawn","base":"` + base + `","branch":"main"}}`,
		`{"engine":"claude","Context_Digest_X":1}`,
	} {
		if _, err := proto.ParseAgentGrantInputs(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	full := `{"engine":"claude","terminal":"t1","workspace":{"repo":"spawn","base":"` + base + `"},"prompt_mode":"oneshot",` +
		`"initial_prompt":"p","model":"m","turn_timeout_s":60,"herdr_session":"h","context_digest":"sha256:` + strings.Repeat("ab", 32) + `"}`
	if _, err := proto.ParseAgentGrantInputs(json.RawMessage(full)); err != nil {
		t.Fatalf("every known field: %v", err)
	}
}
