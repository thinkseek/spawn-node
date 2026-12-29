package proto_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// The fixture directory shared byte-for-byte with crates/spawn-node-proto
// (section 7). vectors.json is Fable 5.2's generator output, copied
// verbatim; every other file is derived from it by materialize() below.
// `go test ./proto -run TestFixtures -update` rewrites the derived files;
// without -update the test regenerates them in memory and fails on any
// byte of difference.
const fixtureDir = "../testdata/node-protocol-v1"

var update = flag.Bool("update", false, "rewrite the derived fixture files")

// Vectors is vectors.json.
type Vectors struct {
	NodeSeedHex            string `json:"node_seed_hex"`
	NodePubkeyB64U         string `json:"node_pubkey_b64u"`
	NodeID                 string `json:"node_id"`
	PrimarySeedHex         string `json:"primary_seed_hex"`
	PrimaryPubkeyB64U      string `json:"primary_pubkey_b64u"`
	PrimaryKeyID           string `json:"primary_key_id"`
	BootID                 string `json:"boot_id"`
	SpecBody               string `json:"spec_body"`
	SpecSHA256             string `json:"spec_sha256"`
	SpecSig                string `json:"spec_sig"`
	BeatBody               string `json:"beat_body"`
	BeatBytes              int    `json:"beat_bytes"`
	BeatSHA256             string `json:"beat_sha256"`
	BeatSigningInputSHA256 string `json:"beat_signing_input_sha256"`
	BeatSig                string `json:"beat_sig"`
	AckBody                string `json:"ack_body"`
	AckSHA256              string `json:"ack_sha256"`
	AckSig                 string `json:"ack_sig"`
	ArtifactPath           string `json:"artifact_path"`
	EmptySHA256            string `json:"empty_sha256"`
	ArtifactGetSig         string `json:"artifact_get_sig"`
	GrantBytes             string `json:"grant_bytes"`
	GrantSHA256            string `json:"grant_sha256"`
	GrantSig               string `json:"grant_sig"`
	ResultMeta             string `json:"result_meta"`
	ResultMetaSHA256       string `json:"result_meta_sha256"`
	ResultSig              string `json:"result_sig"`
	TreeSHA256V1           string `json:"tree_sha256_v1"`
	EnrollToken            string `json:"enroll_token"`
	EnrollTokenSHA256      string `json:"enroll_token_sha256"`
}

func loadVectors(t testing.TB) Vectors {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v Vectors
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("vectors.json: %v", err)
	}
	return v
}

func seedKey(t testing.TB, seedHex string) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(seedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("seed %q: %v", seedHex, err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// The fixed facts of the fixtures that are not in vectors.json.
const (
	resultLog  = "| gate ok\n\n! warn\n"
	resultPath = "/node/v1/jobs/gate-0123456789ab-k3x9q2ma/result"
)

var treeFiles = map[string]string{ // gen_vectors.py `files`
	"tree/build":          "#!/bin/sh\ncargo build --release\n",
	"tree/check-tests.sh": "#!/bin/sh\nexit 0\n",
	"tree/sub/001.sh":     "#!/bin/sh\nexit 1\n",
}

// rawSign signs an eight-line input without the envelope's validation, so a
// reject fixture can carry a signature that is valid over its defect.
func rawSign(priv ed25519.PrivateKey, method, target, nodeID, bootID, seq, ts string, signed []byte) string {
	in := strings.Join([]string{proto.ReqPrefix, method, target, nodeID, bootID, seq, ts, proto.SHA256Hex(signed)}, "\n") + "\n"
	return proto.B64U(ed25519.Sign(priv, []byte(in)))
}

func renderRawRequest(r *proto.RawRequest) []byte {
	var b bytes.Buffer
	b.WriteString(r.Method + " " + r.Target + "\n")
	for _, name := range []string{proto.HeaderNodeID, proto.HeaderNodeBoot, proto.HeaderNodeSeq, proto.HeaderNodeTs, proto.HeaderNodeSig} {
		for _, v := range r.Header.Values(name) {
			b.WriteString(name + ": " + v + "\n")
		}
	}
	b.WriteString("\n")
	b.Write(r.Body)
	return b.Bytes()
}

func rawReq(method, target string, hdr [5]string, body []byte) []byte {
	r := &proto.RawRequest{Method: method, Target: target, Body: body, Header: map[string][]string{}}
	names := []string{proto.HeaderNodeID, proto.HeaderNodeBoot, proto.HeaderNodeSeq, proto.HeaderNodeTs, proto.HeaderNodeSig}
	for i, n := range names {
		r.Header.Set(n, hdr[i])
	}
	return renderRawRequest(r)
}

// refusalCase is one row of section 2.4 as a signed answer.
type refusalCase struct {
	Status       int    `json:"status"`
	Error        string `json:"error"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	NodeID       string `json:"node_id"`
	BootID       string `json:"boot_id"`
	Seq          uint64 `json:"seq"`
	ServerTimeMs uint64 `json:"server_time_ms"`
	Body         string `json:"body"`
	BodySHA256   string `json:"body_sha256"`
	PrimaryKey   string `json:"primary_key"`
	PrimarySig   string `json:"primary_sig"`
	Reaction     string `json:"reaction"`
}

var refusalRows = []struct {
	status         int
	err, method    string
	path, reaction string
}{
	{400, "bad_request", "POST", "/node/v1/heartbeat", "log; do not resend the same bytes"},
	{401, "bad_signature", "POST", "/node/v1/heartbeat", "full jitter backoff"},
	{401, "unknown_node", "POST", "/node/v1/heartbeat", "full jitter backoff"},
	{401, "revoked", "POST", "/node/v1/heartbeat", "stop every job; exit 78; no restart loop"},
	{409, "clock_skew", "POST", "/node/v1/heartbeat", "offset_ms = server_time_ms - local_now_ms; retry at once, once"},
	{409, "replay", "POST", "/node/v1/heartbeat", "seq = max(seq, local) + 1; retry"},
	{409, "stale_boot", "POST", "/node/v1/heartbeat", "exit non-zero: another process owns the identity"},
	{409, "beat_first", "POST", "/node/v1/spec", "send a heartbeat now, then retry"},
	{409, "lease_fenced", "POST", resultPath, "keep results/<job>.<epoch>/ until GC; stop advertising it"},
	{413, "too_large", "POST", resultPath, "truncate per section 3.5 and resend"},
	{429, "busy", "POST", "/node/v1/heartbeat", "full jitter backoff"},
	{503, "busy", "POST", "/node/v1/heartbeat", "full jitter backoff"},
}

// materialize returns every derived fixture file (path relative to the
// fixture directory -> exact bytes), MANIFEST.sha256 excluded.
func materialize(t testing.TB, v Vectors) map[string][]byte {
	t.Helper()
	node, primary := seedKey(t, v.NodeSeedHex), seedKey(t, v.PrimarySeedHex)
	out := map[string][]byte{}
	keys, _ := json.MarshalIndent(map[string]string{
		"node_seed_hex": v.NodeSeedHex, "node_pubkey_b64u": v.NodePubkeyB64U, "node_id": v.NodeID,
		"primary_seed_hex": v.PrimarySeedHex, "primary_pubkey_b64u": v.PrimaryPubkeyB64U,
		"primary_key_id": v.PrimaryKeyID,
	}, "", "  ")
	out["keys.json"] = append(keys, '\n')
	out["boot_id.txt"] = []byte(v.BootID + "\n")
	out["spec.json"] = []byte(v.SpecBody)
	out["heartbeat.req.json"] = []byte(v.BeatBody)
	out["heartbeat.resp.json"] = []byte(v.AckBody)
	out["grant.json"] = []byte(v.GrantBytes)
	out["result.meta.json"] = []byte(v.ResultMeta)
	out["result.log"] = []byte(resultLog)
	out["enroll.token.txt"] = []byte(v.EnrollToken + "\n")
	for p, c := range treeFiles {
		out[p] = []byte(c)
	}
	hdr := func(seq, ts, sig string) [5]string { return [5]string{v.NodeID, v.BootID, seq, ts, sig} }
	out["artifact.get.txt"] = rawReq("GET", v.ArtifactPath, hdr("3", "1795600005000", v.ArtifactGetSig), nil)

	// refusals.json: one signed answer per row of section 2.4.
	var cases []refusalCase
	for i, row := range refusalRows {
		seq := uint64(10 + i)
		st := uint64(1795600000120 + 1000*i)
		if row.err == "clock_skew" {
			st = 1795600300000 // five minutes ahead of the request's ts
		}
		body := fmt.Sprintf(`{"v":1,"error":%q,"server_time_ms":%d}`, row.err, st)
		env := proto.Envelope{NodeID: v.NodeID, BootID: v.BootID, Seq: seq}
		h, err := proto.SignResponse(primary, env, row.status, st, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		cases = append(cases, refusalCase{row.status, row.err, row.method, row.path, v.NodeID, v.BootID, seq, st,
			body, proto.SHA256Hex([]byte(body)), h.Get(proto.HeaderPrimaryKey), h.Get(proto.HeaderPrimarySig), row.reaction})
	}
	var rb bytes.Buffer
	enc := json.NewEncoder(&rb)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cases); err != nil {
		t.Fatal(err)
	}
	out["refusals.json"] = rb.Bytes()

	// reject/*.txt: each request carries a signature that is valid over
	// its own bytes, so the named defect is the only reason to refuse it.
	beat := []byte(v.BeatBody)
	sig := func(method, target, seq string, body []byte) string {
		return rawSign(node, method, target, v.NodeID, v.BootID, seq, "1795600000000", body)
	}
	get := func(name, target string) {
		out["reject/"+name+".txt"] = rawReq("GET", target, hdr("3", "1795600000000", sig("GET", target, "3", nil)), nil)
	}
	digest := strings.TrimPrefix(v.ArtifactPath, "/node/v1/artifacts/sha256:")
	get("pct-in-path", "/node/v1/artifacts/sha256%3A"+digest)
	get("double-slash", "/node/v1//artifacts/sha256:"+digest)
	get("dotdot-segment", "/node/v1/artifacts/../registry-manifest")
	get("dot-segment", "/node/v1/./registry-manifest")
	post := func(name, seqHdr, sigHdr string, body []byte) {
		out["reject/"+name+".txt"] = rawReq("POST", "/node/v1/heartbeat", hdr(seqHdr, "1795600000000", sigHdr), body)
	}
	post("seq-leading-zero", "01", sig("POST", "/node/v1/heartbeat", "1", beat), beat) // valid over "1"
	post("padded-signature", "1", sig("POST", "/node/v1/heartbeat", "1", beat)+"==", beat)
	dup := []byte(`{"v":1,` + strings.TrimPrefix(v.BeatBody, "{"))
	post("duplicate-json-key", "1", sig("POST", "/node/v1/heartbeat", "1", dup), dup)
	float := []byte(strings.TrimSuffix(v.BeatBody, "}") + `,"load1_milli":1.25}`)
	post("float", "1", sig("POST", "/node/v1/heartbeat", "1", float), float)
	base := len(strings.TrimSuffix(v.BeatBody, "}") + `,"pad":""}`)
	big := []byte(strings.TrimSuffix(v.BeatBody, "}") + `,"pad":"` + strings.Repeat("x", proto.MaxHeartbeatBody+1-base) + `"}`)
	if len(big) != proto.MaxHeartbeatBody+1 {
		t.Fatalf("oversized beat is %d bytes", len(big))
	}
	post("beat-4097-bytes", "1", sig("POST", "/node/v1/heartbeat", "1", big), big)
	return out
}

func manifest(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		fmt.Fprintf(&b, "%x  %s\n", sum, n)
	}
	return b.Bytes()
}

// TestFixtures: the directory holds exactly vectors.json, the derived files
// and a sorted MANIFEST.sha256 over all of them, byte for byte.
func TestFixtures(t *testing.T) {
	v := loadVectors(t)
	want := materialize(t, v)
	vec, err := os.ReadFile(filepath.Join(fixtureDir, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		for p, b := range want {
			full := filepath.Join(fixtureDir, p)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	want["vectors.json"] = vec
	// gate-outcomes/*.json are derived by the executor's test from a fake
	// gate (go test ./executor -run TestGateOutcomes -update); here they
	// are only covered by the manifest.
	_ = filepath.WalkDir(filepath.Join(fixtureDir, "gate-outcomes"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(fixtureDir, p)
			b, rerr := os.ReadFile(p)
			if rerr == nil {
				want[filepath.ToSlash(rel)] = b
			}
		}
		return nil
	})
	wantManifest := manifest(want)
	if *update {
		if err := os.WriteFile(filepath.Join(fixtureDir, "MANIFEST.sha256"), wantManifest, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string][]byte{}
	err = filepath.WalkDir(fixtureDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(fixtureDir, p)
		b, err := os.ReadFile(p)
		got[filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	gotManifest := got["MANIFEST.sha256"]
	delete(got, "MANIFEST.sha256")
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("unexpected fixture file %s", p)
		}
	}
	for p, b := range want {
		if g, ok := got[p]; !ok {
			t.Errorf("missing fixture file %s (run with -update)", p)
		} else if !bytes.Equal(g, b) {
			t.Errorf("fixture %s differs from what vectors.json derives", p)
		}
	}
	if !bytes.Equal(gotManifest, wantManifest) {
		t.Errorf("MANIFEST.sha256 does not match the files")
	}
	if !bytes.Equal(manifest(got), gotManifest) {
		t.Errorf("MANIFEST.sha256 does not match the files on disk")
	}
	t.Logf("fixtures: %d files + MANIFEST.sha256 verified", len(got))
}

// TestRefusalsFixture: every row of section 2.4 is present and its signed
// answer verifies under the primary key (and fails under the node key).
func TestRefusalsFixture(t *testing.T) {
	v := loadVectors(t)
	primary := seedKey(t, v.PrimarySeedHex).Public().(ed25519.PublicKey)
	nodePub := seedKey(t, v.NodeSeedHex).Public().(ed25519.PublicKey)
	b, err := os.ReadFile(filepath.Join(fixtureDir, "refusals.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []refusalCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != len(refusalRows) {
		t.Fatalf("%d refusal cases, want %d", len(cases), len(refusalRows))
	}
	for _, c := range cases {
		h := map[string][]string{proto.HeaderPrimaryKey: {c.PrimaryKey}, proto.HeaderPrimarySig: {c.PrimarySig}}
		env := proto.Envelope{NodeID: c.NodeID, BootID: c.BootID, Seq: c.Seq}
		st, err := proto.VerifyResponse(primary, env, c.Status, h, []byte(c.Body))
		if err != nil || st != c.ServerTimeMs {
			t.Errorf("%d %s: %v (server time %d)", c.Status, c.Error, err, st)
		}
		if _, err := proto.VerifyResponse(nodePub, env, c.Status, h, []byte(c.Body)); err == nil {
			t.Errorf("%d %s verified under the wrong key", c.Status, c.Error)
		}
		env.Seq++ // an old answer replayed to a new request
		if _, err := proto.VerifyResponse(primary, env, c.Status, h, []byte(c.Body)); err == nil {
			t.Errorf("%d %s verified for another seq", c.Status, c.Error)
		}
		if c.BodySHA256 != proto.SHA256Hex([]byte(c.Body)) {
			t.Errorf("%d %s: body_sha256", c.Status, c.Error)
		}
	}
}
