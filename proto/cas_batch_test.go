package proto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"net/http"
	"strings"
	"testing"
)

func batchTestDigest(b byte) string {
	return "sha256:" + strings.Repeat(string("0123456789abcdef"[b%16]), 64)
}

func batchRaw(t *testing.T, digest string) [32]byte {
	t.Helper()
	raw, err := CASBatchRawDigest(digest)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCASBatchMagicExact(t *testing.T) {
	want := []byte{'S', 'C', 'B', '1', 0x00, 0x00, 0x00, 0x01}
	if !bytes.Equal(casBatchMagic[:], want) {
		t.Fatalf("magic = %v, want %v", casBatchMagic, want)
	}
	if string(casBatchMagic[:4]) != "SCB1" || binary.BigEndian.Uint32(casBatchMagic[4:]) != 1 {
		t.Fatal("magic version u32 must be 1 big-endian")
	}
}

func TestCASBatchPutTargetGrammar(t *testing.T) {
	lease := JobEpoch{JobID: "job-cas-0001", LeaseEpoch: 7}
	got, err := CASBatchPutTarget(lease)
	if err != nil {
		t.Fatal(err)
	}
	want := "/node/v1/cas/batch-put?job_id=job-cas-0001&lease_epoch=7"
	if got != want {
		t.Fatalf("target = %q, want exact %q", got, want)
	}
	if err := ValidateTarget(got); err != nil {
		t.Fatal(err)
	}
	if cap, ok := CapFor("PUT", got); !ok || cap != MaxCASBatchBody {
		t.Fatalf("CapFor PUT batch-put = (%d,%v), want (%d,true)", cap, ok, MaxCASBatchBody)
	}
	if cap, ok := CapFor("POST", CASBatchGetPath); !ok || cap != MaxCASBatchGetBody {
		t.Fatalf("CapFor POST batch-get = (%d,%v), want (%d,true)", cap, ok, MaxCASBatchGetBody)
	}
	// The get route with a stray query is not the contracted target.
	if _, ok := CapFor("POST", CASBatchGetPath+"?job_id=x"); ok {
		t.Fatal("batch-get with query must not match the strict route cap")
	}
	// Malformed batch-put queries must not be recognized as the verb.
	for _, bad := range []string{
		CASBatchPutPath + "?job_id=job-cas-0001",                          // missing epoch
		CASBatchPutPath + "?job_id=job-cas-0001&lease_epoch=7&kind=chunk", // extra kind
		CASBatchPutPath + "?job_id=bad%20id&lease_epoch=7",                // invalid job id
		CASBatchPutPath + "?job_id=job-cas-0001&lease_epoch=0",            // epoch zero
		CASBatchPutPath + "?job_id=job-cas-0001&lease_epoch=07",           // leading zero
		CASBatchPutPath + "?job_id=job-cas-0001&lease_epoch=7&extra=1",    // extra param
	} {
		if _, ok := CapFor(http.MethodPut, bad); ok {
			t.Errorf("CapFor accepted malformed batch-put target %q", bad)
		}
	}
	if _, err := CASBatchPutTarget(JobEpoch{JobID: "bad job", LeaseEpoch: 7}); err == nil {
		t.Error("CASBatchPutTarget accepted invalid job id")
	}
	if _, err := CASBatchPutTarget(JobEpoch{JobID: "job-cas-0001", LeaseEpoch: 0}); err == nil {
		t.Error("CASBatchPutTarget accepted epoch 0")
	}
	// The param grammar itself accepts reversed order (the builder never
	// emits it); the canonical builder output is asserted above.
	if !validCASBatchPutQuery("lease_epoch=7&job_id=job-cas-0001") {
		t.Error("param grammar should parse reversed-but-complete query")
	}
}

func TestCASBatchGetRequestValidate(t *testing.T) {
	good := CASBatchGetRequest{
		V: CASProtocolVersion, JobID: "job-cas-0001", LeaseEpoch: 7,
		Digests: []string{batchTestDigest(1), batchTestDigest(2)},
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("good request rejected: %v", err)
	}
	body, err := good.MarshalBody()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(body); err != nil {
		t.Fatalf("marshaled request is not strict JSON: %v", err)
	}
	if len(body) > MaxCASBatchGetBody {
		t.Fatalf("request body %d over %d", len(body), MaxCASBatchGetBody)
	}
	for name, mutate := range map[string]func(*CASBatchGetRequest){
		"v0":         func(r *CASBatchGetRequest) { r.V = 0 },
		"v2":         func(r *CASBatchGetRequest) { r.V = 2 },
		"bad_job":    func(r *CASBatchGetRequest) { r.JobID = "nope" },
		"epoch_zero": func(r *CASBatchGetRequest) { r.LeaseEpoch = 0 },
		"no_digests": func(r *CASBatchGetRequest) { r.Digests = nil },
		"too_many":   func(r *CASBatchGetRequest) { r.Digests = make([]string, MaxCASBatchObjects+1) },
		"bad_digest": func(r *CASBatchGetRequest) { r.Digests[0] = "sha256:ABC" },
		"wrong_algo": func(r *CASBatchGetRequest) { r.Digests[0] = "sha1:" + strings.Repeat("a", 40) },
	} {
		t.Run(name, func(t *testing.T) {
			req := good
			mutate(&req)
			if err := req.Validate(); err == nil {
				t.Fatal("invalid request accepted")
			}
		})
	}
}

func TestCASBatchPutRoundTrip(t *testing.T) {
	objs := []CASBatchPutEntry{
		{Digest: batchRaw(t, batchTestDigest(1)), Kind: CASBatchKindChunk, Data: []byte("hello chunk")},
		{Digest: batchRaw(t, batchTestDigest(2)), Kind: CASBatchKindChunkIndex, Data: bytes.Repeat([]byte{'i'}, 100)},
		{Digest: batchRaw(t, batchTestDigest(3)), Kind: CASBatchKindTree, Data: []byte("tree-bytes")},
		{Digest: batchRaw(t, batchTestDigest(4)), Kind: CASBatchKindSnapshot, Data: []byte("snap-bytes")},
		{Digest: batchRaw(t, batchTestDigest(5)), Kind: CASBatchKindBlob, Data: []byte("blob")},
		{Digest: batchRaw(t, batchTestDigest(6)), Kind: CASBatchKindCommit, Data: []byte("commit")},
	}
	body, err := EncodeCASBatchPut(objs)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(body, casBatchMagic[:]) {
		t.Fatal("encoded body missing magic")
	}
	decoded, err := DecodeCASBatchPut(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != len(objs) {
		t.Fatalf("decoded %d entries, want %d", len(decoded), len(objs))
	}
	for i := range objs {
		if decoded[i].Digest != objs[i].Digest || decoded[i].Kind != objs[i].Kind ||
			!bytes.Equal(decoded[i].Data, objs[i].Data) {
			t.Fatalf("entry %d round trip mismatch", i)
		}
	}
}

func TestCASBatchPutStrictCaps(t *testing.T) {
	one := func(kind byte, n int) CASBatchPutEntry {
		return CASBatchPutEntry{Digest: [32]byte{byte(kind)}, Kind: kind, Data: make([]byte, n)}
	}
	if _, err := EncodeCASBatchPut(nil); err == nil {
		t.Error("empty batch accepted")
	}
	bigCount := make([]CASBatchPutEntry, MaxCASBatchObjects+1)
	for i := range bigCount {
		bigCount[i] = one(CASBatchKindTree, 1)
	}
	if _, err := EncodeCASBatchPut(bigCount); err == nil {
		t.Error("257 entries accepted")
	}
	if _, err := EncodeCASBatchPut([]CASBatchPutEntry{one(CASBatchKindTree, MaxCASObjectBytes+1)}); err == nil {
		t.Error("object over 4 MiB accepted")
	}
	// Aggregate payload over 16 MiB: five 4 MiB objects.
	heavy := []CASBatchPutEntry{
		one(CASBatchKindChunk, MaxCASObjectBytes),
		one(CASBatchKindChunk, MaxCASObjectBytes),
		one(CASBatchKindChunk, MaxCASObjectBytes),
		one(CASBatchKindChunk, MaxCASObjectBytes),
		one(CASBatchKindChunk, 1),
	}
	if _, err := EncodeCASBatchPut(heavy); err == nil {
		t.Error("aggregate payload over 16 MiB accepted")
	}
	if _, err := EncodeCASBatchPut([]CASBatchPutEntry{{Digest: [32]byte{1}, Kind: 99, Data: nil}}); err == nil {
		t.Error("unknown kind tag accepted")
	}
	// Decoder rejects trailing bytes and bad magic.
	good, err := EncodeCASBatchPut([]CASBatchPutEntry{one(CASBatchKindTree, 4)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeCASBatchPut(append(append([]byte(nil), good...), 0)); err == nil {
		t.Error("put decoder accepted trailing byte")
	}
	badMagic := append([]byte(nil), good...)
	copy(badMagic[:8], []byte("NOPE...."))
	if _, err := DecodeCASBatchPut(badMagic); err == nil {
		t.Error("put decoder accepted bad magic")
	}
}

func TestCASBatchGetResponseRoundTripAndStrict(t *testing.T) {
	d1 := batchRaw(t, batchTestDigest(1))
	d2 := batchRaw(t, batchTestDigest(2))
	d3 := batchRaw(t, batchTestDigest(3))
	want := [][32]byte{d1, d2, d3}
	entries := []CASBatchGetEntry{
		{Digest: d1, Status: CASBatchStatusFound, Data: []byte("payload-one")},
		{Digest: d2, Status: CASBatchStatusNotFound},
		{Digest: d3, Status: CASBatchStatusTruncatedRetry},
	}
	body, err := EncodeCASBatchGetResponse(entries)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCASBatchGetResponse(body, want)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Status != 1 || !bytes.Equal(got[0].Data, []byte("payload-one")) ||
		got[1].Status != 0 || got[1].Data != nil || got[2].Status != 2 || got[2].Data != nil {
		t.Fatalf("decoded entries mismatch: %+v", got)
	}

	// Count echo mismatch.
	if _, err := DecodeCASBatchGetResponse(body, want[:2]); err == nil {
		t.Error("count mismatch accepted")
	}
	// Echoed digest mismatch.
	wrong := [][32]byte{d1, d2, {0xff}}
	if _, err := DecodeCASBatchGetResponse(body, wrong); err == nil {
		t.Error("digest echo mismatch accepted")
	}
	// Found payload whose hash the caller would verify; here just framing.
	// A not-found entry carrying payload is rejected by the encoder and decoder.
	bad := []CASBatchGetEntry{{Digest: d1, Status: CASBatchStatusNotFound, Data: []byte("x")}}
	if _, err := EncodeCASBatchGetResponse(bad); err == nil {
		t.Error("encoder allowed payload on not_found")
	}
	// Unknown status byte.
	raw, _ := EncodeCASBatchGetResponse([]CASBatchGetEntry{{Digest: d1, Status: CASBatchStatusFound, Data: []byte("x")}})
	raw[12+32] = 9 // status offset after magic(8)+count(4)+digest(32)
	if _, err := DecodeCASBatchGetResponse(raw, [][32]byte{d1}); err == nil {
		t.Error("unknown status accepted")
	}
	// Trailing bytes.
	if _, err := DecodeCASBatchGetResponse(append(append([]byte(nil), body...), 1), want); err == nil {
		t.Error("get decoder accepted trailing bytes")
	}
	// Short body.
	if _, err := DecodeCASBatchGetResponse(body[:10], want); err == nil {
		t.Error("short response accepted")
	}
}

func TestCASBatchSignedRequestRoundTrip(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := KeyID(pub)
	boot := strings.Repeat("b", 32)
	now := uint64(1795600000000)

	// batch-get: signed strict JSON through NewSignedRequest/CheckRequest.
	reqBody, err := (CASBatchGetRequest{
		V: CASProtocolVersion, JobID: "job-cas-0001", LeaseEpoch: 7,
		Digests: []string{batchTestDigest(1)},
	}).MarshalBody()
	if err != nil {
		t.Fatal(err)
	}
	getReq, err := NewSignedRequest(key, http.MethodPost, CASBatchGetPath, nodeID, boot, 1, now, reqBody)
	if err != nil {
		t.Fatal(err)
	}
	raw := &RawRequest{Method: "POST", Target: CASBatchGetPath, Header: getReq.Headers(), Body: reqBody}
	if env, err := CheckRequest(raw, pub); err != nil || env.Path != CASBatchGetPath {
		t.Fatalf("batch-get CheckRequest: env=%+v err=%v", env, err)
	}

	// batch-put: binary SCB1 body is signed verbatim and JSON validation is
	// skipped for PUT.
	putTarget, err := CASBatchPutTarget(JobEpoch{JobID: "job-cas-0001", LeaseEpoch: 7})
	if err != nil {
		t.Fatal(err)
	}
	putBody, err := EncodeCASBatchPut([]CASBatchPutEntry{
		{Digest: batchRaw(t, batchTestDigest(1)), Kind: CASBatchKindTree, Data: []byte{0xff, 0x00, 0x80}},
	})
	if err != nil {
		t.Fatal(err)
	}
	putReq, err := NewSignedRequest(key, "PUT", putTarget, nodeID, boot, 2, now, putBody)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(putReq.SignedBody, putBody) {
		t.Fatal("batch-put signed body must be the raw SCB1 bytes")
	}
	rawPut := &RawRequest{Method: "PUT", Target: putTarget, Header: putReq.Headers(), Body: putBody}
	if _, err := CheckRequest(rawPut, pub); err != nil {
		t.Fatalf("batch-put CheckRequest: %v", err)
	}
	// Tampering with one framed byte breaks the signature.
	tampered := append([]byte(nil), putBody...)
	tampered[len(tampered)-1] ^= 0xff
	rawPut.Body = tampered
	if _, err := CheckRequest(rawPut, pub); err == nil {
		t.Fatal("tampered batch-put body verified")
	}
}
