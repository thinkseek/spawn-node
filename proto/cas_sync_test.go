package proto

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCASRequestSignatures(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	lease := JobEpoch{JobID: "job-0001", LeaseEpoch: 12}
	get, err := CASObjectTarget(digest, lease, "")
	if err != nil {
		t.Fatal(err)
	}
	put, err := CASObjectTarget(digest, lease, CASChunkIndex)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := CheckpointTarget(lease.JobID)
	if err != nil {
		t.Fatal(err)
	}
	putBody := []byte{0xff, 0, '\n', 0x80}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			_, err = CheckRequest(&RawRequest{Method: r.Method, Target: r.RequestURI, Body: body, Header: r.Header}, pub)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	for _, tc := range []struct {
		method, target string
		body           []byte
	}{
		{http.MethodPost, CASHavePath, []byte(`{"job_id":"job-0001","lease_epoch":12,"digests":["` + digest + `"]}`)},
		{http.MethodGet, get, nil},
		{http.MethodPut, put, putBody},
		{http.MethodPut, get + "&kind=chunk", nil},
		{http.MethodPost, checkpoint, []byte(`{"lease_epoch":12,"turn_seq":3,"snapshot":"` + digest + `","source_event_id":"event-3","idempotency_key":"key-3"}`)},
	} {
		req, err := NewSignedRequest(key, tc.method, tc.target, KeyID(pub), strings.Repeat("b", 32), 3, 45, tc.body)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.target, err)
		}
		if !bytes.Equal(req.SignedBody, tc.body) || req.BodySHA256Hex != SHA256Hex(tc.body) {
			t.Fatalf("%s %s: incorrect signed body", tc.method, tc.target)
		}
		raw := RawRequest{Method: tc.method, Target: tc.target, Body: tc.body, Header: req.Headers()}
		if got, err := CheckRequest(&raw, pub); err != nil || got != req.Envelope {
			t.Fatalf("%s %s: verification: %v", tc.method, tc.target, err)
		}
		httpReq, err := http.NewRequestWithContext(t.Context(), tc.method, server.URL+tc.target, bytes.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		httpReq.Header = req.Headers()
		resp, err := server.Client().Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s %s: verification over HTTP returned %d", tc.method, tc.target, resp.StatusCode)
		}

		if tc.target == put {
			raw.Body = []byte{0xfe, 0, '\n', 0x80}
			if _, err := CheckRequest(&raw, pub); err == nil {
				t.Fatal("accepted a modified binary body")
			}
			raw.Body = tc.body
			raw.Target = strings.Replace(put, "lease_epoch=12", "lease_epoch=13", 1)
			if _, err := CheckRequest(&raw, pub); err == nil {
				t.Fatal("accepted a modified lease query")
			}
		}
	}

	for _, target := range []string{
		CASObjectsPath + digest,
		get,
		put + "&kind=chunk",
		strings.Replace(put, "&kind=chunk_index", "&kind=chunk-index", 1),
		strings.Replace(put, "job-0001", "job%2d0001", 1),
		strings.Replace(put, "/objects/", "/objects//", 1),
		strings.Replace(put, "/objects/", "/objects/./", 1),
		strings.Replace(put, "/objects/", "/objects/../", 1),
		strings.Replace(put, "sha256:a", "sha256:A", 1),
		strings.Replace(put, "lease_epoch=12", "lease_epoch=0", 1),
		"/node/v1/heartbeat",
	} {
		if _, err := NewSignedRequest(key, http.MethodPut, target, KeyID(pub), strings.Repeat("b", 32), 3, 45, putBody); err == nil {
			t.Errorf("accepted PUT %q", target)
		}
	}
	if _, err := signedBodyOf(http.MethodPut, put, make([]byte, MaxCASObjectBytes)); err != nil {
		t.Fatal(err)
	}
	if _, err := signedBodyOf(http.MethodPut, put, make([]byte, MaxCASObjectBytes+1)); err == nil {
		t.Fatal("accepted oversized CAS PUT")
	}
	for _, target := range []string{CASHavePath, checkpoint} {
		if _, err := signedBodyOf(http.MethodPost, target, putBody); err == nil {
			t.Errorf("accepted binary JSON request at %s", target)
		}
	}
	if _, err := signedBodyOf(http.MethodGet, get, putBody); err == nil {
		t.Fatal("accepted a CAS GET body")
	}
}

func testCheckpointRequest() CheckpointRequest {
	return CheckpointRequest{
		LeaseEpoch:     7,
		TurnSeq:        1,
		Snapshot:       "sha256:" + strings.Repeat("a", 64),
		SourceEventID:  "event-1",
		IdempotencyKey: "checkpoint-1",
	}
}

func TestCheckpointRequestValidationContract(t *testing.T) {
	good := testCheckpointRequest()
	if err := good.ValidateIdentity(); err != nil {
		t.Fatalf("valid identity rejected: %v", err)
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}

	// spawn#399 validate_for_job requires turn_seq >= 1 and a sane lease.
	for name, mutate := range map[string]func(*CheckpointRequest){
		"turn_seq_zero":         func(r *CheckpointRequest) { r.TurnSeq = 0 },
		"turn_seq_too_large":    func(r *CheckpointRequest) { r.TurnSeq = maxSafeInteger },
		"lease_epoch_zero":      func(r *CheckpointRequest) { r.LeaseEpoch = 0 },
		"lease_epoch_too_large": func(r *CheckpointRequest) { r.LeaseEpoch = maxSafeInteger },
	} {
		t.Run(name, func(t *testing.T) {
			req := good
			mutate(&req)
			if err := req.ValidateIdentity(); err == nil {
				t.Fatal("ValidateIdentity accepted invalid identity")
			}
			if err := req.Validate(); err == nil {
				t.Fatal("Validate accepted invalid request")
			}
		})
	}

	// Event keys must be trimmed tokens, matching the gateway check_token.
	for _, key := range []string{" event-1", "event-1 ", "event-1\n", "event-1\t", "event-1　", "\tevent-1\t"} {
		req := good
		req.SourceEventID = key
		if err := req.ValidateIdentity(); err == nil {
			t.Fatalf("ValidateIdentity accepted untrimmed source_event_id %q", key)
		}
		req = good
		req.IdempotencyKey = key
		if err := req.Validate(); err == nil {
			t.Fatalf("Validate accepted untrimmed idempotency_key %q", key)
		}
		if ValidEventKey(key) {
			t.Fatalf("ValidEventKey accepted whitespace-padded key %q", key)
		}
	}

	// Digest fields are still checked by the full Validate once known.
	req := good
	req.Snapshot = "sha256:" + strings.Repeat("A", 64)
	if err := req.Validate(); err == nil {
		t.Fatal("accepted uppercase snapshot digest")
	}
	req = good
	req.Snapshot = "sha256:short"
	if err := req.Validate(); err == nil {
		t.Fatal("accepted malformed snapshot digest")
	}
	req = good
	req.ParentSnapshot = "sha256:" + strings.Repeat("z", 63)
	if err := req.Validate(); err == nil {
		t.Fatal("accepted malformed parent snapshot digest")
	}
	// ValidateIdentity alone does not require the snapshot digest yet.
	req = good
	req.Snapshot = ""
	if err := req.ValidateIdentity(); err != nil {
		t.Fatalf("ValidateIdentity should precede snapshot capture: %v", err)
	}
}

func TestValidEventKeyContract(t *testing.T) {
	valid := []string{
		"event-1",
		"a_b.c-d",
		"0123456789",
		strings.Repeat("e", MaxEventKeyBytes),
	}
	for _, s := range valid {
		if !ValidEventKey(s) {
			t.Errorf("ValidEventKey(%q) = false, want true", truncateForLog(s))
		}
	}
	invalid := []string{
		"",
		strings.Repeat("e", MaxEventKeyBytes+1),
		"event\n1",
		"event\x001",
		" event-1",
		"event-1 ",
		"event-1\r\n",
		string([]byte{0xff, 0xfe}),
	}
	for _, s := range invalid {
		if ValidEventKey(s) {
			t.Errorf("ValidEventKey(%q) = true, want false", truncateForLog(s))
		}
	}
}

func truncateForLog(s string) string {
	if len(s) <= 32 {
		return s
	}
	return s[:16] + "..." + s[len(s)-16:]
}

func TestCASSyncResponseValidation(t *testing.T) {
	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)
	digestC := "sha256:" + strings.Repeat("c", 64)

	t.Run("put_ack", func(t *testing.T) {
		good := CASObjectPutResponse{V: CASProtocolVersion, Digest: digestA, Stored: true, Bytes: 123, ServerTimeMs: 9}
		if err := good.ValidateAck(digestA, 123); err != nil {
			t.Fatalf("good ack rejected: %v", err)
		}
		for name, mutate := range map[string]func(*CASObjectPutResponse){
			"wrong_version":    func(a *CASObjectPutResponse) { a.V = 0 },
			"future_version":   func(a *CASObjectPutResponse) { a.V = CASProtocolVersion + 1 },
			"digest_mismatch":  func(a *CASObjectPutResponse) { a.Digest = digestB },
			"digest_malformed": func(a *CASObjectPutResponse) { a.Digest = "sha256:zzz" },
			"bytes_mismatch":   func(a *CASObjectPutResponse) { a.Bytes = 124 },
		} {
			t.Run(name, func(t *testing.T) {
				ack := good
				mutate(&ack)
				if err := ack.ValidateAck(digestA, 123); err == nil {
					t.Fatal("mutated PUT ack accepted")
				}
			})
		}
		// Stored=false is a legitimate dedup ack and must still validate.
		dedup := good
		dedup.Stored = false
		if err := dedup.ValidateAck(digestA, 123); err != nil {
			t.Fatalf("dedup ack rejected: %v", err)
		}
	})

	t.Run("checkpoint_ack", func(t *testing.T) {
		req := testCheckpointRequest()
		req.TurnSeq = 3
		jobID := "job-cas-0001"
		good := CheckpointResponse{
			V: CASProtocolVersion, JobID: jobID, LeaseEpoch: req.LeaseEpoch,
			TurnSeq: req.TurnSeq, Snapshot: req.Snapshot, TreeDigest: digestC,
			RecordedAtMs: 4567, ServerTimeMs: 4567,
		}
		if err := good.ValidateFor(req, jobID); err != nil {
			t.Fatalf("good checkpoint ack rejected: %v", err)
		}
		for name, mutate := range map[string]func(*CheckpointResponse){
			"wrong_version":      func(a *CheckpointResponse) { a.V = 2 },
			"job_mismatch":       func(a *CheckpointResponse) { a.JobID = "job-cas-0002" },
			"job_malformed":      func(a *CheckpointResponse) { a.JobID = "bad job" },
			"lease_mismatch":     func(a *CheckpointResponse) { a.LeaseEpoch = req.LeaseEpoch + 1 },
			"turn_mismatch":      func(a *CheckpointResponse) { a.TurnSeq = req.TurnSeq + 1 },
			"snapshot_mismatch":  func(a *CheckpointResponse) { a.Snapshot = digestB },
			"snapshot_malformed": func(a *CheckpointResponse) { a.Snapshot = "sha256:short" },
			"tree_malformed":     func(a *CheckpointResponse) { a.TreeDigest = "nope" },
		} {
			t.Run(name, func(t *testing.T) {
				ack := good
				mutate(&ack)
				if err := ack.ValidateFor(req, jobID); err == nil {
					t.Fatal("mutated checkpoint ack accepted")
				}
			})
		}
		if err := good.ValidateFor(req, "job-cas-9999"); err == nil {
			t.Fatal("ack accepted for a different target job id")
		}
	})
}
