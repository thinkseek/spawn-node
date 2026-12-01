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
