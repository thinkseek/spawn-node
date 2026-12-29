package front

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func TestNodeGWUsageBucketsForwardingAndValidation(t *testing.T) {
	_, primaryPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	bootID := strings.Repeat("0", 15) + "3" + strings.Repeat("c", 16)
	nowMs := uint64(1795600000000)

	sock := shortTempSock(t, "core-usage.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)

	var ipcUsageCalls atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":false}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub), bootID)
	})
	mux.HandleFunc("/ipc/v1/node/usage", func(w http.ResponseWriter, r *http.Request) {
		ipcUsageCalls.Add(1)
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		if err := json.Unmarshal(b, &req); err != nil {
			t.Fatalf("bad IPC request JSON: %v", err)
		}
		if _, ok := req["cell_id"]; ok {
			t.Fatalf("unexpected cell_id in IPC body: %s", b)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"pubkey":%q,"accepted":1,"skipped":0}`,
			base64.StdEncoding.EncodeToString(nodePub))
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:   sock,
		PrimaryKey: primaryPriv,
		CASDir:     t.TempDir(),
		Cells:      []string{"c0"},
		Clock:      func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	hour := int64(nowMs) - (int64(nowMs) % proto.HourMs)
	body, err := json.Marshal(proto.NodeUsagePush{
		V: 1, CellID: "c0",
		Buckets: []proto.NodeUsageBucket{{
			Source: "agy", Model: "gemini-4-neon", BucketMs: hour,
			Messages: 3, InputTokens: 500, OutputTokens: 80, ObservedAtMs: int64(nowMs),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sreq, err := proto.NewSignedRequest(nodePriv, http.MethodPost, proto.NodeUsagePath, nodeID, bootID, 1, nowMs, body)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+proto.NodeUsagePath, bytes.NewReader(sreq.Body))
	req.Header = sreq.Headers()
	req.ContentLength = int64(len(sreq.Body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, respBody)
	}
	var ans proto.NodeUsageAnswer
	if err := json.Unmarshal(respBody, &ans); err != nil || ans.Accepted != 1 || ans.Skipped != 0 {
		t.Fatalf("unexpected answer: err=%v body=%s", err, respBody)
	}
	if ipcUsageCalls.Load() != 1 {
		t.Fatalf("ipc calls=%d want 1", ipcUsageCalls.Load())
	}

	// Invalid body must be refused before IPC.
	badBody := []byte(`{"v":1,"cell_id":"c0","buckets":[{"source":"bad","model":"m","bucket_ms":3600000,"observed_at_ms":1}]}`)
	breq, _ := proto.NewSignedRequest(nodePriv, http.MethodPost, proto.NodeUsagePath, nodeID, bootID, 2, nowMs, badBody)
	hreq, _ := http.NewRequest(http.MethodPost, srv.URL+proto.NodeUsagePath, bytes.NewReader(breq.Body))
	hreq.Header = breq.Headers()
	hreq.ContentLength = int64(len(breq.Body))
	bresp, err := http.DefaultClient.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	bresp.Body.Close()
	if bresp.StatusCode != http.StatusBadRequest || ipcUsageCalls.Load() != 1 {
		t.Fatalf("bad push status=%d ipc=%d", bresp.StatusCode, ipcUsageCalls.Load())
	}

	// Audit 146 P2-5: strict JSON validation rejects duplicate keys, invalid
	// UTF-8, and integers >= 2^53 before IPC; Envelope.Sign signs raw bytes
	// without the client-side ValidateJSON gate.
	sendRaw := func(seq uint64, body []byte) int {
		env := proto.Envelope{
			Method:        http.MethodPost,
			Path:          proto.NodeUsagePath,
			NodeID:        nodeID,
			BootID:        bootID,
			Seq:           seq,
			TsMs:          nowMs,
			BodySHA256Hex: proto.SHA256Hex(body),
		}
		sig, err := env.Sign(nodePriv)
		if err != nil {
			t.Fatalf("Envelope.Sign: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, srv.URL+proto.NodeUsagePath, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(proto.HeaderNodeID, nodeID)
		req.Header.Set(proto.HeaderNodeBoot, bootID)
		req.Header.Set(proto.HeaderNodeSeq, fmt.Sprintf("%d", seq))
		req.Header.Set(proto.HeaderNodeTs, fmt.Sprintf("%d", nowMs))
		req.Header.Set(proto.HeaderNodeSig, sig)
		req.ContentLength = int64(len(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	strictBad := [][]byte{
		[]byte(`{"v":1,"cell_id":"c0","cell_id":"c0","buckets":[]}`),
		[]byte("{\"v\":1,\"cell_id\":\"c\xff0\",\"buckets\":[]}"),
		[]byte(`{"v":1,"cell_id":"c0","buckets":[{"source":"agy","model":"m","bucket_ms":3600000,"messages":9007199254740992,"observed_at_ms":1}]}`),
	}
	for i, raw := range strictBad {
		if code := sendRaw(uint64(3+i), raw); code != http.StatusBadRequest {
			t.Fatalf("strict-JSON violation %d status=%d, want 400", i, code)
		}
	}
	if ipcUsageCalls.Load() != 1 {
		t.Fatalf("strict-JSON invalid pushes reached IPC: calls=%d want 1", ipcUsageCalls.Load())
	}
}
