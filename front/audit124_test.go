package front

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/proto"
)

// Audit 124 P1-2: unauthenticated invalid-signature floods naming a victim
// Spawn-Node-Id must never drain the victim node's rate-limit bucket or
// cause 429 on that node's valid signed requests.
func TestNodeGWInvalidSignatureFloodsDoNotDrainVictimBucketAudit124(t *testing.T) {
	_, primaryPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	bootID := strings.Repeat("0", 15) + "1" + strings.Repeat("c", 16)

	sock := shortTempSock(t, "core-flood.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":false}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub), bootID)
	})
	var beats int
	mux.HandleFunc("/ipc/v1/node/beat", func(w http.ResponseWriter, r *http.Request) {
		beats++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "pubkey": base64.StdEncoding.EncodeToString(nodePub),
			"server_time_ms": 1795600000000, "next_beat_ms": 5000, "lease_ttl_s": 90,
			"need_spec": false, "need_sync": map[string]string{},
			"renewed": []any{}, "fenced": []any{}, "acked_results": []any{},
			"grants": []any{}, "drain": false,
		})
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	nowMs := uint64(1795600000000)
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:   sock,
		PrimaryKey: primaryPriv,
		CASDir:     t.TempDir(),
		Clock:      func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	// Warm key cache so invalid-signature floods exercise the local verify
	// path without IPC amplification.
	gw.KeyCache().Put(nodeID, nodePub, bootID)
	srv := httptest.NewServer(gw)
	defer srv.Close()

	beatBody := []byte(fmt.Sprintf(
		`{"v":1,"cell_id":"c0","state":"idle","spec_sha256":%q,"capacities":{"gate_sandbox":{"free":2,"total":4}},"tmpfs_budget_mb":{"free":1024,"total":2048},"leases":[],"lease_results_pending":[],"warm_bases":[],"edge":"boot"}`,
		strings.Repeat("0", 64),
	))

	makeReq := func(seq uint64, source string, tamper bool) *http.Request {
		sr, err := proto.NewSignedRequest(nodePriv, http.MethodPost, "/node/v1/heartbeat", nodeID, bootID, seq, nowMs, beatBody)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/node/v1/heartbeat", bytes.NewReader(beatBody))
		if err != nil {
			t.Fatal(err)
		}
		for k, vals := range sr.Headers() {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		if tamper {
			sig := req.Header.Get(proto.HeaderNodeSig)
			repl := byte('A')
			if sig[len(sig)/2] == 'A' {
				repl = 'B'
			}
			b := []byte(sig)
			b[len(b)/2] = repl
			req.Header.Set(proto.HeaderNodeSig, string(b))
		}
		// Loopback peer trusts X-Forwarded-For: each flood comes from a
		// distinct per-source bucket (still bounded by the aggregate peer cap).
		req.Header.Set("X-Forwarded-For", source)
		return req
	}

	// 40 unauthenticated invalid-signature requests from distinct sources
	// (well over APIPerWindow) naming the victim node.
	for i := 0; i < 40; i++ {
		req := makeReq(uint64(i+1), fmt.Sprintf("198.51.100.%d", i+1), true)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("invalid-signature flood %d = %d (%.200s), want 401 bad_signature", i, resp.StatusCode, rb)
		}
	}

	// The victim's valid signed beat from a fresh source must succeed.
	req := makeReq(100, "203.0.113.250", false)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid victim beat after invalid-signature floods = %d (%.200s), want 200 (bucket drained)", resp.StatusCode, rb)
	}
	if beats != 1 {
		t.Fatalf("core beat calls = %d, want 1", beats)
	}
}

// Audit 124 P1-3: the edge HTTP server bounds request reads with a 30s
// ReadTimeout (closing Slowloris body-drain stalls) while leaving
// WriteTimeout unset so long-lived SSE streams stay open.
func TestEdgeHTTPServerReadTimeoutAudit124(t *testing.T) {
	srv := newEdgeHTTPServer(http.NewServeMux())
	if srv.ReadTimeout != 30*time.Second {
		t.Fatalf("edge ReadTimeout = %v, want 30s", srv.ReadTimeout)
	}
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("edge ReadHeaderTimeout = %v, want 10s", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout != 60*time.Second {
		t.Fatalf("edge IdleTimeout = %v, want 60s", srv.IdleTimeout)
	}
	if srv.WriteTimeout != 0 {
		t.Fatalf("edge WriteTimeout = %v, want 0 for long-lived SSE streams", srv.WriteTimeout)
	}
}

// Audit 124 P2-3: writeCASObject verifies the bytes of an existing same-size
// object before deduping and atomically replaces it when corrupt.
func TestWriteCASObjectReplacesSameSizeCorruptObjectAudit124(t *testing.T) {
	casDir := t.TempDir()
	payload := []byte("front-cas-payload-1234")
	sum := sha256.Sum256(payload)
	hexStr := hex.EncodeToString(sum[:])
	store, err := cas.Open(casDir)
	if err != nil {
		t.Fatal(err)
	}
	dstDir := filepath.Join(store.Root, "objects", "sha256", hexStr[:2])
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dstDir, hexStr)
	corrupt := bytes.Repeat([]byte{'Z'}, len(payload))
	if err := os.WriteFile(dst, corrupt, 0o444); err != nil {
		t.Fatal(err)
	}
	n, err := writeCASObject(store.Root, hexStr, uint64(len(payload)), 1<<20, bytes.NewReader(payload))
	if err != nil || n != int64(len(payload)) {
		t.Fatalf("writeCASObject over corrupt same-size object = (%d, %v)", n, err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("stored object = %q (%v), want %q", got, err, payload)
	}
	if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("stored object mode = %v (%v), want 0444", fi, err)
	}
	// Valid duplicate upload still dedupes cleanly.
	if n, err := writeCASObject(store.Root, hexStr, uint64(len(payload)), 1<<20, bytes.NewReader(payload)); err != nil || n != int64(len(payload)) {
		t.Fatalf("writeCASObject valid duplicate = (%d, %v)", n, err)
	}
}
