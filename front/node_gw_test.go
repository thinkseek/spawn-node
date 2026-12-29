package front

import (
	"bufio"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func TestLoadOrCreatePrimaryKeyAndAllPKCS8Formats(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "gw.pk8")

	first, err := LoadOrCreatePrimaryKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreatePrimaryKey create: %v", err)
	}
	fi, err := os.Lstat(keyPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v (%v), want 0600", fi, err)
	}
	again, err := LoadOrCreatePrimaryKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreatePrimaryKey reload: %v", err)
	}
	if !bytes.Equal(first, again) {
		t.Fatal("reloaded key differs from created key")
	}

	// Loose permissions -> refused.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreatePrimaryKey(keyPath); err == nil {
		t.Fatal("expected mode 0644 refusal")
	}

	// Symlink -> refused.
	_ = os.Chmod(keyPath, 0o600)
	symPath := filepath.Join(dir, "sym.pk8")
	if err := os.Symlink(keyPath, symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreatePrimaryKey(symPath); err == nil {
		t.Fatal("expected symlink refusal")
	}

	// Cross-language PKCS#8 parity: v1 (48B), v2_ring (83B), v2_rfc8410 (85B).
	pkcs8Dir := filepath.Join("..", "testdata", "pkcs8-ed25519-v2")
	vecBytes, err := os.ReadFile(filepath.Join(pkcs8Dir, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		PubkeyB64U    string `json:"pubkey_b64u"`
		KeyID         string `json:"key_id"`
		Message       string `json:"message"`
		SignatureB64U string `json:"signature_b64u"`
	}
	if err := json.Unmarshal(vecBytes, &vec); err != nil {
		t.Fatal(err)
	}
	for _, fname := range []string{"key.v1.der", "key.v2-ring.der", "key.v2-rfc8410.der"} {
		der, err := os.ReadFile(filepath.Join(pkcs8Dir, fname))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, fname)
		if err := os.WriteFile(p, der, 0o600); err != nil {
			t.Fatal(err)
		}
		priv, err := LoadOrCreatePrimaryKey(p)
		if err != nil {
			t.Fatalf("%s failed LoadOrCreatePrimaryKey: %v", fname, err)
		}
		pub := priv.Public().(ed25519.PublicKey)
		if proto.B64U(pub) != vec.PubkeyB64U || proto.KeyID(pub) != vec.KeyID {
			t.Fatalf("%s public key mismatch", fname)
		}
		if gotSig := proto.B64U(ed25519.Sign(priv, []byte(vec.Message))); gotSig != vec.SignatureB64U {
			t.Fatalf("%s sig mismatch: got %s want %s", fname, gotSig, vec.SignatureB64U)
		}
	}
}

func TestNodeGWRejectFixturesAllRefused(t *testing.T) {
	fixDir := filepath.Join("..", "testdata", "node-protocol-v1")
	vecRaw, err := os.ReadFile(filepath.Join(fixDir, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		NodeSeedHex string `json:"node_seed_hex"`
		NodeID      string `json:"node_id"`
		BootID      string `json:"boot_id"`
	}
	if err := json.Unmarshal(vecRaw, &vec); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(vec.NodeSeedHex)
	nodePub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)

	sock := shortTempSock(t, "core-reject.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)

	var beatCalls atomic.Uint64
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":false}`,
			vec.NodeID, base64.StdEncoding.EncodeToString(nodePub), vec.BootID)
	})
	mux.HandleFunc("/ipc/v1/node/beat", func(w http.ResponseWriter, r *http.Request) {
		beatCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:   sock,
		PrimaryKey: priv,
		CASDir:     t.TempDir(),
		Clock:      func() time.Time { return time.UnixMilli(1795600000000) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	gwSrv := &http.Server{Handler: gw}
	go func() { _ = gwSrv.Serve(tcpLn) }()
	defer gwSrv.Close()

	files, err := filepath.Glob(filepath.Join(fixDir, "reject", "*.txt"))
	if err != nil || len(files) < 9 {
		t.Fatalf("reject fixtures count = %d (%v)", len(files), err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := proto.ParseRawRequest(b)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}

		// Send verbatim HTTP/1.1 bytes over TCP so client URL normalization never masks defects.
		conn, err := net.Dial("tcp", tcpLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		var wire bytes.Buffer
		fmt.Fprintf(&wire, "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n", raw.Method, raw.Target)
		for name, vals := range raw.Header {
			for _, v := range vals {
				fmt.Fprintf(&wire, "%s: %s\r\n", name, v)
			}
		}
		if raw.Method == http.MethodPost {
			fmt.Fprintf(&wire, "Content-Length: %d\r\n", len(raw.Body))
		}
		wire.WriteString("\r\n")
		wire.Write(raw.Body)
		if _, err := conn.Write(wire.Bytes()); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatalf("%s ReadResponse: %v", filepath.Base(f), err)
		}
		resp.Body.Close()
		if resp.StatusCode < 400 || resp.StatusCode >= 500 {
			t.Errorf("%s accepted or wrong status: got %d, want 4xx", filepath.Base(f), resp.StatusCode)
		}
	}
	if got := beatCalls.Load(); got != 0 {
		t.Fatalf("reject fixtures triggered %d /ipc/v1/node/beat calls, want 0", got)
	}
}

func TestNodeGWKeyCacheClockSkewRateLimitAndVerifyThenCommit(t *testing.T) {
	_, primaryPriv, _ := ed25519.GenerateKey(rand.Reader)
	primaryPub := primaryPriv.Public().(ed25519.PublicKey)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	bootID := strings.Repeat("0", 15) + "1" + strings.Repeat("a", 16)

	var (
		mu           sync.Mutex
		beatCalls    int
		wantBaseline bool
	)

	sock := shortTempSock(t, "core-mockgw.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)

	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":false}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub), bootID)
	})
	mux.HandleFunc("/ipc/v1/node/beat", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		beatCalls++
		needBase := wantBaseline
		mu.Unlock()

		grant := map[string]any{
			"job_id":         "gate-0123456789ab-unit0001",
			"lease_epoch":    2,
			"kind":           "gate_shadow",
			"cost":           map[string]int{"gate_sandbox": 1},
			"attempt":        1,
			"needs_baseline": needBase,
			"spec": map[string]any{
				"timeout_s": 600,
				"artifact_urls": []map[string]any{
					{"role": "delta_bundle", "digest": "sha256:" + strings.Repeat("a", 64), "size": 10, "url": "/node/v1/artifacts/sha256:" + strings.Repeat("a", 64)},
					{"role": "baseline_bundle", "digest": "sha256:" + strings.Repeat("b", 64), "size": 20, "url": "/node/v1/artifacts/sha256:" + strings.Repeat("b", 64)},
				},
			},
		}
		ans := map[string]any{
			"ok":             true,
			"pubkey":         base64.StdEncoding.EncodeToString(nodePub),
			"server_time_ms": 1795600000000,
			"next_beat_ms":   5000,
			"lease_ttl_s":    90,
			"need_spec":      false,
			"need_sync":      map[string]string{},
			"renewed":        []any{},
			"fenced":         []any{},
			"acked_results":  []any{},
			"grants":         []any{grant},
			"drain":          false,
		}
		_ = json.NewEncoder(w).Encode(ans)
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
	srv := httptest.NewServer(gw)
	defer srv.Close()

	beatBody := []byte(fmt.Sprintf(
		`{"v":1,"cell_id":"c0","state":"idle","spec_sha256":%q,"capacities":{"gate_sandbox":{"free":2,"total":4}},"tmpfs_budget_mb":{"free":1024,"total":2048},"leases":[],"lease_results_pending":[],"warm_bases":[],"edge":"boot"}`,
		strings.Repeat("0", 64),
	))

	sendSigned := func(method, target string, seq, ts uint64, body []byte, tamperSig bool) (*http.Response, []byte) {
		sr, err := proto.NewSignedRequest(nodePriv, method, target, nodeID, bootID, seq, ts, body)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(method, srv.URL+target, bytes.NewReader(body))
		for k, vals := range sr.Headers() {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		if tamperSig {
			sig := req.Header.Get(proto.HeaderNodeSig)
			if sig[0] == 'A' {
				req.Header.Set(proto.HeaderNodeSig, "B"+sig[1:])
			} else {
				req.Header.Set(proto.HeaderNodeSig, "A"+sig[1:])
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, rb
	}

	// 1. Tampered signature on cold cache misses -> calls /ipc/v1/node/key, NEVER /ipc/v1/node/beat -> signed 401.
	resp, rb := sendSigned(http.MethodPost, "/node/v1/heartbeat", 1, nowMs, beatBody, true)
	if resp.StatusCode != http.StatusUnauthorized || gw.KeyLookupCount() != 1 {
		t.Fatalf("tampered cold beat status=%d lookups=%d body=%s", resp.StatusCode, gw.KeyLookupCount(), rb)
	}
	if _, err := proto.VerifyResponse(primaryPub, proto.Envelope{NodeID: nodeID, BootID: bootID, Seq: 1}, resp.StatusCode, resp.Header, rb); err != nil {
		t.Fatalf("tampered response sig failed: %v", err)
	}
	mu.Lock()
	bc := beatCalls
	mu.Unlock()
	if bc != 0 {
		t.Fatalf("beatCalls = %d after bad signature, want 0", bc)
	}

	// 2. Valid beat populates NodeKeyCache and returns signed Ack + verified grant omitting baseline_bundle.
	resp, rb = sendSigned(http.MethodPost, "/node/v1/heartbeat", 2, nowMs, beatBody, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid beat status=%d body=%s", resp.StatusCode, rb)
	}
	if _, err := proto.VerifyResponse(primaryPub, proto.Envelope{NodeID: nodeID, BootID: bootID, Seq: 2}, resp.StatusCode, resp.Header, rb); err != nil {
		t.Fatalf("ack VerifyResponse: %v", err)
	}
	var ack proto.Ack
	if err := json.Unmarshal(rb, &ack); err != nil || len(ack.Grants) != 1 {
		t.Fatalf("bad ack (%v): %s", err, rb)
	}
	grant, _, err := proto.VerifyGrant(primaryPub, ack.Grants[0], nodeID, nowMs)
	if err != nil {
		t.Fatalf("VerifyGrant failed: %v", err)
	}
	if grant.Kind != "gate" || len(grant.ArtifactURLs) != 1 || grant.ArtifactURLs[0].Role != "delta_bundle" {
		t.Fatalf("unexpected grant: %+v", grant)
	}

	// 3. Subsequent tampered beat hits verified NodeKeyCache with ZERO /ipc/v1/node/key AND ZERO /ipc/v1/node/beat calls.
	prevLookups := gw.KeyLookupCount()
	mu.Lock()
	prevBeats := beatCalls
	mu.Unlock()
	resp, _ = sendSigned(http.MethodPost, "/node/v1/heartbeat", 3, nowMs, beatBody, true)
	mu.Lock()
	afterBeats := beatCalls
	mu.Unlock()
	if resp.StatusCode != http.StatusUnauthorized || gw.KeyLookupCount() != prevLookups || afterBeats != prevBeats {
		t.Fatalf("cache hit forged beat status=%d lookups=%d->%d beats=%d->%d",
			resp.StatusCode, prevLookups, gw.KeyLookupCount(), prevBeats, afterBeats)
	}

	// 4. Clock skew (>120s) -> signed 409 clock_skew.
	resp, rb = sendSigned(http.MethodPost, "/node/v1/heartbeat", 4, nowMs-130_000, beatBody, false)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(rb), `"clock_skew"`) {
		t.Fatalf("clock skew status=%d body=%s", resp.StatusCode, rb)
	}

	// 5. Exhaust API bucket (20 per 10s, 4 already used above) -> 21st hits 429 busy.
	got429 := false
	for seq := uint64(5); seq <= 25; seq++ {
		resp, _ = sendSigned(http.MethodPost, "/node/v1/heartbeat", seq, nowMs, beatBody, false)
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 busy after exhausting API rate bucket")
	}
}

func TestNodeGWCASArtifactUploadPinDownloadRangeAndResults(t *testing.T) {
	_, primaryPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	bootID := strings.Repeat("0", 15) + "1" + strings.Repeat("b", 16)

	casDir := t.TempDir()
	artDir := t.TempDir()
	resDir := t.TempDir()

	var casPins []string
	var resultFence atomic.Bool

	sock := shortTempSock(t, "core-casres.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)

	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":false}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub), bootID)
	})
	mux.HandleFunc("/ipc/v1/node/cas", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Action string `json:"action"`
			Digest string `json:"digest"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		casPins = append(casPins, req.Action+":"+req.Digest)
		_, _ = fmt.Fprintf(w, `{"status":"ok","digest":%q,"size_bytes":11}`, req.Digest)
	})
	mux.HandleFunc("/ipc/v1/node/result", func(w http.ResponseWriter, r *http.Request) {
		fenced := resultFence.Load()
		_, _ = fmt.Fprintf(w, `{"ok":%t,"committed":%t,"lease_fenced":%t}`, !fenced, !fenced, fenced)
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	nowMs := uint64(1795600000000)
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:     sock,
		PrimaryKey:   primaryPriv,
		CASDir:       casDir,
		ArtifactsDir: artDir,
		ResultsDir:   resDir,
		Clock:        func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	signHeaders := func(method, target string, seq uint64, bodySHA string) http.Header {
		env := proto.Envelope{
			Method:        method,
			Path:          target,
			NodeID:        nodeID,
			BootID:        bootID,
			Seq:           seq,
			TsMs:          nowMs,
			BodySHA256Hex: bodySHA,
		}
		sig, err := ed25519.Sign(nodePriv, env.SigningInput()), error(nil)
		_ = err
		h := http.Header{}
		h.Set(proto.HeaderNodeID, nodeID)
		h.Set(proto.HeaderNodeBoot, bootID)
		h.Set(proto.HeaderNodeSeq, strconv.FormatUint(seq, 10))
		h.Set(proto.HeaderNodeTs, strconv.FormatUint(nowMs, 10))
		h.Set(proto.HeaderNodeSig, proto.B64U(sig))
		return h
	}

	// 1. Artifact PUT with wrong sha256 -> refused 400 and NO CAS pin/file written.
	payload := []byte("hello-world")
	sum := sha256.Sum256(payload)
	hexDigest := hex.EncodeToString(sum[:])
	target := "/node/v1/artifacts/sha256:" + hexDigest

	badReq, _ := http.NewRequest(http.MethodPut, srv.URL+target, bytes.NewReader([]byte("corruptdata")))
	badReq.Header = signHeaders(http.MethodPut, target, 1, hexDigest)
	badResp, _ := http.DefaultClient.Do(badReq)
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest || len(casPins) != 0 {
		t.Fatalf("bad PUT status=%d pins=%v", badResp.StatusCode, casPins)
	}

	// 2. Valid artifact PUT -> written atomically (0444) + /ipc/v1/node/cas pinned.
	putReq, _ := http.NewRequest(http.MethodPut, srv.URL+target, bytes.NewReader(payload))
	putReq.Header = signHeaders(http.MethodPut, target, 2, hexDigest)
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK || len(casPins) != 1 {
		t.Fatalf("valid PUT status=%d body=%s pins=%v", putResp.StatusCode, putBody, casPins)
	}
	objPath := filepath.Join(casDir, "objects", "sha256", hexDigest[:2], hexDigest)
	if fi, err := os.Stat(objPath); err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("CAS object stat = %v (%v), want 0444", fi, err)
	}

	// 3. GET artifact whole + single Range 206 + 416.
	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+target, nil)
	getReq.Header = signHeaders(http.MethodGet, target, 3, proto.EmptySHA256Hex)
	gr, _ := http.DefaultClient.Do(getReq)
	gb, _ := io.ReadAll(gr.Body)
	gr.Body.Close()
	if gr.StatusCode != http.StatusOK || !bytes.Equal(gb, payload) {
		t.Fatalf("GET artifact = %d %q", gr.StatusCode, gb)
	}

	rangeReq, _ := http.NewRequest(http.MethodGet, srv.URL+target, nil)
	rangeReq.Header = signHeaders(http.MethodGet, target, 4, proto.EmptySHA256Hex)
	rangeReq.Header.Set("Range", "bytes=2-5")
	rr, _ := http.DefaultClient.Do(rangeReq)
	rb, _ := io.ReadAll(rr.Body)
	rr.Body.Close()
	if rr.StatusCode != http.StatusPartialContent || string(rb) != "llo-" || rr.Header.Get("Content-Range") != "bytes 2-5/11" {
		t.Fatalf("Range GET = %d %q cr=%q", rr.StatusCode, rb, rr.Header.Get("Content-Range"))
	}

	unsatReq, _ := http.NewRequest(http.MethodGet, srv.URL+target, nil)
	unsatReq.Header = signHeaders(http.MethodGet, target, 5, proto.EmptySHA256Hex)
	unsatReq.Header.Set("Range", "bytes=999-")
	ur, _ := http.DefaultClient.Do(unsatReq)
	ur.Body.Close()
	if ur.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("Unsatisfiable Range GET = %d, want 416", ur.StatusCode)
	}

	// 4. GET /node/v1/registry-manifest -> signed 200.
	manifestRaw := fmt.Sprintf(`{"registry":%q,"pack":{"digest":%q,"size":11}}`, strings.Repeat("a", 64), "sha256:"+hexDigest)
	if err := os.WriteFile(filepath.Join(artDir, RegistryManifestFile), []byte(manifestRaw), 0o644); err != nil {
		t.Fatal(err)
	}
	mReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/node/v1/registry-manifest", nil)
	mReq.Header = signHeaders(http.MethodGet, "/node/v1/registry-manifest", 6, proto.EmptySHA256Hex)
	mr, _ := http.DefaultClient.Do(mReq)
	mb, _ := io.ReadAll(mr.Body)
	mr.Body.Close()
	if mr.StatusCode != http.StatusOK || !strings.Contains(string(mb), `"v":1`) {
		t.Fatalf("manifest = %d %s", mr.StatusCode, mb)
	}

	// 5. Result upload committed + lease_fenced file cleanup.
	const jobID = "gate-0123456789ab-unit0002"
	logData := []byte("pass log\n")
	metaJSON := []byte(fmt.Sprintf(
		`{"v":1,"job_id":%q,"lease_epoch":1,"exit_code":0,"signal":null,"timed_out":false,"self_fenced":false,"seconds":3,"verdict_raw":null,"stdout_bytes":0,"log_bytes":%d,"log_sha256":%q}`,
		jobID, len(logData), proto.SHA256Hex(logData),
	))
	resBody := append(append([]byte(nil), metaJSON...), '\n')
	resBody = append(resBody, logData...)
	resTarget := "/node/v1/jobs/" + jobID + "/result"

	resReq, _ := http.NewRequest(http.MethodPost, srv.URL+resTarget, bytes.NewReader(resBody))
	resReq.Header = signHeaders(http.MethodPost, resTarget, 7, proto.SHA256Hex(metaJSON))
	resResp, _ := http.DefaultClient.Do(resReq)
	resResp.Body.Close()
	if resResp.StatusCode != http.StatusOK {
		t.Fatalf("valid result = %d, want 200", resResp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(ResultDir(resDir, jobID, 1), "log")); err != nil {
		t.Fatalf("missing persisted result log: %v", err)
	}

	// Fenced result removes newly written files on disk.
	resultFence.Store(true)
	fencedMeta := bytes.ReplaceAll(metaJSON, []byte(`"lease_epoch":1`), []byte(`"lease_epoch":99`))
	fencedBody := append(append([]byte(nil), fencedMeta...), '\n')
	fencedBody = append(fencedBody, logData...)
	fReq, _ := http.NewRequest(http.MethodPost, srv.URL+resTarget, bytes.NewReader(fencedBody))
	fReq.Header = signHeaders(http.MethodPost, resTarget, 8, proto.SHA256Hex(fencedMeta))
	fResp, _ := http.DefaultClient.Do(fReq)
	fResp.Body.Close()
	if fResp.StatusCode != http.StatusConflict {
		t.Fatalf("fenced result = %d, want 409", fResp.StatusCode)
	}
	if _, err := os.Stat(ResultDir(resDir, jobID, 99)); !os.IsNotExist(err) {
		t.Fatalf("fenced result directory should be deleted, got err=%v", err)
	}
}

func TestNodeGWBeatPowerValidationAndForwarding(t *testing.T) {
	nodePub, nodePriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, primaryPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := proto.KeyID(nodePub)
	bootID := strings.Repeat("b", 32)
	specSHA := strings.Repeat("c", 64)

	sock := shortTempSock(t, "core-gw-pow.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)

	var forwardedBeats []json.RawMessage
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"node_id":    nodeID,
			"pubkey_b64": base64.StdEncoding.EncodeToString(nodePub),
			"boot_id":    bootID,
			"revoked":    false,
		})
	})
	mux.HandleFunc("/ipc/v1/node/beat", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Beat json.RawMessage `json:"beat"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		forwardedBeats = append(forwardedBeats, req.Beat)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"server_time_ms": 1795600000100,
			"next_beat_ms":   5000,
			"lease_ttl_s":    90,
		})
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	nowMs := uint64(1795600000000)
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:   sock,
		PrimaryKey: primaryPriv,
		KeyFile:    filepath.Join(t.TempDir(), "unused.pk8"),
		Clock:      func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	postBeat := func(seq uint64, body []byte) *http.Response {
		sr, err := proto.NewSignedRequest(nodePriv, http.MethodPost, "/node/v1/heartbeat", nodeID, bootID, seq, nowMs, body)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/node/v1/heartbeat", bytes.NewReader(body))
		req.Header = sr.Headers()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Invalid battery_pct (101) & remaining_mins (> 999_999_999) rejected with 400 and never hit IPC.
	for i, badPower := range []string{
		`{"on_ac":false,"battery_pct":101,"charging":false,"remaining_mins":10}`,
		`{"on_ac":false,"battery_pct":10,"charging":false,"remaining_mins":1000000000}`,
	} {
		badBody := []byte(fmt.Sprintf(`{"v":1,"cell_id":"c0","state":"idle","spec_sha256":%q,"capacities":{"gate_sandbox":{"free":1,"total":1}},"tmpfs_budget_mb":{"free":1,"total":1},"leases":[],"lease_results_pending":[],"warm_bases":[],"power":%s,"edge":"timer"}`, specSHA, badPower))
		resp := postBeat(uint64(i+1), badBody)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("case %d status=%d, want 400", i, resp.StatusCode)
		}
	}
	if len(forwardedBeats) != 0 {
		t.Fatalf("invalid beats reached IPC: %d", len(forwardedBeats))
	}

	// Valid Beat.power is forwarded verbatim to /ipc/v1/node/beat.
	pct := uint8(18)
	mins := uint32(42)
	hb := proto.Heartbeat{
		V: 1, CellID: "c0", State: "idle", SpecSHA256: specSHA,
		Capacities:    proto.Pools{{Name: "gate_sandbox", Free: 1, Total: 1}},
		TmpfsBudgetMB: proto.FreeTotal{Free: 1, Total: 1},
		Power:         &proto.PowerTelemetry{OnAC: false, BatteryPct: &pct, Charging: false, RemainingMins: &mins},
		Edge:          proto.EdgeTimer,
	}
	rawOK, err := hb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	resp := postBeat(3, rawOK)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(forwardedBeats) != 1 {
		t.Fatalf("valid beat status=%d forwarded=%d", resp.StatusCode, len(forwardedBeats))
	}
	var gotHB proto.Heartbeat
	if err := json.Unmarshal(forwardedBeats[0], &gotHB); err != nil {
		t.Fatal(err)
	}
	if gotHB.Power == nil || gotHB.Power.OnAC || *gotHB.Power.BatteryPct != 18 || *gotHB.Power.RemainingMins != 42 {
		t.Fatalf("forwarded Beat.power = %+v", gotHB.Power)
	}
}

// P2-1: a node revoked after its key is warm in NodeKeyCache is refused
// with 403 on artifact PUT/GET/manifest after a live core revocation check.
func TestNodeGWRevokedWarmCacheArtifactsForbidden(t *testing.T) {
	_, primaryPriv, _ := ed25519.GenerateKey(rand.Reader)
	primaryPub := primaryPriv.Public().(ed25519.PublicKey)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	bootID := strings.Repeat("0", 15) + "1" + strings.Repeat("c", 16)

	var revoked atomic.Bool
	sock := shortTempSock(t, "core-noderevoked.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":%t}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub), bootID, revoked.Load())
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	casDir := t.TempDir()
	artDir := t.TempDir()
	nowMs := uint64(1795600000000)
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:     sock,
		PrimaryKey:   primaryPriv,
		CASDir:       casDir,
		ArtifactsDir: artDir,
		Clock:        func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	// Warm the 120s key cache without any IPC lookup.
	gw.KeyCache().Put(nodeID, nodePub, bootID)
	if _, ok := gw.KeyCache().Get(nodeID); !ok {
		t.Fatal("key cache not warm")
	}
	revoked.Store(true)
	srv := httptest.NewServer(gw)
	defer srv.Close()

	payload := []byte("revoked-artifact")
	sum := sha256.Sum256(payload)
	hexDigest := hex.EncodeToString(sum[:])
	target := "/node/v1/artifacts/sha256:" + hexDigest
	sign := func(method, target, bodySHA string, seq uint64) http.Header {
		env := proto.Envelope{Method: method, Path: target, NodeID: nodeID, BootID: bootID, Seq: seq, TsMs: nowMs, BodySHA256Hex: bodySHA}
		sig := ed25519.Sign(nodePriv, env.SigningInput())
		h := http.Header{}
		h.Set(proto.HeaderNodeID, nodeID)
		h.Set(proto.HeaderNodeBoot, bootID)
		h.Set(proto.HeaderNodeSeq, strconv.FormatUint(seq, 10))
		h.Set(proto.HeaderNodeTs, strconv.FormatUint(nowMs, 10))
		h.Set(proto.HeaderNodeSig, proto.B64U(sig))
		return h
	}
	check := func(name string, resp *http.Response, rb []byte, seq uint64) {
		t.Helper()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(rb), `"error":"revoked"`) {
			t.Fatalf("%s = %d %s, want 403 revoked", name, resp.StatusCode, rb)
		}
		if _, err := proto.VerifyResponse(primaryPub, proto.Envelope{NodeID: nodeID, BootID: bootID, Seq: seq}, resp.StatusCode, resp.Header, rb); err != nil {
			t.Fatalf("%s response sig: %v", name, err)
		}
	}

	// Artifact PUT on the warm cache hits core and is refused before writing.
	putReq, _ := http.NewRequest(http.MethodPut, srv.URL+target, bytes.NewReader(payload))
	putReq.Header = sign(http.MethodPut, target, hexDigest, 1)
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	check("artifact PUT", putResp, putBody, 1)
	if _, err := os.Stat(filepath.Join(casDir, "objects", "sha256", hexDigest[:2], hexDigest)); !os.IsNotExist(err) {
		t.Fatalf("revoked PUT wrote a CAS object: %v", err)
	}

	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+target, nil)
	getReq.Header = sign(http.MethodGet, target, proto.EmptySHA256Hex, 2)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	check("artifact GET", getResp, getBody, 2)

	mReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/node/v1/registry-manifest", nil)
	mReq.Header = sign(http.MethodGet, "/node/v1/registry-manifest", proto.EmptySHA256Hex, 3)
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil {
		t.Fatal(err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	check("manifest", mResp, mBody, 3)

	if got := gw.KeyLookupCount(); got < 3 {
		t.Fatalf("revocation checks hit core %d times, want >=3", got)
	}
}

// Audit 51 P2-2: a warm-cached node's bad-signature requests are rejected
// locally with zero core /ipc/v1/node/key lookups, while a valid signature
// still performs the fresh revocation lookup.
func TestNodeGWWarmCacheBadSignatureSkipsCoreKeyLookup(t *testing.T) {
	primaryPriv, nodePriv, nodePub := generateGatewayKeys(t)
	primaryPub := primaryPriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	bootID := strings.Repeat("d", 32)

	var keyCalls atomic.Uint64
	sock := shortTempSock(t, "core-gwsig.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		keyCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":false}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub), bootID)
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	nowMs := uint64(1795600000000)
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:     sock,
		PrimaryKey:   primaryPriv,
		CASDir:       t.TempDir(),
		ArtifactsDir: t.TempDir(),
		Clock:        func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	gw.KeyCache().Put(nodeID, nodePub, bootID)
	srv := httptest.NewServer(gw)
	defer srv.Close()

	payload := []byte("artifact")
	sum := sha256.Sum256(payload)
	hexDigest := hex.EncodeToString(sum[:])
	artifactTarget := "/node/v1/artifacts/sha256:" + hexDigest
	send := func(method, target, bodySHA string, seq uint64, body []byte, tamper bool) (*http.Response, []byte, proto.Envelope) {
		env := proto.Envelope{
			Method: method, Path: target, NodeID: nodeID, BootID: bootID, Seq: seq, TsMs: nowMs,
			BodySHA256Hex: bodySHA,
		}
		sig := ed25519.Sign(nodePriv, env.SigningInput())
		if tamper {
			sig[0] ^= 0x01
		}
		req, _ := http.NewRequest(method, srv.URL+target, bytes.NewReader(body))
		req.Header.Set(proto.HeaderNodeID, nodeID)
		req.Header.Set(proto.HeaderNodeBoot, bootID)
		req.Header.Set(proto.HeaderNodeSeq, strconv.FormatUint(seq, 10))
		req.Header.Set(proto.HeaderNodeTs, strconv.FormatUint(nowMs, 10))
		req.Header.Set(proto.HeaderNodeSig, proto.B64U(sig))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, rb, env
	}

	bad := []struct {
		method, target, bodySHA string
		body                    []byte
	}{
		{http.MethodGet, artifactTarget, proto.EmptySHA256Hex, nil},
		{http.MethodPut, artifactTarget, hexDigest, payload},
		{http.MethodGet, "/node/v1/registry-manifest", proto.EmptySHA256Hex, nil},
	}
	for i, tc := range bad {
		resp, rb, env := send(tc.method, tc.target, tc.bodySHA, uint64(i+1), tc.body, true)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(rb), `"error":"bad_signature"`) {
			t.Fatalf("%s %s = %d %s, want 401 bad_signature", tc.method, tc.target, resp.StatusCode, rb)
		}
		if _, err := proto.VerifyResponse(primaryPub, env, resp.StatusCode, resp.Header, rb); err != nil {
			t.Fatalf("%s response sig: %v", tc.method, err)
		}
	}
	if got := gw.KeyLookupCount(); got != 0 {
		t.Fatalf("warm-cache bad signatures queried core key %d times, want 0", got)
	}
	if got := keyCalls.Load(); got != 0 {
		t.Fatalf("core key endpoint hit %d times by bad signatures, want 0", got)
	}

	// A valid signature still performs the fresh core lookup (404 from the
	// missing manifest after verification).
	resp, rb, env := send(http.MethodGet, "/node/v1/registry-manifest", proto.EmptySHA256Hex, 4, nil, false)
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(rb), `"error":"not_found"`) {
		t.Fatalf("valid warm-cache manifest = %d %s, want 404 not_found", resp.StatusCode, rb)
	}
	if _, err := proto.VerifyResponse(primaryPub, env, resp.StatusCode, resp.Header, rb); err != nil {
		t.Fatalf("valid response sig: %v", err)
	}
	if got := gw.KeyLookupCount(); got != 1 || keyCalls.Load() != 1 {
		t.Fatalf("valid request lookups=%d core=%d, want 1/1", got, keyCalls.Load())
	}
}

// Audit 51 P2-3: handleArtifactPut enforces the boot beat_first check
// before writing any CAS object or pinning it.
func TestNodeGWArtifactPutBootMismatchReturnsBeatFirst(t *testing.T) {
	primaryPriv, nodePriv, nodePub := generateGatewayKeys(t)
	primaryPub := primaryPriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	keyBootID := strings.Repeat("b", 32)
	reqBootID := strings.Repeat("a", 32)

	var keyCalls, casCalls atomic.Uint64
	sock := shortTempSock(t, "core-gwputboot.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		keyCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":false}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub), keyBootID)
	})
	mux.HandleFunc("/ipc/v1/node/cas", func(w http.ResponseWriter, r *http.Request) {
		casCalls.Add(1)
		_, _ = io.WriteString(w, `{"status":"ok","size_bytes":11}`)
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	casDir := t.TempDir()
	nowMs := uint64(1795600000000)
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:     sock,
		PrimaryKey:   primaryPriv,
		CASDir:       casDir,
		ArtifactsDir: t.TempDir(),
		Clock:        func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	gw.KeyCache().Put(nodeID, nodePub, keyBootID)
	srv := httptest.NewServer(gw)
	defer srv.Close()

	payload := []byte("boot-mismatch")
	sum := sha256.Sum256(payload)
	hexDigest := hex.EncodeToString(sum[:])
	target := "/node/v1/artifacts/sha256:" + hexDigest
	env := proto.Envelope{
		Method: http.MethodPut, Path: target, NodeID: nodeID, BootID: reqBootID, Seq: 1, TsMs: nowMs,
		BodySHA256Hex: hexDigest,
	}
	sig := ed25519.Sign(nodePriv, env.SigningInput())
	req, _ := http.NewRequest(http.MethodPut, srv.URL+target, bytes.NewReader(payload))
	req.Header.Set(proto.HeaderNodeID, nodeID)
	req.Header.Set(proto.HeaderNodeBoot, reqBootID)
	req.Header.Set(proto.HeaderNodeSeq, "1")
	req.Header.Set(proto.HeaderNodeTs, strconv.FormatUint(nowMs, 10))
	req.Header.Set(proto.HeaderNodeSig, proto.B64U(sig))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(rb), `"error":"beat_first"`) {
		t.Fatalf("boot-mismatch PUT = %d %s, want 409 beat_first", resp.StatusCode, rb)
	}
	if _, err := proto.VerifyResponse(primaryPub, env, resp.StatusCode, resp.Header, rb); err != nil {
		t.Fatalf("beat_first response sig: %v", err)
	}
	if keyCalls.Load() != 1 {
		t.Fatalf("fresh key lookup count = %d, want 1", keyCalls.Load())
	}
	if casCalls.Load() != 0 {
		t.Fatalf("boot-mismatch PUT pinned CAS %d times, want 0", casCalls.Load())
	}
	if _, err := os.Stat(filepath.Join(casDir, "objects", "sha256", hexDigest[:2], hexDigest)); !os.IsNotExist(err) {
		t.Fatalf("boot-mismatch PUT wrote a CAS object: %v", err)
	}
}

// Audit 62 P2-2: a core key response with empty boot_id must fail closed on
// artifact/manifest routes and never erase a cached non-empty boot_id.
func TestNodeGWArtifactRoutesFailClosedOnEmptyCoreBootID(t *testing.T) {
	primaryPriv, nodePriv, nodePub := generateGatewayKeys(t)
	primaryPub := primaryPriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	reqBootID := strings.Repeat("a", 32)

	var casCalls atomic.Uint64
	sock := shortTempSock(t, "core-gwemptyboot.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":"","revoked":false}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub))
	})
	mux.HandleFunc("/ipc/v1/node/cas", func(w http.ResponseWriter, r *http.Request) {
		casCalls.Add(1)
		_, _ = io.WriteString(w, `{"status":"ok","size_bytes":11}`)
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	casDir := t.TempDir()
	nowMs := uint64(1795600000000)
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:     sock,
		PrimaryKey:   primaryPriv,
		CASDir:       casDir,
		ArtifactsDir: t.TempDir(),
		Clock:        func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	sendSigned := func(method, target string, seq uint64, body []byte, bodySHA string) (*http.Response, []byte) {
		t.Helper()
		env := proto.Envelope{
			Method: method, Path: target, NodeID: nodeID, BootID: reqBootID,
			Seq: seq, TsMs: nowMs, BodySHA256Hex: bodySHA,
		}
		sig := ed25519.Sign(nodePriv, env.SigningInput())
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, _ := http.NewRequest(method, srv.URL+target, rdr)
		req.Header.Set(proto.HeaderNodeID, nodeID)
		req.Header.Set(proto.HeaderNodeBoot, reqBootID)
		req.Header.Set(proto.HeaderNodeSeq, strconv.FormatUint(seq, 10))
		req.Header.Set(proto.HeaderNodeTs, strconv.FormatUint(nowMs, 10))
		req.Header.Set(proto.HeaderNodeSig, proto.B64U(sig))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict || !strings.Contains(string(rb), `"error":"beat_first"`) {
			t.Fatalf("%s %s = %d %s, want 409 beat_first", method, target, resp.StatusCode, rb)
		}
		if _, err := proto.VerifyResponse(primaryPub, env, resp.StatusCode, resp.Header, rb); err != nil {
			t.Fatalf("%s %s beat_first response sig: %v", method, target, err)
		}
		return resp, rb
	}

	payload := []byte("empty-boot-artifact")
	sum := sha256.Sum256(payload)
	hexDigest := hex.EncodeToString(sum[:])
	sendSigned(http.MethodGet, "/node/v1/registry-manifest", 1, nil, proto.EmptySHA256Hex)
	sendSigned(http.MethodGet, "/node/v1/artifacts/sha256:"+hexDigest, 2, nil, proto.EmptySHA256Hex)
	sendSigned(http.MethodPut, "/node/v1/artifacts/sha256:"+hexDigest, 3, payload, hexDigest)
	if casCalls.Load() != 0 {
		t.Fatalf("empty boot_id pinned CAS %d times, want 0", casCalls.Load())
	}
	if _, err := os.Stat(filepath.Join(casDir, "objects", "sha256", hexDigest[:2], hexDigest)); !os.IsNotExist(err) {
		t.Fatalf("empty boot_id PUT wrote a CAS object: %v", err)
	}

	// Cache Put with an empty boot_id must preserve a known non-empty boot_id.
	knownBoot := strings.Repeat("b", 32)
	gw.KeyCache().Put(nodeID, nodePub, knownBoot)
	gw.KeyCache().Put(nodeID, nodePub, "")
	got, ok := gw.KeyCache().Get(nodeID)
	if !ok || got.BootID != knownBoot {
		t.Fatalf("cache after empty-boot Put = %+v ok=%v, want BootID %s", got, ok, knownBoot)
	}
}

// Audit 76 P0-1/P1-2: a loopback proxy peer has its own dedicated aggregate
// budget, so per-source X-Forwarded-For buckets stay at APIPerWindow without
// throttling the whole fleet behind 127.0.0.1; peer overflow still trips at
// the dedicated peer cap; and rejected requests mutate no bucket.
func TestSourceAddressesPeerLimitBlocksXFFSpoofing(t *testing.T) {
	now := time.Unix(1700000000, 0)
	lim := NewNodeLimiter(func() time.Time { return now })
	lim.peerAPI = 6
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
		req.RemoteAddr = "127.0.0.1:5000"
		spoof := fmt.Sprintf("203.0.113.%d", i+1)
		req.Header.Set("X-Forwarded-For", spoof)
		peer, source := sourceAddresses(req)
		if !peer.IsLoopback() || source.String() != spoof {
			t.Fatalf("sourceAddresses = peer %s source %s, want loopback/%s", peer, source, spoof)
		}
		nodeID := fmt.Sprintf("%064x", i+1)
		if !lim.AllowPeer(limitClassAPI, source, peer, nodeID) {
			t.Fatalf("request %d with fresh source unexpectedly limited", i)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Header.Set("X-Forwarded-For", "198.51.100.99")
	peer, source := sourceAddresses(req)
	if lim.AllowPeer(limitClassAPI, source, peer, fmt.Sprintf("%064x", 9999)) {
		t.Fatal("loopback request with fresh X-Forwarded-For bypassed dedicated peer rate limit")
	}

	// Non-loopback peers ignore X-Forwarded-For entirely.
	req2 := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
	req2.RemoteAddr = "192.0.2.10:4444"
	req2.Header.Set("X-Forwarded-For", "203.0.113.200")
	peer2, source2 := sourceAddresses(req2)
	if source2 != peer2 || source2.String() != "192.0.2.10" {
		t.Fatalf("non-loopback sourceAddresses = peer %s source %s, want 192.0.2.10 both", peer2, source2)
	}
}

// Audit 76 P0-1: 100+ distinct XFF sources behind the loopback proxy must not
// exhaust the per-source API budget of the whole fleet (the shared peer
// bucket uses PeerAPIPerWindow, not APIPerWindow).
func TestLoopbackPeerFleetBehindProxySucceeds(t *testing.T) {
	now := time.Unix(1700000000, 0)
	lim := NewNodeLimiter(func() time.Time { return now })
	const sources = 150
	for round := 0; round < 2; round++ {
		for i := 0; i < sources; i++ {
			req := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
			req.RemoteAddr = "127.0.0.1:5000"
			spoof := fmt.Sprintf("198.51.%d.%d", round, i+1)
			req.Header.Set("X-Forwarded-For", spoof)
			peer, source := sourceAddresses(req)
			nodeID := fmt.Sprintf("%064x", round*sources+i+1)
			if !lim.AllowPeer(limitClassAPI, source, peer, nodeID) {
				t.Fatalf("round %d source %s unexpectedly limited behind loopback proxy", round, spoof)
			}
		}
	}
	// Per-source buckets keep the strict APIPerWindow budget even behind the proxy.
	single := NewNodeLimiter(func() time.Time { return now })
	req := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Header.Set("X-Forwarded-For", "203.0.113.50")
	peer, source := sourceAddresses(req)
	for i := 0; i < APIPerWindow; i++ {
		if !single.AllowPeer(limitClassAPI, source, peer, fmt.Sprintf("%064x", i+1)) {
			t.Fatalf("single source request %d unexpectedly limited", i)
		}
	}
	if single.AllowPeer(limitClassAPI, source, peer, fmt.Sprintf("%064x", APIPerWindow+1)) {
		t.Fatal("single XFF source exceeded APIPerWindow behind loopback proxy")
	}
}

// Audit 76 P1-2: a refused request consumes no token from the peer, source or
// node buckets (exhausting source A must not drain the shared peer bucket,
// break source B, or poison a fresh node's bucket).
func TestRejectedRequestDoesNotConsumeOtherBuckets(t *testing.T) {
	now := time.Unix(1700000000, 0)
	lim := NewNodeLimiter(func() time.Time { return now })
	lim.peerAPI = APIPerWindow + 5
	peer := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
	peer.RemoteAddr = "127.0.0.1:5000"
	peer.Header.Set("X-Forwarded-For", "203.0.113.10")
	loopPeer, sourceA := sourceAddresses(peer)
	for i := 0; i < APIPerWindow; i++ {
		if !lim.AllowPeer(limitClassAPI, sourceA, loopPeer, fmt.Sprintf("%064x", i+1)) {
			t.Fatalf("source A request %d unexpectedly limited", i)
		}
	}
	peerKey := bucketKey{class: limitClassAPI, peer: true, subject: loopPeer.String()}
	srcKey := bucketKey{class: limitClassAPI, subject: sourceA.String()}
	lim.mu.Lock()
	beforePeer := lim.buckets[peerKey]
	beforeSrc := lim.buckets[srcKey]
	beforeCount := len(lim.buckets)
	lim.mu.Unlock()
	if beforePeer.tokens != 5 {
		t.Fatalf("peer bucket tokens after source A = %v, want 5", beforePeer.tokens)
	}

	rejectedNode := fmt.Sprintf("%064x", 999)
	for i := 0; i < 10; i++ {
		if lim.AllowPeer(limitClassAPI, sourceA, loopPeer, rejectedNode) {
			t.Fatalf("exhausted source A request %d succeeded", i)
		}
	}
	lim.mu.Lock()
	afterPeer := lim.buckets[peerKey]
	afterSrc := lim.buckets[srcKey]
	afterCount := len(lim.buckets)
	lim.mu.Unlock()
	if afterPeer.tokens != beforePeer.tokens || afterPeer.at != beforePeer.at {
		t.Fatalf("refused requests mutated peer bucket: %+v -> %+v", beforePeer, afterPeer)
	}
	if afterSrc.tokens != beforeSrc.tokens || afterSrc.at != beforeSrc.at {
		t.Fatalf("refused requests mutated exhausted source bucket: %+v -> %+v", beforeSrc, afterSrc)
	}
	if afterCount != beforeCount {
		t.Fatalf("refused requests created buckets: %d -> %d", beforeCount, afterCount)
	}
	if _, exists := lim.buckets[bucketKey{class: limitClassAPI, isNode: true, subject: rejectedNode}]; exists {
		t.Fatal("refused request created a node bucket")
	}

	// Fresh source B using the refused request's node id still succeeds.
	reqB := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
	reqB.RemoteAddr = "127.0.0.1:5000"
	reqB.Header.Set("X-Forwarded-For", "203.0.113.11")
	peerB, sourceB := sourceAddresses(reqB)
	if !lim.AllowPeer(limitClassAPI, sourceB, peerB, rejectedNode) {
		t.Fatal("source B was throttled by rejected requests from source A")
	}
}

// Audit 76 P2-5: peer and XFF addresses are normalized (%zone stripped,
// IPv4-mapped unmapped, optional ports accepted) and an unparseable
// RemoteAddr fails closed without trusting X-Forwarded-For.
func TestSourceAddressesNormalizationAndFailClosed(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Header.Set("X-Forwarded-For", "::ffff:203.0.113.5")
	peer, source := sourceAddresses(req)
	if !peer.IsLoopback() || source.String() != "203.0.113.5" {
		t.Fatalf("IPv4-mapped XFF = peer %s source %s, want loopback/203.0.113.5", peer, source)
	}
	req.Header.Set("X-Forwarded-For", "[2001:db8::1]:443")
	if _, source = sourceAddresses(req); source.String() != "2001:db8::1" {
		t.Fatalf("bracketed v6:port XFF = %s, want 2001:db8::1", source)
	}
	req.Header.Set("X-Forwarded-For", "[2001:db8::1]")
	if _, source = sourceAddresses(req); source.String() != "2001:db8::1" {
		t.Fatalf("bracketed bare v6 XFF = %s, want 2001:db8::1", source)
	}
	if addr, ok := parseSourceAddr("[::ffff:203.0.113.8]"); !ok || addr.String() != "203.0.113.8" {
		t.Fatalf("bracketed mapped v6 = %v (%v), want 203.0.113.8", addr, ok)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.7:54321")
	if _, source = sourceAddresses(req); source.String() != "203.0.113.7" {
		t.Fatalf("v4:port XFF = %s, want 203.0.113.7", source)
	}

	// %zone rotation must not mint unlimited buckets.
	req.Header.Set("X-Forwarded-For", "fe80::1%eth0")
	_, source1 := sourceAddresses(req)
	req.Header.Set("X-Forwarded-For", "fe80::1%eth1")
	_, source2 := sourceAddresses(req)
	if source1 != source2 || source1.String() != "fe80::1" {
		t.Fatalf("zone rotation = %s vs %s, want equal fe80::1", source1, source2)
	}
	now := time.Unix(1700000000, 0)
	lim := NewNodeLimiter(func() time.Time { return now })
	for i := 0; i < APIPerWindow; i++ {
		if !lim.AllowPeer(limitClassAPI, source1, peer, fmt.Sprintf("%064x", i+1)) {
			t.Fatalf("zone source request %d unexpectedly limited", i)
		}
	}
	if lim.AllowPeer(limitClassAPI, source2, peer, fmt.Sprintf("%064x", APIPerWindow+1)) {
		t.Fatal("rotating %zone bypassed the shared source bucket")
	}

	// Peer itself is normalized too (IPv4-mapped loopback, zone-stripped).
	req2 := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
	req2.RemoteAddr = "[::ffff:127.0.0.1]:5000"
	peer2, sourceBase := sourceAddresses(req2)
	if !peer2.IsLoopback() || peer2.String() != "127.0.0.1" || sourceBase != peer2 {
		t.Fatalf("IPv4-mapped loopback peer = %s source %s, want 127.0.0.1 both", peer2, sourceBase)
	}
	req3 := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
	req3.RemoteAddr = "[::1%lo]:5000"
	peer3, _ := sourceAddresses(req3)
	if peer3.String() != "::1" || peer3.Zone() != "" || !peer3.IsLoopback() {
		t.Fatalf("zoned loopback peer = %q (zone %q), want ::1", peer3, peer3.Zone())
	}

	// Unparseable RemoteAddr fails closed: invalid address, XFF ignored.
	bad := httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", nil)
	bad.RemoteAddr = "not-an-address"
	bad.Header.Set("X-Forwarded-For", "203.0.113.9")
	badPeer, badSource := sourceAddresses(bad)
	if badPeer.IsValid() || badSource.IsValid() {
		t.Fatalf("unparseable RemoteAddr = peer %v source %v, want invalid addresses", badPeer, badSource)
	}
	if badPeer.IsLoopback() || badSource == source1 {
		t.Fatalf("unparseable RemoteAddr must not become loopback or the XFF source")
	}
	badLim := NewNodeLimiter(func() time.Time { return now })
	for i := 0; i < APIPerWindow; i++ {
		bad.RemoteAddr = fmt.Sprintf("garbage-%d", i)
		bad.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
		p, s := sourceAddresses(bad)
		if !badLim.AllowPeer(limitClassAPI, s, p, fmt.Sprintf("%064x", i+1)) {
			t.Fatalf("invalid peer request %d unexpectedly limited", i)
		}
	}
	bad.Header.Set("X-Forwarded-For", "198.51.100.1")
	p, s := sourceAddresses(bad)
	if badLim.AllowPeer(limitClassAPI, s, p, fmt.Sprintf("%064x", APIPerWindow+1)) {
		t.Fatal("unparseable RemoteAddr bypassed its fail-closed shared bucket")
	}
}

func generateGatewayKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	_, primaryPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return primaryPriv, nodePriv, nodePriv.Public().(ed25519.PublicKey)
}

func TestLoadOrCreatePrimaryKeyRejectsUnsafePaths(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"", "gw.pk8", "./gw.pk8", dir + "/./gw.pk8", dir + "//gw.pk8", "/", dir + "/"} {
		if _, err := LoadOrCreatePrimaryKey(p); err == nil {
			t.Errorf("LoadOrCreatePrimaryKey(%q) accepted unsafe path", p)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "gw.pk8")); !os.IsNotExist(err) {
		t.Fatalf("unsafe relative path created a key: %v", err)
	}
	realParent := filepath.Join(dir, "real")
	if err := os.MkdirAll(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(realParent, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreatePrimaryKey(filepath.Join(link, "gw.pk8")); err == nil || !strings.Contains(err.Error(), "symlink ancestor") {
		t.Fatalf("symlinked parent accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(realParent, "gw.pk8")); !os.IsNotExist(err) {
		t.Fatalf("key created through symlinked parent: %v", err)
	}
	nested := filepath.Join(dir, "nested", "sub", "gw.pk8")
	if _, err := LoadOrCreatePrimaryKey(nested); err != nil {
		t.Fatalf("valid nested key path refused: %v", err)
	}
}

// Audit 84 P1-2: the primary key's direct parent must be private (owned by
// this user, not group/other writable); higher ancestors reject
// group/other-writable directories except root/self-owned sticky /tmp-style
// ones; the key itself must be a regular file.
func TestLoadOrCreatePrimaryKeyParentSecurity(t *testing.T) {
	// World-writable direct parent is refused.
	base := t.TempDir()
	ww := filepath.Join(base, "ww")
	if err := os.MkdirAll(ww, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ww, 0o777); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(ww, "gw.pk8")
	if _, err := LoadOrCreatePrimaryKey(p); err == nil || !strings.Contains(err.Error(), "group/other writable") {
		t.Fatalf("world-writable direct parent: err=%v", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("key created in world-writable parent: %v", err)
	}

	// Non-sticky world-writable higher ancestor is refused.
	anc := filepath.Join(base, "anc")
	par := filepath.Join(anc, "par")
	if err := os.MkdirAll(par, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(anc, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreatePrimaryKey(filepath.Join(par, "gw.pk8")); err == nil || !strings.Contains(err.Error(), "group/other writable ancestor") {
		t.Fatalf("world-writable ancestor: err=%v", err)
	}

	// A self-owned sticky ancestor (like /tmp) is allowed when the direct
	// parent itself is private.
	sticky := filepath.Join(base, "sticky")
	stickyPar := filepath.Join(sticky, "par")
	if err := os.MkdirAll(stickyPar, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreatePrimaryKey(filepath.Join(stickyPar, "gw.pk8")); err != nil {
		t.Fatalf("valid path under sticky ancestor refused: %v", err)
	}

	// A world-writable /tmp-style direct parent (/tmp/gw.pk8) is refused.
	tmpKey := filepath.Join("/tmp", fmt.Sprintf("spawn-node-gw-reject-%d.pk8", os.Getpid()))
	if _, err := LoadOrCreatePrimaryKey(tmpKey); err == nil {
		t.Fatalf("direct parent /tmp accepted")
	}
	if _, err := os.Stat(tmpKey); !os.IsNotExist(err) {
		t.Fatalf("key created directly in /tmp: %v", err)
	}

	// A directory at the key path is not a regular file.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "gw.pk8"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreatePrimaryKey(filepath.Join(dir, "gw.pk8")); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("directory key path: err=%v", err)
	}
}
