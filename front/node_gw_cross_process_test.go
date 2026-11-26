package front

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

// TestCrossProcessRustUDSAndGoNodeGW exercises the full real Phase 2b chain:
// Go `front --serve node` <-> Rust `spawn serve --ipc` (core.sock) <-> Temp PG16:
//
//	enroll -> /ipc/v1/node/key (with forged-sig reject before beat) -> beat (+Grant)
//	-> spec -> result (409 lease_fenced cleanup + 200 commit) -> CAS artifact upload+pin+GET+Range
//	-> registry-manifest.
//
// Asserts zero `*DATABASE_URL*` in the Go process environment.
func TestCrossProcessRustUDSAndGoNodeGW(t *testing.T) {
	spawnBin := os.Getenv("SPAWN_BIN")
	if spawnBin == "" {
		t.Skip("SPAWN_BIN unset; skipping real Rust<->Go NodeGW cross-process test")
	}
	pgPort := os.Getenv("SPAWN_CROSS_PROCESS_PG_PORT")
	pwFile := os.Getenv("SPAWN_CROSS_PROCESS_PG_PWFILE")
	if pgPort == "" || pwFile == "" {
		t.Fatal("SPAWN_CROSS_PROCESS_PG_PORT and SPAWN_CROSS_PROCESS_PG_PWFILE are required when SPAWN_BIN is set")
	}
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		t.Fatalf("Go process must have zero DATABASE_URL env vars: %v", err)
	}

	pwBytes, err := os.ReadFile(pwFile)
	if err != nil {
		t.Fatalf("read pwfile: %v", err)
	}
	pw := strings.TrimSpace(string(pwBytes))
	ownerURL := fmt.Sprintf("postgres://spawn_test:%s@127.0.0.1:%s/spawn_test", pw, pgPort)

	baseTmp := ""
	if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
		baseTmp = "/tmp"
	}
	workDir, err := os.MkdirTemp(baseTmp, "sp-gw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })

	// Clean isolated schema state via init-db on PG16.
	initCmd := exec.Command(spawnBin, "init-db")
	initCmd.Env = append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("spawn init-db failed: %v\n%s", err, out)
	}

	sockPath := filepath.Join(workDir, "core.sock")
	casDir := filepath.Join(workDir, "cas")
	artDir := filepath.Join(workDir, "artifacts")
	resDir := filepath.Join(workDir, "results")
	keyFile := filepath.Join(workDir, "gw.pk8")
	for _, d := range []string{casDir, artDir, resDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	ipcCmd := exec.Command(spawnBin, "serve", "--ipc", "--ipc-sock", sockPath, "--cas", casDir)
	ipcCmd.Env = append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)
	ipcLog, err := os.Create(filepath.Join(workDir, "ipc.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer ipcLog.Close()
	ipcCmd.Stdout = ipcLog
	ipcCmd.Stderr = ipcLog
	if err := ipcCmd.Start(); err != nil {
		t.Fatalf("start spawn serve --ipc: %v", err)
	}
	t.Cleanup(func() {
		if ipcCmd.Process != nil {
			_ = ipcCmd.Process.Signal(syscall.SIGTERM)
			done := make(chan error, 1)
			go func() { done <- ipcCmd.Wait() }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = ipcCmd.Process.Kill()
				<-done
			}
		}
	})

	helloClient := &http.Client{Transport: NewCoreTransport(sockPath), Timeout: 2 * time.Second}
	deadline := time.Now().Add(10 * time.Second)
	var readyErr error
	for time.Now().Before(deadline) {
		if err := ValidateCoreSocket(sockPath); err == nil {
			resp, reqErr := helloClient.Get("http://spawn-core/ipc/v1/hello")
			if reqErr == nil {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK && strings.Contains(string(body), `"proto":"spawn-ipc-v1"`) {
					readyErr = nil
					break
				}
				readyErr = fmt.Errorf("hello %d: %s", resp.StatusCode, body)
			} else {
				readyErr = reqErr
			}
		} else {
			readyErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	helloClient.CloseIdleConnections()
	if readyErr != nil {
		logs, _ := os.ReadFile(filepath.Join(workDir, "ipc.log"))
		t.Fatalf("spawn serve --ipc not ready: %v\nlog:\n%s", readyErr, logs)
	}

	// Start Go NodeGWHandler over core.sock (mode-0600 primary key auto-created).
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:     sockPath,
		KeyFile:      keyFile,
		CASDir:       casDir,
		ArtifactsDir: artDir,
		ResultsDir:   resDir,
		Cells:        []string{"c0"},
	})
	if err != nil {
		t.Fatalf("NewNodeGWHandler: %v", err)
	}
	defer gw.Close()
	gwSrv := httptest.NewServer(gw)
	defer gwSrv.Close()

	// 1. Mint one-time enrollment token via Rust CLI and enroll real Go node state.
	primaryB64U := proto.B64U(gw.PrimaryPublicKey())
	const nodeName = "gw-xproc-n1"
	tokCmd := exec.Command(spawnBin, "node", "enroll-token", nodeName, "--cell", "c0", "--primary-pubkey", primaryB64U)
	tokCmd.Env = append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)
	tokOut, err := tokCmd.Output()
	if err != nil {
		t.Fatalf("spawn node enroll-token failed: %v", err)
	}
	tok, err := enroll.ParseToken(strings.TrimSpace(string(tokOut)))
	if err != nil {
		t.Fatalf("ParseToken output failed: %v", err)
	}

	stateDir := filepath.Join(workDir, "node-state")
	st, err := identity.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	specJSON := []byte(fmt.Sprintf(
		`{"v":1,"name":%q,"cell_id":"c0","labels":["linux","x86_64"],"resources_total":{"cores":8,"mem_mb":16384,"disk_mb":102400},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":4096,"holds":{"pg":"16"}}`,
		nodeName,
	))
	clientGW, err := transport.ParseGateway(gwSrv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	enrRes, err := enroll.Enroll(context.Background(), enroll.Config{
		Gateway: clientGW,
		Token:   tok,
		State:   st,
		Spec:    specJSON,
	})
	if err != nil {
		t.Fatalf("enroll.Enroll failed: %v", err)
	}
	nodeID := enrRes.NodeID
	bootID := enrRes.BootID
	nodePriv, err := st.LoadOrCreateKey()
	if err != nil {
		t.Fatal(err)
	}
	specSHA := proto.SHA256Hex(specJSON)

	// Helper to send signed requests and verify primary signature on every JSON answer.
	sendJSON := func(method, target string, seq uint64, body []byte, tamper bool) (*http.Response, []byte) {
		nowMs := uint64(time.Now().UnixMilli())
		sr, err := proto.NewSignedRequest(nodePriv, method, target, nodeID, bootID, seq, nowMs, body)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(method, gwSrv.URL+target, bytes.NewReader(body))
		for k, vals := range sr.Headers() {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		if tamper {
			s := req.Header.Get(proto.HeaderNodeSig)
			if s[0] == 'A' {
				req.Header.Set(proto.HeaderNodeSig, "B"+s[1:])
			} else {
				req.Header.Set(proto.HeaderNodeSig, "A"+s[1:])
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if _, err := proto.VerifyResponse(gw.PrimaryPublicKey(), proto.Envelope{NodeID: nodeID, BootID: bootID, Seq: seq}, resp.StatusCode, resp.Header, rb); err != nil {
			t.Fatalf("%s %s response sig failed: %v (status=%d body=%s)", method, target, err, resp.StatusCode, rb)
		}
		return resp, rb
	}

	// 2. Evict key cache -> tampered beat triggers real Rust `/ipc/v1/node/key` lookup & returns signed 401 without mutating PG seq.
	gw.KeyCache().Evict(nodeID)
	beatBody := []byte(fmt.Sprintf(
		`{"v":1,"cell_id":"c0","state":"idle","spec_sha256":%q,"capacities":{"gate_sandbox":{"free":2,"total":2}},"tmpfs_budget_mb":{"free":2048,"total":4096},"leases":[],"lease_results_pending":[],"warm_bases":[],"edge":"boot"}`,
		specSHA,
	))
	badBeatResp, badBeatBody := sendJSON(http.MethodPost, "/node/v1/heartbeat", 1, beatBody, true)
	if badBeatResp.StatusCode != http.StatusUnauthorized || gw.KeyLookupCount() == 0 {
		t.Fatalf("tampered beat after evict: status=%d lookups=%d body=%s", badBeatResp.StatusCode, gw.KeyLookupCount(), badBeatBody)
	}

	// Optionally seed a queued job into PG16 so beat -> lease -> grant -> committed result is exercised live.
	const seededJobID = "gate-0123456789ab-xproc001"
	jobSeeded := false
	if psqlBin := os.Getenv("SPAWN_CROSS_PROCESS_PSQL"); psqlBin != "" {
		seedSQL := fmt.Sprintf(
			`INSERT INTO spawn_remote_jobs (job_id, cell_id, kind, state, spec, requires, cost, enqueued_at_ms) `+
				`VALUES ('%s', 'c0', 'gate', 'queued', '{"timeout_s":600}'::jsonb, '{}'::jsonb, '{"gate_sandbox":1}'::jsonb, %d) `+
				`ON CONFLICT (job_id) DO NOTHING;`,
			seededJobID, time.Now().UnixMilli(),
		)
		seedCmd := exec.Command(psqlBin, ownerURL, "-v", "ON_ERROR_STOP=1", "-c", seedSQL)
		if out, serr := seedCmd.CombinedOutput(); serr != nil {
			t.Fatalf("psql seed remote job failed: %v\n%s", serr, out)
		}
		jobSeeded = true
	}

	// 3. Valid heartbeat (seq=1) -> /ipc/v1/node/beat -> verified Ack (+ signed Grant when jobSeeded).
	beatResp, beatAckBytes := sendJSON(http.MethodPost, "/node/v1/heartbeat", 1, beatBody, false)
	if beatResp.StatusCode != http.StatusOK {
		t.Fatalf("valid beat status=%d body=%s", beatResp.StatusCode, beatAckBytes)
	}
	var ack proto.Ack
	if err := json.Unmarshal(beatAckBytes, &ack); err != nil {
		t.Fatal(err)
	}
	if jobSeeded {
		if len(ack.Grants) != 1 {
			t.Fatalf("expected 1 grant after psql seed, got %d (%s)", len(ack.Grants), beatAckBytes)
		}
		grant, _, err := proto.VerifyGrant(gw.PrimaryPublicKey(), ack.Grants[0], nodeID, uint64(time.Now().UnixMilli()))
		if err != nil || grant.JobID != seededJobID || grant.LeaseEpoch != 1 {
			t.Fatalf("granted lease mismatch: grant=%+v err=%v", grant, err)
		}
	}

	// 4. Valid spec update (seq=2) -> /ipc/v1/node/spec -> changed=true.
	spec2 := []byte(fmt.Sprintf(
		`{"v":1,"name":%q,"cell_id":"c0","labels":["linux","x86_64","v2"],"resources_total":{"cores":8,"mem_mb":16384,"disk_mb":102400},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":4096,"holds":{"pg":"16"}}`,
		nodeName,
	))
	specResp, specAns := sendJSON(http.MethodPost, "/node/v1/spec", 2, spec2, false)
	if specResp.StatusCode != http.StatusOK || !strings.Contains(string(specAns), `"changed":true`) {
		t.Fatalf("POST /node/v1/spec = %d %s", specResp.StatusCode, specAns)
	}

	// 5. Result upload: verify lease_fenced cleanup + (if jobSeeded) committed 200 persistence.
	logData := []byte("gate cross-process ok\n")
	metaWrong := []byte(fmt.Sprintf(
		`{"v":1,"job_id":%q,"lease_epoch":99,"exit_code":0,"signal":null,"timed_out":false,"self_fenced":false,"seconds":2,"verdict_raw":null,"stdout_bytes":0,"log_bytes":%d,"log_sha256":%q}`,
		seededJobID, len(logData), proto.SHA256Hex(logData),
	))
	fencedPayload := append(append([]byte(nil), metaWrong...), '\n')
	fencedPayload = append(fencedPayload, logData...)
	resTarget := "/node/v1/jobs/" + seededJobID + "/result"
	fencedReq, _ := http.NewRequest(http.MethodPost, gwSrv.URL+resTarget, bytes.NewReader(fencedPayload))
	fencedSR, err := proto.NewSignedRequest(nodePriv, http.MethodPost, resTarget, nodeID, bootID, 3, uint64(time.Now().UnixMilli()), fencedPayload)
	if err != nil {
		t.Fatal(err)
	}
	fencedReq.Header = fencedSR.Headers()
	fencedResp, err := http.DefaultClient.Do(fencedReq)
	if err != nil {
		t.Fatal(err)
	}
	fencedBody, _ := io.ReadAll(fencedResp.Body)
	fencedResp.Body.Close()
	if fencedResp.StatusCode != http.StatusConflict || !strings.Contains(string(fencedBody), `"lease_fenced"`) {
		t.Fatalf("fenced result = %d %s, want 409 lease_fenced", fencedResp.StatusCode, fencedBody)
	}
	if _, err := os.Stat(ResultDir(resDir, seededJobID, 99)); !os.IsNotExist(err) {
		t.Fatalf("fenced result files were not removed: %v", err)
	}

	if jobSeeded {
		metaOK := []byte(fmt.Sprintf(
			`{"v":1,"job_id":%q,"lease_epoch":1,"exit_code":0,"signal":null,"timed_out":false,"self_fenced":false,"seconds":2,"verdict_raw":null,"stdout_bytes":0,"log_bytes":%d,"log_sha256":%q}`,
			seededJobID, len(logData), proto.SHA256Hex(logData),
		))
		okPayload := append(append([]byte(nil), metaOK...), '\n')
		okPayload = append(okPayload, logData...)
		okSR, err := proto.NewSignedRequest(nodePriv, http.MethodPost, resTarget, nodeID, bootID, 4, uint64(time.Now().UnixMilli()), okPayload)
		if err != nil {
			t.Fatal(err)
		}
		okReq, _ := http.NewRequest(http.MethodPost, gwSrv.URL+resTarget, bytes.NewReader(okPayload))
		okReq.Header = okSR.Headers()
		okResp, err := http.DefaultClient.Do(okReq)
		if err != nil {
			t.Fatal(err)
		}
		okBody, _ := io.ReadAll(okResp.Body)
		okResp.Body.Close()
		if okResp.StatusCode != http.StatusOK {
			t.Fatalf("committed result = %d %s, want 200", okResp.StatusCode, okBody)
		}
		if _, err := os.Stat(filepath.Join(ResultDir(resDir, seededJobID, 1), "log")); err != nil {
			t.Fatalf("missing persisted result log: %v", err)
		}
	}

	// 6. Signed CAS artifact upload -> atomic CAS store + real Rust `/ipc/v1/node/cas` pin -> signed GET + Range 206.
	artBytes := []byte("real-cross-process-cas-artifact-bytes")
	artSum := sha256.Sum256(artBytes)
	artHex := hex.EncodeToString(artSum[:])
	artTarget := "/node/v1/artifacts/sha256:" + artHex
	nowMs := uint64(time.Now().UnixMilli())
	putEnv := proto.Envelope{
		Method:        http.MethodPut,
		Path:          artTarget,
		NodeID:        nodeID,
		BootID:        bootID,
		Seq:           5,
		TsMs:          nowMs,
		BodySHA256Hex: artHex,
	}
	putReq, _ := http.NewRequest(http.MethodPut, gwSrv.URL+artTarget, bytes.NewReader(artBytes))
	putReq.Header.Set(proto.HeaderNodeID, nodeID)
	putReq.Header.Set(proto.HeaderNodeBoot, bootID)
	putReq.Header.Set(proto.HeaderNodeSeq, "5")
	putReq.Header.Set(proto.HeaderNodeTs, fmt.Sprintf("%d", nowMs))
	putReq.Header.Set(proto.HeaderNodeSig, proto.B64U(ed25519.Sign(nodePriv, putEnv.SigningInput())))
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK || !strings.Contains(string(putBody), `"pinned":true`) {
		t.Fatalf("CAS PUT+pin failed: status=%d body=%s", putResp.StatusCode, putBody)
	}
	if _, err := proto.VerifyResponse(gw.PrimaryPublicKey(), proto.Envelope{NodeID: nodeID, BootID: bootID, Seq: 5}, putResp.StatusCode, putResp.Header, putBody); err != nil {
		t.Fatalf("CAS PUT response sig failed: %v", err)
	}
	pinEntries, err := os.ReadDir(filepath.Join(casDir, "pins", "node-gw"))
	if err != nil || len(pinEntries) == 0 {
		t.Fatalf("expected Rust-written CAS pin file under pins/node-gw: entries=%v err=%v", pinEntries, err)
	}

	// Verify signed GET /node/v1/artifacts/<digest> (200 whole and 206 single Range).
	getSR, err := proto.NewSignedRequest(nodePriv, http.MethodGet, artTarget, nodeID, bootID, 6, uint64(time.Now().UnixMilli()), nil)
	if err != nil {
		t.Fatal(err)
	}
	getReq, _ := http.NewRequest(http.MethodGet, gwSrv.URL+artTarget, nil)
	getReq.Header = getSR.Headers()
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	gotArt, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(gotArt, artBytes) {
		t.Fatalf("GET artifact = %d %q", getResp.StatusCode, gotArt)
	}

	rangeSR, _ := proto.NewSignedRequest(nodePriv, http.MethodGet, artTarget, nodeID, bootID, 7, uint64(time.Now().UnixMilli()), nil)
	rangeReq, _ := http.NewRequest(http.MethodGet, gwSrv.URL+artTarget, nil)
	rangeReq.Header = rangeSR.Headers()
	rangeReq.Header.Set("Range", "bytes=5-17")
	rResp, err := http.DefaultClient.Do(rangeReq)
	if err != nil {
		t.Fatal(err)
	}
	rBytes, _ := io.ReadAll(rResp.Body)
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusPartialContent || !bytes.Equal(rBytes, artBytes[5:18]) {
		t.Fatalf("Range GET = %d %q", rResp.StatusCode, rBytes)
	}

	// 7. Signed GET /node/v1/registry-manifest.
	manifestRaw := fmt.Sprintf(`{"registry":%q,"pack":{"digest":%q,"size":%d}}`, strings.Repeat("c", 64), "sha256:"+artHex, len(artBytes))
	if err := os.WriteFile(filepath.Join(artDir, RegistryManifestFile), []byte(manifestRaw), 0o644); err != nil {
		t.Fatal(err)
	}
	mResp, mBody := sendJSON(http.MethodGet, "/node/v1/registry-manifest", 8, nil, false)
	if mResp.StatusCode != http.StatusOK || !strings.Contains(string(mBody), `"server_time_ms":`) {
		t.Fatalf("GET registry-manifest = %d %s", mResp.StatusCode, mBody)
	}
}

// TestCrossProcessWorkerPowerBeatToPG verifies end-to-end Beat.power propagation:
// Go heartbeat.Loop (with early MovedFrom trigger) -> Go front --serve node (Zero-DB)
// -> Rust spawn serve --ipc (core.sock) -> PG16 (`spawn_node_state.beat -> 'power'`)
// -> Rust `spawn node list --json` (power + low_battery_drain + effective_drained + schedulable).
func TestCrossProcessWorkerPowerBeatToPG(t *testing.T) {
	spawnBin := os.Getenv("SPAWN_BIN")
	if spawnBin == "" {
		t.Skip("SPAWN_BIN unset; skipping real worker->gateway->core->PG Beat.power E2E test")
	}
	pgPort := os.Getenv("SPAWN_CROSS_PROCESS_PG_PORT")
	pwFile := os.Getenv("SPAWN_CROSS_PROCESS_PG_PWFILE")
	if pgPort == "" || pwFile == "" {
		t.Fatal("SPAWN_CROSS_PROCESS_PG_PORT and SPAWN_CROSS_PROCESS_PG_PWFILE are required when SPAWN_BIN is set")
	}
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		t.Fatalf("Go process must have zero DATABASE_URL env vars: %v", err)
	}

	pwBytes, err := os.ReadFile(pwFile)
	if err != nil {
		t.Fatalf("read pwfile: %v", err)
	}
	pw := strings.TrimSpace(string(pwBytes))
	ownerURL := fmt.Sprintf("postgres://spawn_test:%s@127.0.0.1:%s/spawn_test", pw, pgPort)

	baseTmp := ""
	if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
		baseTmp = "/tmp"
	}
	workDir, err := os.MkdirTemp(baseTmp, "sp-gwp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })

	initCmd := exec.Command(spawnBin, "init-db")
	initCmd.Env = append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("spawn init-db failed: %v\n%s", err, out)
	}

	sockPath := filepath.Join(workDir, "core.sock")
	casDir := filepath.Join(workDir, "cas")
	artDir := filepath.Join(workDir, "artifacts")
	resDir := filepath.Join(workDir, "results")
	keyFile := filepath.Join(workDir, "gw.pk8")
	for _, d := range []string{casDir, artDir, resDir} {
		_ = os.MkdirAll(d, 0o755)
	}

	ipcCmd := exec.Command(spawnBin, "serve", "--ipc", "--ipc-sock", sockPath, "--cas", casDir)
	ipcCmd.Env = append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)
	ipcLog, err := os.Create(filepath.Join(workDir, "ipc.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer ipcLog.Close()
	ipcCmd.Stdout = ipcLog
	ipcCmd.Stderr = ipcLog
	if err := ipcCmd.Start(); err != nil {
		t.Fatalf("start spawn serve --ipc: %v", err)
	}
	t.Cleanup(func() {
		if ipcCmd.Process != nil {
			_ = ipcCmd.Process.Signal(syscall.SIGTERM)
			done := make(chan error, 1)
			go func() { done <- ipcCmd.Wait() }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = ipcCmd.Process.Kill()
				<-done
			}
		}
	})

	helloClient := &http.Client{Transport: NewCoreTransport(sockPath), Timeout: 2 * time.Second}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if ValidateCoreSocket(sockPath) == nil {
			if resp, reqErr := helloClient.Get("http://spawn-core/ipc/v1/hello"); reqErr == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					break
				}
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	helloClient.CloseIdleConnections()

	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock: sockPath, KeyFile: keyFile, CASDir: casDir, ArtifactsDir: artDir, ResultsDir: resDir, Cells: []string{"c0"},
	})
	if err != nil {
		t.Fatalf("NewNodeGWHandler: %v", err)
	}
	defer gw.Close()
	gwSrv := httptest.NewServer(gw)
	defer gwSrv.Close()

	const nodeName = "gw-power-n1"
	tokCmd := exec.Command(spawnBin, "node", "enroll-token", nodeName, "--cell", "c0", "--primary-pubkey", proto.B64U(gw.PrimaryPublicKey()))
	tokCmd.Env = append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)
	tokOut, err := tokCmd.Output()
	if err != nil {
		t.Fatalf("enroll-token: %v", err)
	}
	tok, err := enroll.ParseToken(strings.TrimSpace(string(tokOut)))
	if err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(workDir, "node-state")
	st, err := identity.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	specJSON := []byte(fmt.Sprintf(
		`{"v":1,"name":%q,"cell_id":"c0","labels":["linux"],"resources_total":{"cores":4,"mem_mb":8192,"disk_mb":10240},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":2048,"holds":{}}`,
		nodeName,
	))
	clientGW, err := transport.ParseGateway(gwSrv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	enrRes, err := enroll.Enroll(context.Background(), enroll.Config{Gateway: clientGW, Token: tok, State: st, Spec: specJSON})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	nodePriv, err := st.LoadKey()
	if err != nil {
		t.Fatal(err)
	}
	ls, err := leases.Open(stateDir, resDir, leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer ls.Close()

	u8 := func(v uint8) *uint8 { return &v }
	u32 := func(v uint32) *uint32 { return &v }
	var calls atomicInt
	loop, err := heartbeat.New(heartbeat.Config{
		Gateway:           clientGW,
		Key:               nodePriv,
		BootID:            enrRes.BootID,
		Primary:           gw.PrimaryPublicKey(),
		CellID:            "c0",
		Spec:              specJSON,
		Pools:             proto.Pools{{Name: "gate_sandbox", Free: 2, Total: 2}},
		TmpfsTotalMB:      2048,
		Leases:            ls,
		MinNextBeat:       10 * time.Second,
		EdgeSpacing:       40 * time.Millisecond,
		PowerPollInterval: 20 * time.Millisecond,
		Power: func() *proto.PowerTelemetry {
			if calls.Add(1) == 1 {
				return &proto.PowerTelemetry{OnAC: true, BatteryPct: u8(85), Charging: true, RemainingMins: u32(30)}
			}
			// Drop to low battery on second sample -> triggers MovedFrom early beat!
			return &proto.PowerTelemetry{OnAC: false, BatteryPct: u8(15), Charging: false, RemainingMins: u32(45)}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	loopDone := make(chan error, 1)
	go func() { loopDone <- loop.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap := loop.Snapshot()
		if snap.SignedAnswer >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	snap := loop.Snapshot()
	cancel()
	<-loopDone
	if snap.SignedAnswer < 2 {
		t.Fatalf("expected early power move beat within 5s, got %+v", snap)
	}

	// Verify PG column spawn_node_state.beat -> 'power' directly if psql is provided.
	if psqlBin := os.Getenv("SPAWN_CROSS_PROCESS_PSQL"); psqlBin != "" {
		cmd := exec.Command(psqlBin, ownerURL, "-At", "-c", fmt.Sprintf("SELECT beat -> 'power' FROM spawn_node_state WHERE name = '%s'", nodeName))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("psql read power: %v\n%s", err, out)
		}
		var pgPow proto.PowerTelemetry
		if err := json.Unmarshal(bytes.TrimSpace(out), &pgPow); err != nil {
			t.Fatalf("parse pg power %q: %v", out, err)
		}
		if pgPow.OnAC || pgPow.Charging || pgPow.BatteryPct == nil || *pgPow.BatteryPct != 15 || pgPow.RemainingMins == nil || *pgPow.RemainingMins != 45 {
			t.Fatalf("PG stored beat->power mismatch: %+v", pgPow)
		}
	}

	// Verify Rust `spawn node list --json` reads power and applies soft drain (`low_battery_drain=true`, `schedulable=false`).
	listCmd := exec.Command(spawnBin, "node", "list", "--json")
	listCmd.Env = append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)
	listOut, err := listCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("spawn node list --json: %v\n%s", err, listOut)
	}
	var listed []map[string]any
	if err := json.Unmarshal(listOut, &listed); err != nil {
		t.Fatalf("unmarshal list json %s: %v", listOut, err)
	}
	var found map[string]any
	for _, row := range listed {
		if row["name"] == nodeName {
			found = row
			break
		}
	}
	if found == nil {
		t.Fatalf("missing %s in list output: %s", nodeName, listOut)
	}
	if found["low_battery_drain"] != true || found["effective_drained"] != true || found["schedulable"] != false {
		t.Fatalf("soft drain flags unexpected: %#v", found)
	}
	powObj, _ := found["power"].(map[string]any)
	if powObj == nil || powObj["battery_pct"] != float64(15) || powObj["on_ac"] != false {
		t.Fatalf("CLI power object unexpected: %#v", found["power"])
	}
}

type atomicInt struct {
	n atomic.Int64
}

func (a *atomicInt) Add(delta int64) int64 { return a.n.Add(delta) }
