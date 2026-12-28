package front

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestCrossProcessRustUDSAndGoEdge exercises real multi-process interoperability:
//   - Rust `spawn serve --ipc` binds core.sock (0600, flock, SO_PEERCRED) and connects to PG16.
//   - Go `front.EdgeHandler` has ZERO `*DATABASE_URL*` in its own environment and talks
//     strictly over core.sock to serve L4-cached reads, SSE `/api/stream`, and human writes/probes.
func TestCrossProcessRustUDSAndGoEdge(t *testing.T) {
	spawnBin := os.Getenv("SPAWN_BIN")
	if spawnBin == "" {
		t.Skip("SPAWN_BIN unset; set SPAWN_BIN, SPAWN_CROSS_PROCESS_PG_PORT, and SPAWN_CROSS_PROCESS_PG_PWFILE to run Rust<->Go cross-process smoke test")
	}
	pgPort := os.Getenv("SPAWN_CROSS_PROCESS_PG_PORT")
	pwFile := os.Getenv("SPAWN_CROSS_PROCESS_PG_PWFILE")
	if pgPort == "" || pwFile == "" {
		t.Fatal("SPAWN_CROSS_PROCESS_PG_PORT and SPAWN_CROSS_PROCESS_PG_PWFILE are required when SPAWN_BIN is set")
	}
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		t.Fatalf("Go edge test process must not carry DATABASE_URL env: %v", err)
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
	sockDir, err := os.MkdirTemp(baseTmp, "sp-xp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "core.sock")
	casDir := filepath.Join(sockDir, "cas")
	if err := os.MkdirAll(casDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Ensure schema is initialized on isolated PG before starting Rust UDS daemon.
	initCmd := exec.Command(spawnBin, "init-db")
	initCmd.Env = append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("spawn init-db failed: %v\n%s", err, out)
	}

	ipcCmd := exec.Command(spawnBin, "serve", "--ipc", "--ipc-sock", sockPath, "--cas", casDir)
	ipcCmd.Env = append(cleanEnvWithoutDB(), "SPAWN_DATABASE_URL="+ownerURL)
	ipcOut, err := os.Create(filepath.Join(sockDir, "ipc.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer ipcOut.Close()
	ipcCmd.Stdout = ipcOut
	ipcCmd.Stderr = ipcOut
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

	// Wait for core.sock + /ipc/v1/hello.
	deadline := time.Now().Add(10 * time.Second)
	var readyErr error
	helloClient := &http.Client{Transport: NewCoreTransport(sockPath), Timeout: 2 * time.Second}
	for time.Now().Before(deadline) {
		if err := ValidateCoreSocket(sockPath); err == nil {
			resp, reqErr := helloClient.Get("http://spawn-core/ipc/v1/hello")
			if reqErr == nil {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode == 200 && strings.Contains(string(body), `"proto":"spawn-ipc-v1"`) {
					readyErr = nil
					break
				}
				readyErr = fmt.Errorf("hello status=%d body=%s", resp.StatusCode, body)
			} else {
				readyErr = reqErr
			}
		} else {
			readyErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	if readyErr != nil {
		logBytes, _ := os.ReadFile(filepath.Join(sockDir, "ipc.log"))
		t.Fatalf("Rust IPC server did not become ready: %v\nlog:\n%s", readyErr, logBytes)
	}
	helloClient.CloseIdleConnections()

	// Verify 0600 permissions directly on core.sock.
	fi, err := os.Lstat(sockPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("core.sock perm mismatch: %v %v", fi, err)
	}

	// Start Go edge handler backed by core.sock.
	edge, err := NewEdgeHandler(Config{CoreSock: sockPath, AllowInsecureLoopback: true})
	if err != nil {
		t.Fatalf("NewEdgeHandler: %v", err)
	}
	defer edge.Close()
	edgeSrv := httptest.NewServer(edge)
	defer edgeSrv.Close()

	// 1. GET /api/overview -> 200 with weak ETag, second request -> 304 via L4 cache.
	ovResp, err := http.Get(edgeSrv.URL + "/api/overview")
	if err != nil {
		t.Fatalf("GET /api/overview: %v", err)
	}
	ovBody, _ := io.ReadAll(ovResp.Body)
	ovResp.Body.Close()
	if ovResp.StatusCode != 200 || !strings.Contains(string(ovBody), `"sessions"`) {
		t.Fatalf("GET /api/overview: status=%d body=%s", ovResp.StatusCode, ovBody)
	}
	etag := ovResp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("missing weak ETag on /api/overview")
	}

	condReq, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/api/overview", nil)
	condReq.Header.Set("If-None-Match", etag)
	condResp, err := http.DefaultClient.Do(condReq)
	if err != nil {
		t.Fatal(err)
	}
	condResp.Body.Close()
	if condResp.StatusCode != 304 {
		t.Fatalf("expected 304 on conditional /api/overview, got %d", condResp.StatusCode)
	}

	// 2. GET /api/stream -> SSE receives retry + ready frame streamed through Rust /ipc/v1/events.
	sseResp, err := http.Get(edgeSrv.URL + "/api/stream?after=0")
	if err != nil {
		t.Fatalf("GET /api/stream: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != 200 {
		t.Fatalf("GET /api/stream status=%d", sseResp.StatusCode)
	}
	sseReader := bufio.NewReader(sseResp.Body)
	var sseBuf strings.Builder
	sseDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(sseDeadline) {
		line, err := sseReader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE: %v (buf=%q)", err, sseBuf.String())
		}
		sseBuf.WriteString(line)
		if strings.Contains(sseBuf.String(), "event: ready") {
			break
		}
	}
	if !strings.Contains(sseBuf.String(), "event: ready") {
		t.Fatalf("timed out waiting for SSE ready frame: %q", sseBuf.String())
	}

	// 3. POST /api/master/message {"probe":true} -> 200 writable over Go Edge -> UDS -> Rust spawn_human.
	probeResp, err := http.Post(edgeSrv.URL+"/api/master/message", "application/json", strings.NewReader(`{"probe":true}`))
	if err != nil {
		t.Fatalf("POST /api/master/message probe: %v", err)
	}
	probeBody, _ := io.ReadAll(probeResp.Body)
	probeResp.Body.Close()
	if probeResp.StatusCode != 200 || !strings.Contains(string(probeBody), `"writable":true`) {
		t.Fatalf("probe failed: status=%d body=%s", probeResp.StatusCode, probeBody)
	}

	// 4. POST /api/sessions/session_nonexistent/input with Idempotency-Key -> 404 propagated cleanly.
	reqIn, _ := http.NewRequest(
		http.MethodPost,
		edgeSrv.URL+"/api/sessions/session_nonexistent/input",
		strings.NewReader(`{"text":"hello from edge test"}`),
	)
	reqIn.Header.Set("Content-Type", "application/json")
	reqIn.Header.Set("Idempotency-Key", "edge-xproc-input-1")
	inResp, err := http.DefaultClient.Do(reqIn)
	if err != nil {
		t.Fatalf("POST input: %v", err)
	}
	inBody, _ := io.ReadAll(inResp.Body)
	inResp.Body.Close()
	if inResp.StatusCode != 404 {
		t.Fatalf("expected 404 for nonexistent session input, got %d: %s", inResp.StatusCode, inBody)
	}
	_ = net.ErrClosed
}

func cleanEnvWithoutDB() []string {
	var out []string
	for _, entry := range os.Environ() {
		k, _, _ := strings.Cut(entry, "=")
		if strings.Contains(strings.ToUpper(k), "DATABASE_URL") {
			continue
		}
		out = append(out, entry)
	}
	return out
}
