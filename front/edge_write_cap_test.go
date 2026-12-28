package front

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// Audit 62 P2-7: the edge write path must fail closed with 502
// upstream_unavailable instead of silently truncating an upstream response
// larger than MaxIPCBodyBytes.
func TestEdgeWriteUpstreamResponseOverCapReturns502(t *testing.T) {
	sock := shortTempSock(t, "edge-write-cap.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}

	oversized := bytes.Repeat([]byte("x"), MaxIPCBodyBytes+1)
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, "{\"type\":\"ready\",\"latest_id\":1,\"recorded_at_ms\":1000,\"replayed\":0}\n")
		<-r.Context().Done()
	})
	mux.HandleFunc("/api/sessions/s1/input", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(oversized)
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	edge, err := NewEdgeHandler(Config{CoreSock: sock, AllowInsecureLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	srv := httptest.NewServer(edge)
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/sessions/s1/input", "application/json", strings.NewReader(`{"text":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), `"code":"upstream_unavailable"`) {
		t.Fatalf("oversized upstream write response = %d %s, want 502 upstream_unavailable", resp.StatusCode, body)
	}
}
