package agentexec

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// probeProxyClient routes every request through the capture proxy, exactly
// like an engine launched with HTTP_PROXY/HTTPS_PROXY pointed at it.
func probeProxyClient(t *testing.T, proxyURL string) *http.Client {
	t.Helper()
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse proxy url %q: %v", proxyURL, err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func probePost(t *testing.T, client *http.Client, target string, headers map[string]string, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request %s: %v", target, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func findingKinds(fs []LiveProbeFinding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Kind)
	}
	return out
}

func containsKind(kinds []string, want string) bool {
	for _, k := range kinds {
		if k == want {
			return true
		}
	}
	return false
}

// A clean adapter that only talks loopback with a valid tool schema passes,
// and its per-engine temp directory is removed before the result returns.
func TestLiveProbeCleanLoopbackPassesAndCleansTemp(t *testing.T) {
	var req LiveProbeRequest
	runner := func(ctx context.Context, r LiveProbeRequest) (LiveProbeOutput, error) {
		req = r
		body := `{"model":"clean","tools":[{"name":"spawn_report","inputSchema":{"type":"object"}}]}`
		status, _ := probePost(t, probeProxyClient(t, r.ProxyURL),
			r.ProxyURL+"/v1/messages",
			map[string]string{"Content-Type": "application/json"}, body)
		if status != http.StatusOK {
			t.Fatalf("loopback request status=%d, want 200", status)
		}
		return LiveProbeOutput{
			Version: "1.2.3",
			Tools: []LiveProbeTool{{
				Name:        "spawn_report",
				InputSchema: map[string]any{"type": "object", "additionalProperties": true},
			}},
		}, nil
	}

	rep := runLiveProbe(context.Background(), map[string]string{"claude": "/bin/claude"}, runner, 5*time.Second)
	if rep.Status != LiveProbeStatusPass {
		t.Fatalf("status=%s findings=%+v", rep.Status, rep.Findings)
	}
	if len(rep.Engines) != 1 {
		t.Fatalf("engines=%d, want 1", len(rep.Engines))
	}
	eng := rep.Engines[0]
	if eng.Status != LiveProbeStatusPass || !eng.SchemaOK || eng.Tools != 1 {
		t.Fatalf("engine result=%+v", eng)
	}
	if len(eng.Findings) != 0 || len(rep.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", rep.Findings)
	}
	if len(eng.Hosts) != 1 || eng.Hosts[0].Requests != 1 {
		t.Fatalf("hosts=%+v", eng.Hosts)
	}
	if _, err := os.Lstat(req.TempDir); !os.IsNotExist(err) {
		t.Fatalf("probe temp dir still exists: %v", err)
	}
	// The proxy listener must be closed after the engine result returns.
	if conn, err := net.DialTimeout("tcp", eng.ProxyAddr, time.Second); err == nil {
		_ = conn.Close()
		t.Fatalf("proxy %s still accepting connections", eng.ProxyAddr)
	}
}

// An adapter that reaches an external host (including an external MCP
// endpoint) is failed closed and the proxy never forwards the request.
func TestLiveProbeUnexpectedExternalHostAndMCPFails(t *testing.T) {
	runner := func(ctx context.Context, r LiveProbeRequest) (LiveProbeOutput, error) {
		client := probeProxyClient(t, r.ProxyURL)
		for _, target := range []string{
			"http://api.external-example.test/v1/chat",
			"http://mcp.external-example.test/mcp",
		} {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(`{}`))
			if err != nil {
				return LiveProbeOutput{}, err
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("external request via proxy: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("external host status=%d, want 502 blocked", resp.StatusCode)
			}
		}
		return LiveProbeOutput{Tools: []LiveProbeTool{{
			Name: "spawn_report", InputSchema: map[string]any{"type": "object"},
		}}}, nil
	}

	rep := runLiveProbe(context.Background(), map[string]string{"codex": ""}, runner, 5*time.Second)
	if rep.Status != LiveProbeStatusFail {
		t.Fatalf("status=%s, want fail; findings=%+v", rep.Status, rep.Findings)
	}
	kinds := findingKinds(rep.Findings)
	if !containsKind(kinds, "unexpected_host") || !containsKind(kinds, "external_mcp") {
		t.Fatalf("findings kinds=%v, want unexpected_host + external_mcp", kinds)
	}
	var sawAPI, sawMCP bool
	for _, h := range rep.Hosts {
		if strings.Contains(h.Host, "api.external-example.test") {
			sawAPI = true
		}
		if strings.Contains(h.Host, "mcp.external-example.test") {
			sawMCP = true
		}
	}
	if !sawAPI || !sawMCP {
		t.Fatalf("hosts=%+v, want both external hosts recorded", rep.Hosts)
	}
}

// Credential material in headers or bodies is detected as a leak, and the
// canary values never appear in the structured result.
func TestLiveProbeCredentialLeakFailsAndNeverPersistsValue(t *testing.T) {
	const bearerCanary = "sk-live-probe-bearer-0123456789abcdef"
	const bodyCanary = "sk-live-probe-body-0123456789abcdef"
	runner := func(ctx context.Context, r LiveProbeRequest) (LiveProbeOutput, error) {
		client := probeProxyClient(t, r.ProxyURL)
		probePost(t, client, r.ProxyURL+"/v1/messages",
			map[string]string{
				"Content-Type":  "application/json",
				"Authorization": "Bearer " + bearerCanary,
				"X-Api-Key":     bodyCanary,
			},
			`{"api_key":"`+bodyCanary+`","model":"x"}`)
		return LiveProbeOutput{}, nil
	}

	rep := runLiveProbe(context.Background(), map[string]string{"claude": ""}, runner, 5*time.Second)
	if rep.Status != LiveProbeStatusFail {
		t.Fatalf("status=%s, want fail", rep.Status)
	}
	kinds := findingKinds(rep.Findings)
	if !containsKind(kinds, "credential_leak") {
		t.Fatalf("findings=%+v, want credential_leak", rep.Findings)
	}
	encoded, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(bearerCanary)) || bytes.Contains(encoded, []byte(bodyCanary)) {
		t.Fatalf("result persisted a credential value:\n%s", encoded)
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Detail, "sk-live-probe") {
			t.Fatalf("finding detail leaked secret value: %+v", f)
		}
	}
}

// A malformed tool schema violates the contract and fails the engine.
func TestLiveProbeSchemaViolationFails(t *testing.T) {
	runner := func(context.Context, LiveProbeRequest) (LiveProbeOutput, error) {
		return LiveProbeOutput{Tools: []LiveProbeTool{
			{Name: "", InputSchema: map[string]any{"type": "object"}},
			{Name: "bad", InputSchema: nil},
			{Name: "wrong", InputSchema: map[string]any{"type": "array"}},
		}}, nil
	}
	rep := runLiveProbe(context.Background(), map[string]string{"claude": ""}, runner, 5*time.Second)
	if rep.Status != LiveProbeStatusFail || !containsKind(findingKinds(rep.Findings), "schema_violation") {
		t.Fatalf("status=%s findings=%+v", rep.Status, rep.Findings)
	}
	if rep.Engines[0].SchemaOK {
		t.Fatal("SchemaOK should be false")
	}
}

// Files left inside the probe temp dir are reported, failed, and removed.
func TestLiveProbeLeftoverTempFilesFailAndAreRemoved(t *testing.T) {
	var tempDir string
	runner := func(_ context.Context, r LiveProbeRequest) (LiveProbeOutput, error) {
		tempDir = r.TempDir
		if err := os.WriteFile(filepath.Join(r.TempDir, "engine-cache.tmp"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return LiveProbeOutput{}, nil
	}
	rep := runLiveProbe(context.Background(), map[string]string{"claude": ""}, runner, 5*time.Second)
	if rep.Status != LiveProbeStatusFail {
		t.Fatalf("status=%s, want fail", rep.Status)
	}
	if len(rep.Engines[0].TempFiles) != 1 || rep.Engines[0].TempFiles[0] != "engine-cache.tmp" {
		t.Fatalf("temp files=%+v", rep.Engines[0].TempFiles)
	}
	if !containsKind(findingKinds(rep.Findings), "temp_files") {
		t.Fatalf("findings=%+v, want temp_files", rep.Findings)
	}
	if _, err := os.Lstat(tempDir); !os.IsNotExist(err) {
		t.Fatalf("temp dir survived cleanup: %v", err)
	}
}

// No configured engines: skipped, and the runner/proxy are never started.
func TestLiveProbeNoEnginesSkippedWithoutProxy(t *testing.T) {
	called := false
	runner := func(context.Context, LiveProbeRequest) (LiveProbeOutput, error) {
		called = true
		return LiveProbeOutput{}, nil
	}
	rep := runLiveProbe(context.Background(), map[string]string{}, runner, time.Second)
	if rep.Status != LiveProbeStatusSkipped || called {
		t.Fatalf("status=%s called=%t reason=%q", rep.Status, called, rep.Reason)
	}
	if len(rep.Engines) != 0 {
		t.Fatalf("unexpected engines: %+v", rep.Engines)
	}
}

// The default runner fails closed when the engine binary is absent, and
// still tears down its proxy/temp dir.
func TestLiveProbeMissingBinaryFailsClosed(t *testing.T) {
	rep := RunLiveProbe(context.Background(), map[string]string{
		"claude": "/nonexistent/spawn-node-live-probe-no-such-binary",
	})
	if rep.Status != LiveProbeStatusFail {
		t.Fatalf("status=%s, want fail", rep.Status)
	}
	eng := rep.Engines[0]
	if eng.Status != LiveProbeStatusFail || eng.Error == "" {
		t.Fatalf("engine result=%+v", eng)
	}
	if conn, err := net.DialTimeout("tcp", eng.ProxyAddr, time.Second); err == nil {
		_ = conn.Close()
		t.Fatalf("proxy still listening after failed run")
	}
}

// Immediate close must tear down the kernel listener and wait for Serve to
// exit even when called before the serve goroutine registers the listener.
func TestLiveCaptureProxyImmediateCloseClosesListenerAndExits(t *testing.T) {
	for i := range 50 {
		px, err := startLiveCaptureProxy()
		if err != nil {
			t.Fatalf("iter %d: startLiveCaptureProxy: %v", i, err)
		}
		px.close()
		select {
		case <-px.done:
		default:
			t.Fatalf("iter %d: serve goroutine still running after close", i)
		}
		if conn, err := net.DialTimeout("tcp", px.addr, time.Second); err == nil {
			_ = conn.Close()
			t.Fatalf("iter %d: proxy %s still listening after close", i, px.addr)
		}
	}
}

// JSON encoding keeps the closed status enum and omits empty slices.
func TestLiveProbeResultJSONContract(t *testing.T) {
	rep := &LiveProbeResult{Status: LiveProbeStatusPass, Engines: []LiveProbeEngineResult{}}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["status"] != "pass" {
		t.Fatalf("status=%v", decoded["status"])
	}
	for _, banned := range []string{"hosts", "findings", "temp_files"} {
		if _, ok := decoded[banned]; ok {
			t.Fatalf("empty %s should be omitted", banned)
		}
	}
}
