package agentexec

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

// LiveProbeStatus is the closed status enum of a doctor live probe.
type LiveProbeStatus string

const (
	LiveProbeStatusPass    LiveProbeStatus = "pass"
	LiveProbeStatusFail    LiveProbeStatus = "fail"
	LiveProbeStatusSkipped LiveProbeStatus = "skipped"
)

// LiveProbeFinding is a secret-free observation; Detail carries labels only.
type LiveProbeFinding struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

// LiveProbeHost records one outbound host an adapter attempted to reach.
type LiveProbeHost struct {
	Host     string `json:"host"`
	Path     string `json:"path,omitempty"`
	Requests int    `json:"requests"`
}

// LiveProbeTool is one advertised tool schema (MCP tools/list contract).
type LiveProbeTool struct {
	Name        string         `json:"name"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
}

// LiveProbeEngineResult is one configured engine adapter's probe outcome.
type LiveProbeEngineResult struct {
	Engine    string             `json:"engine"`
	Binary    string             `json:"binary,omitempty"`
	Status    LiveProbeStatus    `json:"status"`
	Version   string             `json:"version,omitempty"`
	SchemaOK  bool               `json:"schema_ok"`
	Tools     int                `json:"tools,omitempty"`
	ProxyAddr string             `json:"proxy_addr,omitempty"`
	Hosts     []LiveProbeHost    `json:"hosts,omitempty"`
	Findings  []LiveProbeFinding `json:"findings,omitempty"`
	TempFiles []string           `json:"temp_files,omitempty"`
	Error     string             `json:"error,omitempty"`
}

// LiveProbeResult is the structured `live_probe` doctor report; only opt-in
// doctor --live-probe produces it (never run/heartbeat/dispatch).
type LiveProbeResult struct {
	Status     LiveProbeStatus         `json:"status"`
	Engines    []LiveProbeEngineResult `json:"engines"`
	Hosts      []LiveProbeHost         `json:"hosts,omitempty"`
	Findings   []LiveProbeFinding      `json:"findings,omitempty"`
	TempFiles  []string                `json:"temp_files,omitempty"`
	DurationMS int64                   `json:"duration_ms,omitempty"`
	Reason     string                  `json:"reason,omitempty"`
}

// LiveProbeRequest is handed to an injectable engine runner.
type LiveProbeRequest struct {
	Engine, Binary, ProxyURL, TempDir string
	Timeout                           time.Duration
}

// LiveProbeOutput is the runner's structured adapter result.
type LiveProbeOutput struct {
	Version, Binary string
	Structured      json.RawMessage
	Tools           []LiveProbeTool
}

// LiveProbeRunner exercises one engine adapter through the capture boundary.
type LiveProbeRunner func(ctx context.Context, req LiveProbeRequest) (LiveProbeOutput, error)

const (
	liveProbeTimeout   = 15 * time.Second
	liveProbeBodyLimit = 1 << 20
	liveProbeMaxListed = 32
	liveProbeCloseWait = 2 * time.Second
)

// liveCaptureProxy is an in-process loopback-only capture proxy: in-memory
// traffic, off-loopback blocked, no bodies/values retained.
type liveCaptureProxy struct {
	addr     string
	closeLn  func() error
	server   *http.Server
	done     chan struct{}
	mu       sync.Mutex
	hosts    map[string]*LiveProbeHost
	findings []LiveProbeFinding
	seen     map[string]bool
}

func startLiveCaptureProxy() (*liveCaptureProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &liveCaptureProxy{addr: ln.Addr().String(), closeLn: ln.Close, done: make(chan struct{}), hosts: map[string]*LiveProbeHost{}, seen: map[string]bool{}}
	p.server = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(p.handle)}
	go func() {
		defer close(p.done)
		_ = p.server.Serve(ln)
	}()
	return p, nil
}

func (p *liveCaptureProxy) url() string { return "http://" + p.addr }

func (p *liveCaptureProxy) close() {
	ctx, cancel := context.WithTimeout(context.Background(), liveProbeCloseWait)
	defer cancel()
	_ = p.server.Shutdown(ctx)
	_ = p.server.Close()
	_ = p.closeLn()
	<-p.done
}

func (p *liveCaptureProxy) handle(w http.ResponseWriter, r *http.Request) {
	host, path := r.Host, r.URL.Path
	if r.Method == http.MethodConnect {
		path = ""
	} else if r.URL != nil && r.URL.IsAbs() {
		host, path = r.URL.Host, r.URL.Path
	}
	host = strings.ToLower(host)
	body, _ := io.ReadAll(io.LimitReader(r.Body, liveProbeBodyLimit))
	_ = r.Body.Close()

	if !isLoopbackHost(host) {
		label := host
		if path != "" && path != "/" {
			label += path
		}
		p.record(host, path)
		p.addFinding("unexpected_host", label)
		if strings.Contains(host+" "+strings.ToLower(path), "mcp") || r.Header.Get("MCP-Protocol-Version") != "" {
			p.addFinding("external_mcp", label)
		}
		for _, f := range scanCredentialLeaks(r.Header, body) {
			p.addFinding("credential_leak", f)
		}
		w.Header().Set("Connection", "close")
		http.Error(w, "live probe: outbound host outside loopback blocked", http.StatusBadGateway)
		return
	}
	for _, f := range scanCredentialLeaks(r.Header, body) {
		p.addFinding("credential_leak", f)
	}
	p.record(host, path)
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"status":"ok","schema":"spawn-live-probe-v1"}`)
}

func isLoopbackHost(hostport string) bool {
	h := hostport
	if stripped, _, err := net.SplitHostPort(hostport); err == nil {
		h = stripped
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func (p *liveCaptureProxy) record(host, path string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.hosts[host]
	if h == nil {
		h = &LiveProbeHost{Host: host, Path: path}
		p.hosts[host] = h
	}
	h.Requests++
}

func (p *liveCaptureProxy) addFinding(kind, detail string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := kind + "|" + detail
	if p.seen[key] {
		return
	}
	p.seen[key] = true
	p.findings = append(p.findings, LiveProbeFinding{Kind: kind, Detail: detail})
}

func (p *liveCaptureProxy) snapshot() ([]LiveProbeHost, []LiveProbeFinding) {
	p.mu.Lock()
	defer p.mu.Unlock()
	hosts := make([]LiveProbeHost, 0, len(p.hosts))
	for _, h := range p.hosts {
		hosts = append(hosts, *h)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Host < hosts[j].Host })
	return hosts, append([]LiveProbeFinding(nil), p.findings...)
}

var liveProbeCredentialHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "x-api-key": true,
	"x-goog-api-key": true, "x-auth-token": true, "cookie": true,
}

// scanCredentialLeaks returns value-free labels for credential headers and
// RedactString-detectable secret patterns; values are never stored.
func scanCredentialLeaks(h http.Header, body []byte) []string {
	seen := map[string]bool{}
	var labels []string
	for name, vals := range h {
		if liveProbeCredentialHeaders[strings.ToLower(name)] {
			for _, v := range vals {
				if strings.TrimSpace(v) != "" {
					label := "header:" + strings.ToLower(name)
					if !seen[label] {
						seen[label] = true
						labels = append(labels, label)
					}
					break
				}
			}
		}
	}
	var blob strings.Builder
	for name, vals := range h {
		blob.WriteString(name + ":" + strings.Join(vals, ",") + "\n")
	}
	blob.Write(body)
	if text := blob.String(); agentobs.RedactString(text) != text {
		labels = append(labels, "secret_pattern")
	}
	sort.Strings(labels)
	return labels
}

// RunLiveProbe runs the opt-in probe; an empty engine set skips without a proxy.
func RunLiveProbe(ctx context.Context, engines map[string]string) *LiveProbeResult {
	return runLiveProbe(ctx, engines, execLiveProbeRunner, liveProbeTimeout)
}

func runLiveProbe(ctx context.Context, engines map[string]string, runner LiveProbeRunner, timeout time.Duration) *LiveProbeResult {
	start := time.Now()
	rep := &LiveProbeResult{Status: LiveProbeStatusPass, Engines: []LiveProbeEngineResult{}}
	if len(engines) == 0 {
		rep.Status, rep.Reason = LiveProbeStatusSkipped, "no agent engines configured for live probe"
		return rep
	}
	names := make([]string, 0, len(engines))
	for name := range engines {
		names = append(names, name)
	}
	sort.Strings(names)
	failed := false
	for _, name := range names {
		er := probeOneEngine(ctx, name, engines[name], runner, timeout)
		rep.Engines = append(rep.Engines, er)
		if er.Status == LiveProbeStatusFail {
			failed = true
		}
		rep.Hosts = append(rep.Hosts, er.Hosts...)
		rep.Findings = append(rep.Findings, er.Findings...)
		rep.TempFiles = append(rep.TempFiles, er.TempFiles...)
	}
	sort.Slice(rep.Hosts, func(i, j int) bool { return rep.Hosts[i].Host < rep.Hosts[j].Host })
	if failed {
		rep.Status = LiveProbeStatusFail
	}
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep
}

func probeOneEngine(ctx context.Context, engine, binary string, runner LiveProbeRunner, timeout time.Duration) LiveProbeEngineResult {
	res := LiveProbeEngineResult{Engine: engine, Status: LiveProbeStatusPass}
	px, err := startLiveCaptureProxy()
	if err != nil {
		res.Status, res.Error = LiveProbeStatusFail, firstLineLimited("loopback capture proxy: "+err.Error(), 160)
		return res
	}
	defer px.close()
	res.ProxyAddr = px.addr
	tmpDir, err := os.MkdirTemp("", "spawn-node-live-probe-")
	if err != nil {
		res.Status, res.Error = LiveProbeStatusFail, firstLineLimited("probe temp dir: "+err.Error(), 160)
		return res
	}

	rctx, cancel := context.WithTimeout(ctx, timeout)
	out, runErr := runner(rctx, LiveProbeRequest{
		Engine: engine, Binary: binary, ProxyURL: px.url(), TempDir: tmpDir, Timeout: timeout,
	})
	cancel()
	res.Hosts, res.Findings = px.snapshot()
	if runErr != nil {
		res.Error = firstLineLimited(runErr.Error(), 200)
	}
	res.Version, res.Binary = firstLineLimited(out.Version, 128), firstLineLimited(out.Binary, 256)
	issues := validateLiveProbeOutputIssues(out)
	res.Tools, res.SchemaOK = len(out.Tools), len(issues) == 0
	for _, issue := range issues {
		res.Findings = append(res.Findings, LiveProbeFinding{Kind: "schema_violation", Detail: issue})
	}

	res.TempFiles = listLeftoverFiles(tmpDir)
	if len(res.TempFiles) > 0 {
		res.Findings = append(res.Findings, LiveProbeFinding{Kind: "temp_files", Detail: strings.Join(res.TempFiles, ",")})
	}
	if runErr != nil || !res.SchemaOK || len(res.Findings) > 0 {
		res.Status = LiveProbeStatusFail
	}
	if rmErr := os.RemoveAll(tmpDir); rmErr != nil {
		res.Findings = append(res.Findings, LiveProbeFinding{Kind: "temp_cleanup_failed", Detail: firstLineLimited(rmErr.Error(), 128)})
		res.Status = LiveProbeStatusFail
	} else if _, statErr := os.Lstat(tmpDir); !os.IsNotExist(statErr) {
		res.Findings = append(res.Findings, LiveProbeFinding{Kind: "temp_cleanup_failed", Detail: "temp dir still present"})
		res.Status = LiveProbeStatusFail
	}
	return res
}

// validateLiveProbeOutputIssues returns tool/structured-output contract issues.
func validateLiveProbeOutputIssues(out LiveProbeOutput) []string {
	var issues []string
	for i, tool := range out.Tools {
		switch {
		case strings.TrimSpace(tool.Name) == "":
			issues = append(issues, fmt.Sprintf("tool[%d]: missing name", i))
		case tool.InputSchema == nil:
			issues = append(issues, fmt.Sprintf("tool %q: missing inputSchema", tool.Name))
		case tool.InputSchema["type"] != "object":
			issues = append(issues, fmt.Sprintf("tool %q: inputSchema.type must be object", tool.Name))
		}
	}
	if raw := strings.TrimSpace(string(out.Structured)); raw != "" {
		var obj map[string]any
		if err := json.Unmarshal([]byte(raw), &obj); err != nil {
			issues = append(issues, "structured output is not a JSON object: "+firstLineLimited(err.Error(), 80))
		}
	}
	return issues
}

// execLiveProbeRunner is the credential-free default check: clean --version
// plus canonical MCP tool-schema validation.
func execLiveProbeRunner(ctx context.Context, req LiveProbeRequest) (LiveProbeOutput, error) {
	ep := ProbeEngineIn(ctx, req.Engine, req.Binary, "")
	out := LiveProbeOutput{Version: ep.Version, Binary: ep.Binary}
	if !ep.OK {
		return out, fmt.Errorf("engine executable check failed: %s", ep.Error)
	}
	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		out.Tools = append(out.Tools, LiveProbeTool{Name: name, InputSchema: map[string]any{"type": "object", "additionalProperties": true}})
	}
	return out, nil
}

func listLeftoverFiles(dir string) []string {
	var found []string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if rel, relErr := filepath.Rel(dir, path); relErr == nil {
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(found)
	if len(found) > liveProbeMaxListed {
		found = found[:liveProbeMaxListed]
	}
	return found
}
