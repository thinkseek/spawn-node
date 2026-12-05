package agentexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	maxT3RuntimeBytes  = 64 * 1024
	maxT3HTTPBodyBytes = 1024 * 1024
	t3RPCTimeout       = 3 * time.Second
)

type t3RuntimeCandidate struct {
	runtimeFile string
	baseDir     string
}

type t3RuntimeFile struct {
	PID           int    `json:"pid"`
	Port          int    `json:"port"`
	Origin        string `json:"origin"`
	URL           string `json:"url"`
	ServerVersion string `json:"serverVersion"`
}

type t3ThreadRecord struct {
	ThreadID           string `json:"threadId"`
	ID                 string `json:"id"`
	Title              string `json:"title"`
	Status             string `json:"status"`
	Model              string `json:"model"`
	ProviderInstanceID string `json:"providerInstanceId"`
	Link               string `json:"link"`
	RuntimeMode        string `json:"runtimeMode"`
	InteractionMode    string `json:"interactionMode"`
	Settled            bool   `json:"settled"`
}

type t3ThreadSummaryTarget struct {
	Local     string
	ThreadID  string
	Title     string
	Agent     string
	Status    proto.AgentStatus
	BaseURL   string
	BaseDir   string
	ServerPID int
}

type t3DiscoverResult struct {
	Summaries  []proto.NodeTerminalSummary
	Targets    map[string]t3ThreadSummaryTarget
	ClaimedPID map[int]struct{}
}

// T3Detector discovers local T3 Code server threads over authenticated
// loopback HTTP MCP using an ephemeral orchestration:read session.
type T3Detector struct {
	mu          sync.Mutex
	t3Bin       string
	candidates  []t3RuntimeCandidate
	httpClient  *http.Client
	sessionID   string
	token       string
	baseURL     string
	baseDir     string
	expiresAt   time.Time
	mcpSession  string
	nowFn       func() time.Time
	issueAuthFn func(ctx context.Context, t3Bin, baseDir string) (sessionID, token string, expiresAt time.Time, err error)
}

// NewT3Detector creates a T3Detector targeting ~/.t3/userdata and ~/.t3/dev.
func NewT3Detector() *T3Detector {
	t3Bin := resolveT3Binary()
	return newT3DetectorWith(t3Bin, defaultT3Candidates(), nil)
}

func resolveT3Binary() string {
	if p := resolveExternalBinary("t3"); p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".local", "bin", "t3")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand
		}
	}
	return ""
}

func defaultT3Candidates() []t3RuntimeCandidate {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return nil
	}
	return []t3RuntimeCandidate{
		{
			runtimeFile: filepath.Join(home, ".t3", "userdata", "server-runtime.json"),
			baseDir:     "",
		},
		{
			runtimeFile: filepath.Join(home, ".t3", "dev", "server-runtime.json"),
			baseDir:     filepath.Join(home, ".t3", "dev"),
		},
	}
}

func newT3DetectorWith(t3Bin string, candidates []t3RuntimeCandidate, client *http.Client) *T3Detector {
	if client == nil {
		client = &http.Client{Timeout: t3RPCTimeout}
	}
	return &T3Detector{
		t3Bin:       t3Bin,
		candidates:  candidates,
		httpClient:  client,
		nowFn:       time.Now,
		issueAuthFn: issueT3ReadOnlySession,
	}
}

// Discover lists active non-settled T3 threads when a local T3 runtime is live.
func (d *T3Detector) Discover(ctx context.Context, procSnap *HostProcSnapshot) t3DiscoverResult {
	res := t3DiscoverResult{
		Targets:    map[string]t3ThreadSummaryTarget{},
		ClaimedPID: map[int]struct{}{},
	}
	if d == nil || procSnap == nil {
		return res
	}
	baseURL, baseDir, pid, ok := d.findLiveRuntime(procSnap)
	if !ok {
		return res
	}
	threads, err := d.listThreads(ctx, baseURL, baseDir)
	if err != nil {
		return res
	}

	// Only claim the T3 server subtree when MCP thread listing succeeded so
	// broken/unreachable T3 engines still surface as bare OS processes.
	for cpid := range procSnap.DescendantPIDs(pid) {
		res.ClaimedPID[cpid] = struct{}{}
	}
	res.ClaimedPID[pid] = struct{}{}

	for _, th := range threads {
		if th.Settled {
			continue
		}
		tid := strings.TrimSpace(th.ThreadID)
		if tid == "" {
			tid = strings.TrimSpace(th.ID)
		}
		if tid == "" || len(tid) > 120 || !isSafeBridgeSubID(tid) {
			continue
		}
		localID := "t3-" + tid
		if !proto.IsSafeLocalTerminal(localID) {
			continue
		}
		title := sanitizeWireText(agentobs.RedactString(strings.TrimSpace(th.Title)))
		if title == "" {
			title = "T3 Thread " + tid
		}
		agentName := inferT3AgentName(th.Model, th.ProviderInstanceID)
		status := mapT3ThreadStatus(th.Status)
		var linkPtr *string
		if lk := strings.TrimSpace(th.Link); lk != "" && isValidHTTPLinkForSummary(lk) {
			cp := lk
			linkPtr = &cp
		}
		reason := "T3 Code thread (observe-only)"
		argv := []string{"t3-thread"}
		if th.Model != "" {
			argv = append(argv, sanitizeWireText(agentobs.RedactString(th.Model)))
		}
		serverPID := uint32(pid)
		summary := proto.NodeTerminalSummary{
			Local:       localID,
			Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
			Carrier:     proto.BridgeAgentCarrier{Kind: "t3_thread", ThreadID: tid, Link: linkPtr},
			ControlMode: proto.BridgeAgentControlMode{Mode: "observe_only", Reason: &reason},
			State:       proto.BridgeTerminalLiveState{State: "live", PID: &serverPID},
			Cwd:         "",
			Title:       title,
			Argv:        argv,
			Labels:      map[string]string{},
			Cols:        80,
			Rows:        24,
			Agent:       &agentName,
			AgentStatus: status,
			Telemetry: &proto.BridgeTerminalTelemetry{
				ProcessCount:    1,
				ChildCount:      0,
				ActiveCommand:   optStringPtr(sanitizeWireText(agentobs.RedactString(th.Status))),
				DiscoveryStatus: proto.BridgeSessionDiscoveryStatus{Status: "remote_terminal_unscanned"},
			},
		}
		summary.Normalize()
		if err := summary.Validate(); err != nil {
			continue
		}
		res.Targets[localID] = t3ThreadSummaryTarget{
			Local:     localID,
			ThreadID:  tid,
			Title:     title,
			Agent:     agentName,
			Status:    status,
			BaseURL:   baseURL,
			BaseDir:   baseDir,
			ServerPID: pid,
		}
		res.Summaries = append(res.Summaries, summary)
	}
	sort.Slice(res.Summaries, func(i, j int) bool {
		return res.Summaries[i].Local < res.Summaries[j].Local
	})
	return res
}

// Snapshot reads recent messages from a T3 thread over MCP t3_thread_read.
func (d *T3Detector) Snapshot(ctx context.Context, target t3ThreadSummaryTarget) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	rawText, err := d.readThreadText(ctx, target.BaseURL, target.BaseDir, target.ThreadID)
	if err != nil {
		return nil, &proto.BridgeRpcError{
			Status:  503,
			Kind:    "unavailable",
			Message: fmt.Sprintf("read t3 thread %s: %v", target.ThreadID, err),
		}
	}
	how := "t3_mcp"
	ag := target.Agent
	title := target.Title
	clean := sanitizeWireText(agentobs.RedactString(rawText))
	snap := &proto.RemoteRawSnapshot{
		Local:       target.Local,
		Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
		State:       proto.BridgeTerminalLiveState{State: "live"},
		Cols:        80,
		Rows:        24,
		Title:       &title,
		RawText:     &clean,
		How:         &how,
		Complete:    true,
		Agent:       &ag,
		AgentStatus: target.Status,
	}
	if !snapshotFitsWireBudget(snap) {
		fitted, ok := fitPlainTextSnapshotToBudget(*snap, clean)
		if !ok {
			return nil, &proto.BridgeRpcError{Status: 502, Kind: "response_too_large", Message: "t3 thread snapshot exceeds wire cap"}
		}
		return &fitted, nil
	}
	return snap, nil
}

// Close revokes the ephemeral orchestration:read session issued for discovery.
func (d *T3Detector) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	sid := d.sessionID
	baseDir := d.baseDir
	t3Bin := d.t3Bin
	d.sessionID = ""
	d.token = ""
	d.mcpSession = ""
	d.mu.Unlock()

	if sid != "" && t3Bin != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		args := []string{"auth", "session", "revoke"}
		if baseDir != "" {
			args = append(args, "--base-dir", baseDir)
		}
		args = append(args, sid)
		cmd := exec.CommandContext(ctx, t3Bin, args...)
		cmd.Env = sanitizedSubprocessEnv()
		_ = cmd.Run()
	}
	return nil
}

func (d *T3Detector) findLiveRuntime(procSnap *HostProcSnapshot) (baseURL, baseDir string, pid int, ok bool) {
	for _, cand := range d.candidates {
		st, err := os.Lstat(cand.runtimeFile)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxT3RuntimeBytes {
			continue
		}
		raw, err := readRegularFileBounded(cand.runtimeFile, maxT3RuntimeBytes)
		if err != nil {
			continue
		}
		var rt t3RuntimeFile
		if err := json.Unmarshal(raw, &rt); err != nil || rt.PID <= 1 {
			continue
		}
		if _, live := procSnap.Get(rt.PID); !live {
			continue
		}
		rawURL := strings.TrimSpace(rt.Origin)
		if rawURL == "" {
			rawURL = strings.TrimSpace(rt.URL)
		}
		if rawURL == "" && rt.Port > 0 && rt.Port <= 65535 {
			rawURL = fmt.Sprintf("http://127.0.0.1:%d", rt.Port)
		}
		cleanURL, err := validateLoopbackT3URL(rawURL)
		if err != nil {
			continue
		}
		return cleanURL, cand.baseDir, rt.PID, true
	}
	return "", "", 0, false
}

func validateLoopbackT3URL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "http" || u.User != nil {
		return "", errors.New("t3 runtime URL must be plain loopback http")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("refusing non-loopback t3 runtime host %q", host)
	}
	if u.Port() == "" {
		return "", errors.New("t3 runtime URL missing port")
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String(), nil
}

func (d *T3Detector) ensureAuthAndMCP(ctx context.Context, baseURL, baseDir string) (token, mcpSession string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.nowFn()
	if d.baseURL != baseURL || d.baseDir != baseDir {
		d.token = ""
		d.sessionID = ""
		d.mcpSession = ""
		d.expiresAt = time.Time{}
		d.baseURL = baseURL
		d.baseDir = baseDir
	}
	if d.token == "" || now.After(d.expiresAt.Add(-2*time.Minute)) {
		if d.t3Bin == "" {
			return "", "", errors.New("t3 binary unavailable")
		}
		sid, tok, exp, err := d.issueAuthFn(ctx, d.t3Bin, baseDir)
		if err != nil {
			return "", "", err
		}
		d.sessionID = sid
		d.token = tok
		d.expiresAt = exp
		d.mcpSession = ""
	}
	if d.mcpSession == "" {
		msid, err := d.initializeMCP(ctx, baseURL, d.token)
		if err != nil {
			d.token = ""
			d.mcpSession = ""
			return "", "", err
		}
		d.mcpSession = msid
	}
	return d.token, d.mcpSession, nil
}

func issueT3ReadOnlySession(ctx context.Context, t3Bin, baseDir string) (string, string, time.Time, error) {
	cCtx, cancel := context.WithTimeout(ctx, t3RPCTimeout)
	defer cancel()

	args := []string{"auth", "session", "issue"}
	if baseDir != "" {
		args = append(args, "--base-dir", baseDir)
	}
	args = append(args,
		"--subject", "mcp-client",
		"--scope", "orchestration:read",
		"--label", "SpawnObs",
		"--ttl", "30m",
		"--json",
	)
	cmd := exec.CommandContext(cCtx, t3Bin, args...)
	cmd.Env = sanitizedSubprocessEnv()
	out, err := cmd.Output()
	if err != nil {
		return "", "", time.Time{}, err
	}
	var parsed struct {
		SessionID string `json:"sessionId"`
		Token     string `json:"token"`
		ExpiresAt string `json:"expiresAt"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return "", "", time.Time{}, err
	}
	if parsed.Token == "" || parsed.SessionID == "" {
		return "", "", time.Time{}, errors.New("t3 auth session issue missing token/sessionId")
	}
	exp := time.Now().Add(30 * time.Minute)
	if parsed.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, parsed.ExpiresAt); err == nil {
			exp = t
		}
	}
	return parsed.SessionID, parsed.Token, exp, nil
}

func (d *T3Detector) initializeMCP(ctx context.Context, baseURL, token string) (string, error) {
	initReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "spawn-node", "version": "0.1"},
		},
	}
	_, msid, err := d.postMCP(ctx, baseURL, token, "", initReq)
	if err != nil {
		return "", err
	}
	notif := map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
		"params":  map[string]any{},
	}
	_, msid2, err := d.postMCP(ctx, baseURL, token, msid, notif)
	if err != nil {
		return "", err
	}
	if msid2 != "" {
		msid = msid2
	}
	return msid, nil
}

func (d *T3Detector) postMCP(ctx context.Context, baseURL, token, mcpSession string, body any) ([]byte, string, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, mcpSession, err
	}
	cCtx, cancel := context.WithTimeout(ctx, t3RPCTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cCtx, http.MethodPost, baseURL+"/mcp", bytes.NewReader(payload))
	if err != nil {
		return nil, mcpSession, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if mcpSession != "" {
		req.Header.Set("Mcp-Session-Id", mcpSession)
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, mcpSession, err
	}
	defer resp.Body.Close()

	nextSID := resp.Header.Get("Mcp-Session-Id")
	if nextSID == "" {
		nextSID = mcpSession
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxT3HTTPBodyBytes))
	if err != nil {
		return nil, nextSID, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nextSID, fmt.Errorf("t3 mcp http %d", resp.StatusCode)
	}
	return raw, nextSID, nil
}

func (d *T3Detector) listThreads(ctx context.Context, baseURL, baseDir string) ([]t3ThreadRecord, error) {
	token, msid, err := d.ensureAuthAndMCP(ctx, baseURL, baseDir)
	if err != nil {
		return nil, err
	}
	reqBody := map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "t3_thread_list",
			"arguments": map[string]any{
				"allProjects": true,
				"limit":       64,
				"settled":     false,
			},
		},
	}
	raw, _, err := d.postMCP(ctx, baseURL, token, msid, reqBody)
	if err != nil {
		d.invalidateMCP()
		return nil, err
	}
	var out struct {
		Threads []t3ThreadRecord `json:"threads"`
	}
	if err := decodeT3MCPToolJSON(raw, &out); err != nil {
		return nil, err
	}
	return out.Threads, nil
}

func (d *T3Detector) readThreadText(ctx context.Context, baseURL, baseDir, threadID string) (string, error) {
	token, msid, err := d.ensureAuthAndMCP(ctx, baseURL, baseDir)
	if err != nil {
		return "", err
	}
	reqBody := map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "t3_thread_read",
			"arguments": map[string]any{
				"threadId": threadID,
				"view":     "messages",
				"limit":    20,
			},
		},
	}
	raw, _, err := d.postMCP(ctx, baseURL, token, msid, reqBody)
	if err != nil {
		d.invalidateMCP()
		return "", err
	}
	var out struct {
		Items []struct {
			Type           string `json:"type"`
			Title          string `json:"title"`
			Text           string `json:"text"`
			CreatedBy      string `json:"createdBy"`
			CreationSource string `json:"creationSource"`
		} `json:"items"`
		Messages []struct {
			Role string `json:"role"`
			Text string `json:"text"`
		} `json:"messages"`
	}
	if err := decodeT3MCPToolJSON(raw, &out); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, it := range out.Items {
		role := strings.TrimSpace(it.Type)
		if role == "" {
			role = strings.TrimSpace(it.CreatedBy)
		}
		if role == "" {
			role = "item"
		}
		text := strings.TrimSpace(it.Text)
		if text == "" {
			text = strings.TrimSpace(it.Title)
		}
		if text != "" {
			fmt.Fprintf(&b, "[%s] %s\n\n", role, text)
		}
	}
	if b.Len() == 0 {
		for _, m := range out.Messages {
			if strings.TrimSpace(m.Text) != "" {
				fmt.Fprintf(&b, "[%s] %s\n\n", m.Role, m.Text)
			}
		}
	}
	if b.Len() == 0 {
		return "(no recent messages in T3 thread)", nil
	}
	return strings.TrimSpace(b.String()), nil
}

func (d *T3Detector) invalidateMCP() {
	d.mu.Lock()
	d.token = ""
	d.mcpSession = ""
	d.mu.Unlock()
}

func decodeT3MCPToolJSON(raw []byte, dst any) error {
	raw = unwrapMCPRPCBody(raw)
	var rpc struct {
		Result *struct {
			StructuredContent json.RawMessage `json:"structuredContent"`
			Content           []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &rpc); err != nil {
		return err
	}
	if rpc.Error != nil {
		return errors.New(rpc.Error.Message)
	}
	if rpc.Result == nil {
		return errors.New("t3 mcp missing result")
	}
	if rpc.Result.IsError {
		return errors.New("t3 mcp tool returned error")
	}
	if len(rpc.Result.StructuredContent) > 0 && string(rpc.Result.StructuredContent) != "null" {
		return json.Unmarshal(rpc.Result.StructuredContent, dst)
	}
	for _, c := range rpc.Result.Content {
		if strings.TrimSpace(c.Text) != "" {
			return json.Unmarshal([]byte(c.Text), dst)
		}
	}
	return errors.New("t3 mcp result empty")
}

func unwrapMCPRPCBody(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '{' {
		return trimmed
	}
	for _, line := range strings.Split(string(trimmed), "\n") {
		line = strings.TrimSpace(line)
		if payload, ok := strings.CutPrefix(line, "data:"); ok {
			payload = strings.TrimSpace(payload)
			if strings.HasPrefix(payload, "{") {
				return []byte(payload)
			}
		}
	}
	return trimmed
}

func mapT3ThreadStatus(status string) proto.AgentStatus {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running", "starting", "preparing", "queued":
		return proto.AgentStatusWorking
	case "waiting":
		return proto.AgentStatusBlocked
	case "idle", "completed":
		return proto.AgentStatusIdle
	default:
		return proto.AgentStatusUnknown
	}
}

func inferT3AgentName(model, providerInstanceID string) string {
	joined := strings.ToLower(model + " " + providerInstanceID)
	switch {
	case strings.Contains(joined, "claude"):
		return "claude"
	case strings.Contains(joined, "codex"), strings.Contains(joined, "gpt-"):
		return "codex"
	case strings.Contains(joined, "gemini"):
		return "gemini"
	case strings.Contains(joined, "agy"), strings.Contains(joined, "antigravity"):
		return "agy"
	case strings.Contains(joined, "opencode"):
		return "opencode"
	default:
		return "t3"
	}
}

func isSafeBridgeSubID(s string) bool {
	return proto.IsSafeBridgeIdent(s, 120)
}

func isValidHTTPLinkForSummary(link string) bool {
	if len(link) > 512 || (!strings.HasPrefix(link, "http://") && !strings.HasPrefix(link, "https://")) {
		return false
	}
	for i := 0; i < len(link); i++ {
		if link[i] <= 0x20 || link[i] == 0x7f {
			return false
		}
	}
	return true
}
