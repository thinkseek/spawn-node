package builtins

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentbackend"
	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

// RPCFunc is the terminal bridge RPC seam used by the controller adapter.
// Production leaves Deps.RPC nil to call ObserveBackend.Rpc directly.
type RPCFunc func(ctx context.Context, local string, scope proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError)

// UsageReader supplies authoritative usage snapshots for one backend.
type UsageReader func(ctx context.Context, target agentbackend.SessionIdentity) (agentbackend.UsageSnapshot, error)

// Deps supplies the live agentexec seam and optional per-backend hooks.
type Deps struct {
	Observe      *agentexec.ObserveBackend
	Executors    map[agentbackend.BackendID]agentbackend.Executor
	UsageReaders map[agentbackend.BackendID]UsageReader
	RPC          map[agentbackend.BackendID]RPCFunc // overrides Observe.Rpc for deterministic tests
	ArchiveSink  func(backend agentbackend.BackendID, redacted []byte)
	Now          func() time.Time
}

// NewRegistry builds the registry with all five built-in backend entries.
func NewRegistry(deps Deps) (*agentbackend.Registry, error) {
	if deps.Observe == nil {
		return nil, errors.New("agentbackend/builtins: Deps.Observe is required")
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	reg := agentbackend.NewRegistry()
	for _, desc := range Descriptors() {
		entry, err := newEntry(desc, deps, now)
		if err != nil {
			return nil, err
		}
		if err := reg.Register(entry); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

func newEntry(desc agentbackend.Descriptor, deps Deps, now func() time.Time) (agentbackend.Entry, error) {
	if err := desc.Validate(); err != nil {
		return agentbackend.Entry{}, err
	}
	mon := &monitor{desc: desc, observe: deps.Observe, now: now}
	entry := agentbackend.Entry{
		Descriptor: desc,
		Monitor:    mon,
		Controller: &controller{
			desc: desc, observe: deps.Observe, monitor: mon,
			rpc: deps.RPC[desc.ID], idem: map[string]agentbackend.ActionResult{},
		},
	}
	if desc.RequiresPillar(agentbackend.PillarExecutor) {
		if ex := deps.Executors[desc.ID]; ex != nil {
			entry.Executor = ex
		} else {
			entry.Executor = unavailableExecutor{id: desc.ID}
		}
	}
	if desc.RequiresPillar(agentbackend.PillarArchivist) {
		entry.Archivist = &archivist{desc: desc, readUsage: deps.UsageReaders[desc.ID], sink: deps.ArchiveSink}
	}
	return entry, nil
}

// BuildManifest reports the registered backends at their declared certification
// level. It never fabricates full-certification fault or smoke evidence.
func BuildManifest(reg *agentbackend.Registry, verifiedAt time.Time, commitSHA string) agentbackend.CertificationManifest {
	if verifiedAt.IsZero() {
		verifiedAt = time.Now().UTC()
	}
	m := agentbackend.CertificationManifest{Version: 1, GeneratedAt: verifiedAt}
	if reg == nil {
		return m
	}
	for _, e := range reg.List() {
		d := e.Descriptor
		m.Backends = append(m.Backends, agentbackend.BackendCertification{
			Backend: d.ID, Certification: d.Certification, VerifiedAt: verifiedAt, CommitSHA: commitSHA,
			Pillars: agentbackend.PillarChecks{
				Executor: e.Executor != nil, Monitor: e.Monitor != nil,
				Controller: e.Controller != nil, Archivist: e.Archivist != nil,
			},
		})
	}
	return m
}

type unavailableExecutor struct{ id agentbackend.BackendID }

func (e unavailableExecutor) Launch(context.Context, agentbackend.LaunchRequest) (agentbackend.RunHandle, error) {
	return nil, fmt.Errorf("agentbackend(%s): executor hook is not configured", e.id)
}

func hasAnyToken(v string, toks ...string) bool {
	for _, t := range toks {
		if v != "" && (v == t || strings.HasPrefix(v, t+"_") || strings.HasPrefix(v, t+"-") || strings.HasPrefix(v, t+"/")) {
			return true
		}
	}
	return false
}

// ownerOf assigns each observed terminal summary to exactly one built-in backend.
func ownerOf(s proto.NodeTerminalSummary) agentbackend.BackendID {
	agent := ""
	if s.Agent != nil {
		agent = strings.ToLower(strings.TrimSpace(*s.Agent))
	}
	driver := strings.ToLower(strings.TrimSpace(s.DriverKind))
	carrier := strings.ToLower(strings.TrimSpace(s.Labels["spawn.carrier"]))
	source := strings.ToLower(strings.TrimSpace(s.Labels["spawn.source"]))
	title := strings.ToLower(strings.TrimSpace(s.Title))
	local := strings.ToLower(strings.TrimSpace(s.Local))
	if hasAnyToken(agent, "t3_code", "t3-code") || hasAnyToken(carrier, "t3_code", "t3-code") ||
		hasAnyToken(source, "t3_code", "t3-code") || strings.HasPrefix(title, "t3 code") {
		return T3ID
	}
	if hasAnyToken(driver, "claude_stream", "claude") || hasAnyToken(agent, "claude", "claude-code", "claude_stream") || hasAnyToken(source, "claude") {
		return ClaudeID
	}
	if hasAnyToken(driver, "codex_appserver", "codex_app_server", "codex") || hasAnyToken(agent, "codex", "codex-cli") || hasAnyToken(source, "codex") {
		return CodexID
	}
	if hasAnyToken(driver, "acp") || hasAnyToken(agent, "acp", "agy", "antigravity", "gemini-cli", "gemini") || hasAnyToken(source, "acp", "agy", "gemini") {
		return ACPID
	}
	if hasAnyToken(agent, "pty", "herdr", "tmux", "shell") || hasAnyToken(carrier, "pty", "herdr", "tmux", "shell") ||
		hasAnyToken(source, "pty", "herdr", "tmux", "shell") || strings.HasPrefix(local, "tmux-") || strings.HasPrefix(local, "herdr-") {
		return PTYID
	}
	return ""
}

type monitor struct {
	desc    agentbackend.Descriptor
	observe *agentexec.ObserveBackend
	now     func() time.Time
}

func (m *monitor) ttl() time.Duration {
	if ttl := m.desc.Probe.FreshnessTTL; ttl > 0 {
		return ttl
	}
	return builtinFreshnessTTL
}

func (m *monitor) Discover(ctx context.Context) ([]agentbackend.SessionRecord, error) {
	rows, err := m.observe.List(ctx)
	if err != nil {
		return nil, err
	}
	now := m.now().UTC()
	out := make([]agentbackend.SessionRecord, 0, len(rows))
	for _, s := range rows {
		if ownerOf(s) == m.desc.ID {
			out = append(out, agentbackend.SessionRecord{
				Identity:    agentbackend.SessionIdentity{Backend: m.desc.ID, NativeID: s.Local, Cwd: s.Cwd},
				Title:       s.Title,
				Observation: m.observation(now, s),
			})
		}
	}
	return out, nil
}

func (m *monitor) Observe(ctx context.Context, target agentbackend.SessionIdentity) (agentbackend.Observation, error) {
	if target.Backend != "" && target.Backend != m.desc.ID {
		return agentbackend.Observation{}, fmt.Errorf("agentbackend(%s): target backend %q mismatch", m.desc.ID, target.Backend)
	}
	rows, err := m.observe.List(ctx)
	if err != nil {
		return agentbackend.Observation{}, err
	}
	now := m.now().UTC()
	for _, s := range rows {
		if s.Local == target.NativeID && ownerOf(s) == m.desc.ID {
			return m.observation(now, s), nil
		}
	}
	src := agentbackend.EvidenceProcessScreen
	if len(m.desc.Probe.Sources) > 0 {
		src = m.desc.Probe.Sources[len(m.desc.Probe.Sources)-1].EvidenceSource()
	}
	return agentbackend.Observation{
		Phase: agentbackend.PhaseUnknown, Reason: "session_not_found_or_stale",
		Evidence: agentbackend.Evidence{
			Source: src, ObservedAt: now.Add(-m.ttl()), FreshnessTTL: m.ttl(),
			Confidence: 0, Disconnected: true, Detail: "observe: no matching live session summary",
		},
	}, nil
}

func (m *monitor) evidenceSource(s proto.NodeTerminalSummary) (agentbackend.EvidenceSource, float64) {
	preferred := agentbackend.EvidenceProcessScreen
	switch m.desc.ID {
	case T3ID:
		preferred = agentbackend.EvidenceProtocol
	case ClaudeID, CodexID, ACPID:
		src, driver := strings.ToLower(s.Labels["spawn.source"]), strings.ToLower(s.DriverKind)
		switch {
		case s.StructuredDriver || driver != "" || strings.Contains(src, "stream") ||
			strings.Contains(src, "app_server") || strings.Contains(src, "appserver") || strings.HasPrefix(src, "acp"):
			preferred = agentbackend.EvidenceProtocol
		case strings.HasSuffix(src, "_cli") || src == "pa_wal":
			preferred = agentbackend.EvidenceBoundLog
		}
	}
	declared := map[agentbackend.EvidenceSource]bool{}
	for _, ps := range m.desc.Probe.Sources {
		declared[ps.EvidenceSource()] = true
	}
	if !declared[preferred] {
		preferred = agentbackend.EvidenceProcessScreen
		if n := len(m.desc.Probe.Sources); n > 0 {
			preferred = m.desc.Probe.Sources[n-1].EvidenceSource()
		}
	}
	conf := map[agentbackend.EvidenceSource]float64{agentbackend.EvidenceProtocol: 0.95, agentbackend.EvidenceBoundLog: 0.8, agentbackend.EvidenceProcessScreen: 0.6}[preferred]
	return preferred, conf
}

func phaseFromSummary(s proto.NodeTerminalSummary) agentbackend.AgentPhase {
	if strings.ToLower(strings.TrimSpace(s.State.State)) != "live" {
		if c := s.State.Cause; c != nil && (c.Kind == "signal" || c.Kind == "lost" || (c.Kind == "code" && c.Code != nil && *c.Code != 0)) {
			return agentbackend.PhaseError
		}
		return agentbackend.PhaseUnknown
	}
	if p := agentbackend.AgentPhase(s.AgentPhase); p.Valid() {
		return p
	}
	act := ""
	if s.CurrentActivity != nil {
		act = strings.ToLower(*s.CurrentActivity)
	}
	switch strings.ToLower(strings.TrimSpace(s.AgentStatus)) {
	case "working":
		return agentbackend.PhaseWorking
	case "idle":
		return agentbackend.PhaseIdle
	case "blocked":
		if containsAny(act, "429", "rate limit", "rate_limit", "quota", "限流", "配额", "too many") {
			return agentbackend.PhaseRateLimited
		}
		if containsAny(act, "approval", "approve", "confirm", "确认", "allow") {
			return agentbackend.PhaseWaitingApproval
		}
		return agentbackend.PhaseWaitingInput
	case "error", "failed":
		return agentbackend.PhaseError
	default:
		return agentbackend.PhaseUnknown
	}
}

func containsAny(s string, cues ...string) bool {
	for _, cue := range cues {
		if strings.Contains(s, cue) {
			return true
		}
	}
	return false
}

func (m *monitor) observation(now time.Time, s proto.NodeTerminalSummary) agentbackend.Observation {
	src, conf := m.evidenceSource(s)
	act := ""
	if s.CurrentActivity != nil {
		act = agentobs.RedactString(*s.CurrentActivity)
	}
	detail := agentobs.RedactString(strings.TrimSpace(s.Local + " " + s.Title))
	ev := agentbackend.Evidence{Source: src, ObservedAt: now, FreshnessTTL: m.ttl(), Confidence: conf, Detail: detail}
	return agentbackend.ResolveObservation(now, agentbackend.Observation{
		Phase: phaseFromSummary(s), CurrentActivity: act, Evidence: ev,
	})
}

type controller struct {
	desc    agentbackend.Descriptor
	observe *agentexec.ObserveBackend
	monitor *monitor
	rpc     RPCFunc
	mu      sync.Mutex
	idem    map[string]agentbackend.ActionResult
}

func (c *controller) call(ctx context.Context, local string, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	if c.rpc != nil {
		return c.rpc(ctx, local, proto.BridgeScopeAll, cmd)
	}
	return c.observe.Rpc(ctx, local, proto.BridgeScopeAll, cmd)
}

func (c *controller) Control(ctx context.Context, target agentbackend.SessionIdentity, action agentbackend.Action) (agentbackend.ActionResult, error) {
	if action == nil {
		return agentbackend.ActionResult{}, errors.New("agentbackend: nil action")
	}
	if err := action.Validate(); err != nil {
		return agentbackend.ActionResult{}, err
	}
	capReq := action.RequiredCapability()
	if !c.desc.HasCapability(capReq) {
		return agentbackend.ActionResult{}, &agentbackend.CapabilityError{Backend: c.desc.ID, Capability: capReq, Action: action.Kind()}
	}
	if target.Backend != "" && target.Backend != c.desc.ID {
		return agentbackend.ActionResult{}, fmt.Errorf("agentbackend(%s): target backend %q mismatch", c.desc.ID, target.Backend)
	}
	if _, ok := action.(agentbackend.InspectAction); ok {
		obs, err := c.monitor.Observe(ctx, target)
		if err != nil {
			return agentbackend.ActionResult{}, err
		}
		return agentbackend.ActionResult{Accepted: true, Observation: &obs}, nil
	}
	local := target.NativeID
	if !proto.IsSafeLocalTerminal(local) {
		return agentbackend.ActionResult{}, fmt.Errorf("agentbackend(%s): invalid terminal address %q", c.desc.ID, local)
	}
	var cmd proto.BridgeRpcCommand
	var reqID, idemKey string
	switch a := action.(type) {
	case agentbackend.SendAction:
		cmd = proto.BridgeRpcCommand{Method: "terminal.send", Text: a.Text}
		if key := strings.TrimSpace(a.IdempotencyKey); key != "" {
			idemKey = local + "\x00" + key
			c.mu.Lock()
			hit, ok := c.idem[idemKey]
			c.mu.Unlock()
			if ok {
				return hit, nil
			}
		}
	case agentbackend.InterruptAction:
		cmd = proto.BridgeRpcCommand{Method: "terminal.interrupt"}
	case agentbackend.ForceStopAction:
		cmd = proto.BridgeRpcCommand{Method: "terminal.interrupt", Force: true}
	case agentbackend.RespondApprovalAction:
		reqID = a.RequestID
		decision := "decline"
		if a.Allow {
			decision = "accept"
		}
		cmd = proto.BridgeRpcCommand{Method: "terminal.respond", RequestID: a.RequestID, Decision: decision, Feedback: a.Reason}
	case agentbackend.RespondQuestionAction:
		reqID = a.RequestID
		answers := make(map[string]proto.RespondAnswerValue, len(a.Answers))
		for qid, vals := range a.Answers {
			if len(vals) == 1 {
				answers[qid] = proto.SingleAnswer(vals[0])
			} else {
				answers[qid] = proto.MultiAnswer(vals)
			}
		}
		cmd = proto.BridgeRpcCommand{Method: "terminal.respond", RequestID: a.RequestID, Answers: answers}
	default:
		return agentbackend.ActionResult{}, &agentbackend.CapabilityError{Backend: c.desc.ID, Capability: capReq, Action: action.Kind()}
	}
	res, rpcErr := c.call(ctx, local, cmd)
	if rpcErr != nil {
		return agentbackend.ActionResult{}, c.rpcError(reqID, local, cmd.Method, rpcErr)
	}
	out := agentbackend.ActionResult{Accepted: true, RequestID: reqID, Detail: cmd.Method}
	if res != nil {
		if res.RequestID != "" {
			out.RequestID = res.RequestID
		}
		out.Detail = agentobs.RedactString(cmp.Or(res.Outcome, cmp.Or(res.Reason, cmp.Or(res.Method, cmd.Method))))
	}
	if idemKey != "" {
		c.mu.Lock()
		c.idem[idemKey] = out
		c.mu.Unlock()
	}
	return out, nil
}

func (c *controller) rpcError(requestID, local, method string, e *proto.BridgeRpcError) error {
	if e == nil {
		return nil
	}
	kind := strings.ToLower(strings.TrimSpace(e.Kind))
	stale := map[string]bool{
		"not_found": true, "stale": true, "stale_request": true, "expired": true,
		"already_resolved": true, "unknown_request": true, "not_pending": true, "conflict": true,
	}[kind]
	if stale || e.Status == 404 {
		return &agentbackend.StaleRequestError{RequestID: cmp.Or(requestID, local), Reason: cmp.Or(kind, "not_found")}
	}
	return fmt.Errorf("agentbackend(%s): rpc %s failed (http %d %s): %s",
		c.desc.ID, method, e.Status, kind, agentobs.RedactString(strings.TrimSpace(e.Message)))
}

type archivist struct {
	desc      agentbackend.Descriptor
	readUsage UsageReader
	sink      func(agentbackend.BackendID, []byte)
}

func (a *archivist) ReadUsage(ctx context.Context, target agentbackend.SessionIdentity) (agentbackend.UsageSnapshot, error) {
	if !a.desc.HasCapability(agentbackend.CapUsage) {
		return agentbackend.UsageSnapshot{}, &agentbackend.CapabilityError{Backend: a.desc.ID, Capability: agentbackend.CapUsage}
	}
	if a.readUsage == nil {
		return agentbackend.UsageSnapshot{UnavailableReason: "usage reader not configured for " + string(a.desc.ID)}, nil
	}
	u, err := a.readUsage(ctx, target)
	if err != nil {
		return agentbackend.UsageSnapshot{}, fmt.Errorf("agentbackend(%s): read usage: %s", a.desc.ID, agentobs.RedactString(err.Error()))
	}
	u.ExecutedModel, u.RequestedModel = agentobs.RedactString(u.ExecutedModel), agentobs.RedactString(u.RequestedModel)
	u.Source, u.UnavailableReason = agentobs.RedactString(u.Source), agentobs.RedactString(u.UnavailableReason)
	return u, nil
}

func (a *archivist) ArchiveRaw(ctx context.Context, _ agentbackend.SessionIdentity, req agentbackend.ArchiveRequest) (agentbackend.ArchiveReceipt, error) {
	if !a.desc.HasCapability(agentbackend.CapArchiveRaw) {
		return agentbackend.ArchiveReceipt{}, &agentbackend.CapabilityError{Backend: a.desc.ID, Capability: agentbackend.CapArchiveRaw}
	}
	if err := ctx.Err(); err != nil {
		return agentbackend.ArchiveReceipt{}, err
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 || maxBytes > a.desc.Archive.MaxBytes {
		maxBytes = a.desc.Archive.MaxBytes
	}
	f, err := openRegularBounded(req.SourcePath, maxBytes)
	if err != nil {
		return agentbackend.ArchiveReceipt{}, fmt.Errorf("agentbackend(%s): archive raw: %w", a.desc.ID, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return agentbackend.ArchiveReceipt{}, fmt.Errorf("agentbackend(%s): archive read: %w", a.desc.ID, err)
	}
	if int64(len(data)) > maxBytes {
		return agentbackend.ArchiveReceipt{}, fmt.Errorf("agentbackend(%s): archive input exceeds %d bytes", a.desc.ID, maxBytes)
	}
	text := string(data)
	redacted := agentobs.RedactString(text)
	if a.sink != nil {
		a.sink(a.desc.ID, []byte(redacted))
	}
	sum := sha256.Sum256([]byte(redacted))
	return agentbackend.ArchiveReceipt{
		BytesWritten: int64(len(redacted)), Redacted: redacted != text, SHA256: hex.EncodeToString(sum[:]),
	}, nil
}

func openRegularBounded(path string, maxBytes int64) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > maxBytes {
		return nil, errors.New("refused non-regular, symlink, or oversized archive input")
	}
	dir := filepath.Dir(path)
	dfi, err := os.Lstat(dir)
	if err != nil || dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
		return nil, errors.New("refused symlinked or non-directory parent")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if rfi, err := root.Stat("."); err != nil || !os.SameFile(dfi, rfi) {
		return nil, errors.New("parent directory changed")
	}
	f, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if ffi, err := f.Stat(); err != nil || !ffi.Mode().IsRegular() || ffi.Size() > maxBytes || !os.SameFile(fi, ffi) {
		_ = f.Close()
		return nil, errors.New("target changed or non-regular")
	}
	return f, nil
}
