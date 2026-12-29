package agentobs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

const (
	// MaxAgySummaryBytes bounds redacted agy activity event summaries.
	MaxAgySummaryBytes = 200
	// MaxAgyAssistantSummaryBytes bounds redacted agy assistant_message summaries.
	MaxAgyAssistantSummaryBytes = 180
	// MaxAgyBrainEntries bounds directory entries scanned under brain/.
	MaxAgyBrainEntries = 1024

	agyDiscoverySkew   = 2 * time.Second
	agyTailSampleBytes = 64
)

// AgyEvent is one structured observation extracted from an agy transcript step.
// When Usage is non-nil it carries a per-call model_usage entry; otherwise it
// carries a session_enriched activity event.
type AgyEvent struct {
	SessionID    string
	StepIndex    int
	EventKey     string
	EventKind    string
	Summary      string
	ObservedAtMs int64
	Metadata     json.RawMessage
	Usage        *UsageLine
}

// AgyTranscriptTailer follows one agy conversation transcript under
// <home>/.gemini/antigravity-cli/brain/<conv-uuid>/.system_generated/logs/transcript.jsonl.
// Every path component below homeDir is opened with openStep (openat +
// O_NOFOLLOW + dir/regular checks), reads are bounded by MaxUsageLineBytes,
// MaxPollBytes and MaxPollTime, and emitted events are deduplicated in memory
// by (convUUID, step_index, event_key).
type AgyTranscriptTailer struct {
	homeDir         string
	resumeSessionID string
	jobStart        time.Time
	now             func() time.Time

	session      string
	offset       int64
	last         os.FileInfo
	tailSample   []byte
	hasOpenStep  bool
	earliestOpen int64
	reachedEOF   bool
	skipping     bool
	seen         map[string]bool
}

// NewAgyTranscriptTailer constructs a symlink-safe tailer for an agy job home.
// When resumeSessionID is non-empty, discovery locks only onto that exact
// session directory; otherwise it picks the most recently modified valid
// session directory with mtime >= jobStart - 2s.
func NewAgyTranscriptTailer(homeDir string, jobStart time.Time, resumeSessionID string) *AgyTranscriptTailer {
	return &AgyTranscriptTailer{
		homeDir:         filepath.Clean(homeDir),
		resumeSessionID: strings.TrimSpace(resumeSessionID),
		jobStart:        jobStart,
		now:             time.Now,
		seen:            map[string]bool{},
	}
}

// SessionID returns the discovered conversation UUID ("" before discovery).
func (t *AgyTranscriptTailer) SessionID() string { return t.session }

// Offset returns the line-aligned byte offset safe to resume from after a hot
// reload. While an incomplete step is open at EOF, it holds back at that step's
// earliest offset so handover never drops an in-progress turn.
func (t *AgyTranscriptTailer) Offset() int64 {
	if t.hasOpenStep {
		return t.earliestOpen
	}
	return t.offset
}

// SeekOffset sets the starting byte offset before the first Poll so an adopted
// job resumes after already-ingested transcript lines without replaying them.
// If the file is shorter than off, Poll's shrink check rewinds cleanly to 0.
func (t *AgyTranscriptTailer) SeekOffset(off int64) {
	if off > 0 {
		t.offset = off
	}
}

func validAgySessionID(id string) bool {
	return id != "" && sessionRE.MatchString(id) && !strings.Contains(id, "..")
}

// openStepChain walks path components from parent via openStep, closing every
// intermediate descriptor. The last step is opened as a regular file when
// lastDir is false. When markNotFile is true, ErrTranscript is wrapped with
// errNotFile so discovery treats symlinked files inside a valid session dir as
// a hard refusal.
func openStepChain(parent *os.File, lastDir, markNotFile bool, names ...string) (*os.File, error) {
	cur := parent
	closeCur := false
	for i, name := range names {
		isDir := lastDir || i < len(names)-1
		next, err := openStep(cur, name, isDir)
		if closeCur {
			cur.Close()
		}
		if err != nil {
			if markNotFile && errors.Is(err, ErrTranscript) {
				return nil, fmt.Errorf("%w (%w)", err, errNotFile)
			}
			return nil, err
		}
		cur, closeCur = next, true
	}
	return cur, nil
}

func (t *AgyTranscriptTailer) openBrainDir() (*os.File, error) {
	home, err := os.OpenFile(t.homeDir, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer home.Close()
	return openStepChain(home, true, false, ".gemini", "antigravity-cli", "brain")
}

func (t *AgyTranscriptTailer) openConvTranscript(brain *os.File, convID string) (*os.File, os.FileInfo, os.FileInfo, error) {
	if !validAgySessionID(convID) {
		return nil, nil, nil, fmt.Errorf("agy transcript: invalid session id %q", convID)
	}
	convDir, err := openStep(brain, convID, true)
	if err != nil {
		return nil, nil, nil, err
	}
	defer convDir.Close()
	convFi, err := convDir.Stat()
	if err != nil {
		return nil, nil, nil, err
	}
	f, err := openStepChain(convDir, false, true, ".system_generated", "logs", "transcript.jsonl")
	if err != nil {
		return nil, nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, nil, err
	}
	return f, fi, convFi, nil
}

func (t *AgyTranscriptTailer) discover(brain *os.File, deadline time.Time) (*os.File, os.FileInfo, error) {
	if t.resumeSessionID != "" {
		if !validAgySessionID(t.resumeSessionID) {
			return nil, nil, fmt.Errorf("agy transcript: invalid resume session id %q", t.resumeSessionID)
		}
		f, fi, _, err := t.openConvTranscript(brain, t.resumeSessionID)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil
		}
		if err != nil {
			return nil, nil, err
		}
		t.session = t.resumeSessionID
		return f, fi, nil
	}

	cutoff := t.jobStart.Add(-agyDiscoverySkew)
	var (
		bestName  string
		bestMtime time.Time
		bestFile  *os.File
		bestFi    os.FileInfo
		scanned   int
	)
	for scanned < MaxAgyBrainEntries && t.now().Before(deadline) {
		ents, err := brain.ReadDir(findBatch)
		for _, e := range ents {
			if scanned >= MaxAgyBrainEntries || !t.now().Before(deadline) {
				break
			}
			scanned++
			name := e.Name()
			if !validAgySessionID(name) || !e.IsDir() {
				continue
			}
			f, fi, convFi, oerr := t.openConvTranscript(brain, name)
			switch {
			case oerr == nil:
				mtime := fi.ModTime()
				if convFi.ModTime().After(mtime) {
					mtime = convFi.ModTime()
				}
				if !t.jobStart.IsZero() && mtime.Before(cutoff) {
					f.Close()
					continue
				}
				if bestFile == nil || mtime.After(bestMtime) || (mtime.Equal(bestMtime) && name > bestName) {
					if bestFile != nil {
						bestFile.Close()
					}
					bestName, bestMtime, bestFile, bestFi = name, mtime, f, fi
				} else {
					f.Close()
				}
			case errors.Is(oerr, fs.ErrNotExist):
			case errors.Is(oerr, ErrTranscript) && !errors.Is(oerr, errNotFile):
			default:
				if bestFile != nil {
					bestFile.Close()
				}
				return nil, nil, oerr
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if bestFile != nil {
				bestFile.Close()
			}
			return nil, nil, err
		}
	}
	if bestFile != nil {
		t.session = bestName
		return bestFile, bestFi, nil
	}
	return nil, nil, nil
}

// Poll reads newly appended or rewritten steps from the agy transcript and
// returns newly deduplicated events in file order. complete reports whether
// the transcript was read through EOF within the poll budget.
func (t *AgyTranscriptTailer) Poll(drain bool) ([]AgyEvent, bool, error) {
	brain, err := t.openBrainDir()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && t.session == "" {
			return nil, true, nil
		}
		return nil, false, err
	}
	defer brain.Close()

	deadline := t.now().Add(MaxPollTime)
	var f *os.File
	var fi os.FileInfo
	if t.session == "" {
		f, fi, err = t.discover(brain, deadline)
		if err != nil || f == nil {
			return nil, err == nil, err
		}
	} else {
		f, fi, _, err = t.openConvTranscript(brain, t.session)
		if err != nil {
			return nil, false, err
		}
	}
	defer f.Close()

	sameMeta := t.last != nil && os.SameFile(t.last, fi) &&
		fi.Size() == t.last.Size() && fi.ModTime().Equal(t.last.ModTime())
	if (!drain || !t.hasOpenStep) && sameMeta && t.offset >= fi.Size() {
		return nil, true, nil
	}

	rewind := (t.last != nil && !os.SameFile(t.last, fi)) || fi.Size() < t.offset
	if !rewind && t.offset > 0 && len(t.tailSample) > 0 {
		check := make([]byte, len(t.tailSample))
		n, rerr := f.ReadAt(check, t.offset-int64(len(t.tailSample)))
		rewind = rerr != nil || n != len(t.tailSample) || !bytes.Equal(check, t.tailSample)
	}
	if rewind {
		t.offset, t.skipping, t.tailSample = 0, false, nil
		t.hasOpenStep, t.earliestOpen, t.reachedEOF = false, 0, false
	} else if t.hasOpenStep && t.reachedEOF && t.last != nil && (drain || !sameMeta) {
		t.offset, t.skipping, t.tailSample = t.earliestOpen, false, nil
		t.hasOpenStep, t.earliestOpen, t.reachedEOF = false, 0, false
	}
	t.last = fi

	budget := int64(MaxPollBytes)
	var out []AgyEvent
	// Read one byte past the line cap so a line of exactly MaxUsageLineBytes
	// followed by '\n' is parsed rather than dropped whole.
	buf := make([]byte, min(int64(MaxUsageLineBytes)+1, max(fi.Size()-t.offset, 0)))

	for budget > 0 && t.now().Before(deadline) && fi.Size() > t.offset {
		n := min(int64(len(buf)), budget, fi.Size()-t.offset)
		got, rerr := f.ReadAt(buf[:n], t.offset)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			t.refreshTailSample(f)
			return out, false, rerr
		}
		if got == 0 {
			t.refreshTailSample(f)
			return out, false, io.ErrUnexpectedEOF
		}
		chunk := buf[:got]
		budget -= int64(got)
		if t.skipping {
			if i := bytes.IndexByte(chunk, '\n'); i < 0 {
				t.offset += int64(got)
			} else {
				t.offset += int64(i) + 1
				t.skipping = false
			}
			continue
		}
		lastNL := bytes.LastIndexByte(chunk, '\n')
		if lastNL < 0 {
			if int64(got) <= MaxUsageLineBytes {
				if drain && t.offset+int64(got) == fi.Size() {
					out = t.consumeLine(out, chunk, t.offset)
					t.offset = fi.Size()
					continue
				}
				t.refreshTailSample(f)
				return out, false, nil
			}
			t.offset += int64(got)
			t.skipping = true
			continue
		}
		base := t.offset
		for pos := 0; pos <= lastNL; {
			i := bytes.IndexByte(chunk[pos:lastNL+1], '\n')
			out = t.consumeLine(out, chunk[pos:pos+i], base+int64(pos))
			pos += i + 1
		}
		t.offset = base + int64(lastNL) + 1
		if !drain {
			break
		}
	}
	t.reachedEOF = t.offset >= fi.Size()
	t.refreshTailSample(f)
	return out, t.reachedEOF, nil
}

func (t *AgyTranscriptTailer) refreshTailSample(f *os.File) {
	if t.offset <= 0 {
		t.tailSample = nil
		return
	}
	n := int(min(t.offset, int64(agyTailSampleBytes)))
	buf := make([]byte, n)
	got, err := f.ReadAt(buf, t.offset-int64(n))
	if err != nil && !errors.Is(err, io.EOF) {
		t.tailSample = nil
		return
	}
	t.tailSample = buf[:got]
}

type agyTranscriptStep struct {
	StepIndex           int             `json:"step_index"`
	Type                string          `json:"type"`
	Status              string          `json:"status"`
	CreatedAt           string          `json:"created_at"`
	Model               string          `json:"model"`
	Content             string          `json:"content"`
	Error               json.RawMessage `json:"error"`
	InputTokens         int64           `json:"input_tokens"`
	OutputTokens        int64           `json:"output_tokens"`
	CacheReadTokens     int64           `json:"cache_read_tokens"`
	CacheCreationTokens int64           `json:"cache_creation_tokens"`
	CacheWriteTokens    int64           `json:"cache_write_tokens"`
	ToolCalls           []agyToolCall   `json:"tool_calls"`
}

type agyToolCall struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

func (t *AgyTranscriptTailer) markSeen(stepIndex int, eventKey string) bool {
	k := t.session + ":" + strconv.Itoa(stepIndex) + ":" + eventKey
	if t.seen[k] {
		return false
	}
	t.seen[k] = true
	return true
}

func (t *AgyTranscriptTailer) emit(out []AgyEvent, stepIdx int, key, kind, summary string, atMs int64, meta json.RawMessage, usage *UsageLine) []AgyEvent {
	if !t.markSeen(stepIdx, key) {
		return out
	}
	return append(out, AgyEvent{
		SessionID: t.session, StepIndex: stepIdx, EventKey: key, EventKind: kind,
		Summary: summary, ObservedAtMs: atMs, Metadata: meta, Usage: usage,
	})
}

func (t *AgyTranscriptTailer) consumeLine(out []AgyEvent, raw []byte, lineOffset int64) []AgyEvent {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return out
	}
	var step agyTranscriptStep
	if json.Unmarshal(trimmed, &step) != nil {
		return out
	}
	status := strings.ToUpper(strings.TrimSpace(step.Status))
	if status != "DONE" && status != "ERROR" && (!t.hasOpenStep || lineOffset < t.earliestOpen) {
		t.hasOpenStep, t.earliestOpen = true, lineOffset
	}
	atMs, ok := UTCMs(strings.TrimSpace(step.CreatedAt))
	if !ok || atMs <= 0 {
		atMs = t.now().UnixMilli()
	}

	if step.Type == "PLANNER_RESPONSE" {
		for i, tc := range step.ToolCalls {
			toolName := cleanBoundedSummary(tc.Name, 80)
			if toolName == "" {
				toolName = "tool"
			}
			callID := fmt.Sprintf("agy:%s:%d:%d", t.session, step.StepIndex, i)
			summary := agyToolSummary(toolName, tc.Args)

			startMeta, _ := json.Marshal(map[string]any{"tool_name": toolName, "tool_call_id": callID})
			out = t.emit(out, step.StepIndex, fmt.Sprintf("tool_started:%d", i), "tool_started", summary, atMs, startMeta, nil)

			if status == "DONE" || status == "ERROR" {
				doneMeta, _ := json.Marshal(map[string]any{"tool_name": toolName, "tool_call_id": callID, "ok": status != "ERROR"})
				out = t.emit(out, step.StepIndex, fmt.Sprintf("tool_completed:%d", i), "tool_completed", summary, atMs, doneMeta, nil)
			}
		}
		if status == "DONE" {
			if msg := agyFirstLineSummary(step.Content, MaxAgyAssistantSummaryBytes); msg != "" {
				out = t.emit(out, step.StepIndex, "assistant_message", "assistant_message", msg, atMs, json.RawMessage(`{}`), nil)
			}
		}
	}

	if errText := parseAgyErrorText(step.Error); errText != "" || status == "ERROR" {
		summary := agyFirstLineSummary(errText, MaxAgySummaryBytes)
		if summary == "" {
			label := fmt.Sprintf("step %d error", step.StepIndex)
			if step.Type != "" {
				label = fmt.Sprintf("%s error (step %d)", step.Type, step.StepIndex)
			}
			summary = cleanBoundedSummary(label, MaxAgySummaryBytes)
		}
		out = t.emit(out, step.StepIndex, "error_observed", "error_observed", summary, atMs, json.RawMessage(`{}`), nil)
	}

	// Emit model_usage last within a completed PLANNER_RESPONSE step so usage
	// FlushThrough on exit also covers the step's activity events.
	if u, ok := agyStepUsage(step, atMs); ok {
		if !proto.ValidEventKey(u.Model) {
			u.Model = "unknown"
		}
		u.MessageID = fmt.Sprintf("agy:%s:%d", t.session, step.StepIndex)
		out = t.emit(out, step.StepIndex, "model_usage", proto.ModelUsageEventKind, "", atMs, nil, &u)
	}
	return out
}

// AgyUsageLine parses one completed AGY PLANNER_RESPONSE transcript JSONL line
// into a UsageLine (with MessageID left unset for the caller).
func AgyUsageLine(raw []byte) (UsageLine, bool) {
	if !bytes.Contains(raw, []byte("PLANNER_RESPONSE")) {
		return UsageLine{}, false
	}
	var step agyTranscriptStep
	if json.Unmarshal(raw, &step) != nil {
		return UsageLine{}, false
	}
	atMs, ok := UTCMs(strings.TrimSpace(step.CreatedAt))
	if !ok || atMs <= 0 {
		return UsageLine{}, false
	}
	return agyStepUsage(step, atMs)
}

func agyStepUsage(step agyTranscriptStep, atMs int64) (UsageLine, bool) {
	if step.Type != "PLANNER_RESPONSE" || !strings.EqualFold(strings.TrimSpace(step.Status), "DONE") {
		return UsageLine{}, false
	}
	inTok, outTok := clampUint64(step.InputTokens), clampUint64(step.OutputTokens)
	cacheRead, cacheWrite := clampUint64(step.CacheReadTokens), clampUint64(step.CacheWriteTokens)
	if cacheWrite == 0 {
		cacheWrite = clampUint64(step.CacheCreationTokens)
	}
	if inTok+outTok+cacheRead+cacheWrite == 0 {
		return UsageLine{}, false
	}
	model := strings.TrimSpace(step.Model)
	if model == "" {
		model = "unknown"
	}
	return UsageLine{
		ModelUsage: proto.ModelUsage{
			Model:            model,
			InputTokens:      inTok,
			OutputTokens:     outTok,
			CacheWriteTokens: cacheWrite,
			CacheReadTokens:  cacheRead,
		},
		AtMs: atMs,
	}, true
}

func clampUint64(v int64) uint64 {
	if v <= 0 {
		return 0
	}
	return uint64(v)
}

func parseAgyErrorText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(trimmed, &obj) == nil {
		if msg := strings.TrimSpace(obj.Message); msg != "" {
			return msg
		}
		return strings.TrimSpace(obj.Error)
	}
	return ""
}

var (
	agySafePathArgKeys  = []string{"Path", "TargetFile", "SearchPath", "AbsolutePath", "DirectoryPath", "path", "file_path"}
	agySafeLabelArgKeys = []string{"ToolName", "Role", "Action"}
)

func agyToolSummary(toolName string, rawArgs json.RawMessage) string {
	if hint := agySafeToolHint(rawArgs); hint != "" {
		return cleanBoundedSummary(toolName+": "+hint, MaxAgySummaryBytes)
	}
	return cleanBoundedSummary(toolName, MaxAgySummaryBytes)
}

func agySafeToolHint(rawArgs json.RawMessage) string {
	var args map[string]json.RawMessage
	if len(bytes.TrimSpace(rawArgs)) == 0 || json.Unmarshal(rawArgs, &args) != nil {
		return ""
	}
	argStr := func(key string) string {
		var s string
		if raw, ok := args[key]; ok && json.Unmarshal(raw, &s) == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	if s := argStr("toolSummary"); s != "" {
		return agyFirstLineSummary(s, MaxAgySummaryBytes)
	}
	for _, k := range agySafePathArgKeys {
		if short := shortPathHint(argStr(k)); short != "" {
			return cleanBoundedSummary(short, MaxAgySummaryBytes)
		}
	}
	for _, k := range agySafeLabelArgKeys {
		if v := argStr(k); v != "" {
			return agyFirstLineSummary(v, MaxAgySummaryBytes)
		}
	}
	return ""
}

func shortPathHint(p string) string {
	p = strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"), "/")
	if p == "" {
		return ""
	}
	idx := strings.LastIndexByte(p, '/')
	if idx < 0 {
		return p
	}
	base, parentPath := p[idx+1:], p[:idx]
	parent := parentPath
	if pidx := strings.LastIndexByte(parentPath, '/'); pidx >= 0 {
		parent = parentPath[pidx+1:]
	}
	if parent != "" && parent != "." && parent != ".." {
		return parent + "/" + base
	}
	return base
}

func agyFirstLineSummary(text string, maxBytes int) string {
	for _, line := range strings.Split(text, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return cleanBoundedSummary(s, maxBytes)
		}
	}
	return ""
}

func cleanBoundedSummary(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(TruncateUTF8(strings.TrimSpace(RedactString(s)), maxBytes))
}

// AgyEventKey builds a deterministic, retry-safe source_event_id for one
// non-usage agy transcript event (<= MaxEventKeyBytes, printable ASCII).
func AgyEventKey(bootID, terminal, sessionID string, stepIndex int, eventKey string) string {
	boot8 := bootID
	if len(boot8) > 8 {
		boot8 = boot8[:8]
	}
	if boot8 == "" {
		boot8 = "00000000"
	}
	cleanKey := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, eventKey)
	if cleanKey == "" {
		cleanKey = "ev"
	}
	hash12 := proto.SHA256Hex([]byte(sessionID + "|" + strconv.Itoa(stepIndex) + "|" + eventKey))[:12]
	prefix := fmt.Sprintf("n:%s:%s:agy:%d:", boot8, terminal, stepIndex)
	suffix := ":" + hash12
	if room := proto.MaxEventKeyBytes - len(prefix) - len(suffix); room < len(cleanKey) {
		cleanKey = cleanKey[:max(room, 1)]
	}
	id := prefix + cleanKey + suffix
	if len(id) > proto.MaxEventKeyBytes {
		return id[:proto.MaxEventKeyBytes]
	}
	return id
}

// BuildAgyEvent converts an AgyEvent into a validated, redacted
// proto.AgentEventEntry with deterministic source_event_id.
func BuildAgyEvent(bootID, terminal, engine string, ev AgyEvent) (proto.AgentEventEntry, error) {
	if engine == "" {
		engine = "agy"
	}
	if ev.Usage != nil {
		return BuildUsageEvent(bootID, terminal, engine, ev.SessionID, *ev.Usage)
	}
	if !proto.ValidNodeLocalTerminal(terminal) {
		return proto.AgentEventEntry{}, fmt.Errorf("agentobs: invalid node-local terminal %q", terminal)
	}
	if ev.EventKind == "" {
		return proto.AgentEventEntry{}, errors.New("agentobs: empty event_kind")
	}
	key := AgyEventKey(bootID, terminal, ev.SessionID, ev.StepIndex, ev.EventKey)
	if !proto.ValidEventKey(key) {
		return proto.AgentEventEntry{}, fmt.Errorf("agentobs: invalid agy event key %q", key)
	}
	meta := ev.Metadata
	if len(bytes.TrimSpace(meta)) == 0 {
		meta = json.RawMessage(`{}`)
	}
	var nativePtr, summaryPtr *string
	if ev.SessionID != "" {
		ns := ev.SessionID
		nativePtr = &ns
	}
	if ev.Summary != "" {
		s := ev.Summary
		summaryPtr = &s
	}
	var tsPtr *int64
	if ev.ObservedAtMs > 0 {
		ts := ev.ObservedAtMs
		tsPtr = &ts
	}
	eng := engine
	entry := proto.AgentEventEntry{
		SourceEventID: key,
		Kind: proto.AgentObservedKind{
			Name: proto.AgentEventObservedKind,
			Detail: proto.AgentObservedDetail{
				TerminalAddress: terminal,
				Engine:          &eng,
				NativeSessionID: nativePtr,
				Fidelity:        UsageFidelity,
				Origins:         []string{UsageOrigin},
				EventKind:       ev.EventKind,
				Summary:         summaryPtr,
				ObservedAtMs:    tsPtr,
				Metadata:        meta,
			},
		},
	}
	RedactEvent(&entry)
	if entry.Kind.Detail.Summary != nil {
		maxBytes := MaxAgySummaryBytes
		if ev.EventKind == "assistant_message" {
			maxBytes = MaxAgyAssistantSummaryBytes
		}
		bounded := strings.TrimSpace(TruncateUTF8(*entry.Kind.Detail.Summary, maxBytes))
		entry.Kind.Detail.Summary = &bounded
	}
	return entry, nil
}
