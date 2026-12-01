package agentobs

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// Model usage from an engine's native session transcript (spawn-node#25).
//
// The engine's own transcript is the only source of what a session cost:
// the PTY screen carries no token counts. A UsageTailer follows the
// transcript files the engine writes for one work directory and yields each
// assistant message's usage exactly once; BuildModelUsageEvent turns it
// into the `model_usage` entry spawn-core's `agent::usage_of` reads.

// UsageFidelity is the fidelity of a model_usage entry (read from the
// engine's native session, not the screen).
const UsageFidelity = "session_enriched"

// UsageOrigin is the origin of a model_usage entry.
const UsageOrigin = "native_session"

// MaxUsageLineBytes bounds one transcript line the tailer parses; a longer
// line (a huge tool result) is skipped whole.
const MaxUsageLineBytes = 8 << 20

// maxUsageFiles bounds how many transcript files one tailer follows.
const maxUsageFiles = 256

// UsageRecord is one assistant message's usage read from a transcript.
type UsageRecord struct {
	proto.ModelUsage
	AtMs            int64
	NativeSessionID string
}

// UsageSourceEventID is the stable key of one model call's usage. The same
// message yields the same key on any boot, re-tail, terminal or lease, so
// the gateway's source_event_id dedup counts it once.
func UsageSourceEventID(engine, messageID string) string {
	return "n:usage:" + engine + ":" + proto.SHA256Hex([]byte(messageID))[:32]
}

// BuildModelUsageEvent wraps r as a redacted `agent.observed` entry of
// event kind `model_usage` for node-local terminal.
func BuildModelUsageEvent(terminal, engine string, r UsageRecord) (proto.AgentEventEntry, error) {
	if r.MessageID == "" || r.Model == "" {
		return proto.AgentEventEntry{}, errors.New("agentobs: model_usage needs a message id and a model")
	}
	if r.AtMs <= 0 {
		return proto.AgentEventEntry{}, errors.New("agentobs: model_usage needs observed_at_ms")
	}
	meta, err := json.Marshal(r.ModelUsage)
	if err != nil {
		return proto.AgentEventEntry{}, err
	}
	return BuildObservedEvent(ObservationInput{
		Terminal:        terminal,
		Engine:          engine,
		NativeSessionID: r.NativeSessionID,
		Fidelity:        UsageFidelity,
		Origins:         []string{UsageOrigin},
		EventKind:       proto.ModelUsageEventKind,
		ObservedAtMs:    r.AtMs,
		Metadata:        meta,
		SourceEventID:   UsageSourceEventID(engine, r.MessageID),
	})
}

// claudeEntry is the part of a Claude Code session transcript line
// (`~/.claude/projects/<slug>/<session>.jsonl`) usage needs.
type claudeEntry struct {
	Type      string `json:"type"`
	SessionID string `json:"sessionId"`
	Timestamp string `json:"timestamp"`
	Message   *struct {
		ID    string `json:"id"`
		Model string `json:"model"`
		Usage *struct {
			InputTokens              uint64 `json:"input_tokens"`
			OutputTokens             uint64 `json:"output_tokens"`
			CacheCreationInputTokens uint64 `json:"cache_creation_input_tokens"`
			CacheReadInputTokens     uint64 `json:"cache_read_input_tokens"`
		} `json:"usage"`
	} `json:"message"`
}

// ParseClaudeUsageLine reads one Claude Code transcript line: the usage of
// an assistant message, or false for any other line (a user turn, a tool
// result, a synthetic error message, a line that does not parse).
func ParseClaudeUsageLine(line string) (UsageRecord, bool) {
	var e claudeEntry
	if !strings.Contains(line, `"usage"`) || json.Unmarshal([]byte(line), &e) != nil {
		return UsageRecord{}, false
	}
	m := e.Message
	if e.Type != "assistant" || m == nil || m.Usage == nil || m.ID == "" || m.Model == "" || m.Model == "<synthetic>" {
		return UsageRecord{}, false
	}
	var at int64
	if ts, err := time.Parse(time.RFC3339Nano, e.Timestamp); err == nil {
		at = ts.UnixMilli()
	}
	return UsageRecord{
		ModelUsage: proto.ModelUsage{
			MessageID:        m.ID,
			Model:            m.Model,
			InputTokens:      m.Usage.InputTokens,
			OutputTokens:     m.Usage.OutputTokens,
			CacheWriteTokens: m.Usage.CacheCreationInputTokens,
			CacheReadTokens:  m.Usage.CacheReadInputTokens,
		},
		AtMs:            at,
		NativeSessionID: e.SessionID,
	}, true
}

// ClaudeProjectSlug is the directory name Claude Code keeps a work
// directory's sessions under: every byte but [A-Za-z0-9] becomes '-'.
func ClaudeProjectSlug(dir string) string {
	b := []byte(dir)
	for i, c := range b {
		if !isASCIIAlnum(c) {
			b[i] = '-'
		}
	}
	return string(b)
}

// UsageTailer follows the transcript files an engine writes for one work
// directory and yields each assistant message's usage once. It is not safe
// for concurrent use.
//
// An engine writes one line per content block of a message, and a later
// line of the same message may carry the more complete count, so a
// message's usage is held until a later line of its file (of another
// message, or any other entry) shows the message is complete, or until
// Drain at the end of the run.
type UsageTailer struct {
	globs   []string
	parse   func(string) (UsageRecord, bool)
	now     func() time.Time
	offsets map[string]int64
	pending map[string]*UsageRecord // per file: the message not yet known complete
	seen    map[string]bool         // message ids already yielded
}

// NewUsageTailer returns the tailer of engine for workDir under home, or
// nil when this node reads no transcript of engine. Files that already
// exist are followed from their current end: a resumed session's history
// was reported by the run that wrote it.
func NewUsageTailer(engine, home, workDir string, now func() time.Time) *UsageTailer {
	if engine != "claude" || home == "" || workDir == "" {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	dirs := []string{workDir}
	if real, err := filepath.EvalSymlinks(workDir); err == nil && real != workDir {
		dirs = append(dirs, real)
	}
	t := &UsageTailer{
		parse:   ParseClaudeUsageLine,
		now:     now,
		offsets: map[string]int64{},
		pending: map[string]*UsageRecord{},
		seen:    map[string]bool{},
	}
	for _, d := range dirs {
		proj := filepath.Join(home, ".claude", "projects", ClaudeProjectSlug(d))
		t.globs = append(t.globs,
			filepath.Join(proj, "*.jsonl"),
			filepath.Join(proj, "*", "subagents", "*.jsonl"))
	}
	for _, f := range t.files() {
		if fi, err := os.Stat(f); err == nil {
			t.offsets[f] = fi.Size()
		}
	}
	return t
}

func (t *UsageTailer) files() []string {
	set := map[string]bool{}
	for _, g := range t.globs {
		m, _ := filepath.Glob(g)
		for _, f := range m {
			set[f] = true
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	if len(out) > maxUsageFiles {
		out = out[:maxUsageFiles]
	}
	return out
}

// Poll reads what the engine appended since the last call and returns the
// usage of every message now known complete, in file order.
func (t *UsageTailer) Poll() []UsageRecord {
	var out []UsageRecord
	for _, f := range t.files() {
		out = t.readFile(f, out, false)
	}
	return out
}

// Drain reads every file to its last complete line and returns the usage of
// every message not yet yielded, the incomplete ones included (the run is
// over: nothing more will be written).
func (t *UsageTailer) Drain() []UsageRecord {
	var out []UsageRecord
	for _, f := range t.files() {
		out = t.readFile(f, out, true)
	}
	files := make([]string, 0, len(t.pending))
	for f := range t.pending {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		out = t.yield(out, t.pending[f])
		delete(t.pending, f)
	}
	return out
}

func (t *UsageTailer) readFile(f string, out []UsageRecord, toEOF bool) []UsageRecord {
	for {
		off := t.offsets[f]
		if fi, err := os.Stat(f); err == nil && fi.Size() < off {
			off = 0 // truncated or replaced: seen keeps it from counting twice
		}
		lines, next, err := TailTranscriptFile(f, off, MaxUsageLineBytes)
		if err != nil || next == off {
			return out
		}
		t.offsets[f] = next
		for _, l := range lines {
			r, isUsage := t.parse(l)
			p := t.pending[f]
			if isUsage && p != nil && r.MessageID == p.MessageID {
				t.pending[f] = &r // a later block of the same message: the fuller count
				continue
			}
			if p != nil {
				out = t.yield(out, p)
				delete(t.pending, f)
			}
			if isUsage && !t.seen[r.MessageID] {
				t.pending[f] = &r
			}
		}
		if !toEOF {
			return out
		}
	}
}

func (t *UsageTailer) yield(out []UsageRecord, r *UsageRecord) []UsageRecord {
	if r == nil || t.seen[r.MessageID] {
		return out
	}
	t.seen[r.MessageID] = true
	rec := *r
	if rec.AtMs <= 0 {
		rec.AtMs = t.now().UnixMilli()
	}
	return append(out, rec)
}
