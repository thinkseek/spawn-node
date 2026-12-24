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
	"strings"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// CodexTranscriptTailer follows the newest Codex rollout JSONL under
// <codexHome>/sessions/**/*.jsonl, resolves model names from `turn_context`,
// and emits normalized `UsageLine` entries (subtracting cached_input_tokens
// from input_tokens to avoid double-counting).
type CodexTranscriptTailer struct {
	homeDir  string
	jobStart time.Time
	session  string
	path     string
	offset   int64
	last     os.FileInfo
	model    string
	lineIdx  int
	seen     map[string]bool
}

// NewCodexTranscriptTailer constructs a tailer rooted at codexHome (e.g. ~/.codex).
func NewCodexTranscriptTailer(codexHome string, jobStart time.Time, resumeSessionID string) *CodexTranscriptTailer {
	return &CodexTranscriptTailer{
		homeDir:  filepath.Clean(codexHome),
		jobStart: jobStart,
		session:  strings.TrimSpace(resumeSessionID),
		seen:     map[string]bool{},
	}
}

func (t *CodexTranscriptTailer) SessionID() string { return t.session }
func (t *CodexTranscriptTailer) Offset() int64     { return t.offset }

func (t *CodexTranscriptTailer) discover() (string, error) {
	if fi, err := os.Lstat(t.homeDir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", ErrTranscript, t.homeDir)
	}
	sessionsDir := filepath.Join(t.homeDir, "sessions")
	if fi, err := os.Lstat(sessionsDir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", ErrTranscript, sessionsDir)
	}
	cutoff := t.jobStart.Add(-agyDiscoverySkew)
	var bestPath string
	var bestMtime time.Time
	err := filepath.WalkDir(sessionsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".jsonl") {
			return nil
		}
		if t.session != "" && !strings.Contains(d.Name(), t.session) {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		mtime := info.ModTime()
		if t.session == "" && !t.jobStart.IsZero() && mtime.Before(cutoff) {
			return nil
		}
		if bestPath == "" || mtime.After(bestMtime) || (mtime.Equal(bestMtime) && path > bestPath) {
			bestPath, bestMtime = path, mtime
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return bestPath, nil
}

// Poll reads newly appended complete JSONL lines from the Codex rollout file.
func (t *CodexTranscriptTailer) Poll(drain bool) ([]UsageLine, bool, error) {
	if t.path == "" {
		p, err := t.discover()
		if err != nil {
			return nil, false, err
		}
		if p == "" {
			return nil, true, nil
		}
		t.path = p
		if t.session == "" {
			base := strings.TrimSuffix(filepath.Base(p), ".jsonl")
			if len(base) > 36 {
				t.session = base[len(base)-36:]
			} else {
				t.session = base
			}
		}
	}
	f, err := os.OpenFile(t.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, true, nil
		}
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: %s", ErrTranscript, t.path)
	}
	if fi.Size() < t.offset || (t.last != nil && !os.SameFile(t.last, fi)) {
		t.offset, t.lineIdx = 0, 0
	}
	t.last = fi
	if fi.Size() <= t.offset {
		return nil, true, nil
	}
	toRead := min(int64(MaxPollBytes), fi.Size()-t.offset)
	buf := make([]byte, toRead)
	n, rerr := f.ReadAt(buf, t.offset)
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return nil, false, rerr
	}
	chunk := buf[:n]
	end := bytes.LastIndexByte(chunk, '\n')
	if end < 0 {
		if drain && t.offset+int64(n) == fi.Size() {
			end = len(chunk) - 1
		} else {
			return nil, false, nil
		}
	}
	var out []UsageLine
	for pos := 0; pos <= end; {
		nl := bytes.IndexByte(chunk[pos:end+1], '\n')
		var raw []byte
		if nl < 0 {
			raw = chunk[pos : end+1]
			pos = end + 1
		} else {
			raw = chunk[pos : pos+nl]
			pos += nl + 1
		}
		t.lineIdx++
		if u, ok := t.parseLine(bytes.TrimSpace(raw)); ok {
			if !t.seen[u.MessageID] {
				t.seen[u.MessageID] = true
				out = append(out, u)
			}
		}
	}
	t.offset += int64(end) + 1
	return out, t.offset >= fi.Size(), nil
}

func (t *CodexTranscriptTailer) parseLine(raw []byte) (UsageLine, bool) {
	if len(raw) == 0 {
		return UsageLine{}, false
	}
	var head struct {
		Type      string          `json:"type"`
		Timestamp string          `json:"timestamp"`
		Model     string          `json:"model"`
		Payload   json.RawMessage `json:"payload"`
		Usage     *struct {
			InputTokens       uint64 `json:"input_tokens"`
			CachedInputTokens uint64 `json:"cached_input_tokens"`
			CacheWriteTokens  uint64 `json:"cache_write_input_tokens"`
			OutputTokens      uint64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return UsageLine{}, false
	}
	switch head.Type {
	case "turn_context":
		var p struct {
			Model string `json:"model"`
		}
		if json.Unmarshal(head.Payload, &p) == nil && strings.TrimSpace(p.Model) != "" {
			t.model = strings.TrimSpace(p.Model)
		}
		return UsageLine{}, false
	case "turn.completed":
		if head.Usage == nil {
			return UsageLine{}, false
		}
		return t.buildUsage(head.Timestamp, head.Model, head.Usage.InputTokens, head.Usage.OutputTokens, head.Usage.CacheWriteTokens, head.Usage.CachedInputTokens)
	case "event_msg":
		var p struct {
			Type  string `json:"type"`
			Model string `json:"model"`
			Info  *struct {
				LastTokenUsage *struct {
					InputTokens       uint64 `json:"input_tokens"`
					CachedInputTokens uint64 `json:"cached_input_tokens"`
					CacheWriteTokens  uint64 `json:"cache_write_input_tokens"`
					OutputTokens      uint64 `json:"output_tokens"`
				} `json:"last_token_usage"`
			} `json:"info"`
		}
		if json.Unmarshal(head.Payload, &p) != nil || p.Type != "token_count" || p.Info == nil || p.Info.LastTokenUsage == nil {
			return UsageLine{}, false
		}
		u := p.Info.LastTokenUsage
		return t.buildUsage(head.Timestamp, p.Model, u.InputTokens, u.OutputTokens, u.CacheWriteTokens, u.CachedInputTokens)
	default:
		return UsageLine{}, false
	}
}

func (t *CodexTranscriptTailer) buildUsage(ts, explicitModel string, inTok, outTok, cacheWrite, cacheRead uint64) (UsageLine, bool) {
	if inTok+outTok+cacheWrite+cacheRead == 0 {
		return UsageLine{}, false
	}
	atMs, ok := UTCMs(strings.TrimSpace(ts))
	if !ok || atMs <= 0 {
		return UsageLine{}, false
	}
	model := strings.TrimSpace(explicitModel)
	if model == "" {
		model = t.model
	}
	if model == "" || !proto.ValidEventKey(model) {
		model = "codex"
	}
	if cacheRead > 0 && inTok >= cacheRead {
		inTok -= cacheRead
	}
	return UsageLine{
		ModelUsage: proto.ModelUsage{
			MessageID:        fmt.Sprintf("codex:%s:%d", t.session, t.lineIdx),
			Model:            model,
			InputTokens:      inTok,
			OutputTokens:     outTok,
			CacheWriteTokens: cacheWrite,
			CacheReadTokens:  cacheRead,
		},
		AtMs: atMs,
	}, true
}
