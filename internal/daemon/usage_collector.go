package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	usageCollectInterval = 5 * time.Minute
	usageBackoffOn404    = 30 * time.Minute
	usagePassMaxBytes    = 8 * 1024 * 1024
	usagePassMaxTime     = 2 * time.Second
	usageKeepWindowMs    = 8 * 24 * proto.HourMs
	usageStateFileName   = "usage-collector-state.json"
)

type usageBucketKey struct {
	Source   string `json:"source"`
	Model    string `json:"model"`
	BucketMs int64  `json:"bucket_ms"`
}

type usageBucketVal struct {
	Messages         int64 `json:"messages"`
	InputTokens      int64 `json:"input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	ObservedAtMs     int64 `json:"observed_at_ms"`
}

type usageFileMark struct {
	Dev     uint64                    `json:"dev"`
	Ino     uint64                    `json:"ino"`
	Offset  int64                     `json:"offset"`
	Size    int64                     `json:"size"`
	ModTime int64                     `json:"mod_time_ns"`
	Model   string                    `json:"model,omitempty"`
	LineIdx int                       `json:"line_idx,omitempty"`
	Source  string                    `json:"source"`
	Contrib map[string]usageBucketVal `json:"contrib,omitempty"`
}

type usageCollectorState struct {
	Files   map[string]usageFileMark  `json:"files"`
	Buckets map[string]usageBucketVal `json:"buckets"`
}

// usageCollector periodically scans read-only local session transcripts
// (excluding this node's own work and engine roots via EvalSymlinks) and
// uploads UTC-hour cumulative token buckets to POST /node/v1/usage.
type usageCollector struct {
	statePath    string
	gateway      *transport.Gateway
	signer       agentobs.Signer
	cellID       func() string
	scanHomes    func() []string
	excludeRoots func() []string
	interval     time.Duration
	now          func() time.Time
	logf         func(string, ...any)

	state       usageCollectorState
	backoffTill time.Time
}

func newUsageCollector(
	stateDir string,
	gw *transport.Gateway,
	signer agentobs.Signer,
	cellID func() string,
	scanHomes func() []string,
	excludeRoots func() []string,
	logf func(string, ...any),
) *usageCollector {
	uc := &usageCollector{
		statePath:    filepath.Join(stateDir, usageStateFileName),
		gateway:      gw,
		signer:       signer,
		cellID:       cellID,
		scanHomes:    scanHomes,
		excludeRoots: excludeRoots,
		interval:     usageCollectInterval,
		now:          time.Now,
		logf:         logf,
		state: usageCollectorState{
			Files:   map[string]usageFileMark{},
			Buckets: map[string]usageBucketVal{},
		},
	}
	uc.loadState()
	return uc
}

func (u *usageCollector) Run(ctx context.Context) {
	if u == nil || u.gateway == nil || u.signer == nil {
		return
	}
	u.tick(ctx)
	t := time.NewTicker(u.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			u.tick(ctx)
		}
	}
}

func (u *usageCollector) tick(ctx context.Context) {
	now := u.now()
	if !u.backoffTill.IsZero() && now.Before(u.backoffTill) {
		return
	}
	changed := u.scanPass(ctx, now)
	u.pruneBuckets(now.UnixMilli())
	if changed {
		u.saveState()
	}
	if err := u.upload(ctx, now.UnixMilli()); err != nil && u.logf != nil {
		u.logf("usage collector: %v", err)
	}
}

func bucketMapKey(source, model string, bucketMs int64) string {
	b, _ := json.Marshal(usageBucketKey{Source: source, Model: model, BucketMs: bucketMs})
	return string(b)
}

func (u *usageCollector) canonicalExcludes() []string {
	if u.excludeRoots == nil {
		return nil
	}
	var out []string
	for _, raw := range u.excludeRoots() {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(raw); err == nil {
			out = append(out, filepath.Clean(resolved))
		} else {
			out = append(out, filepath.Clean(raw))
		}
	}
	return out
}

func isUnderAny(path string, roots []string) bool {
	clean := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = filepath.Clean(resolved)
	}
	for _, root := range roots {
		rel, err := filepath.Rel(root, clean)
		if err == nil && (rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")) {
			return true
		}
	}
	return false
}

type usageCandidate struct {
	source string
	path   string
}

func (u *usageCollector) discoverCandidates(excludes []string) []usageCandidate {
	var homes []string
	if u.scanHomes != nil {
		homes = u.scanHomes()
	}
	if len(homes) == 0 {
		if h, err := os.UserHomeDir(); err == nil && h != "" {
			homes = []string{h}
		}
	}
	var out []usageCandidate
	seen := map[string]struct{}{}
	add := func(source, path string) {
		if isUnderAny(path, excludes) {
			return
		}
		key := source + "\x00" + path
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, usageCandidate{source: source, path: path})
	}
	walkJSONL := func(source, root string) {
		if isUnderAny(root, excludes) {
			return
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".jsonl") {
				add(source, path)
			}
			return nil
		})
	}
	walkAgyBrains := func(source, brainRoot string) {
		if isUnderAny(brainRoot, excludes) {
			return
		}
		entries, err := os.ReadDir(brainRoot)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
				continue
			}
			p := filepath.Join(brainRoot, e.Name(), ".system_generated", "logs", "transcript.jsonl")
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
				add(source, p)
			}
		}
	}
	for _, home := range homes {
		home = strings.TrimSpace(home)
		if home == "" {
			continue
		}
		walkJSONL("claude", filepath.Join(home, ".claude", "projects"))
		if t3Entries, err := os.ReadDir(filepath.Join(home, ".t3")); err == nil {
			for _, e := range t3Entries {
				if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
					continue
				}
				walkJSONL("t3", filepath.Join(home, ".t3", e.Name(), "projects"))
			}
		}
		walkJSONL("codex", filepath.Join(home, ".codex", "sessions"))
		walkJSONL("codex", filepath.Join(home, ".codex", "archived_sessions"))
		walkAgyBrains("agy", filepath.Join(home, ".gemini", "antigravity-cli", "brain"))
		walkAgyBrains("agy", filepath.Join(home, ".gemini", "antigravity", "brain"))
		agRoot := filepath.Join(home, ".t3", "userdata", "providers", "antigravity")
		if accts, err := os.ReadDir(agRoot); err == nil {
			for _, a := range accts {
				if !a.IsDir() || a.Type()&fs.ModeSymlink != 0 {
					continue
				}
				walkAgyBrains("agy", filepath.Join(agRoot, a.Name(), "antigravity-acp", "brain"))
			}
		}
	}
	return out
}

func (u *usageCollector) scanPass(ctx context.Context, now time.Time) bool {
	budget := int64(usagePassMaxBytes)
	excludes := u.canonicalExcludes()
	candidates := u.discoverCandidates(excludes)
	deadline := u.now().Add(usagePassMaxTime)
	cutoff := now.Add(-time.Duration(usageKeepWindowMs) * time.Millisecond)
	changed := false
	for _, c := range candidates {
		if ctx.Err() != nil || budget <= 0 || u.now().After(deadline) {
			break
		}
		fi, err := os.Lstat(c.path)
		if err != nil || !fi.Mode().IsRegular() || fi.ModTime().Before(cutoff) {
			continue
		}
		n, didChange := u.scanFile(c, fi, budget)
		budget -= n
		if didChange {
			changed = true
		}
	}
	return changed
}

func fileDevIno(fi os.FileInfo) (uint64, uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev), uint64(st.Ino)
	}
	return 0, 0
}

func (u *usageCollector) scanFile(c usageCandidate, fi os.FileInfo, budget int64) (int64, bool) {
	dev, ino := fileDevIno(fi)
	mark, exists := u.state.Files[c.path]
	migrated := false
	if !exists && dev != 0 && ino != 0 {
		for oldPath, oldMark := range u.state.Files {
			if oldPath == c.path || oldMark.Source != c.source || oldMark.Dev != dev || oldMark.Ino != ino {
				continue
			}
			if _, err := os.Lstat(oldPath); errors.Is(err, fs.ErrNotExist) {
				u.state.Files[c.path] = oldMark
				delete(u.state.Files, oldPath)
				mark = oldMark
				migrated = true
				break
			}
		}
	}
	reset := mark.Dev != dev || mark.Ino != ino || fi.Size() < mark.Offset || mark.Source != c.source
	if !reset && mark.Offset == fi.Size() && mark.ModTime == fi.ModTime().UnixNano() {
		return 0, migrated
	}
	if reset {
		for k, prev := range mark.Contrib {
			cur := u.state.Buckets[k]
			cur.Messages = max(0, cur.Messages-prev.Messages)
			cur.InputTokens = max(0, cur.InputTokens-prev.InputTokens)
			cur.OutputTokens = max(0, cur.OutputTokens-prev.OutputTokens)
			cur.CacheWriteTokens = max(0, cur.CacheWriteTokens-prev.CacheWriteTokens)
			cur.CacheReadTokens = max(0, cur.CacheReadTokens-prev.CacheReadTokens)
			if cur.Messages == 0 {
				delete(u.state.Buckets, k)
			} else {
				u.state.Buckets[k] = cur
			}
		}
		mark = usageFileMark{Dev: dev, Ino: ino, Source: c.source, Contrib: map[string]usageBucketVal{}}
	} else if mark.Contrib == nil {
		mark.Contrib = map[string]usageBucketVal{}
	}
	f, err := os.OpenFile(c.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, migrated
	}
	defer f.Close()
	if _, err := f.Seek(mark.Offset, io.SeekStart); err != nil {
		return 0, migrated
	}
	toRead := min(budget, fi.Size()-mark.Offset)
	if toRead <= 0 {
		return 0, migrated
	}
	buf := make([]byte, toRead)
	n, rerr := io.ReadFull(f, buf)
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return int64(n), migrated
	}
	chunk := buf[:n]
	end := bytes.LastIndexByte(chunk, '\n')
	if end < 0 {
		return int64(n), migrated
	}
	sc := bufio.NewScanner(bytes.NewReader(chunk[:end+1]))
	sc.Buffer(make([]byte, 0, 64*1024), agentobs.MaxUsageLineBytes)
	claudeMax := map[string]agentobs.UsageLine{}
	model := mark.Model
	lineIdx := mark.LineIdx
	for sc.Scan() {
		lineIdx++
		line := sc.Text()
		switch c.source {
		case "claude", "t3":
			if ul, ok := agentobs.ClaudeUsage(line); ok {
				if prev, exists := claudeMax[ul.MessageID]; !exists || ul.OutputTokens >= prev.OutputTokens {
					claudeMax[ul.MessageID] = ul
				}
			}
		case "codex":
			if nextModel, ul, ok := parseCodexUsageLine(line, model); ok {
				model = nextModel
				u.addBucket(&mark, c.source, ul)
			} else if nextModel != "" {
				model = nextModel
			}
		case "agy":
			if ul, ok := parseAgyUsageLine(line); ok {
				u.addBucket(&mark, c.source, ul)
			}
		}
	}
	for _, ul := range claudeMax {
		u.addBucket(&mark, c.source, ul)
	}
	mark.Offset += int64(end) + 1
	mark.Size = fi.Size()
	mark.ModTime = fi.ModTime().UnixNano()
	mark.Model = model
	mark.LineIdx = lineIdx
	u.state.Files[c.path] = mark
	return int64(end) + 1, true
}

func (u *usageCollector) addBucket(mark *usageFileMark, source string, ul agentobs.UsageLine) {
	if ul.AtMs <= 0 {
		return
	}
	model := strings.TrimSpace(ul.Model)
	if model == "" || len(model) > 160 {
		model = "unknown"
	}
	bucketMs := ul.AtMs - (ul.AtMs % proto.HourMs)
	k := bucketMapKey(source, model, bucketMs)
	v := u.state.Buckets[k]
	v.Messages++
	v.InputTokens += int64(ul.InputTokens)
	v.OutputTokens += int64(ul.OutputTokens)
	v.CacheWriteTokens += int64(ul.CacheWriteTokens)
	v.CacheReadTokens += int64(ul.CacheReadTokens)
	if ul.AtMs > v.ObservedAtMs {
		v.ObservedAtMs = ul.AtMs
	}
	u.state.Buckets[k] = v
	if mark != nil {
		fv := mark.Contrib[k]
		fv.Messages++
		fv.InputTokens += int64(ul.InputTokens)
		fv.OutputTokens += int64(ul.OutputTokens)
		fv.CacheWriteTokens += int64(ul.CacheWriteTokens)
		fv.CacheReadTokens += int64(ul.CacheReadTokens)
		if ul.AtMs > fv.ObservedAtMs {
			fv.ObservedAtMs = ul.AtMs
		}
		mark.Contrib[k] = fv
	}
}

func parseCodexUsageLine(line, curModel string) (string, agentobs.UsageLine, bool) {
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
	if json.Unmarshal([]byte(line), &head) != nil {
		return curModel, agentobs.UsageLine{}, false
	}
	switch head.Type {
	case "turn_context":
		var p struct {
			Model string `json:"model"`
		}
		if json.Unmarshal(head.Payload, &p) == nil && strings.TrimSpace(p.Model) != "" {
			return strings.TrimSpace(p.Model), agentobs.UsageLine{}, false
		}
		return curModel, agentobs.UsageLine{}, false
	case "turn.completed":
		if head.Usage == nil {
			return curModel, agentobs.UsageLine{}, false
		}
		m := strings.TrimSpace(head.Model)
		if m == "" {
			m = curModel
		}
		ul, ok := buildCodexLine(head.Timestamp, m, head.Usage.InputTokens, head.Usage.OutputTokens, head.Usage.CacheWriteTokens, head.Usage.CachedInputTokens)
		return m, ul, ok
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
			return curModel, agentobs.UsageLine{}, false
		}
		m := strings.TrimSpace(p.Model)
		if m == "" {
			m = curModel
		}
		u := p.Info.LastTokenUsage
		ul, ok := buildCodexLine(head.Timestamp, m, u.InputTokens, u.OutputTokens, u.CacheWriteTokens, u.CachedInputTokens)
		return m, ul, ok
	default:
		return curModel, agentobs.UsageLine{}, false
	}
}

func buildCodexLine(ts, model string, inTok, outTok, cw, cr uint64) (agentobs.UsageLine, bool) {
	if inTok+outTok+cw+cr == 0 {
		return agentobs.UsageLine{}, false
	}
	atMs, ok := agentobs.UTCMs(strings.TrimSpace(ts))
	if !ok || atMs <= 0 {
		return agentobs.UsageLine{}, false
	}
	if model == "" {
		model = "codex"
	}
	if cr > 0 && inTok >= cr {
		inTok -= cr
	}
	return agentobs.UsageLine{
		ModelUsage: proto.ModelUsage{
			Model:            model,
			InputTokens:      inTok,
			OutputTokens:     outTok,
			CacheWriteTokens: cw,
			CacheReadTokens:  cr,
		},
		AtMs: atMs,
	}, true
}

func parseAgyUsageLine(line string) (agentobs.UsageLine, bool) {
	if !strings.Contains(line, "PLANNER_RESPONSE") {
		return agentobs.UsageLine{}, false
	}
	var step struct {
		Type                string `json:"type"`
		Status              string `json:"status"`
		Model               string `json:"model"`
		CreatedAt           string `json:"created_at"`
		InputTokens         int64  `json:"input_tokens"`
		OutputTokens        int64  `json:"output_tokens"`
		CacheReadTokens     int64  `json:"cache_read_tokens"`
		CacheWriteTokens    int64  `json:"cache_write_tokens"`
		CacheCreationTokens int64  `json:"cache_creation_tokens"`
	}
	if json.Unmarshal([]byte(line), &step) != nil || step.Type != "PLANNER_RESPONSE" || step.Status != "DONE" {
		return agentobs.UsageLine{}, false
	}
	inT, outT := max(step.InputTokens, 0), max(step.OutputTokens, 0)
	cr, cw := max(step.CacheReadTokens, 0), max(step.CacheWriteTokens, 0)
	if cw == 0 {
		cw = max(step.CacheCreationTokens, 0)
	}
	if inT+outT+cr+cw == 0 {
		return agentobs.UsageLine{}, false
	}
	atMs, ok := agentobs.UTCMs(strings.TrimSpace(step.CreatedAt))
	if !ok || atMs <= 0 {
		return agentobs.UsageLine{}, false
	}
	model := strings.TrimSpace(step.Model)
	if model == "" {
		model = "unknown"
	}
	return agentobs.UsageLine{
		ModelUsage: proto.ModelUsage{
			Model:            model,
			InputTokens:      uint64(inT),
			OutputTokens:     uint64(outT),
			CacheWriteTokens: uint64(cw),
			CacheReadTokens:  uint64(cr),
		},
		AtMs: atMs,
	}, true
}

func (u *usageCollector) pruneBuckets(nowMs int64) {
	cutoff := nowMs - usageKeepWindowMs
	for rawKey := range u.state.Buckets {
		var k usageBucketKey
		if json.Unmarshal([]byte(rawKey), &k) != nil || k.BucketMs < cutoff {
			delete(u.state.Buckets, rawKey)
		}
	}
}

func (u *usageCollector) upload(ctx context.Context, nowMs int64) error {
	if len(u.state.Buckets) == 0 {
		return nil
	}
	cell := ""
	if u.cellID != nil {
		cell = u.cellID()
	}
	if cell == "" {
		return nil
	}
	keys := slices.Sorted(maps.Keys(u.state.Buckets))
	var batch []proto.NodeUsageBucket
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		body, err := json.Marshal(proto.NodeUsagePush{V: 1, CellID: cell, Buckets: batch})
		batch = batch[:0]
		if err != nil {
			return err
		}
		req, err := u.signer.NewRequest(http.MethodPost, proto.NodeUsagePath, body)
		if err != nil {
			return err
		}
		resp, err := u.gateway.Do(ctx, req, 15*time.Second, 8*1024)
		if err != nil {
			return err
		}
		if resp.Status == http.StatusNotFound {
			u.backoffTill = time.UnixMilli(nowMs).Add(usageBackoffOn404)
			return nil
		}
		return nil
	}
	for _, rawKey := range keys {
		var k usageBucketKey
		if json.Unmarshal([]byte(rawKey), &k) != nil {
			continue
		}
		v := u.state.Buckets[rawKey]
		batch = append(batch, proto.NodeUsageBucket{
			Source:           k.Source,
			Model:            k.Model,
			BucketMs:         k.BucketMs,
			Messages:         v.Messages,
			InputTokens:      v.InputTokens,
			OutputTokens:     v.OutputTokens,
			CacheWriteTokens: v.CacheWriteTokens,
			CacheReadTokens:  v.CacheReadTokens,
			ObservedAtMs:     v.ObservedAtMs,
		})
		if len(batch) >= proto.MaxUsageBuckets {
			if err := flush(); err != nil {
				return err
			}
			if !u.backoffTill.IsZero() && u.now().Before(u.backoffTill) {
				return nil
			}
		}
	}
	return flush()
}

func (u *usageCollector) loadState() {
	raw, err := os.ReadFile(u.statePath)
	if err != nil {
		return
	}
	var st usageCollectorState
	if json.Unmarshal(raw, &st) == nil {
		if st.Files != nil {
			u.state.Files = st.Files
		}
		if st.Buckets != nil {
			u.state.Buckets = st.Buckets
		}
	}
}

func (u *usageCollector) saveState() {
	if u.statePath == "" {
		return
	}
	raw, err := json.Marshal(u.state)
	if err != nil {
		return
	}
	tmp := u.statePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, u.statePath)
}
