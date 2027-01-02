package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/thinkseek/spawn-node/internal/safedir"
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
	Dev      uint64                    `json:"dev"`
	Ino      uint64                    `json:"ino"`
	Offset   int64                     `json:"offset"`
	Size     int64                     `json:"size"`
	ModTime  int64                     `json:"mod_time_ns"`
	Model    string                    `json:"model,omitempty"`
	LineIdx  int                       `json:"line_idx,omitempty"`
	Skipping bool                      `json:"skipping,omitempty"`
	Source   string                    `json:"source"`
	Contrib  map[string]usageBucketVal `json:"contrib,omitempty"`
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
	primary      ed25519.PublicKey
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
	if u.pruneBuckets(now.UnixMilli()) {
		changed = true
	}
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

func isCleanUnderAny(clean string, roots []string) bool {
	for _, root := range roots {
		rel, err := filepath.Rel(root, clean)
		if err == nil && (rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")) {
			return true
		}
	}
	return false
}

func isUnderAny(path string, roots []string) bool {
	if len(roots) == 0 {
		return false
	}
	clean := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = filepath.Clean(resolved)
	}
	return isCleanUnderAny(clean, roots)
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
	record := func(source, path string) {
		key := source + "\x00" + path
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, usageCandidate{source: source, path: path})
	}
	add := func(source, path string) {
		if isUnderAny(path, excludes) {
			return
		}
		record(source, path)
	}
	walkJSONL := func(source, root string) {
		canonRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			return
		}
		canonRoot = filepath.Clean(canonRoot)
		if isCleanUnderAny(canonRoot, excludes) {
			return
		}
		// Check whether any exclude root lies strictly inside canonRoot.
		// WalkDir never follows symlinks, so non-symlink descendants under
		// root need zero per-file EvalSymlinks calls.
		var nestedExcludes []string
		for _, ex := range excludes {
			if isCleanUnderAny(ex, []string{canonRoot}) {
				nestedExcludes = append(nestedExcludes, ex)
			}
		}
		cleanRoot := filepath.Clean(root)
		_ = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if len(nestedExcludes) > 0 {
				if rel, rerr := filepath.Rel(cleanRoot, path); rerr == nil {
					canonPath := filepath.Join(canonRoot, rel)
					if isCleanUnderAny(canonPath, nestedExcludes) {
						if d.IsDir() {
							return filepath.SkipDir
						}
						return nil
					}
				}
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".jsonl") {
				record(source, path)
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
	seen := make(map[string]struct{}, len(candidates))
	completed := true
	for _, c := range candidates {
		if ctx.Err() != nil || budget <= 0 || u.now().After(deadline) {
			completed = false
			break
		}
		seen[c.path] = struct{}{}
		fi, err := os.Lstat(c.path)
		if err != nil || !fi.Mode().IsRegular() || fi.ModTime().Before(cutoff) {
			continue
		}
		n, didChange := u.scanFile(c, fi, budget, deadline)
		budget -= n
		if didChange {
			changed = true
		}
	}
	if completed {
		for path := range u.state.Files {
			if _, ok := seen[path]; ok {
				continue
			}
			if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
				delete(u.state.Files, path)
				changed = true
			}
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

func (u *usageCollector) consumeUsageLine(source string, mark *usageFileMark, line []byte, model *string, claudeMax map[string]agentobs.UsageLine) {
	if len(line) > agentobs.MaxUsageLineBytes {
		return
	}
	switch source {
	case "claude", "t3":
		if ul, ok := agentobs.ClaudeUsage(string(line)); ok {
			if prev, exists := claudeMax[ul.MessageID]; !exists || ul.OutputTokens >= prev.OutputTokens {
				claudeMax[ul.MessageID] = ul
			}
		}
	case "codex":
		nextModel, ul, ok := agentobs.CodexUsageLine(line, *model)
		if nextModel != "" {
			*model = nextModel
		}
		if ok {
			u.addBucket(mark, source, ul)
		}
	case "agy":
		if ul, ok := agentobs.AgyUsageLine(line); ok {
			u.addBucket(mark, source, ul)
		}
	}
}

func (u *usageCollector) scanFile(c usageCandidate, fi os.FileInfo, budget int64, deadline time.Time) (int64, bool) {
	dev, ino := fileDevIno(fi)
	mark, exists := u.state.Files[c.path]
	changed := false
	if !exists && dev != 0 && ino != 0 {
		for oldPath, oldMark := range u.state.Files {
			if oldPath == c.path || oldMark.Source != c.source || oldMark.Dev != dev || oldMark.Ino != ino {
				continue
			}
			if _, err := os.Lstat(oldPath); errors.Is(err, fs.ErrNotExist) {
				u.state.Files[c.path] = oldMark
				delete(u.state.Files, oldPath)
				mark = oldMark
				changed = true
				break
			}
		}
	}
	reset := mark.Dev != dev || mark.Ino != ino || fi.Size() < mark.Offset || mark.Source != c.source ||
		(mark.Size > 0 && fi.Size() < mark.Size)
	if !reset && !mark.Skipping && mark.Offset == fi.Size() && mark.ModTime == fi.ModTime().UnixNano() {
		return 0, changed
	}
	resetMark := func() {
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
		// Commit the reset before any early return so a later scan never
		// subtracts this file's old contribution a second time.
		u.state.Files[c.path] = mark
		changed = true
	}
	if reset {
		resetMark()
	} else if mark.Contrib == nil {
		mark.Contrib = map[string]usageBucketVal{}
	}
	f, err := os.OpenFile(c.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, changed
	}
	defer f.Close()

	total := int64(0)
	touch := func() {
		mark.Size = fi.Size()
		mark.ModTime = fi.ModTime().UnixNano()
		u.state.Files[c.path] = mark
	}
	flushClaude := func(claudeMax map[string]agentobs.UsageLine) {
		for _, ul := range claudeMax {
			u.addBucket(&mark, c.source, ul)
		}
	}

	for budget > 0 {
		if u.now().After(deadline) {
			break
		}
		remaining := fi.Size() - mark.Offset
		if remaining <= 0 {
			if mark.Skipping {
				mark.Skipping = false
				mark.LineIdx++
				touch()
				changed = true
			}
			break
		}
		if _, err := f.Seek(mark.Offset, io.SeekStart); err != nil {
			resetMark()
			break
		}
		if mark.Skipping {
			limit := min(remaining, budget)
			skipped := int64(0)
			finished := false
			reachedEOF := false
			buf := make([]byte, 64*1024)
			for skipped < limit {
				if u.now().After(deadline) {
					break
				}
				want := min(int64(len(buf)), limit-skipped)
				got, rerr := f.Read(buf[:want])
				if got > 0 {
					if idx := bytes.IndexByte(buf[:got], '\n'); idx >= 0 {
						skipped += int64(idx) + 1
						finished = true
						break
					}
					skipped += int64(got)
					if skipped == remaining {
						reachedEOF = true
						break
					}
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) {
						reachedEOF = true
						break
					}
					if skipped > 0 {
						mark.Offset += skipped
						touch()
						changed = true
					}
					return total + skipped, changed
				}
				if got == 0 {
					if skipped == remaining {
						reachedEOF = true
					}
					break
				}
			}
			if skipped > 0 {
				mark.Offset += skipped
				total += skipped
				budget -= skipped
			}
			if finished || reachedEOF {
				mark.Skipping = false
				mark.LineIdx++
				touch()
				changed = true
				if reachedEOF || skipped >= remaining {
					break
				}
				continue
			}
			if skipped > 0 {
				touch()
				changed = true
			}
			break
		}

		toRead := min(budget, remaining)
		buf := make([]byte, toRead)
		n, rerr := io.ReadFull(f, buf)
		if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
			return total + int64(n), changed
		}
		chunk := buf[:n]
		if len(chunk) == 0 {
			break
		}
		end := bytes.LastIndexByte(chunk, '\n')
		if end < 0 {
			// Decide oversized/exact-boundary against MaxUsageLineBytes
			// independently of the remaining pass budget by peeking up to
			// Max+1 bytes past the newline-free chunk already read.
			probeLimit := min(remaining, int64(agentobs.MaxUsageLineBytes)+1)
			need := probeLimit - int64(len(chunk))
			var extra []byte
			if need > 0 {
				extra = make([]byte, need)
				got, perr := f.ReadAt(extra, mark.Offset+int64(len(chunk)))
				if perr != nil && !errors.Is(perr, io.EOF) {
					return total, changed
				}
				extra = extra[:got]
			}
			lineLen := int64(len(chunk)) + int64(len(extra))
			if nl := bytes.IndexByte(extra, '\n'); nl >= 0 {
				lineLen = int64(len(chunk)) + int64(nl)
				lineBytes := chunk
				if nl > 0 {
					lineBytes = append(append([]byte(nil), chunk...), extra[:nl]...)
				}
				// A valid line of exactly MaxUsageLineBytes fits when the pass
				// budget covers the line bytes (its newline may be one byte over
				// the pass budget, preserving the exact-boundary behavior).
				if lineLen+1 > budget && !(lineLen == int64(agentobs.MaxUsageLineBytes) && budget >= lineLen) {
					return total, changed
				}
				claudeMax := map[string]agentobs.UsageLine{}
				model := mark.Model
				lineIdx := mark.LineIdx + 1
				u.consumeUsageLine(c.source, &mark, lineBytes, &model, claudeMax)
				flushClaude(claudeMax)
				consumed := lineLen + 1
				mark.Offset += consumed
				mark.Model = model
				mark.LineIdx = lineIdx
				touch()
				total += consumed
				budget -= consumed
				changed = true
				return total, changed
			}
			if lineLen > int64(agentobs.MaxUsageLineBytes) {
				mark.Offset += int64(len(chunk))
				mark.Skipping = true
				touch()
				total += int64(len(chunk))
				budget -= int64(len(chunk))
				changed = true
				continue
			}
			// Unterminated partial line (including an exact-Max line at EOF):
			// wait for its newline without advancing or spinning.
			return total, changed
		}
		lineEnd := end + 1
		claudeMax := map[string]agentobs.UsageLine{}
		model := mark.Model
		lineIdx := mark.LineIdx
		for pos := 0; pos < lineEnd; {
			nl := bytes.IndexByte(chunk[pos:lineEnd], '\n')
			if nl < 0 {
				break
			}
			line := chunk[pos : pos+nl]
			pos += nl + 1
			lineIdx++
			u.consumeUsageLine(c.source, &mark, line, &model, claudeMax)
		}
		flushClaude(claudeMax)
		mark.Offset += int64(lineEnd)
		mark.Model = model
		mark.LineIdx = lineIdx
		touch()
		total += int64(lineEnd)
		budget -= int64(lineEnd)
		changed = true
		return total, changed
	}
	return total, changed
}

// maxUsageCount is the largest integer accepted by proto.NodeUsagePush.Validate (< 2^53).
const maxUsageCount = int64(1)<<53 - 1

func satInt64(v uint64) int64 {
	if v > uint64(maxUsageCount) {
		return maxUsageCount
	}
	return int64(v)
}

func addSatInt64(a, b int64) int64 {
	if b > 0 && a > maxUsageCount-b {
		return maxUsageCount
	}
	return a + b
}

func validUsageModel(m string) bool {
	if m == "" || len(m) > 160 {
		return false
	}
	for _, r := range m {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (u *usageCollector) addBucket(mark *usageFileMark, source string, ul agentobs.UsageLine) {
	if ul.AtMs <= 0 {
		return
	}
	model := strings.TrimSpace(ul.Model)
	if !validUsageModel(model) {
		model = "unknown"
	}
	inTok, outTok := satInt64(ul.InputTokens), satInt64(ul.OutputTokens)
	cacheWrite, cacheRead := satInt64(ul.CacheWriteTokens), satInt64(ul.CacheReadTokens)
	bucketMs := ul.AtMs - (ul.AtMs % proto.HourMs)
	k := bucketMapKey(source, model, bucketMs)
	v := u.state.Buckets[k]
	v.Messages = addSatInt64(v.Messages, 1)
	v.InputTokens = addSatInt64(v.InputTokens, inTok)
	v.OutputTokens = addSatInt64(v.OutputTokens, outTok)
	v.CacheWriteTokens = addSatInt64(v.CacheWriteTokens, cacheWrite)
	v.CacheReadTokens = addSatInt64(v.CacheReadTokens, cacheRead)
	if ul.AtMs > v.ObservedAtMs {
		v.ObservedAtMs = ul.AtMs
	}
	u.state.Buckets[k] = v
	if mark != nil {
		fv := mark.Contrib[k]
		fv.Messages = addSatInt64(fv.Messages, 1)
		fv.InputTokens = addSatInt64(fv.InputTokens, inTok)
		fv.OutputTokens = addSatInt64(fv.OutputTokens, outTok)
		fv.CacheWriteTokens = addSatInt64(fv.CacheWriteTokens, cacheWrite)
		fv.CacheReadTokens = addSatInt64(fv.CacheReadTokens, cacheRead)
		if ul.AtMs > fv.ObservedAtMs {
			fv.ObservedAtMs = ul.AtMs
		}
		mark.Contrib[k] = fv
	}
}

func (u *usageCollector) pruneBuckets(nowMs int64) bool {
	cutoff := nowMs - usageKeepWindowMs
	cutoffNs := time.UnixMilli(cutoff).UnixNano()
	changed := false
	for rawKey := range u.state.Buckets {
		var k usageBucketKey
		if json.Unmarshal([]byte(rawKey), &k) != nil || k.BucketMs < cutoff {
			delete(u.state.Buckets, rawKey)
			changed = true
		}
	}
	for path, mark := range u.state.Files {
		markChanged := false
		for rawKey := range mark.Contrib {
			var k usageBucketKey
			if json.Unmarshal([]byte(rawKey), &k) != nil || k.BucketMs < cutoff {
				delete(mark.Contrib, rawKey)
				markChanged = true
			}
		}
		if mark.ModTime > 0 && mark.ModTime < cutoffNs && len(mark.Contrib) == 0 {
			delete(u.state.Files, path)
			changed = true
		} else if markChanged {
			u.state.Files[path] = mark
			changed = true
		}
	}
	return changed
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
		push := proto.NodeUsagePush{V: 1, CellID: cell, Buckets: append([]proto.NodeUsageBucket(nil), batch...)}
		if err := push.Validate(); err != nil {
			return fmt.Errorf("usage collector: invalid push: %w", err)
		}
		body, err := json.Marshal(push)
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
		if resp.Truncated {
			return errors.New("usage collector: response truncated; believed nothing")
		}
		if resp.Status == http.StatusNotFound {
			u.backoffTill = time.UnixMilli(nowMs).Add(usageBackoffOn404)
			return nil
		}
		if len(u.primary) != ed25519.PublicKeySize {
			return errors.New("usage collector: primary public key missing; believed nothing")
		}
		if _, err := proto.VerifyResponse(u.primary, req.Envelope, resp.Status, resp.Header, resp.Body); err != nil {
			return fmt.Errorf("usage collector: status %d: %w; believed nothing", resp.Status, err)
		}
		if resp.Status != http.StatusOK {
			return fmt.Errorf("usage collector: upload status %d", resp.Status)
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

func clampUsageCount(v int64) int64 {
	if v < 0 {
		return 0
	}
	if v > maxUsageCount {
		return maxUsageCount
	}
	return v
}

func clampUsageObservedAt(v int64) int64 {
	if v < 1 {
		return 1
	}
	if v > maxUsageCount {
		return maxUsageCount
	}
	return v
}

func clampUsageBucketVal(v usageBucketVal) usageBucketVal {
	v.Messages = clampUsageCount(v.Messages)
	v.InputTokens = clampUsageCount(v.InputTokens)
	v.OutputTokens = clampUsageCount(v.OutputTokens)
	v.CacheWriteTokens = clampUsageCount(v.CacheWriteTokens)
	v.CacheReadTokens = clampUsageCount(v.CacheReadTokens)
	v.ObservedAtMs = clampUsageObservedAt(v.ObservedAtMs)
	return v
}

func validLoadedUsageBucket(rawKey string, val usageBucketVal) (usageBucketVal, bool) {
	var k usageBucketKey
	if json.Unmarshal([]byte(rawKey), &k) != nil {
		return usageBucketVal{}, false
	}
	val = clampUsageBucketVal(val)
	push := proto.NodeUsagePush{
		V:      1,
		CellID: "c0",
		Buckets: []proto.NodeUsageBucket{{
			Source:           k.Source,
			Model:            k.Model,
			BucketMs:         k.BucketMs,
			Messages:         val.Messages,
			InputTokens:      val.InputTokens,
			OutputTokens:     val.OutputTokens,
			CacheWriteTokens: val.CacheWriteTokens,
			CacheReadTokens:  val.CacheReadTokens,
			ObservedAtMs:     val.ObservedAtMs,
		}},
	}
	if push.Validate() != nil {
		return usageBucketVal{}, false
	}
	return val, true
}

func (u *usageCollector) loadState() {
	raw, err := os.ReadFile(u.statePath)
	if err != nil {
		return
	}
	var st usageCollectorState
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	if st.Buckets != nil {
		cleaned := make(map[string]usageBucketVal, len(st.Buckets))
		for rawKey, bucket := range st.Buckets {
			if norm, ok := validLoadedUsageBucket(rawKey, bucket); ok {
				cleaned[rawKey] = norm
			}
		}
		u.state.Buckets = cleaned
	}
	if st.Files != nil {
		for path, mark := range st.Files {
			if mark.Offset < 0 || mark.Size < 0 || mark.LineIdx < 0 {
				// Corrupt/unsafe persisted mark: drop it and unwind its
				// attributed contribution so a fresh scan cannot double-count.
				for rawKey, contrib := range mark.Contrib {
					norm, ok := validLoadedUsageBucket(rawKey, contrib)
					if !ok {
						continue
					}
					cur, exists := u.state.Buckets[rawKey]
					if !exists {
						continue
					}
					cur.Messages = max(0, cur.Messages-norm.Messages)
					cur.InputTokens = max(0, cur.InputTokens-norm.InputTokens)
					cur.OutputTokens = max(0, cur.OutputTokens-norm.OutputTokens)
					cur.CacheWriteTokens = max(0, cur.CacheWriteTokens-norm.CacheWriteTokens)
					cur.CacheReadTokens = max(0, cur.CacheReadTokens-norm.CacheReadTokens)
					if cur.Messages == 0 {
						delete(u.state.Buckets, rawKey)
					} else {
						u.state.Buckets[rawKey] = cur
					}
				}
				delete(st.Files, path)
				continue
			}
			if mark.Contrib != nil {
				cleaned := make(map[string]usageBucketVal, len(mark.Contrib))
				for rawKey, contrib := range mark.Contrib {
					if norm, ok := validLoadedUsageBucket(rawKey, contrib); ok {
						cleaned[rawKey] = norm
					}
				}
				mark.Contrib = cleaned
			}
			st.Files[path] = mark
		}
		u.state.Files = st.Files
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
	f, err := os.CreateTemp(filepath.Dir(u.statePath), "."+filepath.Base(u.statePath)+".*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return
	}
	if err := f.Close(); err != nil {
		return
	}
	if err := os.Rename(tmp, u.statePath); err != nil {
		return
	}
	cleanup = false
	_ = safedir.SyncDir(filepath.Dir(u.statePath))
}
