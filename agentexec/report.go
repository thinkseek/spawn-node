package agentexec

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

const (
	// assistantReportFile is the daemon-owned fallback report stored at
	// <jobDir>/assistant-report (outside jail-writable out/) so live hand-back
	// and post-restart RecoverHandBack both recover the engine's final
	// assistant summary when .spawn/report.md was not written.
	assistantReportFile = "assistant-report"

	// reportBufCap caps buffered per-segment assistant text slightly above
	// MaxAgentReport so trimming/redaction can still preserve a full 64 KiB
	// report while keeping memory strictly bounded.
	reportBufCap = proto.MaxAgentReport + (4 << 10)

	// maxReportScanBytes bounds disk scans of raw-wire.jsonl or native
	// transcripts during fallback extraction.
	maxReportScanBytes = 64 << 20

	// maxReportLineBytes matches agentobs.MaxUsageLineBytes: any single JSONL
	// line larger than this (e.g. a huge tool payload) is skipped cleanly
	// without aborting the scan.
	maxReportLineBytes = agentobs.MaxUsageLineBytes
)

// partialReporter is optionally implemented by wireCodecs that buffer streamed
// assistant text mid-turn so an abrupt exit after real work can still hand back
// the partial assistant summary.
type partialReporter interface {
	partialReport() string
}

// sanitizeReport normalizes an extracted assistant summary for AgentReturn:
// strips NUL bytes and invalid UTF-8, scrubs secrets via agentobs.RedactString,
// trims surrounding whitespace, and truncates cleanly to proto.MaxAgentReport
// on a valid UTF-8 rune boundary.
func sanitizeReport(raw string) string {
	if raw == "" {
		return ""
	}
	s := strings.ReplaceAll(raw, "\x00", "")
	s = strings.ToValidUTF8(s, "")
	s = agentobs.RedactString(s)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) > proto.MaxAgentReport {
		s = strings.TrimSpace(agentobs.TruncateUTF8(s, proto.MaxAgentReport))
	}
	return s
}

// appendBoundedUTF8 appends s to b up to maxBytes without splitting a UTF-8
// rune at the boundary.
func appendBoundedUTF8(b *strings.Builder, s string, maxBytes int) {
	if s == "" || b.Len() >= maxBytes {
		return
	}
	if room := maxBytes - b.Len(); len(s) > room {
		s = s[:room]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	b.WriteString(s)
}

// acpReportBuf tracks contiguous ACP agent_message_chunk segments separated by
// tool_call/tool_call_update boundaries so the final post-tool assistant
// summary is isolated from earlier progress chatter without overflowing on long
// multi-tool runs.
type acpReportBuf struct {
	cur     strings.Builder
	lastSeg string
	tools   bool
}

func (b *acpReportBuf) reset() {
	b.cur.Reset()
	b.lastSeg = ""
	b.tools = false
}

func (b *acpReportBuf) appendChunk(s string) {
	appendBoundedUTF8(&b.cur, s, reportBufCap)
}

func (b *acpReportBuf) toolBoundary() {
	b.tools = true
	if seg := strings.TrimSpace(b.cur.String()); seg != "" {
		b.lastSeg = seg
	}
	b.cur.Reset()
}

func (b *acpReportBuf) final() string {
	if seg := strings.TrimSpace(b.cur.String()); seg != "" {
		return seg
	}
	return b.lastSeg
}

// extractClaudeMessageText returns the assistant prose of a Claude message
// object, supporting both array content blocks (ignoring thinking/tool_use)
// and plain string content.
func extractClaudeMessageText(msg object) string {
	if msg == nil {
		return ""
	}
	if s, ok := msg["content"].(string); ok {
		return strings.TrimSpace(s)
	}
	blocks, ok := msg["content"].([]any)
	if !ok {
		return ""
	}
	var parts []string
	for _, v := range blocks {
		b, _ := v.(object)
		if str(b, "type") != "text" {
			continue
		}
		if t := strings.TrimSpace(str(b, "text")); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "\n\n")
}

func isRefusalText(s string) bool {
	kind, _, _ := classifyKeepError(s, nil)
	return kind != ""
}

// persistAssistantReport atomically writes a sanitized fallback report to
// <jobDir>/assistant-report (daemon-owned, 0o600).
func persistAssistantReport(jobDir, report string) error {
	report = sanitizeReport(report)
	if jobDir == "" || report == "" {
		return nil
	}
	root, err := os.OpenRoot(jobDir)
	if err != nil {
		return err
	}
	defer root.Close()
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := "." + assistantReportFile + "." + hex.EncodeToString(suffix[:]) + ".part"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return err
	}
	_, err = f.WriteString(report)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, assistantReportFile)
	}
	if err != nil {
		_ = root.Remove(tmp)
	}
	return err
}

func removeAssistantReport(jobDir string) {
	if jobDir == "" {
		return
	}
	root, err := os.OpenRoot(jobDir)
	if err != nil {
		return
	}
	defer root.Close()
	_ = root.Remove(assistantReportFile)
}

func readAssistantReportFile(jobDir string) string {
	if jobDir == "" {
		return ""
	}
	f, err := openRegularBelow(jobDir, assistantReportFile)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() <= 0 || fi.Size() > proto.MaxAgentReport {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, proto.MaxAgentReport+1))
	if err != nil || len(b) > proto.MaxAgentReport {
		return ""
	}
	return sanitizeReport(string(b))
}

// forEachJSONLine streams newline-delimited lines up to maxTotal bytes. Lines
// exceeding maxLine are discarded through their terminating newline without
// aborting the scan so one large tool result never hides the final summary.
func forEachJSONLine(r io.Reader, maxTotal, maxLine int64, fn func(line []byte)) {
	br := bufio.NewReaderSize(io.LimitReader(r, maxTotal), 64<<10)
	var acc []byte
	skipping := false
	for {
		frag, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !skipping {
				if int64(len(acc)+len(frag)) > maxLine {
					acc = acc[:0]
					skipping = true
				} else {
					acc = append(acc, frag...)
				}
			}
			continue
		}
		if !skipping {
			if len(acc) > 0 {
				if int64(len(acc)+len(frag)) <= maxLine {
					acc = append(acc, frag...)
					if trimmed := bytes.TrimSpace(acc); len(trimmed) > 0 {
						fn(trimmed)
					}
				}
				acc = acc[:0]
			} else if int64(len(frag)) <= maxLine {
				if trimmed := bytes.TrimSpace(frag); len(trimmed) > 0 {
					fn(trimmed)
				}
			}
		} else {
			skipping = false
		}
		if err != nil {
			return
		}
	}
}

// extractReportFromRawWire extracts the final assistant report from a
// streamDriver raw-wire.jsonl stream (Claude stream-json, ACP/agy, or Codex
// app-server).
func extractReportFromRawWire(r io.Reader) string {
	var best string
	var acpBuf acpReportBuf
	var claudeDelta strings.Builder

	forEachJSONLine(r, maxReportScanBytes, maxReportLineBytes, func(line []byte) {
		var rec struct {
			Dir   string          `json:"dir"`
			Frame json.RawMessage `json:"frame"`
		}
		if json.Unmarshal(line, &rec) != nil || rec.Dir != "out" || len(rec.Frame) == 0 {
			return
		}
		var m object
		if json.Unmarshal(rec.Frame, &m) != nil || m == nil {
			return
		}
		switch str(m, "type") {
		case "assistant":
			if t := extractClaudeMessageText(child(m, "message")); t != "" {
				best = t
				claudeDelta.Reset()
			}
			return
		case "stream_event":
			ev := child(m, "event")
			if str(ev, "type") == "message_start" {
				claudeDelta.Reset()
			}
			delta := child(ev, "delta")
			if dt := str(delta, "type"); dt == "" || dt == "text_delta" {
				appendBoundedUTF8(&claudeDelta, str(delta, "text"), reportBufCap)
			}
			return
		case "result":
			if m["is_error"] != true && str(m, "subtype") == "success" {
				if res := strings.TrimSpace(str(m, "result")); res != "" {
					best = res
					claudeDelta.Reset()
				}
			}
			return
		}
		switch str(m, "method") {
		case "session/update":
			u := child(child(m, "params"), "update")
			switch str(u, "sessionUpdate") {
			case "agent_message_chunk":
				acpBuf.appendChunk(str(child(u, "content"), "text"))
			case "tool_call", "tool_call_update":
				acpBuf.toolBoundary()
			}
		case "item/completed":
			item := child(child(m, "params"), "item")
			if str(item, "type") == "agentMessage" {
				if t := strings.TrimSpace(str(item, "text")); t != "" {
					best = t
				}
			}
		case "":
			if res := child(m, "result"); res != nil {
				stop := str(res, "stopReason")
				if stop != "" {
					if stop == "end_turn" || stop == "max_tokens" {
						if seg := acpBuf.final(); seg != "" && (acpBuf.tools || !isRefusalText(seg)) {
							best = seg
						}
					}
					acpBuf.reset()
				}
			}
		}
	})

	if best != "" {
		return sanitizeReport(best)
	}
	if acpBuf.tools {
		if seg := acpBuf.final(); seg != "" {
			return sanitizeReport(seg)
		}
	}
	if s := strings.TrimSpace(claudeDelta.String()); s != "" {
		return sanitizeReport(s)
	}
	return ""
}

// extractReportFromClaudeTranscript extracts the final assistant text from a
// native Claude Code session JSONL transcript.
func extractReportFromClaudeTranscript(r io.Reader) string {
	var best string
	forEachJSONLine(r, maxReportScanBytes, maxReportLineBytes, func(line []byte) {
		var m object
		if json.Unmarshal(line, &m) != nil || m == nil {
			return
		}
		switch str(m, "type") {
		case "assistant":
			if t := extractClaudeMessageText(child(m, "message")); t != "" {
				best = t
			}
		case "result":
			if m["is_error"] != true && str(m, "subtype") == "success" {
				if res := strings.TrimSpace(str(m, "result")); res != "" {
					best = res
				}
			}
		}
	})
	return sanitizeReport(best)
}

// extractReportFromAgyTranscript extracts the final completed PLANNER_RESPONSE
// content from a native AGY transcript.jsonl.
func extractReportFromAgyTranscript(r io.Reader) string {
	var best string
	forEachJSONLine(r, maxReportScanBytes, maxReportLineBytes, func(line []byte) {
		if !bytes.Contains(line, []byte("PLANNER_RESPONSE")) {
			return
		}
		var step struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Content string `json:"content"`
		}
		if json.Unmarshal(line, &step) != nil {
			return
		}
		if step.Type == "PLANNER_RESPONSE" && strings.EqualFold(strings.TrimSpace(step.Status), "DONE") {
			if c := strings.TrimSpace(step.Content); c != "" {
				best = c
			}
		}
	})
	return sanitizeReport(best)
}

// seekTailReader returns a reader over f's last maxBytes (discarding any split
// leading line when seeking into a larger file) so huge transcripts still yield
// their final assistant message within bounded work.
func seekTailReader(f *os.File, maxBytes int64) io.Reader {
	fi, err := f.Stat()
	if err != nil || fi.Size() <= maxBytes {
		return f
	}
	if _, err := f.Seek(fi.Size()-maxBytes, io.SeekStart); err != nil {
		return f
	}
	br := bufio.NewReaderSize(f, 64<<10)
	for {
		_, err := br.ReadSlice('\n')
		if !errors.Is(err, bufio.ErrBufferFull) {
			break
		}
	}
	return br
}

// loadJobFallbackReport loads the daemon-persisted assistant report for jobDir,
// falling back to scanning raw-wire.jsonl when present.
func loadJobFallbackReport(jobDir string) string {
	if rep := readAssistantReportFile(jobDir); rep != "" {
		return rep
	}
	f, err := openRegularBelow(jobDir, rawWireLogFile)
	if err != nil {
		return ""
	}
	defer f.Close()
	return extractReportFromRawWire(seekTailReader(f, maxReportScanBytes))
}

// fallbackReportIfEmpty populates report from jobDir's extracted assistant
// output when .spawn/report.md (out/report) is absent or whitespace-only and
// the agent actually advanced HEAD (preserving empty-report classification for
// no-commit exits).
func fallbackReportIfEmpty(jobDir, base, head string, report []byte) []byte {
	if head == base || len(bytes.TrimSpace(report)) > 0 {
		return report
	}
	if fb := loadJobFallbackReport(jobDir); fb != "" {
		return []byte(fb)
	}
	return report
}

func (j *Job) setAssistantReport(raw string) {
	rep := sanitizeReport(raw)
	if rep == "" {
		return
	}
	j.mu.Lock()
	if j.r2 != nil {
		j.r2.assistantReport = rep
	}
	j.mu.Unlock()
}

func (j *Job) assistantReport() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.r2 == nil {
		return ""
	}
	return j.r2.assistantReport
}

func (j *Job) clearAssistantReport() {
	var dir string
	j.mu.Lock()
	if j.r2 != nil {
		j.r2.assistantReport = ""
		dir = j.r2.dir
	}
	j.mu.Unlock()
	removeAssistantReport(dir)
}

// resolveFallbackReport fills an empty AgentReturn.Report on a commit-advancing
// run from in-memory structured output or native engine transcripts (for
// non-structured PTY or adopted runs).
func (j *Job) resolveFallbackReport(ret *result.AgentReturn) {
	if ret == nil || ret.Head == ret.Base || strings.TrimSpace(ret.Report) != "" {
		return
	}
	if rep := j.assistantReport(); rep != "" {
		ret.Report = rep
		return
	}
	if j.r2 != nil {
		if rep := loadJobFallbackReport(j.r2.dir); rep != "" {
			ret.Report = rep
			return
		}
	}
	if rep := j.extractNativeTranscriptReport(); rep != "" {
		ret.Report = rep
	}
}

func (j *Job) extractNativeTranscriptReport() string {
	st := j.r2
	if st == nil {
		return ""
	}
	switch {
	case claudeEngine(j.in.Engine) && st.tailer != nil:
		p := st.tailer.Path()
		if p == "" {
			return ""
		}
		for _, root := range []string{st.tailDir, st.home, ScratchDir(st.dir, st.ask.Tier)} {
			if root == "" {
				continue
			}
			f, err := openRegularPathBelow(root, p)
			if err == nil {
				defer f.Close()
				return extractReportFromClaudeTranscript(seekTailReader(f, maxReportScanBytes))
			}
		}
	case agyEngine(j.in.Engine) && st.agyHome != "" && st.agyTailer != nil:
		sid := st.agyTailer.SessionID()
		if sid == "" {
			return ""
		}
		f, err := openRegularBelow(st.agyHome, ".gemini", "antigravity-cli", "brain", sid, ".system_generated", "logs", "transcript.jsonl")
		if err == nil {
			defer f.Close()
			return extractReportFromAgyTranscript(seekTailReader(f, maxReportScanBytes))
		}
	}
	return ""
}

// openRegularPathBelow resolves path relative to base and opens it via
// openRegularBelow so every step below base refuses symlinks and FIFOs.
func openRegularPathBelow(base, path string) (*os.File, error) {
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, os.ErrNotExist
	}
	parts := strings.Split(rel, string(filepath.Separator))
	return openRegularBelow(base, parts...)
}

// openRegularBelow walks elems below base using openDirAt/openFileAt (never
// following symlinks or blocking on FIFOs) and verifies the final entry is a
// regular file.
func openRegularBelow(base string, elems ...string) (*os.File, error) {
	if base == "" || len(elems) == 0 {
		return nil, os.ErrNotExist
	}
	cur, err := os.OpenFile(base, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	for _, dir := range elems[:len(elems)-1] {
		next, err := openDirAt(cur, dir)
		_ = cur.Close()
		if err != nil {
			return nil, err
		}
		cur = next
	}
	f, err := openFileAt(cur, elems[len(elems)-1])
	_ = cur.Close()
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}
