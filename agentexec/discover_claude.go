package agentexec

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	maxClaudeSessionFiles = 256
	maxClaudeSessionBytes = 64 * 1024
	claudeWorkingWindow   = 15 * time.Second
)

// ClaudeSessionInfo holds validated live metadata from ~/.claude/sessions/<pid>.json.
type ClaudeSessionInfo struct {
	PID            int
	StartID        string
	SessionID      string
	Cwd            string
	Kind           string
	Entrypoint     string
	Name           string
	TranscriptPath string
	SessionBytes   *uint64
	SessionMtimeMs *int64
	AgentStatus    proto.AgentStatus
}

type rawClaudeSessionFile struct {
	PID        int    `json:"pid"`
	SessionID  string `json:"sessionId"`
	Cwd        string `json:"cwd"`
	StartedAt  int64  `json:"startedAt"`
	Kind       string `json:"kind"`
	Entrypoint string `json:"entrypoint"`
	Name       string `json:"name"`
}

func defaultClaudeDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".claude")
}

// DiscoverClaudeSessions scans ~/.claude/sessions/*.json, verifies each PID is
// live in procSnap, and enriches entries with transcript mtime/size metadata.
func DiscoverClaudeSessions(procSnap *HostProcSnapshot) map[int]ClaudeSessionInfo {
	return scanClaudeSessionsAt(defaultClaudeDir(), procSnap, time.Now())
}

func scanClaudeSessionsAt(claudeDir string, procSnap *HostProcSnapshot, now time.Time) map[int]ClaudeSessionInfo {
	out := map[int]ClaudeSessionInfo{}
	if claudeDir == "" || procSnap == nil {
		return out
	}
	sessDir := filepath.Join(claudeDir, "sessions")
	dInfo, err := os.Lstat(sessDir)
	if err != nil || !dInfo.IsDir() || dInfo.Mode()&os.ModeSymlink != 0 {
		return out
	}
	entries, err := os.ReadDir(sessDir)
	if err != nil {
		return out
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	scanned := 0
	for _, ent := range entries {
		if scanned >= maxClaudeSessionFiles {
			break
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		scanned++
		fullPath := filepath.Join(sessDir, name)
		st, err := os.Lstat(fullPath)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxClaudeSessionBytes {
			continue
		}
		raw, err := readRegularFileBounded(fullPath, maxClaudeSessionBytes)
		if err != nil {
			continue
		}
		var doc rawClaudeSessionFile
		if err := json.Unmarshal(raw, &doc); err != nil {
			continue
		}
		if doc.PID <= 1 || strings.TrimSpace(doc.SessionID) == "" || !isSafeSessionToken(doc.SessionID) {
			continue
		}
		proc, live := procSnap.Get(doc.PID)
		if !live {
			continue
		}
		// Reject stale or mismatched session files whose PID was reused by a non-Claude process.
		if agent, _, ok := ClassifyAgentProcess(*proc); !ok || agent != "claude" {
			continue
		}

		info := ClaudeSessionInfo{
			PID:         doc.PID,
			StartID:     proc.StartID,
			SessionID:   strings.TrimSpace(doc.SessionID),
			Cwd:         strings.TrimSpace(doc.Cwd),
			Kind:        strings.TrimSpace(doc.Kind),
			Entrypoint:  strings.TrimSpace(doc.Entrypoint),
			Name:        strings.TrimSpace(doc.Name),
			AgentStatus: proto.AgentStatusIdle,
		}
		if info.Cwd == "" {
			info.Cwd = proc.Cwd
		}
		if tPath, bytes, mtimeMs, active := findClaudeTranscript(claudeDir, info.Cwd, info.SessionID, now); tPath != "" {
			info.TranscriptPath = tPath
			info.SessionBytes = bytes
			info.SessionMtimeMs = mtimeMs
			if active {
				info.AgentStatus = proto.AgentStatusWorking
			}
		}
		out[info.PID] = info
	}
	return out
}

func isSafeSessionToken(s string) bool {
	if s == "" || len(s) > 128 || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\\x00") {
		return false
	}
	return proto.IsSafeBridgeIdent(s, 128)
}

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, os.ErrInvalid
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func findClaudeTranscript(claudeDir, cwd, sessionID string, now time.Time) (string, *uint64, *int64, bool) {
	if claudeDir == "" || cwd == "" || sessionID == "" {
		return "", nil, nil, false
	}
	projectsDir := filepath.Join(claudeDir, "projects")
	candidates := []string{
		strings.ReplaceAll(cwd, "/", "-"),
		strings.ReplaceAll(strings.ReplaceAll(cwd, "/", "-"), ".", "-"),
	}
	for _, enc := range candidates {
		if enc == "" || strings.Contains(enc, "..") || strings.ContainsAny(enc, "/\\\x00") {
			continue
		}
		path := filepath.Join(projectsDir, enc, sessionID+".jsonl")
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		sz := uint64(st.Size())
		mt := st.ModTime()
		ms := mt.UnixMilli()
		active := now.Sub(mt) >= 0 && now.Sub(mt) < claudeWorkingWindow
		return path, &sz, &ms, active
	}
	return "", nil, nil, false
}

// readRedactedClaudeTranscriptTail reads the trailing chunk of a regular
// Claude transcript JSONL and summarizes recent user/assistant turns safely.
func readRedactedClaudeTranscriptTail(path string, maxTail int64) (string, bool) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	size := st.Size()
	start := int64(0)
	if size > maxTail {
		start = size - maxTail
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return "", false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTail))
	if err != nil {
		return "", false
	}
	if start > 0 {
		if nl := strings.IndexByte(string(raw), '\n'); nl >= 0 && nl+1 < len(raw) {
			raw = raw[nl+1:]
		}
	}
	var lines []string
	for _, rawLine := range strings.Split(string(raw), "\n") {
		rawLine = strings.TrimSpace(rawLine)
		if rawLine == "" {
			continue
		}
		var entry struct {
			Type    string `json:"type"`
			Message struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal([]byte(rawLine), &entry) != nil {
			continue
		}
		role := entry.Message.Role
		if role == "" {
			role = entry.Type
		}
		if role == "" || len(entry.Message.Content) == 0 {
			continue
		}
		text := extractClaudeContentText(entry.Message.Content)
		text = sanitizeWireText(agentobs.RedactString(text))
		if text != "" {
			if len(text) > 800 {
				text = text[:800] + "..."
			}
			lines = append(lines, "["+role+"] "+text)
		}
	}
	if len(lines) > 24 {
		lines = lines[len(lines)-24:]
	}
	return strings.Join(lines, "\n"), len(lines) > 0
}

func extractClaudeContentText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
		Name string `json:"name"`
	}
	if json.Unmarshal(raw, &blocks) == nil {
		var parts []string
		for _, b := range blocks {
			switch b.Type {
			case "text":
				if t := strings.TrimSpace(b.Text); t != "" {
					parts = append(parts, t)
				}
			case "tool_use":
				if b.Name != "" {
					parts = append(parts, "(tool: "+b.Name+")")
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func sanitizeWireText(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.ToValidUTF8(s, "\ufffd")
}
