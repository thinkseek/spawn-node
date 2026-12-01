package agentobs

import (
	"os"
	"path/filepath"
	"sort"
)

// MaxUsageLineBytes bounds one transcript line the tailer parses; a longer
// line (a huge tool result) is skipped whole.
const MaxUsageLineBytes = 8 << 20

// SessionTailer follows one Claude Code session transcript,
// <configDir>/projects/*/<session>.jsonl, from its start, and yields each
// usage line once (by its key).
type SessionTailer struct {
	glob   string
	path   string
	offset int64
	seen   map[string]bool
	key    func(UsageLine) string
}

// NewSessionTailer follows session's transcript under configDir (a Claude
// config directory: ~/.claude, or CLAUDE_CONFIG_DIR). key dedups lines.
func NewSessionTailer(configDir, session string, key func(UsageLine) string) *SessionTailer {
	return &SessionTailer{
		glob: filepath.Join(configDir, "projects", "*", session+".jsonl"),
		seen: map[string]bool{},
		key:  key,
	}
}

// Path is the transcript once found ("" before).
func (t *SessionTailer) Path() string { return t.path }

// Poll reads what the engine appended since the last call (all of it when
// drain) and returns each new usage line in file order.
func (t *SessionTailer) Poll(drain bool) []UsageLine {
	if t.path == "" {
		m, _ := filepath.Glob(t.glob)
		if len(m) == 0 {
			return nil
		}
		sort.Strings(m)
		t.path = m[0]
	}
	var out []UsageLine
	for {
		if fi, err := os.Stat(t.path); err == nil && fi.Size() < t.offset {
			t.offset = 0 // replaced: seen keeps a line from counting twice
		}
		lines, next, err := TailTranscriptFile(t.path, t.offset, MaxUsageLineBytes)
		if err != nil || next == t.offset {
			return out
		}
		t.offset = next
		for _, l := range lines {
			u, ok := ClaudeUsage(l)
			if !ok {
				continue
			}
			k := t.key(u)
			if t.seen[k] {
				continue
			}
			t.seen[k] = true
			out = append(out, u)
		}
		if !drain {
			return out
		}
	}
}
