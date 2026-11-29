package agentobs

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// CursorsFile is the persisted cursor file inside the node state directory.
const CursorsFile = "agent_obs_cursors.json"

// TerminalCursor records the highest acknowledged event cursor and native
// transcript offset for a node-local terminal.
type TerminalCursor struct {
	LatestKey        string `json:"latest_key,omitempty"`
	Seq              uint64 `json:"seq,omitempty"`
	TranscriptOffset int64  `json:"transcript_offset,omitempty"`
	UpdatedMs        int64  `json:"updated_ms,omitempty"`
}

type cursorFile struct {
	V         int                       `json:"v"`
	Terminals map[string]TerminalCursor `json:"terminals"`
}

// CursorStore atomically persists per-terminal observation cursors on disk.
type CursorStore struct {
	mu        sync.Mutex
	path      string
	terminals map[string]TerminalCursor
}

// OpenCursorStore loads an existing cursor file or initializes an empty store at path.
func OpenCursorStore(path string) (*CursorStore, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	s := &CursorStore{
		path:      path,
		terminals: map[string]TerminalCursor{},
	}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	var f cursorFile
	if err := json.Unmarshal(b, &f); err == nil && f.Terminals != nil {
		for k, v := range f.Terminals {
			s.terminals[k] = v
		}
	}
	return s, nil
}

// Get returns a copy of the stored cursor for terminal, if present.
func (s *CursorStore) Get(terminal string) (TerminalCursor, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.terminals[terminal]
	return c, ok
}

// Advance merges non-empty cursor fields for terminal and writes the cursor file
// atomically via temporary file + rename.
func (s *CursorStore) Advance(terminal string, next TerminalCursor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.terminals[terminal]
	if next.LatestKey != "" {
		cur.LatestKey = next.LatestKey
	}
	if next.Seq > cur.Seq {
		cur.Seq = next.Seq
	}
	if next.TranscriptOffset > cur.TranscriptOffset {
		cur.TranscriptOffset = next.TranscriptOffset
	}
	if next.UpdatedMs > cur.UpdatedMs {
		cur.UpdatedMs = next.UpdatedMs
	}
	s.terminals[terminal] = cur
	return s.saveLocked()
}

// Snapshot returns a copy of all terminal cursors.
func (s *CursorStore) Snapshot() map[string]TerminalCursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]TerminalCursor, len(s.terminals))
	for k, v := range s.terminals {
		out[k] = v
	}
	return out
}

func (s *CursorStore) saveLocked() error {
	f := cursorFile{
		V:         1,
		Terminals: s.terminals,
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), "."+filepath.Base(s.path)+".tmp*")
	if err != nil {
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	_, werr := tmp.Write(append(b, '\n'))
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		os.Remove(tmp.Name())
		return errors.Join(werr, cerr)
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}
