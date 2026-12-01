package agentobs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// MaxUsageLineBytes bounds one transcript line the tailer parses; a longer
// line (a huge tool result) is skipped whole.
const MaxUsageLineBytes = 8 << 20

// MaxPollBytes and MaxPollTime bound one Poll: a runaway transcript never
// holds supervision, cancellation or the final drain; the rest is read by
// the next poll.
const (
	MaxPollBytes = 32 << 20
	MaxPollTime  = 2 * time.Second
)

// sessionRE is a session id safe as a file name.
var sessionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ErrTranscript is a transcript the tailer refuses to read: a step of its
// path (the config directory, projects/, the project, the file) that is a
// symlink, or not a directory (the file: not a regular file, as a FIFO).
var ErrTranscript = errors.New("transcript: not a regular file")

// SessionTailer follows one Claude Code session transcript,
// <configDir>/projects/*/<session>.jsonl, from its start, and yields each
// usage line once (by its key). The config directory and everything in it
// are the engine's to write: each step below configDir's parent (the
// node's) is opened on its own, never following a symlink and never
// blocking (openStep: on Linux openat from the directory before), and
// checked a directory, or a regular file for the transcript, before
// anything is read; each Poll reads at most MaxPollBytes for at most
// MaxPollTime.
type SessionTailer struct {
	configDir string
	session   string
	project   string // the <p> of projects/<p>/<session>.jsonl once found
	offset    int64
	skipping  bool // inside a line over MaxUsageLineBytes: dropped up to its '\n'
	seen      map[string]bool
	key       func(UsageLine) string
}

// NewSessionTailer follows session's transcript under configDir (a Claude
// config directory: ~/.claude, or CLAUDE_CONFIG_DIR). key dedups lines.
func NewSessionTailer(configDir, session string, key func(UsageLine) string) *SessionTailer {
	return &SessionTailer{configDir: filepath.Clean(configDir), session: session, seen: map[string]bool{}, key: key}
}

// Path is the transcript once found ("" before).
func (t *SessionTailer) Path() string {
	if t.project == "" {
		return ""
	}
	return filepath.Join(t.configDir, "projects", t.project, t.session+".jsonl")
}

// openConfigDir opens configDir: its parent as it resolves (the node's),
// then configDir itself as a step (no symlink, a directory).
func (t *SessionTailer) openConfigDir() (*os.File, error) {
	parent, err := os.OpenFile(filepath.Dir(t.configDir), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return openStep(parent, filepath.Base(t.configDir), true)
}

// checkStep keeps f, a step just opened, when it is what was asked (a
// directory, else a regular file); otherwise f is closed and the step is
// ErrTranscript.
func checkStep(f *os.File, dir bool) (*os.File, error) {
	fi, err := f.Stat()
	if err == nil && (dir && fi.IsDir() || !dir && fi.Mode().IsRegular()) {
		return f, nil
	}
	f.Close()
	return nil, fmt.Errorf("%w: %s", ErrTranscript, f.Name())
}

// stepErr maps an open's failure: a symlink (O_NOFOLLOW) or a non
// directory (O_DIRECTORY) is ErrTranscript; anything else (not there) as
// it is.
func stepErr(path string, err error) error {
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.EMLINK) {
		return fmt.Errorf("%w: %s", ErrTranscript, path)
	}
	return err
}

// find looks for the transcript: projects/<p>/<session>.jsonl, <p> a real
// directory (not a symlink), the file a regular one. Not there yet (no
// projects/, no such file) is (false, nil); a failure to look is an error.
func (t *SessionTailer) find(cfg *os.File) (bool, error) {
	if !sessionRE.MatchString(t.session) {
		return false, fmt.Errorf("transcript: session id %q", t.session)
	}
	projects, err := openStep(cfg, "projects", true)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer projects.Close()
	ents, err := projects.ReadDir(-1)
	if err != nil {
		return false, err
	}
	slices.SortFunc(ents, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		f, err := t.openIn(projects, e.Name())
		switch {
		case err == nil:
			f.Close()
			t.project = e.Name()
			return true, nil
		case errors.Is(err, fs.ErrNotExist):
		case errors.Is(err, ErrTranscript) && !errors.Is(err, errNotFile):
			// projects/<p> is no real directory (now): not this one.
		default:
			return false, err
		}
	}
	return false, nil
}

// errNotFile marks a transcript that is there but no regular file.
var errNotFile = errors.New("not a regular file")

// openIn opens <project>/<session>.jsonl under projects, step by step.
func (t *SessionTailer) openIn(projects *os.File, project string) (*os.File, error) {
	pd, err := openStep(projects, project, true)
	if err != nil {
		return nil, err
	}
	defer pd.Close()
	f, err := openStep(pd, t.session+".jsonl", false)
	if errors.Is(err, ErrTranscript) {
		return nil, fmt.Errorf("%w (%w)", err, errNotFile)
	}
	return f, err
}

// open opens the transcript found, every step again (a step swapped for
// a symlink or a FIFO since is refused), and returns it with its fstat.
func (t *SessionTailer) open(cfg *os.File) (*os.File, os.FileInfo, error) {
	projects, err := openStep(cfg, "projects", true)
	if err != nil {
		return nil, nil, err
	}
	defer projects.Close()
	f, err := t.openIn(projects, t.project)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// Poll reads what the engine appended since the last call (all of it when
// drain, within the poll's budget) and returns each new usage line in file
// order. complete says the transcript was read to its end: no error, the
// offset at its size, nothing left over for want of budget (no transcript
// yet is complete). With drain, a last line without its '\n' at the end is
// read too.
func (t *SessionTailer) Poll(drain bool) (lines []UsageLine, complete bool, err error) {
	cfg, err := t.openConfigDir()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && t.project == "" {
			return nil, true, nil
		}
		return nil, false, err
	}
	defer cfg.Close()
	if t.project == "" {
		found, err := t.find(cfg)
		if err != nil || !found {
			return nil, err == nil, err
		}
	}
	f, fi, err := t.open(cfg)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if fi.Size() < t.offset {
		t.offset, t.skipping = 0, false // replaced: seen keeps a line from counting twice
	}
	deadline := time.Now().Add(MaxPollTime)
	budget := int64(MaxPollBytes)
	var out []UsageLine
	add := func(rl []byte) {
		l := strings.TrimSpace(string(rl))
		if l == "" {
			return
		}
		u, ok := ClaudeUsage(l)
		if !ok {
			return
		}
		k := t.key(u)
		if t.seen[k] {
			return
		}
		t.seen[k] = true
		out = append(out, u)
	}
	buf := make([]byte, min(int64(MaxUsageLineBytes), max(fi.Size()-t.offset, 0)))
	for budget > 0 && time.Now().Before(deadline) && fi.Size() > t.offset {
		n := min(int64(len(buf)), budget, fi.Size()-t.offset)
		got, err := f.ReadAt(buf[:n], t.offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return out, false, err
		}
		if got == 0 {
			return out, false, io.ErrUnexpectedEOF // the file shrank under us
		}
		chunk := buf[:got]
		budget -= int64(got)
		if t.skipping {
			i := bytes.IndexByte(chunk, '\n')
			if i < 0 {
				t.offset += int64(got)
				continue
			}
			t.offset += int64(i) + 1
			t.skipping = false
			continue
		}
		lastNL := bytes.LastIndexByte(chunk, '\n')
		if lastNL < 0 {
			if int64(got) < MaxUsageLineBytes {
				if drain && t.offset+int64(got) == fi.Size() {
					add(chunk) // the engine is gone: its last line ends at EOF
					t.offset = fi.Size()
					continue
				}
				return out, false, nil // a partial line: wait for its '\n'
			}
			t.offset += int64(got) // a line over the cap: dropped whole
			t.skipping = true
			continue
		}
		t.offset += int64(lastNL) + 1
		for rl := range bytes.SplitSeq(chunk[:lastNL], []byte("\n")) {
			add(rl)
		}
		if !drain {
			return out, t.offset >= fi.Size(), nil
		}
	}
	return out, t.offset >= fi.Size(), nil
}
