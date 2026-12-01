package agentobs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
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

// ErrTranscript is a transcript the tailer refuses to read (not a regular
// file: a FIFO, a device, a socket), or a projects/ that is no directory.
var ErrTranscript = errors.New("transcript: not a regular file")

// SessionTailer follows one Claude Code session transcript,
// <configDir>/projects/*/<session>.jsonl, from its start, and yields each
// usage line once (by its key). The config directory is the engine's: the
// transcript is opened inside it only (os.Root: no symlink out of it, none
// as the file itself), non-blocking, and read only when fstat says it is a
// regular file; each Poll reads at most MaxPollBytes for at most
// MaxPollTime.
type SessionTailer struct {
	configDir string
	session   string
	rel       string // projects/<p>/<session>.jsonl once found
	offset    int64
	skipping  bool // inside a line over MaxUsageLineBytes: dropped up to its '\n'
	seen      map[string]bool
	key       func(UsageLine) string
}

// NewSessionTailer follows session's transcript under configDir (a Claude
// config directory: ~/.claude, or CLAUDE_CONFIG_DIR). key dedups lines.
func NewSessionTailer(configDir, session string, key func(UsageLine) string) *SessionTailer {
	return &SessionTailer{configDir: configDir, session: session, seen: map[string]bool{}, key: key}
}

// Path is the transcript once found ("" before).
func (t *SessionTailer) Path() string {
	if t.rel == "" {
		return ""
	}
	return t.configDir + string(os.PathSeparator) + t.rel
}

// find looks for the transcript: projects/<dir>/<session>.jsonl, <dir> a
// real directory (not a symlink), the file a regular one. Not there yet
// (no projects/, no such file) is (false, nil); a failure to look is an
// error.
func (t *SessionTailer) find(root *os.Root) (bool, error) {
	if !sessionRE.MatchString(t.session) {
		return false, fmt.Errorf("transcript: session id %q", t.session)
	}
	// projects/ is opened only once Lstat says it is a directory, and then
	// non-blocking and checked again on the open file: a FIFO (or one
	// swapped in) never blocks supervision or the final drain.
	fi, err := root.Lstat("projects")
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("%w: projects", ErrTranscript)
	}
	d, err := root.OpenFile("projects", os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	if dfi, err := d.Stat(); err != nil || !dfi.IsDir() {
		d.Close()
		return false, fmt.Errorf("%w: projects", ErrTranscript)
	}
	ents, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return false, err
	}
	slices.SortFunc(ents, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		rel := "projects/" + e.Name() + "/" + t.session + ".jsonl"
		fi, err := root.Lstat(rel)
		switch {
		case err == nil && fi.Mode().IsRegular():
			t.rel = rel
			return true, nil
		case err == nil:
			return false, fmt.Errorf("%w: %s", ErrTranscript, rel)
		case !errors.Is(err, fs.ErrNotExist):
			return false, err
		}
	}
	return false, nil
}

// open opens the transcript without blocking or following a symlink and
// checks it is a regular file before anything is read.
func (t *SessionTailer) open(root *os.Root) (*os.File, os.FileInfo, error) {
	f, err := root.OpenFile(t.rel, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%w: %s", ErrTranscript, t.rel)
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
	// os.OpenRoot opens configDir blocking: it is opened only once it is
	// a directory (its parent is the node's, not the engine's to swap).
	cfi, err := os.Stat(t.configDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && t.rel == "" {
			return nil, true, nil
		}
		return nil, false, err
	}
	if !cfi.IsDir() {
		return nil, false, fmt.Errorf("%w: %s is no directory", ErrTranscript, t.configDir)
	}
	root, err := os.OpenRoot(t.configDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && t.rel == "" {
			return nil, true, nil
		}
		return nil, false, err
	}
	defer root.Close()
	if t.rel == "" {
		found, err := t.find(root)
		if err != nil || !found {
			return nil, err == nil, err
		}
	}
	f, fi, err := t.open(root)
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
