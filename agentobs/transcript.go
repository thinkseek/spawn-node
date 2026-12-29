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

// MaxPollLines bounds the usage lines one Poll returns: the next goes on
// from the byte after the last line it read (none lost, none twice).
const MaxPollLines = 256

// sessionRE is a session id safe as a file name.
var sessionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ErrTranscript is a transcript the tailer refuses to read: a step of its
// path (the config directory, projects/, the project, the file) that is a
// symlink, or not a directory (the file: not a regular file, as a FIFO).
var ErrTranscript = errors.New("transcript: not a regular file")

// SessionTailer follows one Claude Code session transcript,
// <configDir>/projects/*/<session>.jsonl or (for router-selected sub-profiles
// such as `seed-home`) <configDir>/<subProfile>/projects/*/<session>.jsonl, from
// its start, and yields each usage line once (by its key). The config directory
// and everything in it are the engine's to write: each step below configDir's
// parent (the node's) is opened on its own, never following a symlink and never
// blocking (openStep: on Linux openat from the directory before), and checked a
// directory, or a regular file for the transcript, before anything is read; each
// Poll reads at most MaxPollBytes for at most MaxPollTime.
type SessionTailer struct {
	configDir    string // Claude's config directory ("": not a Claude engine)
	foundDir     string // exact config directory when matched via fallbackDirs
	fallbackDirs []string
	session      string
	subProfile   string // child dir holding projects/ when found under a router sub-profile
	project      string // the <p> of projects/<p>/<session>.jsonl once found
	offset       int64
	last         os.FileInfo // the transcript's fstat at the last poll (its identity)
	// scan is projects/ while a search the poll deadline cut is under
	// way, and pending the entries of its last batch not looked at yet:
	// the next poll goes on from there. After direct projects/ finishes
	// without a match, subOpen/subDirs/subIdx walk 1-level sub-profiles.
	scan     *os.File
	pending  []os.DirEntry
	subOpen  *os.File
	subDirs  []string
	subIdx   int
	inSub    bool
	skipping bool // inside a line over MaxUsageLineBytes: dropped up to its '\n'
	seen     map[string]bool
	key      func(UsageLine) string
}

// NewSessionTailer follows session's transcript under configDir (a Claude
// config directory: ~/.claude, or CLAUDE_CONFIG_DIR). key dedups lines.
func NewSessionTailer(configDir, session string, key func(UsageLine) string) *SessionTailer {
	return &SessionTailer{configDir: filepath.Clean(configDir), session: session, seen: map[string]bool{}, key: key}
}

// SetFallbackDirs registers additional directories to search for router-created
// private Claude config dirs (e.g. `<home>/.claude-cfg` or `<tmp>/.claude-seed-cfg-*`)
// after direct `projects/` and non-hidden sub-profiles miss.
func (t *SessionTailer) SetFallbackDirs(dirs ...string) {
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, filepath.Clean(d))
		}
	}
	t.fallbackDirs = out
}

// Path is the transcript once found ("" before).
func (t *SessionTailer) Path() string {
	if t.project == "" {
		return ""
	}
	if t.foundDir != "" {
		return filepath.Join(t.foundDir, "projects", t.project, t.session+".jsonl")
	}
	if t.subProfile != "" {
		return filepath.Join(t.configDir, t.subProfile, "projects", t.project, t.session+".jsonl")
	}
	return filepath.Join(t.configDir, "projects", t.project, t.session+".jsonl")
}

// SeekOffset positions the tailer at byte offset n for a resumed
// observation (PR-C2 adoption from a persisted CursorOffset). The next
// Poll still applies the shrink/replacement identity check, so an offset
// past a shorter/rotated transcript, or an absent/unseekable file, falls
// back cleanly to reading from the start; the seen-key dedup keeps lines
// re-read after a conservative offset from counting twice. SeekOffset must
// be called before the tailer's first Poll (the adoption path constructs a
// fresh tailer); Offset is the polling goroutine's own position.
func (t *SessionTailer) SeekOffset(n int64) {
	if n < 0 {
		n = 0
	}
	t.offset = n
	t.skipping = false
	// Drop the last fstat identity so the first Poll re-establishes it;
	// the size comparison still resets when the file is shorter than n.
	t.last = nil
}

// Offset reports the byte position the next Poll reads from. It is read by
// the same goroutine that drives Poll (the job's observation loop).
func (t *SessionTailer) Offset() int64 { return t.offset }

// openConfigDir opens configDir: its parent as it resolves (the node's),
// then configDir itself as a step (no symlink, a directory).
func (t *SessionTailer) openConfigDir() (*os.File, error) {
	return openConfigDirAt(t.configDir)
}

func openConfigDirAt(dir string) (*os.File, error) {
	parent, err := os.OpenFile(filepath.Dir(dir), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return openStep(parent, filepath.Base(dir), true)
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

// findNow is find's clock (tests stop a search at a chosen entry).
var findNow = time.Now

// findBatch is how many entries of projects/ find reads at a time.
const findBatch = 256

// find looks for the transcript under direct `projects/` first, then across
// 1-level non-hidden sub-profile `<subDir>/projects/` directories (e.g.
// `seed-home`), reading each projects/ in batches of findBatch until deadline.
// Security/IO errors on direct `projects/` fail immediately; non-profile or
// symlinked sub-directories outside `configDir` are skipped without reading
// outside `configDir`.
func (t *SessionTailer) find(cfg *os.File, deadline time.Time) (found, searched bool, err error) {
	if !sessionRE.MatchString(t.session) {
		return false, false, fmt.Errorf("transcript: session id %q", t.session)
	}
	done := func(found, searched bool, err error) (bool, bool, error) {
		t.ResetScan()
		return found, searched, err
	}
	if !t.inSub {
		if t.scan == nil {
			projects, err := openStep(cfg, "projects", true)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				t.inSub = true
			case err != nil:
				return false, false, err
			default:
				t.scan, t.pending = projects, nil
			}
		}
		if !t.inSub {
			proj, eof, err := t.scanProjects(deadline)
			if err != nil {
				return done(false, false, err)
			}
			if proj != "" {
				t.subProfile, t.project = "", proj
				return done(true, true, nil)
			}
			if !eof {
				return false, false, nil
			}
			t.scan.Close()
			t.scan, t.pending, t.inSub = nil, nil, true
		}
	}
	if t.subDirs == nil {
		subs, err := listSubProfiles(cfg)
		if err != nil {
			return done(false, false, err)
		}
		t.subDirs = subs
	}
	for t.subIdx < len(t.subDirs) {
		if t.scan == nil {
			if findNow().After(deadline) {
				return false, false, nil
			}
			sub, projects, skip, err := openSubProjects(cfg, t.subDirs[t.subIdx])
			if err != nil {
				return done(false, false, err)
			}
			if skip {
				t.subIdx++
				continue
			}
			t.subOpen, t.scan, t.pending = sub, projects, nil
		}
		proj, eof, err := t.scanProjects(deadline)
		if err != nil {
			return done(false, false, err)
		}
		if proj != "" {
			t.subProfile, t.project = t.subDirs[t.subIdx], proj
			return done(true, true, nil)
		}
		if !eof {
			return false, false, nil
		}
		t.scan.Close()
		t.subOpen.Close()
		t.scan, t.subOpen, t.pending = nil, nil, nil
		t.subIdx++
	}
	if proj, found := t.findFallback(deadline); found {
		t.project = proj
		return done(true, true, nil)
	}
	return done(false, true, nil)
}

func (t *SessionTailer) findFallback(deadline time.Time) (string, bool) {
	for _, root := range t.fallbackDirs {
		if findNow().After(deadline) {
			return "", false
		}
		d, err := openConfigDirAt(root)
		if err != nil {
			continue
		}
		if proj, ok := t.scanConfigDir(d, deadline); ok {
			d.Close()
			t.foundDir = root
			return proj, true
		}
		var proj string
		found := false
		for !found {
			if findNow().After(deadline) {
				break
			}
			ents, rerr := d.ReadDir(findBatch)
			for _, e := range ents {
				if findNow().After(deadline) {
					break
				}
				if !e.IsDir() || !strings.HasPrefix(e.Name(), ".claude-seed-cfg-") {
					continue
				}
				cand := filepath.Join(root, e.Name())
				cd, err := openConfigDirAt(cand)
				if err != nil {
					continue
				}
				p, ok := t.scanConfigDir(cd, deadline)
				cd.Close()
				if ok {
					proj, t.foundDir, found = p, cand, true
					break
				}
			}
			if found || rerr != nil {
				break
			}
		}
		d.Close()
		if found {
			return proj, true
		}
	}
	return "", false
}

func (t *SessionTailer) scanConfigDir(cfg *os.File, deadline time.Time) (string, bool) {
	projects, err := openStep(cfg, "projects", true)
	if err != nil {
		return "", false
	}
	defer projects.Close()
	for !findNow().After(deadline) {
		ents, err := projects.ReadDir(findBatch)
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			f, oerr := t.openIn(projects, e.Name())
			if oerr == nil {
				f.Close()
				return e.Name(), true
			}
		}
		if errors.Is(err, io.EOF) || err != nil {
			break
		}
	}
	return "", false
}

func (t *SessionTailer) scanProjects(deadline time.Time) (string, bool, error) {
	for {
		for len(t.pending) > 0 {
			if findNow().After(deadline) {
				return "", false, nil // kept: the next poll goes on
			}
			e := t.pending[0]
			t.pending = t.pending[1:]
			if !e.IsDir() {
				continue
			}
			f, err := t.openIn(t.scan, e.Name())
			switch {
			case err == nil:
				f.Close()
				return e.Name(), true, nil
			case errors.Is(err, fs.ErrNotExist):
			case errors.Is(err, ErrTranscript) && !errors.Is(err, errNotFile):
				// projects/<p> is no real directory (now): not this one.
			default:
				return "", false, err
			}
		}
		if findNow().After(deadline) {
			return "", false, nil
		}
		ents, err := t.scan.ReadDir(findBatch)
		if errors.Is(err, io.EOF) {
			return "", true, nil
		}
		if err != nil {
			return "", false, err
		}
		t.pending = ents
	}
}

func listSubProfiles(cfg *os.File) ([]string, error) {
	ents, err := cfg.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	subs := make([]string, 0)
	for _, e := range ents {
		name := e.Name()
		if name == "projects" || strings.HasPrefix(name, ".") || !e.IsDir() {
			continue
		}
		subs = append(subs, name)
	}
	slices.Sort(subs)
	return subs, nil
}

func openSubProjects(cfg *os.File, name string) (sub, projects *os.File, skip bool, err error) {
	sub, err = openStep(cfg, name, true)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrTranscript) {
			return nil, nil, true, nil
		}
		return nil, nil, false, err
	}
	projects, err = openStep(sub, "projects", true)
	if err != nil {
		sub.Close()
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrTranscript) {
			return nil, nil, true, nil
		}
		return nil, nil, false, err
	}
	return sub, projects, false, nil
}

// ResetScan lets go of a search under way: the next poll searches from
// direct `projects/` again, so a project passed before the transcript
// appeared in it is looked at again (the drain after the engine exits).
func (t *SessionTailer) ResetScan() {
	if t.scan != nil {
		t.scan.Close()
	}
	if t.subOpen != nil {
		t.subOpen.Close()
	}
	t.scan, t.pending, t.subOpen, t.subDirs, t.subIdx, t.inSub = nil, nil, nil, nil, 0, false
}

// Close lets go of what the tailer holds (it can still poll: a new search
// starts).
func (t *SessionTailer) Close() { t.ResetScan() }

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
	base := cfg
	if t.foundDir != "" {
		fd, err := openConfigDirAt(t.foundDir)
		if err != nil {
			return nil, nil, err
		}
		defer fd.Close()
		base = fd
	} else if t.subProfile != "" {
		sub, err := openStep(cfg, t.subProfile, true)
		if err != nil {
			return nil, nil, err
		}
		defer sub.Close()
		base = sub
	}
	projects, err := openStep(base, "projects", true)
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
// order, at most MaxPollLines (PollLimit with that limit). complete says the transcript was read to
// its end: no error, the offset at its size, nothing left over for want of
// budget or lines (no transcript yet is complete). With drain, a last line without its '\n' at the end is
// read too.
func (t *SessionTailer) Poll(drain bool) (lines []UsageLine, complete bool, err error) {
	return t.PollLimit(drain, MaxPollLines)
}

// PollLimit is Poll returning at most maxLines usage lines, clamped to
// [1, MaxPollLines]: a caller with room for n queued events reads no more
// than n, and the offset stops right after the last line returned.
func (t *SessionTailer) PollLimit(drain bool, maxLines int) (lines []UsageLine, complete bool, err error) {
	maxLines = min(max(maxLines, 1), MaxPollLines)
	cfg, err := t.openConfigDir()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && len(t.fallbackDirs) > 0 {
			deadline := time.Now().Add(MaxPollTime)
			if t.project == "" {
				if proj, found := t.findFallback(deadline); found {
					t.project = proj
				} else {
					t.ResetScan()
					return nil, true, nil
				}
			}
			if t.foundDir != "" {
				cfg, err = openConfigDirAt(t.foundDir)
			}
		}
		if err != nil {
			t.ResetScan()
			if errors.Is(err, fs.ErrNotExist) && t.project == "" {
				return nil, true, nil
			}
			return nil, false, err
		}
	}
	defer cfg.Close()
	deadline := time.Now().Add(MaxPollTime)
	if t.project == "" {
		found, searched, err := t.find(cfg, deadline)
		if err != nil || !found {
			return nil, err == nil && searched, err
		}
	}
	f, fi, err := t.open(cfg)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if fi.Size() < t.offset || (t.last != nil && !os.SameFile(t.last, fi)) {
		// Replaced (shorter, or another file: device and inode): read
		// from its start; seen keeps a line from counting twice.
		t.offset, t.skipping = 0, false
	}
	t.last = fi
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
	// Read one byte past the line cap so a line of exactly MaxUsageLineBytes
	// followed by '\n' is parsed rather than dropped whole.
	buf := make([]byte, min(int64(MaxUsageLineBytes)+1, max(fi.Size()-t.offset, 0)))
	for budget > 0 && time.Now().Before(deadline) && fi.Size() > t.offset {
		if len(out) >= maxLines {
			return out, false, nil
		}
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
			if int64(got) <= MaxUsageLineBytes {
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
		base := t.offset
		for pos := 0; pos <= lastNL; {
			i := bytes.IndexByte(chunk[pos:lastNL+1], '\n')
			add(chunk[pos : pos+i])
			pos += i + 1
			if len(out) >= maxLines {
				t.offset = base + int64(pos) // up to this line's '\n'
				return out, false, nil
			}
		}
		t.offset = base + int64(lastNL) + 1
		if !drain {
			return out, t.offset >= fi.Size(), nil
		}
	}
	return out, t.offset >= fi.Size(), nil
}
