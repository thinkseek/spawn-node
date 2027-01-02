package agentexec

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

const (
	// NativeResumeClaudeCapability is the spec versions key advertised when this
	// node can run jailed unattended Claude jobs with isolated per-job HOME
	// native-session capture/restore.
	NativeResumeClaudeCapability = "native-resume-claude"
	NativeResumeVersion          = "1"

	maxNativeFileBytes  = 8 << 20
	maxNativeMetaBytes  = 16 << 10
	maxNativeEntries    = 64
	maxNativeTotalBytes = 128 << 20
	maxNativeAge        = 7 * 24 * time.Hour
	maxNativeProjectLen = 190
)

// Claude Code indexes projects by the sanitized absolute workspace path.
// Longer keys trigger version-dependent truncation/hashing, so we decline them.
var nonAlphaNum = regexp.MustCompile("[^a-zA-Z0-9]")

type nativeMeta struct {
	SessionID     string            `json:"session_id"`
	ContentSHA256 string            `json:"content_sha256"`
	Bytes         int64             `json:"bytes"`
	Scope         string            `json:"scope"`
	NodeID        string            `json:"node_id,omitempty"`
	Repo          string            `json:"repo"`
	Engine        string            `json:"engine"`
	Model         string            `json:"model,omitempty"`
	KeepRoute     string            `json:"keep_route"`
	KeepBaseURL   string            `json:"keep_base_url"`
	KeepModelMap  map[string]string `json:"keep_model_map,omitempty"`
	JobID         string            `json:"job_id"`
	LeaseEpoch    uint64            `json:"lease_epoch"`
	SavedAtUnix   int64             `json:"saved_at_unix"`
}

// nativeStore keeps content-addressed transcripts (<sha256>.jsonl + .meta.json)
// inside the node's private state directory (masked from the jail).
type nativeStore struct {
	dir           string
	mu            sync.Mutex
	maxEntries    int
	maxTotalBytes int64
	maxAge        time.Duration
	now           func() time.Time
}

func newNativeStore(dir string, now func() time.Time) *nativeStore {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &nativeStore{
		dir:           filepath.Clean(dir),
		maxEntries:    maxNativeEntries,
		maxTotalBytes: maxNativeTotalBytes,
		maxAge:        maxNativeAge,
		now:           now,
	}
}

func (ns *nativeStore) save(meta nativeMeta, data []byte) error {
	if !proto.ValidContextDigest(meta.ContentSHA256) {
		return errors.New("invalid content_sha256")
	}
	hexDigest := strings.TrimPrefix(meta.ContentSHA256, "sha256:")
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if err := os.MkdirAll(ns.dir, 0o700); err != nil {
		return err
	}
	if err := writeAtomic0600(filepath.Join(ns.dir, hexDigest+".jsonl"), data); err != nil {
		return err
	}
	if err := writeAtomic0600(filepath.Join(ns.dir, hexDigest+".meta.json"), metaBytes); err != nil {
		_ = os.Remove(filepath.Join(ns.dir, hexDigest+".jsonl"))
		return err
	}
	ns.pruneLocked(hexDigest)
	return nil
}

func (ns *nativeStore) load(contentSHA256 string) (nativeMeta, []byte, error) {
	if !proto.ValidContextDigest(contentSHA256) {
		return nativeMeta{}, nil, errors.New("invalid content_sha256")
	}
	hexDigest := strings.TrimPrefix(contentSHA256, "sha256:")
	ns.mu.Lock()
	defer ns.mu.Unlock()
	d, err := os.Open(ns.dir)
	if err != nil {
		return nativeMeta{}, nil, fmt.Errorf("cache missing: %w", err)
	}
	defer d.Close()
	data, err := readRegularAt(d, hexDigest+".jsonl", maxNativeFileBytes)
	if err != nil {
		return nativeMeta{}, nil, fmt.Errorf("cached transcript: %w", err)
	}
	if got := "sha256:" + proto.SHA256Hex(data); got != contentSHA256 {
		return nativeMeta{}, nil, fmt.Errorf("transcript sha256 mismatch: got %s, want %s", got, contentSHA256)
	}
	rawMeta, err := readRegularAt(d, hexDigest+".meta.json", maxNativeMetaBytes)
	if err != nil {
		return nativeMeta{}, nil, fmt.Errorf("cached metadata: %w", err)
	}
	var meta nativeMeta
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		return nativeMeta{}, nil, fmt.Errorf("cached metadata decode: %w", err)
	}
	if meta.ContentSHA256 != contentSHA256 || meta.Bytes != int64(len(data)) {
		return nativeMeta{}, nil, errors.New("cached metadata digest/size mismatch")
	}
	now := ns.now()
	_ = os.Chtimes(filepath.Join(ns.dir, hexDigest+".jsonl"), now, now)
	_ = os.Chtimes(filepath.Join(ns.dir, hexDigest+".meta.json"), now, now)
	return meta, data, nil
}

func (ns *nativeStore) pruneLocked(keepHex string) {
	ents, err := os.ReadDir(ns.dir)
	if err != nil {
		return
	}
	now := ns.now()
	type item struct {
		hex     string
		modTime time.Time
		size    int64
	}
	haveData := map[string]os.FileInfo{}
	haveMeta := map[string]os.FileInfo{}
	for _, e := range ents {
		name := e.Name()
		fi, err := e.Info()
		if err != nil {
			continue
		}
		switch {
		case strings.HasSuffix(name, ".part"):
			if now.Sub(fi.ModTime()) > time.Hour {
				_ = os.Remove(filepath.Join(ns.dir, name))
			}
		case strings.HasSuffix(name, ".jsonl"):
			haveData[strings.TrimSuffix(name, ".jsonl")] = fi
		case strings.HasSuffix(name, ".meta.json"):
			haveMeta[strings.TrimSuffix(name, ".meta.json")] = fi
		}
	}
	var items []item
	var total int64
	drop := func(h string) {
		_ = os.Remove(filepath.Join(ns.dir, h+".jsonl"))
		_ = os.Remove(filepath.Join(ns.dir, h+".meta.json"))
	}
	for h, df := range haveData {
		mf, ok := haveMeta[h]
		if !ok {
			if h != keepHex {
				drop(h)
			}
			continue
		}
		mt := df.ModTime()
		if mf.ModTime().After(mt) {
			mt = mf.ModTime()
		}
		if h != keepHex && ns.maxAge > 0 && now.Sub(mt) > ns.maxAge {
			drop(h)
			continue
		}
		sz := df.Size() + mf.Size()
		items = append(items, item{hex: h, modTime: mt, size: sz})
		total += sz
	}
	for h := range haveMeta {
		if _, ok := haveData[h]; !ok && h != keepHex {
			drop(h)
		}
	}
	slices.SortFunc(items, func(a, b item) int {
		if c := a.modTime.Compare(b.modTime); c != 0 {
			return c
		}
		return cmp.Compare(a.hex, b.hex)
	})
	for len(items) > 0 && ((ns.maxEntries > 0 && len(items) > ns.maxEntries) || (ns.maxTotalBytes > 0 && total > ns.maxTotalBytes)) {
		idx := 0
		if items[0].hex == keepHex {
			if len(items) == 1 {
				break
			}
			idx = 1
		}
		drop(items[idx].hex)
		total -= items[idx].size
		items = slices.Delete(items, idx, idx+1)
	}
}

func writeAtomic0600(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.part")
	if err != nil {
		return err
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
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return safedir.SyncDir(filepath.Dir(path))
}

func readRegularAt(dir *os.File, name string, maxBytes int64) ([]byte, error) {
	f, err := openFileAt(dir, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxBytes {
		return nil, fmt.Errorf("%s: not a regular file within bounds", name)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return nil, fmt.Errorf("%s: unexpected hard link count %d", name, st.Nlink)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) != fi.Size() {
		return nil, fmt.Errorf("%s: short or oversized read", name)
	}
	return b, nil
}

func isAnthropicKeepLease(l *KeepLease) bool {
	if l == nil {
		return false
	}
	return l.Kind == "claude_proxy" || (l.Kind == "http_proxy" && strings.EqualFold(strings.TrimSpace(l.Protocol), "anthropic"))
}

func (s *r2) nativeProject() string {
	dir := s.dir
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	return nonAlphaNum.ReplaceAllString(filepath.Join(ScratchDir(dir, s.ask.Tier), "ws"), "-")
}

// prepareNative validates native-resume preconditions and, when confirmed
// resume material is requested, verifies and stages it into the job's private
// isolated HOME before launch. Any violation fails closed (refuses the grant).
func (j *Job) prepareNative() error {
	req := j.in.NativeResume
	s := j.r2
	if req == nil || s == nil || s.quotaS != "" {
		return nil
	}
	if !s.unattended || s.jail == nil {
		return errors.New("native_resume requires jailed unattended oneshot")
	}
	if !claudeEngine(j.in.Engine) {
		return fmt.Errorf("native_resume unsupported for engine %q", j.in.Engine)
	}
	if j.in.Workspace == nil || j.in.SnapshotDigest != "" {
		return errors.New("native_resume requires a git workspace without snapshot_digest")
	}
	if j.e.keepSkippedByModelPrefix(j.in.Engine, j.in.Model) {
		j.in.NativeResume = nil
		s.nativeActive, s.restored, s.restoredHex = false, 0, ""
		if j.e.cfg.Logf != nil {
			if m := modelName(j.in.Model); m != "" {
				j.logf("native_resume skipped: model %s bypasses Keep route", m)
			} else {
				j.logf("native_resume skipped: model bypasses Keep route")
			}
		}
		return nil
	}
	if s.keep == nil || s.keep.ephemeralHome == "" || s.keep.ephemeralHome != s.home || !isAnthropicKeepLease(s.keep.lease) {
		return errors.New("native_resume requires an isolated ephemeral Keep claude_proxy HOME")
	}
	if s.configDir != filepath.Join(s.dir, "home", ".claude") {
		return errors.New("native_resume requires isolated .claude config dir")
	}
	proj := s.nativeProject()
	if proj == "" || len(proj) > maxNativeProjectLen {
		return errors.New("native_resume workspace project key exceeds safe bound")
	}
	if j.e.native == nil {
		return errors.New("native_resume unavailable: native session store not configured")
	}
	s.nativeActive = true
	if req.SessionID == "" {
		return nil
	}
	meta, data, err := j.e.native.load(req.ContentSHA256)
	if err != nil {
		return fmt.Errorf("native_resume: %w", err)
	}
	if err := j.verifyNativeMeta(meta, req); err != nil {
		return fmt.Errorf("native_resume: %w", err)
	}
	if err := validateTranscript(data, req.SessionID, "", nil, false); err != nil {
		return fmt.Errorf("native_resume: %w", err)
	}
	dir := filepath.Join(s.configDir, "projects", proj)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("native_resume stage dir: %w", err)
	}
	dst := filepath.Join(dir, req.SessionID+".jsonl")
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		_ = os.Remove(dst)
		return fmt.Errorf("native_resume stage file: %w", err)
	}
	s.session = req.SessionID
	s.restored = int64(len(data))
	s.restoredHex = strings.TrimPrefix(req.ContentSHA256, "sha256:")
	return nil
}

func (j *Job) verifyNativeMeta(meta nativeMeta, req *proto.NativeResumeSpec) error {
	l := j.r2.keep.lease
	switch {
	case meta.SessionID != req.SessionID:
		return errors.New("session_id mismatch")
	case meta.Engine != j.in.Engine:
		return errors.New("engine mismatch")
	case meta.Model != j.in.Model:
		return errors.New("model mismatch")
	case meta.Scope != req.Scope:
		return errors.New("scope mismatch")
	case j.g.NodeID != "" && meta.NodeID != "" && meta.NodeID != j.g.NodeID:
		return errors.New("node_id mismatch")
	case meta.Repo != j.in.Workspace.Repo:
		return errors.New("workspace repo mismatch")
	case meta.KeepRoute != j.e.keepRouteFor(j.in.Engine, j.in.Model):
		return errors.New("keep route mismatch")
	case meta.KeepBaseURL != l.BaseURL:
		return errors.New("keep base_url mismatch")
	case !maps.Equal(meta.KeepModelMap, l.ModelMap):
		return errors.New("keep model_map mismatch")
	case req.SourceJobID != "" && meta.JobID != req.SourceJobID:
		return errors.New("source_job_id mismatch")
	case req.SourceLeaseEpoch != 0 && meta.LeaseEpoch != req.SourceLeaseEpoch:
		return errors.New("source_lease_epoch mismatch")
	}
	return nil
}

// readNativeTranscript walks from the daemon-owned job directory without
// following agent-controlled symlinks and reads the active session JSONL.
func (s *r2) readNativeTranscript() ([]byte, error) {
	d, err := os.Open(s.dir)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"home", ".claude", "projects", s.nativeProject()} {
		next, err := openDirAt(d, name)
		d.Close()
		if err != nil {
			return nil, err
		}
		d = next
	}
	defer d.Close()
	b, err := readRegularAt(d, s.session+".jsonl", maxNativeFileBytes)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) <= s.restored || b[len(b)-1] != '\n' {
		return nil, errors.New("transcript did not grow with newline termination")
	}
	return b, nil
}

func validateTranscript(data []byte, sessionID, model string, modelMap map[string]string, requireTurn bool) error {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return errors.New("transcript empty or missing trailing newline")
	}
	var user, answer bool
	for line := range bytes.Lines(data) {
		var row struct {
			Type      string `json:"type"`
			SessionID string `json:"sessionId"`
			UUID      string `json:"uuid"`
			IsMeta    bool   `json:"isMeta"`
			Message   struct {
				Model string `json:"model"`
				Role  string `json:"role"`
			} `json:"message"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return fmt.Errorf("invalid jsonl line: %w", err)
		}
		if row.SessionID != "" && row.SessionID != sessionID {
			return errors.New("transcript session_id mismatch")
		}
		if row.SessionID != sessionID || row.UUID == "" || row.IsMeta {
			continue
		}
		switch row.Type {
		case "user":
			if row.Message.Role == "user" {
				user = true
			}
		case "assistant":
			if row.Message.Model == "<synthetic>" {
				continue
			}
			if model != "" && row.Message.Model != "" && !modelMatches(row.Message.Model, model, modelMap) {
				return fmt.Errorf("transcript assistant model %q != %q", row.Message.Model, model)
			}
			if user && row.Message.Role == "assistant" {
				answer = true
			}
		}
	}
	if requireTurn && !answer {
		return errors.New("transcript lacks completed user/assistant turn")
	}
	return nil
}

func modelMatches(observed, requested string, modelMap map[string]string) bool {
	if observed == requested {
		return true
	}
	for _, mapped := range modelMap {
		if strings.TrimSpace(mapped) == observed {
			return true
		}
	}
	return false
}

// saveNative captures the isolated-HOME transcript after a clean exit, caches
// it by content sha256 in the node's private native session store, and returns
// the candidate metadata for ResultMeta (never auto-trusted by the node).
func (j *Job) saveNative() *result.NativeSessionCandidate {
	s := j.r2
	if s == nil || !s.nativeActive || j.in.NativeResume == nil || j.e.native == nil || s.keep == nil || s.keep.lease == nil {
		return nil
	}
	data, err := s.readNativeTranscript()
	if err != nil {
		j.logf("native_resume capture skipped: %v", err)
		return nil
	}
	if s.restored > 0 && proto.SHA256Hex(data[:s.restored]) != s.restoredHex {
		j.logf("native_resume capture rejected: restored transcript prefix mutated")
		return nil
	}
	if err := validateTranscript(data[s.restored:], s.session, j.in.Model, s.keep.lease.ModelMap, true); err != nil {
		j.logf("native_resume capture rejected: %v", err)
		return nil
	}
	digest := "sha256:" + proto.SHA256Hex(data)
	meta := nativeMeta{
		SessionID:     s.session,
		ContentSHA256: digest,
		Bytes:         int64(len(data)),
		Scope:         j.in.NativeResume.Scope,
		NodeID:        j.g.NodeID,
		Repo:          j.in.Workspace.Repo,
		Engine:        j.in.Engine,
		Model:         j.in.Model,
		KeepRoute:     j.e.keepRouteFor(j.in.Engine, j.in.Model),
		KeepBaseURL:   s.keep.lease.BaseURL,
		KeepModelMap:  maps.Clone(s.keep.lease.ModelMap),
		JobID:         j.g.JobID,
		LeaseEpoch:    j.g.LeaseEpoch,
		SavedAtUnix:   j.e.cfg.Now().Unix(),
	}
	if err := j.e.native.save(meta, data); err != nil {
		j.logf("native_resume store save failed: %v", err)
		return nil
	}
	return &result.NativeSessionCandidate{
		SessionID:     s.session,
		ContentSHA256: digest,
		Bytes:         int64(len(data)),
		Engine:        j.in.Engine,
		Model:         j.in.Model,
		Scope:         j.in.NativeResume.Scope,
		JobID:         j.g.JobID,
		LeaseEpoch:    j.g.LeaseEpoch,
	}
}
