package rawarchive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	headPrefixLen    = 4096
	liveIdleFlushAge = 15 * time.Second
	maxTrackedFile   = 1 << 30 // 1 GiB safety bound per single file
)

type fileCursor struct {
	Dev          uint64 `json:"dev"`
	Ino          uint64 `json:"ino"`
	Generation   uint64 `json:"generation"`
	SyncedOffset int64  `json:"synced_offset"`
	HeadSHA256   string `json:"head_sha256"`
	HeadLen      int    `json:"head_len"`
	LastSize     int64  `json:"last_size"`
	LastMtimeNs  int64  `json:"last_mtime_ns"`
}

type scanRoot struct {
	path         string
	sourceKind   string
	engine       string
	artifactKind string
	logicalBase  string
	match        func(relPath, base string) bool
}

// ScanOnce discovers raw session files across host interactive, Guardian, engine-home,
// PA archive, local Bridge, and extra configured roots, sealing new bytes incrementally.
func (a *Archiver) ScanOnce(ctx context.Context) int {
	if !a.Enabled() {
		return 0
	}
	roots := a.discoverRoots()
	enqueued := 0
	dirty := false
	seen := make(map[string]struct{})
	complete := true
	for _, root := range roots {
		if ctx.Err() != nil || enqueued >= DefaultMaxSegmentsPerScan {
			complete = false
			break
		}
		n, ch, full := a.scanRoot(ctx, root, DefaultMaxSegmentsPerScan-enqueued, seen)
		enqueued += n
		if ch {
			dirty = true
		}
		if !full {
			complete = false
		}
	}
	if complete && ctx.Err() == nil && a.pruneCursors(seen) {
		dirty = true
	}
	if dirty {
		a.saveCursors()
	}
	return enqueued
}

func (a *Archiver) pruneCursors(seen map[string]struct{}) bool {
	a.cursorMu.Lock()
	defer a.cursorMu.Unlock()
	pruned := false
	for k := range a.cursors {
		if _, ok := seen[k]; !ok {
			delete(a.cursors, k)
			pruned = true
		}
	}
	return pruned
}

func (a *Archiver) discoverRoots() []scanRoot {
	var roots []scanRoot
	seen := map[string]bool{}
	add := func(r scanRoot) {
		clean := filepath.Clean(r.path)
		if clean == "" || clean == "." || seen[clean] {
			return
		}
		fi, err := os.Lstat(clean)
		if err != nil || !fi.IsDir() {
			return
		}
		seen[clean] = true
		r.path = clean
		roots = append(roots, r)
	}

	a.scanMu.RLock()
	engineHomes := a.engineHomes
	guardianWorkDir := a.guardianWorkDir
	guardianEngine := a.guardianEngine
	a.scanMu.RUnlock()

	if !a.opts.SkipDefaultRoots {
		includeHomes := true
		if a.opts.Config != nil && a.opts.Config.IncludeUserHomes != nil {
			includeHomes = *a.opts.Config.IncludeUserHomes
		}
		if includeHomes {
			for _, home := range candidateHomes() {
				add(scanRoot{
					path:         filepath.Join(home, ".claude", "projects"),
					sourceKind:   "claude_cli",
					engine:       "claude",
					artifactKind: "native_transcript",
					logicalBase:  "claude-cli",
					match:        isJSONL,
				})
				add(scanRoot{
					path:         filepath.Join(home, ".codex", "sessions"),
					sourceKind:   "codex_cli",
					engine:       "codex",
					artifactKind: "native_transcript",
					logicalBase:  "codex-cli",
					match:        isJSONL,
				})
				add(scanRoot{
					path:         filepath.Join(home, ".gemini", "antigravity-cli", "brain"),
					sourceKind:   "agy_cli",
					engine:       "agy",
					artifactKind: "native_transcript",
					logicalBase:  "agy-cli",
					match:        isAgyTranscript,
				})
				add(scanRoot{
					path:         filepath.Join(home, ".gemini", "tmp"),
					sourceKind:   "gemini_cli",
					engine:       "gemini",
					artifactKind: "native_transcript",
					logicalBase:  "gemini-cli",
					match:        isGeminiTranscript,
				})
				// T3 Code Claude profiles (~/.t3/*/projects)
				if matches, _ := filepath.Glob(filepath.Join(home, ".t3", "*", "projects")); len(matches) > 0 {
					for _, m := range matches {
						profile := filepath.Base(filepath.Dir(m))
						add(scanRoot{
							path:         m,
							sourceKind:   "t3_code",
							engine:       "claude",
							artifactKind: "native_transcript",
							logicalBase:  "t3/" + profile,
							match:        isJSONL,
						})
					}
				}
				// T3 Code Antigravity / Agy full transcripts
				add(scanRoot{
					path:         filepath.Join(home, ".t3", "userdata", "providers", "antigravity"),
					sourceKind:   "t3_code",
					engine:       "agy",
					artifactKind: "native_transcript",
					logicalBase:  "t3/antigravity",
					match:        isAgyTranscript,
				})
				// Local Spawn Bridge transcripts under standard home
				add(scanRoot{
					path:         filepath.Join(home, ".local", "share", "spawn-rsi", "ws", ".transcripts"),
					sourceKind:   "spawn_bridge",
					engine:       "other",
					artifactKind: "native_transcript",
					logicalBase:  "spawn-bridge",
					match:        isJSONL,
				})
				// PA state archive under standard home
				add(scanRoot{
					path:         filepath.Join(home, ".local", "share", "pa", "archive"),
					sourceKind:   "pa_wal",
					engine:       "pa",
					artifactKind: "pa_wal",
					logicalBase:  "pa",
					match:        isPAArchiveFile,
				})
			}
			// Standard N252 / desktop data-mount locations when present on the host
			add(scanRoot{
				path:         "/data01/pa-state/archive",
				sourceKind:   "pa_wal",
				engine:       "pa",
				artifactKind: "pa_wal",
				logicalBase:  "pa",
				match:        isPAArchiveFile,
			})
			add(scanRoot{
				path:         "/data/spawn-rsi/ws/.transcripts",
				sourceKind:   "spawn_bridge",
				engine:       "other",
				artifactKind: "native_transcript",
				logicalBase:  "spawn-bridge",
				match:        isJSONL,
			})
		}

		// Configured static engine homes + node root agy-homes + Guardian
		for key, dir := range engineHomes {
			eng := strings.SplitN(key, ":", 2)[0]
			add(scanRoot{
				path:         dir,
				sourceKind:   "spawn_remote_job",
				engine:       eng,
				artifactKind: "native_transcript",
				logicalBase:  "engine-homes/" + sanitizeToken(key, eng),
				match:        matchForEngine(eng),
			})
		}
		if a.opts.NodeRoot != "" {
			add(scanRoot{
				path:         filepath.Join(a.opts.NodeRoot, "agy-homes"),
				sourceKind:   "spawn_remote_job",
				engine:       "agy",
				artifactKind: "native_transcript",
				logicalBase:  "agy-homes",
				match:        isAgyTranscript,
			})
		}
		if guardianWorkDir != "" {
			eng := guardianEngine
			if eng == "" {
				eng = "claude"
			}
			add(scanRoot{
				path:         guardianWorkDir,
				sourceKind:   "guardian",
				engine:       eng,
				artifactKind: "native_transcript",
				logicalBase:  "guardian",
				match:        matchForEngine(eng),
			})
		}
	}

	if a.opts.Config != nil {
		for _, extra := range a.opts.Config.ExtraRoots {
			sk := extra.SourceKind
			if sk == "" {
				sk = "other"
			}
			eng := extra.Engine
			if eng == "" {
				eng = "other"
			}
			add(scanRoot{
				path:         extra.Path,
				sourceKind:   sk,
				engine:       eng,
				artifactKind: "native_transcript",
				logicalBase:  "extra/" + sanitizeToken(filepath.Base(extra.Path), "root"),
				match:        isJSONLOrMedia,
			})
		}
	}
	return roots
}

func (a *Archiver) scanRoot(ctx context.Context, root scanRoot, budget int, seen map[string]struct{}) (int, bool, bool) {
	rh, err := os.OpenRoot(root.path)
	if err != nil {
		return 0, false, false
	}
	defer rh.Close()
	enqueued := 0
	dirty := false
	complete := true
	_ = filepath.WalkDir(root.path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil || enqueued >= budget {
			if ctx.Err() != nil || enqueued >= budget {
				complete = false
				return fs.SkipAll
			}
			complete = false
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "target" {
				return fs.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(root.path, p)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if !root.match(relSlash, d.Name()) {
			return nil
		}
		// Skip compact truncated transcript.jsonl when verbatim transcript_full.jsonl exists beside it.
		if d.Name() == "transcript.jsonl" {
			if _, serr := os.Lstat(filepath.Join(filepath.Dir(p), "transcript_full.jsonl")); serr == nil {
				return nil
			}
		}
		n, changed := a.syncFile(rh, root, p, relSlash, budget-enqueued, seen)
		enqueued += n
		if changed {
			dirty = true
		}
		return nil
	})
	return enqueued, dirty, complete
}

func (a *Archiver) syncFile(rh *os.Root, root scanRoot, fullPath, relSlash string, budget int, seen map[string]struct{}) (int, bool) {
	fi, err := os.Lstat(fullPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return 0, false
	}
	keyHash := sha256.Sum256([]byte(root.sourceKind + "\x00" + fullPath))
	sessionKey := root.sourceKind + ":" + hex.EncodeToString(keyHash[:16])
	if seen != nil {
		seen[sessionKey] = struct{}{}
	}
	size := fi.Size()
	if size <= 0 || size > maxTrackedFile {
		return 0, false
	}
	mtimeNs := fi.ModTime().UnixNano()
	dev, ino := statDevIno(fi)

	a.cursorMu.Lock()
	cur, had := a.cursors[sessionKey]
	a.cursorMu.Unlock()

	if had && cur.Dev == dev && cur.Ino == ino && cur.LastSize == size && cur.LastMtimeNs == mtimeNs && cur.SyncedOffset >= size {
		return 0, false
	}

	f, ffi, err := openRegularInRoot(rh, relSlash, maxTrackedFile)
	if err != nil || !os.SameFile(fi, ffi) {
		return 0, false
	}
	defer f.Close()

	headLen := min(size, int64(headPrefixLen))
	headBuf := make([]byte, headLen)
	if _, err := io.ReadFull(f, headBuf); err != nil {
		return 0, false
	}
	headSum := sha256.Sum256(headBuf)
	headHex := hex.EncodeToString(headSum[:])

	gen := cur.Generation
	offset := cur.SyncedOffset
	headChanged := false
	if had && cur.HeadSHA256 != "" {
		if cur.HeadLen > 0 {
			// Compare only the previously hashed prefix so an in-place
			// rewrite that grows a small file past headPrefixLen still
			// detects the changed prefix.
			if size < int64(cur.HeadLen) {
				headChanged = true
			} else if cur.HeadLen <= len(headBuf) {
				prefixSum := sha256.Sum256(headBuf[:cur.HeadLen])
				headChanged = hex.EncodeToString(prefixSum[:]) != cur.HeadSHA256
			}
		} else if (cur.SyncedOffset >= headPrefixLen && cur.HeadSHA256 != headHex) ||
			(cur.SyncedOffset < headPrefixLen && size == cur.SyncedOffset && cur.HeadSHA256 != headHex) {
			// Legacy cursor persisted before head_len existed.
			headChanged = true
		}
	}
	if !had {
		gen = 0
		offset = 0
	} else if cur.Dev != dev || cur.Ino != ino || size < cur.SyncedOffset || headChanged {
		// Truncated, rewritten, or rotated inode: bump generation and archive from 0 so old bytes are preserved.
		gen = cur.Generation + 1
		offset = 0
	}
	if offset >= size {
		return 0, false
	}

	// Determine effective end offset: for actively written JSONL (< 15s), stop at last '\n'.
	endLimit := size
	isJSONLFile := strings.HasSuffix(strings.ToLower(fullPath), ".jsonl")
	idle := time.Since(fi.ModTime()) >= liveIdleFlushAge

	srcKind := root.sourceKind
	artKind := root.artifactKind
	if srcKind == "pa_wal" && (strings.Contains(relSlash, "phone-agent") || strings.HasPrefix(relSlash, "screenshots/")) {
		srcKind = "pa_phone"
		artKind = "pa_phone_trace"
	}
	eng := root.engine
	if srcKind == "spawn_bridge" {
		if parts := strings.Split(relSlash, "/"); len(parts) > 1 {
			eng = sanitizeToken(parts[0], "other")
		}
	}

	nativeID := inferNativeSessionID(relSlash)
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, false
	}
	chunkBuf := make([]byte, min(endLimit-offset, int64(DefaultSegmentPlainBytes)))
	enqueued := 0
	for offset < endLimit && enqueued < budget {
		want := min(endLimit-offset, int64(len(chunkBuf)))
		n, rerr := io.ReadFull(f, chunkBuf[:want])
		if n == 0 || (rerr != nil && rerr != io.EOF && rerr != io.ErrUnexpectedEOF) {
			break
		}
		chunk := chunkBuf[:n]
		partialTail := false
		if isJSONLFile && !idle && offset+int64(n) == endLimit {
			if nl := bytes.LastIndexByte(chunk, '\n'); nl >= 0 {
				if nl+1 < n {
					partialTail = true
				}
				chunk = chunk[:nl+1]
			} else {
				// Partial active line with no newline yet; wait until newline or idle.
				break
			}
		}
		if len(chunk) == 0 {
			break
		}
		in := SegmentInput{
			SourceKind:      srcKind,
			Engine:          eng,
			ArtifactKind:    artKind,
			SessionKey:      sessionKey,
			LogicalPath:     root.logicalBase + "/" + relSlash,
			NativeSessionID: nativeID,
			Generation:      gen,
			ByteOffset:      uint64(offset),
			CapturedAtMs:    uint64(time.Now().UnixMilli()),
		}
		if err := a.EnqueuePlaintext(in, chunk); err != nil {
			a.logf("rawarchive: enqueue %s: %v", fullPath, err)
			break
		}
		offset += int64(len(chunk))
		enqueued++
		if partialTail {
			break
		}
	}
	if enqueued == 0 {
		return 0, false
	}
	a.cursorMu.Lock()
	a.cursors[sessionKey] = fileCursor{
		Dev:          dev,
		Ino:          ino,
		Generation:   gen,
		SyncedOffset: offset,
		HeadSHA256:   headHex,
		HeadLen:      int(headLen),
		LastSize:     size,
		LastMtimeNs:  mtimeNs,
	}
	a.cursorMu.Unlock()
	return enqueued, true
}

func (a *Archiver) loadCursors() {
	raw, err := os.ReadFile(a.cursorPath)
	if err != nil {
		return
	}
	var loaded map[string]fileCursor
	if json.Unmarshal(raw, &loaded) == nil && loaded != nil {
		a.cursorMu.Lock()
		a.cursors = loaded
		a.cursorMu.Unlock()
	}
}

func (a *Archiver) saveCursors() {
	a.cursorMu.Lock()
	snap := make(map[string]fileCursor, len(a.cursors))
	for k, v := range a.cursors {
		snap[k] = v
	}
	a.cursorMu.Unlock()
	b, err := json.Marshal(snap)
	if err != nil {
		return
	}
	_ = writeFileAtomic0600(a.cursorPath, b)
}

func candidateHomes() []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = filepath.Clean(strings.TrimSpace(h))
		if h == "" || h == "." || h == "/" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		add(u.HomeDir)
	}
	if h := os.Getenv("HOME"); h != "" {
		add(h)
	}
	return out
}

func statDevIno(fi os.FileInfo) (uint64, uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev), uint64(st.Ino)
	}
	return 0, 0
}

func isJSONL(_ string, base string) bool {
	return strings.HasSuffix(strings.ToLower(base), ".jsonl")
}

func isAgyTranscript(_ string, base string) bool {
	return base == "transcript_full.jsonl" || base == "transcript.jsonl"
}

func isGeminiTranscript(rel, base string) bool {
	low := strings.ToLower(base)
	return (strings.HasSuffix(low, ".jsonl") || (strings.HasPrefix(low, "session-") && strings.HasSuffix(low, ".json"))) &&
		strings.Contains(rel, "chats/")
}

func isPAArchiveFile(_ string, base string) bool {
	low := strings.ToLower(base)
	return strings.HasSuffix(low, ".jsonl") || strings.HasSuffix(low, ".png")
}

func isJSONLOrMedia(_ string, base string) bool {
	low := strings.ToLower(base)
	return strings.HasSuffix(low, ".jsonl") || strings.HasSuffix(low, ".json") || strings.HasSuffix(low, ".png")
}

func matchForEngine(engine string) func(rel, base string) bool {
	switch engine {
	case "agy":
		return isAgyTranscript
	case "gemini":
		return isGeminiTranscript
	default:
		return isJSONL
	}
}

func inferNativeSessionID(relSlash string) string {
	base := filepath.Base(relSlash)
	if base == "transcript_full.jsonl" || base == "transcript.jsonl" {
		parts := strings.Split(relSlash, "/")
		for i := len(parts) - 2; i >= 0; i-- {
			if parts[i] != ".system_generated" && parts[i] != "logs" && parts[i] != "" {
				return parts[i]
			}
		}
	}
	if stem, ok := strings.CutSuffix(base, ".jsonl"); ok {
		return stem
	}
	return ""
}
