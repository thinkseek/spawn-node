package targetcache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/cassync"
)

const (
	MaxCacheBytes    = int64(2 << 30)
	MaxEntries       = 2
	MaxManifestBytes = 16 << 20
	MaxDepinfoBytes  = 4 << 20
	Mode3pRO         = "3p-ro"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func catch(err *error) {
	if r := recover(); r != nil {
		if e, ok := r.(error); ok {
			*err = e
		} else {
			panic(r)
		}
	}
}

// Key is the cache key of wsDir under toolchainID.
func Key(wsDir, toolchainID string) (string, bool) {
	lock, err := readLimited(filepath.Join(wsDir, "Cargo.lock"), MaxManifestBytes)
	if err != nil {
		return "", false
	}
	toml, err := readLimited(filepath.Join(wsDir, "Cargo.toml"), MaxManifestBytes)
	if err != nil {
		return "", false
	}
	return KeyFromBytes(lock, toml, toolchainID)
}

// KeyFromBytes hashes Cargo.lock and Cargo.toml with platform and toolchain.
func KeyFromBytes(lock, toml []byte, toolchainID string) (string, bool) {
	if lock == nil || toml == nil || len(lock) > MaxManifestBytes || len(toml) > MaxManifestBytes {
		return "", false
	}
	h := sha256.New()
	h.Write([]byte("spawn-target-cache-v1\x00" + runtime.GOOS + "/" + runtime.GOARCH + "\x00" + toolchainID + "\x00"))
	h.Write(lock)
	h.Write([]byte{0})
	h.Write(toml)
	return hex.EncodeToString(h.Sum(nil))[:32], true
}

// EntryDir is the seeded target/ directory of cache entry key.
func EntryDir(cacheRoot, key string) string {
	if cacheRoot == "" || !validKey(key) {
		return ""
	}
	return filepath.Join(cacheRoot, key, "target")
}

// Has reports whether key has a complete 3p-ro entry.
func Has(cacheRoot, key string) bool {
	if cacheRoot == "" || !validKey(key) {
		return false
	}
	entry := filepath.Join(cacheRoot, key)
	b, err := readLimited(filepath.Join(entry, ".mode"), 64)
	return err == nil && strings.TrimSpace(string(b)) == Mode3pRO && realDir(entry) && realDir(filepath.Join(entry, "target"))
}

func validKey(k string) bool {
	return k != "" && len(k) <= 128 && k[0] != '.' && !strings.ContainsAny(k, "/\x00")
}

func realDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir()
}

func regular(fi os.FileInfo) bool {
	return fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular()
}

func readLimited(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil || !regular(fi) || fi.Size() > max {
		return nil, errors.New("targetcache: not a regular file within limit")
	}
	f, err := openNoFollowRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("targetcache: unreadable or too large")
	}
	return b, nil
}

func addBytes(total *int64, n int64) {
	if n < 0 || *total > MaxCacheBytes-n {
		panic(fmt.Errorf("targetcache: exceeds %d bytes", MaxCacheBytes))
	}
	*total += n
}

func frozen(fi os.FileInfo) os.FileMode {
	if fi.Mode()&0o111 != 0 {
		return 0o555
	}
	return 0o444
}

func writable(fi os.FileInfo) os.FileMode { return fi.Mode().Perm() | 0o200 }

func mkdir(p string) {
	must(os.MkdirAll(p, 0o755))
	must(os.Chmod(p, 0o755))
}

func copyFile(src, dst string, mode os.FileMode) {
	in, err := openNoFollowRead(src)
	must(err)
	defer in.Close()
	_ = os.Remove(dst)
	if cassync.CloneFile(in, dst) {
		must(os.Chmod(dst, mode))
		return
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	must(err)
	_, err = io.Copy(out, in)
	if ce := out.Close(); err == nil {
		err = ce
	}
	if err != nil {
		_ = os.Remove(dst)
		panic(err)
	}
	must(os.Chmod(dst, mode))
}

func copyTree(src, dst string, total *int64, modeOf func(os.FileInfo) os.FileMode) {
	if !realDir(src) {
		panic(fmt.Errorf("targetcache: %s is not a directory", src))
	}
	mkdir(dst)
	ents, err := os.ReadDir(src)
	must(err)
	for _, e := range ents {
		s, d := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			panic(fmt.Errorf("targetcache: symlink %s", s))
		}
		if e.IsDir() {
			copyTree(s, d, total, modeOf)
			continue
		}
		if !e.Type().IsRegular() {
			panic(fmt.Errorf("targetcache: special file %s", s))
		}
		fi, err := e.Info()
		must(err)
		addBytes(total, fi.Size())
		copyFile(s, d, modeOf(fi))
	}
}

const (
	kindFingerprint = iota
	kindDeps
	kindBuild
)

func stageEntries(src, dst string, kind int, pkgs, hashes map[string]bool, total *int64) {
	if !realDir(src) {
		panic(fmt.Errorf("targetcache: %s is not a directory", src))
	}
	mkdir(dst)
	ents, err := os.ReadDir(src)
	must(err)
	for _, e := range ents {
		s, d := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			panic(fmt.Errorf("targetcache: symlink %s", s))
		}
		if kind == kindDeps {
			if e.IsDir() {
				continue
			}
			if !e.Type().IsRegular() {
				panic(fmt.Errorf("targetcache: special file %s", s))
			}
			if h, ok := depFilenameHash(e.Name()); !ok || hashes[h] {
				continue
			}
			fi, err := e.Info()
			must(err)
			addBytes(total, fi.Size())
			copyFile(s, d, frozen(fi))
			continue
		}
		if !e.IsDir() {
			if e.Type().IsRegular() {
				continue
			}
			panic(fmt.Errorf("targetcache: special file %s", s))
		}
		pkg, hash, ok := splitPkgHash(e.Name())
		if !ok || pkgs[pkg] || hashes[hash] {
			if kind == kindFingerprint {
				hashes[hash] = true
			}
			continue
		}
		mode := writable
		if kind == kindBuild {
			mode = frozen
		}
		copyTree(s, d, total, mode)
	}
}

// Prepare3pRO stages third-party artifacts, stripping workspace crates/hashes.
func Prepare3pRO(srcTarget, stageDir, wsDir string) (err error) {
	defer catch(&err)
	prepStageDir(stageDir)
	debug, deps := filepath.Join(srcTarget, "debug"), filepath.Join(srcTarget, "debug", "deps")
	for _, d := range []string{srcTarget, debug, deps} {
		if !realDir(d) {
			return fmt.Errorf("targetcache: %s is not a directory", d)
		}
	}
	pkgs := workspacePackages(wsDir)
	hashes := map[string]bool{}
	prefixes := []string{filepath.Clean(wsDir) + "/"}
	if r, err := filepath.EvalSymlinks(wsDir); err == nil && filepath.Clean(r)+"/" != prefixes[0] {
		prefixes = append(prefixes, filepath.Clean(r)+"/")
	}
	collectWsHashes(deps, prefixes, hashes)
	dst := filepath.Join(stageDir, "target")
	dstDebug := filepath.Join(dst, "debug")
	mkdir(dstDebug)
	var total int64
	for _, n := range []string{".rustc_info.json", "CACHEDIR.TAG"} {
		p := filepath.Join(srcTarget, n)
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !regular(fi) {
			return fmt.Errorf("targetcache: marker %s is not regular", p)
		}
		copyFile(p, filepath.Join(dst, n), 0o644)
	}
	if fp := filepath.Join(debug, ".fingerprint"); exists(fp) {
		stageEntries(fp, filepath.Join(dstDebug, ".fingerprint"), kindFingerprint, pkgs, hashes, &total)
	}
	stageEntries(deps, filepath.Join(dstDebug, "deps"), kindDeps, pkgs, hashes, &total)
	if build := filepath.Join(debug, "build"); exists(build) {
		stageEntries(build, filepath.Join(dstDebug, "build"), kindBuild, pkgs, hashes, &total)
	}
	must(os.WriteFile(filepath.Join(stageDir, ".mode"), []byte(Mode3pRO+"\n"), 0o644))
	key, _ := Key(wsDir, "")
	must(os.WriteFile(filepath.Join(stageDir, ".manifest-key"), []byte(key+"\n"), 0o644))
	return nil
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func prepStageDir(stageDir string) {
	if _, err := os.Lstat(stageDir); err == nil {
		if !realDir(stageDir) {
			panic(fmt.Errorf("targetcache: stage %s is not a directory", stageDir))
		}
		ents, err := os.ReadDir(stageDir)
		must(err)
		if len(ents) != 0 {
			panic(fmt.Errorf("targetcache: stage %s is not empty", stageDir))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		panic(err)
	}
	mkdir(stageDir)
}

func splitPkgHash(name string) (string, string, bool) {
	i := strings.LastIndexByte(name, '-')
	if i <= 0 || len(name)-i-1 != 16 || !lowerHex(name[i+1:]) {
		return "", "", false
	}
	return name[:i], name[i+1:], true
}

func depFilenameHash(name string) (string, bool) {
	_, h, ok := splitPkgHash(strings.SplitN(name, ".", 2)[0])
	return h, ok
}

func lowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func touchesWorkspace(text string, prefixes []string) bool {
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rhs := line
		if _, rest, ok := strings.Cut(line, ": "); ok {
			rhs = rest
		} else if strings.HasSuffix(line, ":") {
			rhs = strings.TrimSuffix(line, ":")
		}
		for _, tok := range strings.Fields(rhs) {
			if tok != "" && !strings.HasPrefix(tok, "/") {
				return true
			}
			for _, p := range prefixes {
				if strings.HasPrefix(tok, p) && !strings.HasPrefix(tok, p+"target/") {
					return true
				}
			}
		}
	}
	return false
}

func collectWsHashes(depsDir string, prefixes []string, hashes map[string]bool) {
	ents, err := os.ReadDir(depsDir)
	must(err)
	for _, e := range ents {
		p := filepath.Join(depsDir, e.Name())
		fi, err := os.Lstat(p)
		if !strings.HasSuffix(e.Name(), ".d") || err != nil || !regular(fi) || fi.Size() > MaxDepinfoBytes {
			continue
		}
		b, err := readLimited(p, MaxDepinfoBytes)
		if err == nil && touchesWorkspace(string(b), prefixes) {
			if h, ok := depFilenameHash(e.Name()); ok {
				hashes[h] = true
			}
		}
	}
}

func workspacePackages(wsDir string) map[string]bool {
	pkgs := map[string]bool{}
	add := func(dir string) string {
		b, err := readLimited(filepath.Join(dir, "Cargo.toml"), MaxManifestBytes)
		if err != nil {
			return ""
		}
		pkg, _ := parseManifest(string(b))
		if pkg != "" {
			pkgs[pkg], pkgs[strings.ReplaceAll(pkg, "-", "_")] = true, true
		}
		return pkg
	}
	add(wsDir)
	root, err := readLimited(filepath.Join(wsDir, "Cargo.toml"), MaxManifestBytes)
	if err != nil {
		return pkgs
	}
	_, members := parseManifest(string(root))
	for _, m := range members {
		if pre, ok := strings.CutSuffix(m, "/*"); ok {
			dir, ok := safeRelDir(wsDir, pre)
			if !ok {
				continue
			}
			ents, _ := os.ReadDir(dir)
			for _, e := range ents {
				if p := filepath.Join(dir, e.Name()); realDir(p) {
					add(p)
				}
			}
		} else if dir, ok := safeRelDir(wsDir, m); ok && realDir(dir) {
			add(dir)
		}
	}
	return pkgs
}

func safeRelDir(wsDir, rel string) (string, bool) {
	if rel == "" || strings.HasPrefix(rel, "/") {
		return "", false
	}
	out := wsDir
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || seg == ".git" {
			return "", false
		}
		out = filepath.Join(out, seg)
		if fi, err := os.Lstat(out); err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return "", false
		}
	}
	return out, true
}

func parseManifest(toml string) (pkg string, members []string) {
	section, in, buf := "", false, ""
	for _, raw := range strings.Split(toml, "\n") {
		line := tomlLine(raw)
		if !in && strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if in {
			buf += " " + line
			in = !strings.Contains(line, "]")
			continue
		}
		key, val, isKV := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !isKV {
			continue
		}
		if section == "package" && pkg == "" && key == "name" {
			if q := quotes(val); len(q) > 0 {
				pkg = q[0]
			}
		} else if section == "workspace" && key == "members" {
			buf, in = val, !strings.Contains(val, "]")
		}
	}
	return pkg, quotes(buf)
}

func tomlLine(raw string) string {
	var q byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if q != 0 {
			if c == q && !(q == '"' && i > 0 && raw[i-1] == '\\') {
				q = 0
			}
		} else if c == '"' || c == '\'' {
			q = c
		} else if c == '#' {
			raw = raw[:i]
			break
		}
	}
	return strings.TrimSpace(raw)
}

func quotes(s string) []string {
	var out []string
	for {
		i := strings.IndexAny(s, "\"'")
		if i < 0 {
			return out
		}
		rest := s[i+1:]
		j := strings.IndexByte(rest, s[i])
		if j < 0 {
			return out
		}
		out, s = append(out, rest[:j]), rest[j+1:]
	}
}

// CommitStaged re-verifies and publishes stageDir as cacheRoot/key.
func CommitStaged(cacheRoot, key, stageDir string) (ok bool, err error) {
	defer RemoveTreeForced(stageDir)
	defer catch(&err)
	if cacheRoot == "" || !validKey(key) {
		return false, errors.New("targetcache: invalid cache root or key")
	}
	must(os.MkdirAll(cacheRoot, 0o755))
	lock, locked := lockKey(cacheRoot, key, true, true)
	if !locked {
		return false, nil
	}
	defer lock.Close()
	dest := filepath.Join(cacheRoot, key)
	if _, err := os.Lstat(dest); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	verifyStaged(stageDir)
	must(os.Rename(stageDir, dest))
	pruneEntries(cacheRoot, key)
	return true, nil
}

func lockKey(cacheRoot, key string, exclusive, create bool) (*os.File, bool) {
	path := filepath.Join(cacheRoot, ".locks", key+".lock")
	if create {
		must(os.MkdirAll(filepath.Dir(path), 0o755))
	}
	f, err := openLockNoFollow(path)
	if errors.Is(err, os.ErrNotExist) && !create {
		return nil, false
	}
	must(err)
	ok, ferr := tryFlock(f, exclusive)
	must(ferr)
	if !ok {
		f.Close()
		return nil, false
	}
	return f, true
}

func verifyStaged(stageDir string) {
	if !realDir(stageDir) || !realDir(filepath.Join(stageDir, "target")) {
		panic(fmt.Errorf("targetcache: invalid stage %s", stageDir))
	}
	if mode, err := readLimited(filepath.Join(stageDir, ".mode"), 64); err != nil || strings.TrimSpace(string(mode)) != Mode3pRO {
		panic(fmt.Errorf("targetcache: stage %s lacks %s mode", stageDir, Mode3pRO))
	}
	var total int64
	must(filepath.WalkDir(stageDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("targetcache: non-regular %s", p)
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		addBytes(&total, fi.Size())
		if rel, _ := filepath.Rel(stageDir, p); (strings.HasPrefix(rel, "target/debug/deps/") || strings.HasPrefix(rel, "target/debug/build/")) && fi.Mode().Perm()&0o222 != 0 {
			return fmt.Errorf("targetcache: %s is writable", rel)
		}
		return nil
	}))
}

func pruneEntries(cacheRoot, currentKey string) {
	ents, err := os.ReadDir(cacheRoot)
	if err != nil {
		return
	}
	type live struct {
		name string
		mod  time.Time
	}
	var liveEnts []live
	for _, e := range ents {
		name, p := e.Name(), filepath.Join(cacheRoot, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if strings.HasPrefix(name, ".stage-") {
			if time.Since(fi.ModTime()) > time.Hour {
				_ = RemoveTreeForced(p)
			}
			continue
		}
		if !strings.HasPrefix(name, ".") && realDir(p) {
			liveEnts = append(liveEnts, live{name, fi.ModTime()})
		}
	}
	sort.Slice(liveEnts, func(i, j int) bool {
		if c := liveEnts[i].mod.Compare(liveEnts[j].mod); c != 0 {
			return c > 0
		}
		return liveEnts[i].name > liveEnts[j].name
	})
	for _, l := range liveEnts[min(MaxEntries, len(liveEnts)):] {
		if l.name == currentKey {
			continue
		}
		if f, ok := lockKey(cacheRoot, l.name, true, true); ok {
			_ = RemoveTreeForced(filepath.Join(cacheRoot, l.name))
			f.Close()
		}
	}
}

// SeedStats reports what Seed materialized.
type SeedStats struct {
	Hit        bool
	Files      int
	Hardlinked int
	Cloned     int
	Copied     int
}

// Seed materializes cacheRoot/key into an absent dstTarget.
func Seed(cacheRoot, key, dstTarget string) (stats SeedStats, err error) {
	defer func() {
		if r := recover(); r != nil {
			_ = RemoveTreeForced(dstTarget)
			stats = SeedStats{}
			if e, ok := r.(error); ok {
				err = e
			} else {
				panic(r)
			}
		}
	}()
	if cacheRoot == "" || !validKey(key) || dstTarget == "" {
		return stats, nil
	}
	if _, err := os.Lstat(dstTarget); err == nil {
		return stats, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return stats, err
	}
	entry := filepath.Join(cacheRoot, key)
	cached := filepath.Join(entry, "target")
	if !realDir(entry) || !realDir(cached) {
		return stats, nil
	}
	lock, ok := lockKey(cacheRoot, key, false, true)
	if !ok {
		return stats, errors.New("targetcache: entry busy")
	}
	defer lock.Close()
	if _, err := os.Lstat(dstTarget); err == nil {
		return stats, nil
	}
	if mode, err := readLimited(filepath.Join(entry, ".mode"), 64); err != nil || strings.TrimSpace(string(mode)) != Mode3pRO {
		return stats, fmt.Errorf("targetcache: entry %s lacks %s mode", key, Mode3pRO)
	}
	seedInto(cached, dstTarget, &stats)
	stats.Hit = true
	return stats, nil
}

func seedInto(cached, dst string, stats *SeedStats) {
	must(os.MkdirAll(filepath.Dir(dst), 0o755))
	mkdir(dst)
	dfi, _ := os.Lstat(dst)
	cfi, _ := os.Lstat(cached)
	dd, dok := devOf(dfi)
	cd, cok := devOf(cfi)
	sameDev := dok && cok && dd == cd
	mkdir(filepath.Join(dst, "debug"))
	for _, n := range []string{".rustc_info.json", "CACHEDIR.TAG"} {
		s := filepath.Join(cached, n)
		fi, err := os.Lstat(s)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !regular(fi) {
			panic(fmt.Errorf("targetcache: marker %s is not regular", s))
		}
		copyFile(s, filepath.Join(dst, n), 0o644)
	}
	var tasks []copyTask
	for _, sub := range []struct{ name, kind string }{{".fingerprint", "w"}, {"deps", "r"}, {"build", "r"}} {
		src := filepath.Join(cached, "debug", sub.name)
		fi, err := os.Lstat(src)
		if errors.Is(err, os.ErrNotExist) && sub.name == "build" {
			continue
		}
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			panic(fmt.Errorf("targetcache: %s is not a directory", src))
		}
		seedTree(src, filepath.Join(dst, "debug", sub.name), sub.kind, sameDev, &tasks, stats)
	}
	must(runCopyTasks(tasks, stats))
}

type copyTask struct {
	src, dst string
	mode     os.FileMode
}

func seedTree(srcDir, dstDir, kind string, sameDev bool, tasks *[]copyTask, stats *SeedStats) {
	mkdir(dstDir)
	ents, err := os.ReadDir(srcDir)
	must(err)
	for _, e := range ents {
		s, d := filepath.Join(srcDir, e.Name()), filepath.Join(dstDir, e.Name())
		fi, err := os.Lstat(s)
		must(err)
		if fi.Mode()&os.ModeSymlink != 0 {
			panic(fmt.Errorf("targetcache: symlink %s", s))
		}
		if fi.IsDir() {
			seedTree(s, d, kind, sameDev, tasks, stats)
			continue
		}
		if !fi.Mode().IsRegular() {
			panic(fmt.Errorf("targetcache: special file %s", s))
		}
		mode := writable(fi)
		if kind == "r" {
			if fi.Mode().Perm()&0o222 != 0 {
				panic(fmt.Errorf("targetcache: %s is writable", s))
			}
			mode = frozen(fi)
		}
		stats.Files++
		if sameDev {
			in, err := openNoFollowRead(s)
			must(err)
			cloned := cassync.CloneFile(in, d)
			in.Close()
			if cloned {
				must(os.Chmod(d, mode))
				stats.Cloned++
				continue
			}
			if err := os.Link(s, d); err == nil {
				stats.Hardlinked++
				continue
			}
		}
		*tasks = append(*tasks, copyTask{s, d, mode})
	}
}

var copyBufPool = sync.Pool{New: func() any {
	b := make([]byte, 128<<10)
	return &b
}}

func runCopyTasks(tasks []copyTask, stats *SeedStats) error {
	if len(tasks) == 0 {
		return nil
	}
	jobs := make(chan copyTask)
	errs := make(chan error, len(tasks))
	var wg sync.WaitGroup
	var copied atomic.Int64
	for range min(max(runtime.NumCPU(), 1), 8) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if err := copyBuffered(t); err != nil {
					errs <- err
				} else {
					copied.Add(1)
				}
			}
		}()
	}
	for _, t := range tasks {
		jobs <- t
	}
	close(jobs)
	wg.Wait()
	close(errs)
	for err := range errs {
		return err
	}
	stats.Copied += int(copied.Load())
	return nil
}

func copyBuffered(t copyTask) error {
	in, err := openNoFollowRead(t.src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(t.dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	bp := copyBufPool.Get().(*[]byte)
	_, err = io.CopyBuffer(out, in, *bp)
	copyBufPool.Put(bp)
	if ce := out.Close(); err == nil {
		err = ce
	}
	if err == nil {
		err = os.Chmod(t.dst, t.mode)
	}
	if err != nil {
		_ = os.Remove(t.dst)
	}
	return err
}

// SeedForWorkspace seeds wsDir/target from its cache entry.
func SeedForWorkspace(cacheRoot, wsDir, toolchainID string) (SeedStats, error) {
	key, ok := Key(wsDir, toolchainID)
	if !ok || cacheRoot == "" {
		return SeedStats{}, nil
	}
	return Seed(cacheRoot, key, filepath.Join(wsDir, "target"))
}

// RemoveTreeForced removes root chmod-ing only non-symlink dirs/files.
func RemoveTreeForced(root string) (err error) {
	defer catch(&err)
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil && fi.Mode().Perm()&0o222 == 0 {
				_ = os.Chmod(p, 0o600)
			}
		}
		return nil
	})
	return os.RemoveAll(root)
}
