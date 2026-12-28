package targetcache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/thinkseek/spawn-node/cassync"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const MaxCacheBytes = int64(2 << 30)
const MaxEntries = 2
const MaxManifestBytes = 16 << 20
const MaxDepinfoBytes = 4 << 20
const Mode3pRO = "3p-ro"

func Key(wsDir, toolchainID string) (string, bool) {
	lock, err := readLimited(filepath.Join(wsDir, "Cargo.lock"), MaxManifestBytes)
	if err != nil {
		return "", false
	}
	toml, _ := readLimited(filepath.Join(wsDir, "Cargo.toml"), MaxManifestBytes)
	return KeyFromBytes(lock, toml, toolchainID)
}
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
func EntryDir(cacheRoot, key string) string {
	if cacheRoot == "" || !validKey(key) {
		return ""
	}
	return filepath.Join(cacheRoot, key, "target")
}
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
func regular(fi os.FileInfo) bool { return fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular() }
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
func addBytes(total *int64, n int64) error {
	if n < 0 || *total > MaxCacheBytes-n {
		return fmt.Errorf("targetcache: exceeds %d bytes", MaxCacheBytes)
	}
	*total += n
	return nil
}
func frozen(fi os.FileInfo) os.FileMode {
	if fi.Mode()&0o111 != 0 {
		return 0o555
	}
	return 0o444
}
func writable(fi os.FileInfo) os.FileMode { return fi.Mode().Perm() | 0o200 }
func mkdir(p string) error {
	if err := os.MkdirAll(p, 0o755); err != nil {
		return err
	}
	return os.Chmod(p, 0o755)
}
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := openNoFollowRead(src)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	_ = os.Remove(dst)
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	_, err = io.CopyBuffer(out, in, *bp)
	if ce := out.Close(); err == nil {
		err = ce
	}
	if err == nil {
		err = os.Chmod(dst, mode)
	}
	if err == nil {
		_ = os.Chtimes(dst, fi.ModTime(), fi.ModTime())
	}
	if err != nil {
		_ = os.Remove(dst)
	}
	return err
}

var copyBufPool = sync.Pool{New: func() any { b := make([]byte, 128<<10); return &b }}

func walkTree(src, dst string, fn func(p, out string, fi os.FileInfo) error) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		out := filepath.Join(dst, rel)
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("targetcache: symlink %s", p)
		} else if d.IsDir() {
			return mkdir(out)
		} else if !d.Type().IsRegular() {
			return fmt.Errorf("targetcache: special file %s", p)
		} else if fi, err := d.Info(); err != nil {
			return err
		} else {
			return fn(p, out, fi)
		}
	})
}
func copyTree(src, dst string, total *int64, modeOf func(os.FileInfo) os.FileMode) error {
	return walkTree(src, dst, func(p, out string, fi os.FileInfo) error {
		if err := addBytes(total, fi.Size()); err != nil {
			return err
		}
		return copyFile(p, out, modeOf(fi))
	})
}
func copyMarkers(src, dst string) error {
	for _, n := range []string{".rustc_info.json", "CACHEDIR.TAG"} {
		s := filepath.Join(src, n)
		fi, err := os.Lstat(s)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil || !regular(fi) {
			return fmt.Errorf("targetcache: marker %s is not regular", s)
		} else if err := copyFile(s, filepath.Join(dst, n), 0o644); err != nil {
			return err
		}
	}
	return nil
}

const kindFingerprint, kindDeps, kindBuild = 0, 1, 2

func stageEntries(src, dst string, kind int, pkgs, hashes map[string]bool, total *int64) error {
	var ents []fs.DirEntry
	if !realDir(src) {
		return fmt.Errorf("targetcache: %s is not a directory", src)
	} else if err := mkdir(dst); err != nil {
		return err
	} else if ents, err = os.ReadDir(src); err != nil {
		return err
	}
	for _, e := range ents {
		s, d := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("targetcache: symlink %s", s)
		} else if !e.IsDir() && !e.Type().IsRegular() {
			return fmt.Errorf("targetcache: special file %s", s)
		} else if kind == kindDeps && !e.IsDir() {
			strip := false
			if h, ok := depFilenameHash(e.Name()); ok && hashes[h] {
				strip = true
			}
			if pkg, ok := depFilenamePkgHash(e.Name()); ok && (pkgs[pkg] || pkgs[strings.TrimPrefix(pkg, "lib")]) {
				strip = true
			}
			if !strip {
				fi, err := e.Info()
				if err != nil {
					return err
				} else if err := addBytes(total, fi.Size()); err != nil {
					return err
				} else if err := copyFile(s, d, frozen(fi)); err != nil {
					return err
				}
			}
			continue
		} else if kind == kindDeps || !e.IsDir() {
			continue
		} else if pkg, hash, ok := splitPkgHash(e.Name()); !ok || pkgs[pkg] || hashes[hash] {
			if kind == kindFingerprint {
				hashes[hash] = true
			}
			continue
		} else {
			mode := writable
			if kind == kindBuild {
				mode = frozen
			}
			if err := copyTree(s, d, total, mode); err != nil {
				return err
			}
		}
	}
	return nil
}
func Prepare3pRO(srcTarget, stageDir, wsDir string) error {
	if _, err := os.Lstat(stageDir); err == nil {
		if !realDir(stageDir) {
			return fmt.Errorf("targetcache: stage %s is not a directory", stageDir)
		}
		if ents, err := os.ReadDir(stageDir); err != nil || len(ents) != 0 {
			return fmt.Errorf("targetcache: stage %s is not empty", stageDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := mkdir(stageDir); err != nil {
		return err
	}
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
	if err := collectWsHashes(deps, prefixes, hashes); err != nil {
		return err
	}
	dst := filepath.Join(stageDir, "target")
	dstDebug := filepath.Join(dst, "debug")
	if err := mkdir(dstDebug); err != nil {
		return err
	} else if err := copyMarkers(srcTarget, dst); err != nil {
		return err
	}
	var total int64
	for i, name := range []string{".fingerprint", "deps", "build"} {
		src := filepath.Join(debug, name)
		if name != "deps" {
			if _, err := os.Lstat(src); err != nil {
				continue
			}
		}
		if err := stageEntries(src, filepath.Join(dstDebug, name), kindFingerprint+i, pkgs, hashes, &total); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(stageDir, ".mode"), []byte(Mode3pRO+"\n"), 0o644)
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
func depFilenamePkgHash(name string) (string, bool) {
	pkg, _, ok := splitPkgHash(strings.SplitN(name, ".", 2)[0])
	return pkg, ok
}
func lowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

var pkgNameRE, membersRE, quotedRE = regexp.MustCompile(`(?ms)^[ \t]*\[package\][^\n]*\n.*?^[ \t]*name[ \t]*=[ \t]*["']([^"'\n]+)["']`), regexp.MustCompile(`(?ms)^[ \t]*members[ \t]*=[ \t]*\[(.*?)\]`), regexp.MustCompile(`["']([^"'\n]+)["']`)

func workspacePackages(wsDir string) map[string]bool {
	pkgs := map[string]bool{}
	add := func(dir string) {
		b, err := readLimited(filepath.Join(dir, "Cargo.toml"), MaxManifestBytes)
		if err != nil {
			return
		}
		if pkg, _ := manifestFields(string(b)); pkg != "" {
			pkgs[pkg], pkgs[strings.ReplaceAll(pkg, "-", "_")] = true, true
		}
	}
	add(wsDir)
	b, err := readLimited(filepath.Join(wsDir, "Cargo.toml"), MaxManifestBytes)
	if err != nil {
		return pkgs
	}
	_, members := manifestFields(string(b))
	for _, m := range members {
		if pre, ok := strings.CutSuffix(m, "/*"); ok {
			if dir, ok := safeRelDir(wsDir, pre); ok {
				ents, _ := os.ReadDir(dir)
				for _, e := range ents {
					if p := filepath.Join(dir, e.Name()); realDir(p) {
						add(p)
					}
				}
			}
		} else if dir, ok := safeRelDir(wsDir, m); ok && realDir(dir) {
			add(dir)
		}
	}
	workspaceTransitiveClosure(wsDir, pkgs)
	return pkgs
}
func workspaceTransitiveClosure(wsDir string, pkgs map[string]bool) {
	b, err := readLimited(filepath.Join(wsDir, "Cargo.lock"), MaxManifestBytes)
	if err != nil {
		return
	}
	type lockPkg struct {
		name string
		deps []string
	}
	var lock []lockPkg
	inPackage, inDeps := false, false
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "[[package]]" {
			lock = append(lock, lockPkg{})
			inPackage, inDeps = true, false
			continue
		}
		if !inPackage {
			continue
		}
		if strings.HasPrefix(line, "[") && !inDeps {
			inPackage = false
			continue
		}
		cur := &lock[len(lock)-1]
		if inDeps {
			if i := strings.IndexByte(line, ']'); i >= 0 {
				line, inDeps = line[:i], false
			}
			for _, q := range quotedRE.FindAllStringSubmatch(line, -1) {
				if f := strings.Fields(q[1]); len(f) > 0 {
					cur.deps = append(cur.deps, f[0])
				}
			}
			continue
		}
		key, _, _ := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if key == "name" {
			if m := quotedRE.FindStringSubmatch(line); len(m) > 1 {
				cur.name = m[1]
			}
		} else if key == "dependencies" && strings.Contains(line, "[") {
			rest := line[strings.IndexByte(line, '[')+1:]
			if i := strings.IndexByte(rest, ']'); i >= 0 {
				rest = rest[:i]
			} else {
				inDeps = true
			}
			for _, q := range quotedRE.FindAllStringSubmatch(rest, -1) {
				if f := strings.Fields(q[1]); len(f) > 0 {
					cur.deps = append(cur.deps, f[0])
				}
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, p := range lock {
			if p.name == "" || pkgs[p.name] || pkgs[strings.ReplaceAll(p.name, "-", "_")] {
				continue
			}
			for _, d := range p.deps {
				if pkgs[d] || pkgs[strings.ReplaceAll(d, "-", "_")] {
					pkgs[p.name], pkgs[strings.ReplaceAll(p.name, "-", "_")] = true, true
					changed = true
					break
				}
			}
		}
	}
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
		if out = filepath.Join(out, seg); !realDir(out) {
			return "", false
		}
	}
	return out, true
}
func manifestFields(toml string) (pkg string, members []string) {
	if m := pkgNameRE.FindStringSubmatch(toml); m != nil {
		pkg = m[1]
	}
	if m := membersRE.FindStringSubmatch(toml); m != nil {
		for _, q := range quotedRE.FindAllStringSubmatch(m[1], -1) {
			members = append(members, q[1])
		}
	}
	return pkg, members
}
func collectWsHashes(depsDir string, prefixes []string, hashes map[string]bool) error {
	ents, err := os.ReadDir(depsDir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		h, ok := depFilenameHash(e.Name())
		if !ok || !strings.HasSuffix(e.Name(), ".d") {
			continue
		}
		b, err := readLimited(filepath.Join(depsDir, e.Name()), MaxDepinfoBytes)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			var toks []string
			if _, rhs, ok := strings.Cut(line, ": "); ok {
				toks = strings.Fields(rhs)
			} else if strings.HasSuffix(line, ":") {
				toks = strings.Fields(strings.TrimSuffix(line, ":"))
			} else {
				continue
			}
			for _, tok := range toks {
				hit := !strings.HasPrefix(tok, "/")
				for _, pref := range prefixes {
					hit = hit || strings.HasPrefix(tok, pref) && !strings.HasPrefix(tok, pref+"target/")
				}
				if hit {
					hashes[h] = true
				}
			}
		}
	}
	return nil
}
func CommitStaged(cacheRoot, key, stageDir string) (bool, error) {
	if cacheRoot == "" || !validKey(key) {
		return false, errors.New("targetcache: invalid cache root or key")
	}
	if err := checkStageDir(stageDir); err != nil {
		return false, err
	}
	if stageHoldsCache(stageDir, cacheRoot) {
		return false, errors.New("targetcache: stage directory holds the cache root")
	}
	defer RemoveTreeForced(stageDir)
	if err := os.MkdirAll(cacheRoot, 0o755); err != nil {
		return false, err
	}
	lock, locked, err := lockKey(cacheRoot, key, true)
	if err != nil || !locked {
		return false, err
	}
	defer lock.Close()
	dest := filepath.Join(cacheRoot, key)
	if _, err := os.Lstat(dest); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := verifyStaged(stageDir); err != nil {
		return false, err
	}
	if err := os.WriteFile(filepath.Join(stageDir, ".manifest-key"), []byte(key+"\n"), 0o644); err != nil {
		return false, err
	}
	if err = os.Rename(stageDir, dest); isCrossDevice(err) {
		err = commitCopy(cacheRoot, stageDir, dest)
	}
	if err != nil {
		return false, err
	}
	pruneEntries(cacheRoot, key)
	return true, nil
}
func commitCopy(cacheRoot, stageDir, dest string) error {
	local, err := os.MkdirTemp(cacheRoot, ".stage-")
	if err != nil {
		return err
	}
	var total int64
	if err = copyTree(stageDir, local, &total, func(fi os.FileInfo) os.FileMode { return fi.Mode().Perm() }); err == nil {
		err = os.Rename(local, dest)
	}
	if err != nil {
		_ = RemoveTreeForced(local)
	}
	return err
}
func lockKey(cacheRoot, key string, exclusive bool) (*os.File, bool, error) {
	path := filepath.Join(cacheRoot, ".locks", key+".lock")
	if exclusive {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, false, err
		}
	}
	f, err := openLockNoFollow(path, exclusive)
	if err == nil {
		if ok, ferr := tryFlock(f, exclusive); ferr == nil && ok {
			return f, true, nil
		} else if ferr == nil {
			f.Close()
			return nil, false, nil
		} else {
			f.Close()
			err = ferr
		}
	}
	if !exclusive && (errors.Is(err, os.ErrNotExist) || lockIgnored(err)) {
		return nil, true, nil
	}
	return nil, false, err
}

// stageHoldsCache reports whether stageDir is cacheRoot or an ancestor of it.
func stageHoldsCache(stageDir, cacheRoot string) bool {
	a, err := filepath.Abs(stageDir)
	if err != nil {
		return true
	}
	b, err := filepath.Abs(cacheRoot)
	if err != nil {
		return true
	}
	return a == b || strings.HasPrefix(b, a+string(filepath.Separator))
}

func verifyStaged(stageDir string) error {
	if !realDir(stageDir) || !realDir(filepath.Join(stageDir, "target")) {
		return fmt.Errorf("targetcache: invalid stage %s", stageDir)
	} else if mode, err := readLimited(filepath.Join(stageDir, ".mode"), 64); err != nil || strings.TrimSpace(string(mode)) != Mode3pRO {
		return fmt.Errorf("targetcache: stage %s lacks %s mode", stageDir, Mode3pRO)
	}
	var total int64
	return filepath.WalkDir(stageDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("targetcache: non-regular %s", p)
		}
		if info, err := d.Info(); err != nil {
			return err
		} else if err := addBytes(&total, info.Size()); err != nil {
			return err
		} else if rel, _ := filepath.Rel(stageDir, p); (strings.HasPrefix(rel, "target/debug/deps/") || strings.HasPrefix(rel, "target/debug/build/")) && info.Mode().Perm()&0o222 != 0 {
			return fmt.Errorf("targetcache: %s is writable", rel)
		}
		return nil
	})
}
func pruneEntries(cacheRoot, currentKey string) {
	ents, _ := os.ReadDir(cacheRoot)
	mods := map[string]time.Time{}
	var live []string
	for _, e := range ents {
		name, p := e.Name(), filepath.Join(cacheRoot, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if strings.HasPrefix(name, ".stage-") || strings.HasPrefix(name, ".prewarm-") {
			if time.Since(fi.ModTime()) > time.Hour {
				_ = RemoveTreeForced(p)
			}
		} else if !strings.HasPrefix(name, ".") && realDir(p) {
			live, mods[name] = append(live, name), fi.ModTime()
		}
	}
	sort.Slice(live, func(i, j int) bool {
		if a, b := mods[live[i]], mods[live[j]]; !a.Equal(b) {
			return a.After(b)
		}
		return live[i] > live[j]
	})
	for _, name := range live[min(MaxEntries, len(live)):] {
		if name == currentKey {
			continue
		}
		if f, ok, err := lockKey(cacheRoot, name, true); err == nil && ok {
			_ = RemoveTreeForced(filepath.Join(cacheRoot, name))
			if f != nil {
				f.Close()
			}
		}
	}
}

type SeedStats struct {
	Hit                               bool
	Files, Hardlinked, Cloned, Copied int
}

func Seed(cacheRoot, key, dstTarget string) (stats SeedStats, err error) {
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
	lock, ok, err := lockKey(cacheRoot, key, false)
	if err != nil {
		return SeedStats{}, err
	} else if !ok {
		return SeedStats{}, errors.New("targetcache: entry busy")
	}
	if lock != nil {
		defer lock.Close()
	}
	if mode, err := readLimited(filepath.Join(entry, ".mode"), 64); err != nil || strings.TrimSpace(string(mode)) != Mode3pRO {
		return SeedStats{}, fmt.Errorf("targetcache: entry %s lacks %s mode", key, Mode3pRO)
	} else if err := mkdir(dstTarget); err != nil {
		return SeedStats{}, err
	}
	defer func() {
		if err != nil {
			_ = RemoveTreeForced(dstTarget)
			stats = SeedStats{}
		}
	}()
	dfi, _ := os.Lstat(dstTarget)
	cfi, _ := os.Lstat(cached)
	dd, dok := devOf(dfi)
	cd, cok := devOf(cfi)
	sameDev := dok && cok && dd == cd
	if err := mkdir(filepath.Join(dstTarget, "debug")); err != nil {
		return SeedStats{}, err
	} else if err := copyMarkers(cached, dstTarget); err != nil {
		return SeedStats{}, err
	}
	var tasks []copyTask
	for _, sub := range []struct{ name, kind string }{{".fingerprint", "w"}, {"deps", "r"}, {"build", "r"}} {
		src := filepath.Join(cached, "debug", sub.name)
		if fi, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) && sub.name == "build" {
			continue
		} else if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return SeedStats{}, fmt.Errorf("targetcache: %s is not a directory", src)
		} else if err := seedTree(src, filepath.Join(dstTarget, "debug", sub.name), sub.kind, sameDev, &tasks, &stats); err != nil {
			return SeedStats{}, err
		}
	}
	if err := runCopyTasks(tasks, &stats); err != nil {
		return SeedStats{}, err
	}
	stats.Hit = true
	return stats, nil
}

type copyTask struct {
	src, dst string
	mode     os.FileMode
}

func runCopyTasks(tasks []copyTask, stats *SeedStats) error {
	jobs, errs := make(chan copyTask), make(chan error, len(tasks))
	var wg sync.WaitGroup
	for range min(max(runtime.NumCPU(), 1), 8) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if err := copyFile(t.src, t.dst, t.mode); err != nil {
					errs <- err
				}
			}
		}()
	}
	for _, t := range tasks {
		jobs <- t
	}
	close(jobs)
	wg.Wait()
	if len(errs) > 0 {
		return <-errs
	}
	stats.Copied += len(tasks)
	return nil
}
func seedTree(srcDir, dstDir, kind string, sameDev bool, tasks *[]copyTask, stats *SeedStats) error {
	return walkTree(srcDir, dstDir, func(p, out string, fi os.FileInfo) error {
		mode := writable(fi)
		if kind == "r" {
			if fi.Mode().Perm()&0o222 != 0 {
				return fmt.Errorf("targetcache: %s is writable", p)
			}
			mode = frozen(fi)
			if strings.HasSuffix(p, ".d") {
				stats.Files++
				*tasks = append(*tasks, copyTask{p, out, writable(fi)})
				return nil
			}
		}
		if !sameDev {
			mode |= 0o200
		}
		stats.Files++
		if sameDev {
			in, err := openNoFollowRead(p)
			if err != nil {
				return err
			}
			cloned := cassync.CloneFile(in, out)
			in.Close()
			if cloned {
				if err := os.Chmod(out, mode); err != nil {
					return err
				}
				_ = os.Chtimes(out, fi.ModTime(), fi.ModTime())
				stats.Cloned++
				return nil
			}
			// Never hard-link a cached inode into the workspace: an agent
			// able to chmod a seeded file could then mutate the shared cache
			// in place. Fall through to a private copy preserving the frozen
			// mode.
		}
		*tasks = append(*tasks, copyTask{p, out, mode})
		return nil
	})
}
func SeedForWorkspace(cacheRoot, wsDir, toolchainID string) (SeedStats, error) {
	key, ok := Key(wsDir, toolchainID)
	if !ok || cacheRoot == "" {
		return SeedStats{}, nil
	}
	return Seed(cacheRoot, key, filepath.Join(wsDir, "target"))
}
func RemoveTreeForced(root string) error {
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type()&os.ModeSymlink == 0 && d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(root)
}
