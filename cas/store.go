package cas

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Marker is the store's marker file (the existing CAS_MARKER).
const Marker = ".spawn-cas"

const markerContent = "spawn-cas v1\n"

// Sentinel errors for fail-closed CAS path and file-type validation.
var (
	ErrNotPlain   = errors.New("cas: symlink or non-regular file refused")
	ErrPathEscape = errors.New("cas: path escapes store root")
)

// PutResult reports the stored object location and deduplication outcome.
type PutResult struct {
	Path    string
	Digest  Digest
	Size    int64
	Deduped bool
}

// Namespaces of the node's store and their LRU quotas (section 10.3).
const (
	NSArtifacts = "artifacts"
	NSBaseCache = "base-cache"
)

// DefaultQuotas are the per-namespace byte quotas.
var DefaultQuotas = map[string]int64{
	NSArtifacts: 20 << 30,
	NSBaseCache: 50 << 30,
}

// NonGateDefaultQuotas are the per-namespace byte quotas when a node offers
// zero gate_sandbox capacity (e.g., local control/agent-only hosts).
var NonGateDefaultQuotas = map[string]int64{
	NSArtifacts: 256 << 20,
	NSBaseCache: 0,
}

var ioBufPool = sync.Pool{
	New: func() any { return new([64 << 10]byte) },
}

func isValidName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	c := s[0]
	if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c = s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

func checkDigestAlgo(d Digest) error {
	switch d.Algo {
	case SHA256:
		return nil
	case BLAKE3:
		return ErrAlgoUnavailable
	}
	return fmt.Errorf("cas: algorithm %q", d.Algo)
}

func isCleanAbsUnix(p string) bool {
	if filepath.Separator != '/' || len(p) < 2 || p[0] != '/' || p[len(p)-1] == '/' {
		return false
	}
	for i := 1; i < len(p); {
		slash := strings.IndexByte(p[i:], '/')
		var seg string
		if slash < 0 {
			seg = p[i:]
			i = len(p)
		} else {
			seg = p[i : i+slash]
			i += slash + 1
		}
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// Store is one spawn-cas root.
type Store struct {
	Root string
	// Now is the clock of access records (tests replace it).
	Now func() time.Time

	// pinMu orders Pin against GC: GC holds it from reading the pins to its
	// last eviction, so a pin either is read by that pass or is written
	// after it, never in between (a pin that returned protects its objects
	// from every later pass; one written while GC runs waits for it, and
	// the caller then finds an evicted object missing and fetches it).
	pinMu sync.Mutex
	// afterPinned (tests) runs in GC right after the pins were read.
	afterPinned func()
}

func isValidDigestLayout(d Digest) bool {
	return (d.Algo == SHA256 || d.Algo == BLAKE3) && len(d.Hex) == 64
}

func ensurePlainDir(path string, perm os.FileMode) error {
	fi, err := os.Lstat(path)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%w: %s", ErrNotPlain, path)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(path)
	if parent != path {
		if err := ensurePlainDir(parent, perm); err != nil {
			return err
		}
	}
	if err := os.Mkdir(path, perm); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err = os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: %s", ErrNotPlain, path)
	}
	return nil
}

func verifyNoSymlinkUnderRoot(root, target string) error {
	if isCleanAbsUnix(root) && isCleanAbsUnix(target) && (target == root || (len(target) > len(root) && target[len(root)] == '/' && strings.HasPrefix(target, root))) {
		rfi, err := os.Lstat(root)
		if err != nil {
			return err
		}
		if rfi.Mode()&os.ModeSymlink != 0 || !rfi.IsDir() {
			return fmt.Errorf("%w: %s", ErrNotPlain, root)
		}
		if target == root {
			return nil
		}
		for pos := len(root) + 1; pos < len(target); {
			slash := strings.IndexByte(target[pos:], '/')
			end := len(target)
			if slash >= 0 {
				end = pos + slash
			}
			cur := target[:end]
			fi, err := os.Lstat(cur)
			if err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %s", ErrNotPlain, cur)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if slash < 0 {
				break
			}
			pos = end + 1
		}
		return nil
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	rfi, err := os.Lstat(absRoot)
	if err != nil {
		return err
	}
	if rfi.Mode()&os.ModeSymlink != 0 || !rfi.IsDir() {
		return fmt.Errorf("%w: %s", ErrNotPlain, absRoot)
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPathEscape, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: %s", ErrPathEscape, target)
	}
	if rel == "." {
		return nil
	}
	sep := string(filepath.Separator)
	cur := absRoot
	for rest := rel; rest != ""; {
		var seg string
		seg, rest, _ = strings.Cut(rest, sep)
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrNotPlain, cur)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Open creates the layout under root (0700) if needed.
func Open(root string) (*Store, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("%w: empty store root", ErrPathEscape)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(absRoot); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s", ErrNotPlain, absRoot)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return nil, err
	}
	for _, d := range []string{"objects", "chunk-index", "pins", "access", "tmp"} {
		if err := ensurePlainDir(filepath.Join(absRoot, d), 0o700); err != nil {
			return nil, err
		}
	}
	m := filepath.Join(absRoot, Marker)
	fi, err := os.Lstat(m)
	switch {
	case err == nil:
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("cas: %s is not a plain regular file", m)
		}
		f, err := openRegularNoFollow(m)
		if err != nil {
			return nil, err
		}
		b, rerr := io.ReadAll(io.LimitReader(f, int64(len(markerContent)+1)))
		_ = f.Close()
		if rerr != nil {
			return nil, rerr
		}
		if !bytes.Equal(b, []byte(markerContent)) {
			return nil, fmt.Errorf("cas: %s has unexpected marker content", m)
		}
	case errors.Is(err, os.ErrNotExist):
		if err := os.WriteFile(m, []byte(markerContent), 0o600); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	return &Store{Root: absRoot, Now: time.Now}, nil
}

// Path is where the object d lives (whether or not it exists).
func (s *Store) Path(d Digest) string {
	if isCleanAbsUnix(s.Root) && isValidDigestLayout(d) && strings.IndexByte(d.Hex, '/') < 0 && strings.IndexByte(d.Hex, '.') < 0 {
		return s.Root + "/objects/" + d.Algo + "/" + d.Hex[:2] + "/" + d.Hex
	}
	return filepath.Join(s.Root, "objects", d.Algo, digestShard(d.Hex), d.Hex)
}

// digestShard returns the two-hex shard directory, never panicking on a
// short or empty digest hex.
func digestShard(hexStr string) string {
	if len(hexStr) < 2 {
		return hexStr
	}
	return hexStr[:2]
}

func (s *Store) accessPath(ns string, d Digest) string {
	if isCleanAbsUnix(s.Root) && isValidName(ns) && isValidDigestLayout(d) && strings.IndexByte(d.Hex, '/') < 0 && strings.IndexByte(d.Hex, '.') < 0 {
		return s.Root + "/access/" + ns + "/" + d.Algo + "/" + d.Hex
	}
	return filepath.Join(s.Root, "access", ns, d.Algo, d.Hex)
}

// PartialPath is the resumable download of d in tmp/.
func (s *Store) PartialPath(d Digest) string {
	return filepath.Join(s.Root, "tmp", d.Algo+"-"+d.Hex+".part")
}

// Has reports whether the object exists as a plain regular file under the store
// without following symlinks.
func (s *Store) Has(d Digest) bool {
	if !isValidDigestLayout(d) {
		return false
	}
	p := s.Path(d)
	if err := verifyNoSymlinkUnderRoot(s.Root, p); err != nil {
		return false
	}
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular()
}

func (s *Store) hasChunkIndex(d Digest) bool {
	if len(d.Hex) < 2 {
		return false
	}
	p := filepath.Join(s.Root, "chunk-index", d.Algo, d.Hex[:2], d.Hex)
	if err := verifyNoSymlinkUnderRoot(s.Root, p); err != nil {
		return false
	}
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular()
}

// OpenObject opens an existing stored object read-only using O_NOFOLLOW and
// verifying no path component under Root is a symlink.
func (s *Store) OpenObject(d Digest) (*os.File, error) {
	if !isValidDigestLayout(d) {
		return nil, fmt.Errorf("%w: invalid digest %q", ErrPathEscape, d.String())
	}
	p := s.Path(d)
	if err := verifyNoSymlinkUnderRoot(s.Root, p); err != nil {
		return nil, err
	}
	return openRegularNoFollow(p)
}

// Verify re-hashes the stored object opened with O_NOFOLLOW.
func (s *Store) Verify(d Digest) error {
	f, err := s.OpenObject(d)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = verifyReader(f, d)
	return err
}

func checkSumMatch(sum []byte, d Digest) error {
	if len(sum)*2 <= 128 {
		var hexBuf [128]byte
		hexN := hex.Encode(hexBuf[:], sum)
		if string(hexBuf[:hexN]) != d.Hex {
			return &MismatchError{Want: d, Got: string(hexBuf[:hexN])}
		}
		return nil
	}
	if got := hex.EncodeToString(sum); got != d.Hex {
		return &MismatchError{Want: d, Got: got}
	}
	return nil
}

func verifyReader(r io.Reader, d Digest) (int64, error) {
	h, err := d.NewHash()
	if err != nil {
		return 0, err
	}
	bp := ioBufPool.Get().(*[64 << 10]byte)
	n, err := io.CopyBuffer(h, r, bp[:])
	ioBufPool.Put(bp)
	if err != nil {
		return n, err
	}
	var sumBuf [64]byte
	return n, checkSumMatch(h.Sum(sumBuf[:0]), d)
}

// Touch records a use of d in namespace ns (the LRU clock is the store's,
// not atime), refusing symlinks under access/.
func (s *Store) Touch(ns string, d Digest) error {
	if !isValidName(ns) {
		return fmt.Errorf("cas: namespace %q", ns)
	}
	if !isValidDigestLayout(d) {
		return fmt.Errorf("cas: digest %q", d.String())
	}
	p := s.accessPath(ns, d)
	if err := verifyNoSymlinkUnderRoot(s.Root, p); err != nil {
		return err
	}
	if err := ensurePlainDir(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := openTouchNoFollow(p)
	if err != nil {
		return err
	}
	if cerr := f.Close(); cerr != nil {
		return cerr
	}
	now := s.Now()
	return os.Chtimes(p, now, now)
}

// TempFile creates a file in tmp/.
func (s *Store) TempFile(pattern string) (*os.File, error) {
	tmpDir := filepath.Join(s.Root, "tmp")
	if err := ensurePlainDir(tmpDir, 0o700); err != nil {
		return nil, err
	}
	return os.CreateTemp(tmpDir, pattern)
}

func (s *Store) verifyTmpPath(tmpPath string) error {
	if isCleanAbsUnix(s.Root) && isCleanAbsUnix(tmpPath) && len(tmpPath) > len(s.Root)+5 && strings.HasPrefix(tmpPath, s.Root) && tmpPath[len(s.Root):len(s.Root)+5] == "/tmp/" {
		return verifyNoSymlinkUnderRoot(s.Root, tmpPath)
	}
	tmpRoot := filepath.Join(s.Root, "tmp")
	absTmpRoot, err := filepath.Abs(tmpRoot)
	if err != nil {
		return err
	}
	absTmp, err := filepath.Abs(tmpPath)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absTmpRoot, absTmp)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPathEscape, err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: tmp file %s outside %s", ErrPathEscape, tmpPath, absTmpRoot)
	}
	return verifyNoSymlinkUnderRoot(s.Root, absTmp)
}

// CommitWithStats verifies tmpPath against want with O_NOFOLLOW, deduplicates
// if already stored validly on disk, and records access in ns.
func (s *Store) CommitWithStats(ns, tmpPath string, want Digest) (PutResult, error) {
	if !isValidName(ns) {
		return PutResult{}, fmt.Errorf("cas: namespace %q", ns)
	}
	if !isValidDigestLayout(want) {
		return PutResult{}, fmt.Errorf("cas: invalid digest %q", want.String())
	}
	if err := s.verifyTmpPath(tmpPath); err != nil {
		return PutResult{}, err
	}
	f, err := openRegularNoFollow(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return PutResult{}, err
	}
	n, verr := verifyReader(f, want)
	if verr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return PutResult{}, verr
	}
	return s.commitVerifiedFile(ns, f, tmpPath, want, n)
}

func (s *Store) commitVerifiedFile(ns string, f *os.File, tmpPath string, want Digest, n int64) (PutResult, error) {
	committed := false
	fClosed := false
	closeF := func() {
		if !fClosed {
			fClosed = true
			_ = f.Close()
		}
	}
	defer func() {
		closeF()
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	dst := s.Path(want)
	if err := verifyNoSymlinkUnderRoot(s.Root, dst); err != nil {
		return PutResult{}, err
	}
	if err := ensurePlainDir(filepath.Dir(dst), 0o700); err != nil {
		return PutResult{}, err
	}
	if existing, err := openRegularNoFollow(dst); err == nil {
		existingSize, exErr := verifyReader(existing, want)
		_ = existing.Close()
		if exErr == nil {
			closeF()
			_ = os.Remove(tmpPath)
			committed = true
			if terr := s.Touch(ns, want); terr != nil {
				return PutResult{}, terr
			}
			return PutResult{Path: dst, Digest: want, Size: existingSize, Deduped: true}, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return PutResult{}, err
	}
	if err := f.Chmod(0o444); err != nil {
		return PutResult{}, err
	}
	fStat, err := f.Stat()
	if err != nil {
		return PutResult{}, err
	}
	if err := verifyNoSymlinkUnderRoot(s.Root, tmpPath); err != nil {
		return PutResult{}, err
	}
	tmpLfi, err := os.Lstat(tmpPath)
	if err != nil {
		return PutResult{}, err
	}
	if tmpLfi.Mode()&os.ModeSymlink != 0 || !tmpLfi.Mode().IsRegular() || !os.SameFile(fStat, tmpLfi) {
		return PutResult{}, fmt.Errorf("%w: %s", ErrNotPlain, tmpPath)
	}
	if err := verifyNoSymlinkUnderRoot(s.Root, dst); err != nil {
		return PutResult{}, err
	}
	if dstLfi, err := os.Lstat(dst); err == nil {
		if dstLfi.Mode()&os.ModeSymlink != 0 || !dstLfi.Mode().IsRegular() {
			return PutResult{}, fmt.Errorf("%w: %s", ErrNotPlain, dst)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return PutResult{}, err
	}
	closeF()
	if err := os.Rename(tmpPath, dst); err != nil {
		return PutResult{}, err
	}
	committed = true
	if err := s.Touch(ns, want); err != nil {
		return PutResult{}, err
	}
	return PutResult{Path: dst, Digest: want, Size: n, Deduped: false}, nil
}

// PutWithStats stores r under want and reports byte count and deduplication hit.
func (s *Store) PutWithStats(ns string, r io.Reader, want Digest) (PutResult, error) {
	if err := checkDigestAlgo(want); err != nil {
		return PutResult{}, err
	}
	if !isValidName(ns) {
		return PutResult{}, fmt.Errorf("cas: namespace %q", ns)
	}
	if !isValidDigestLayout(want) {
		return PutResult{}, fmt.Errorf("cas: invalid digest %q", want.String())
	}
	p := s.Path(want)
	if verifyNoSymlinkUnderRoot(s.Root, p) == nil {
		if existing, err := openRegularNoFollow(p); err == nil {
			size, verr := verifyReader(existing, want)
			_ = existing.Close()
			if verr == nil {
				if err := s.Touch(ns, want); err != nil {
					return PutResult{}, err
				}
				return PutResult{Path: p, Digest: want, Size: size, Deduped: true}, nil
			}
			// Corrupt or wrong-content object: fall through to the
			// temp-file + atomic rename path that replaces it.
		}
	}
	h, err := want.NewHash()
	if err != nil {
		return PutResult{}, err
	}
	f, err := s.TempFile("put-*")
	if err != nil {
		return PutResult{}, err
	}
	tmpPath := f.Name()
	bp := ioBufPool.Get().(*[64 << 10]byte)
	n, werr := io.CopyBuffer(io.MultiWriter(f, h), r, bp[:])
	ioBufPool.Put(bp)
	if werr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return PutResult{}, werr
	}
	var sumBuf [64]byte
	if merr := checkSumMatch(h.Sum(sumBuf[:0]), want); merr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return PutResult{}, merr
	}
	return s.commitVerifiedFile(ns, f, tmpPath, want, n)
}

// PutBytes stores b under its sha256 digest.
func (s *Store) PutBytes(ns string, b []byte) (Digest, error) {
	res, err := s.PutBytesWithStats(ns, b)
	return res.Digest, err
}

// PutBytesWithStats stores b under its sha256 digest and reports PutResult.
func (s *Store) PutBytesWithStats(ns string, b []byte) (PutResult, error) {
	d := SHA256Of(b)
	return s.PutWithStats(ns, bytes.NewReader(b), d)
}

// openPlainDirRoot opens base and walks parts through os.Root, refusing a
// symlink or non-directory at every component and checking each opened
// directory is the inode lstat observed. Missing components are created when
// create is true.
func openPlainDirRoot(base string, create bool, parts ...string) (*os.Root, error) {
	fi, err := os.Lstat(base)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("%w: %s", ErrNotPlain, base)
	}
	cur, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	for i, part := range parts {
		display := filepath.Join(append([]string{base}, parts[:i+1]...)...)
		fi, err := cur.Lstat(part)
		if errors.Is(err, os.ErrNotExist) && create {
			if merr := cur.Mkdir(part, 0o700); merr != nil && !errors.Is(merr, os.ErrExist) {
				cur.Close()
				return nil, merr
			}
			fi, err = cur.Lstat(part)
		}
		if err != nil {
			cur.Close()
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			cur.Close()
			return nil, fmt.Errorf("%w: %s", ErrNotPlain, display)
		}
		next, err := cur.OpenRoot(part)
		if err != nil {
			cur.Close()
			if errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %s", ErrNotPlain, display)
		}
		nfi, serr := next.Stat(".")
		if serr != nil || !os.SameFile(fi, nfi) {
			next.Close()
			cur.Close()
			return nil, fmt.Errorf("%w: %s", ErrNotPlain, display)
		}
		cur.Close()
		cur = next
	}
	return cur, nil
}

func createRootTempFile(dir *os.Root, prefix string) (*os.File, string, error) {
	for range 100 {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		name := prefix + hex.EncodeToString(rnd[:])
		f, err := dir.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, name, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("cas: could not create temp pin file")
}

// Pin writes pins/<owner>/<name>: one digest per line (tmp + rename). It
// never interleaves with a GC pass (see pinMu).
func (s *Store) Pin(owner, name string, ds []Digest) error {
	if !isValidName(owner) || !isValidName(name) {
		return fmt.Errorf("cas: pin %q/%q: bad name", owner, name)
	}
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	var b strings.Builder
	for _, d := range ds {
		if d.IsZero() {
			continue
		}
		b.WriteString(d.String() + "\n")
	}
	dir, err := openPlainDirRoot(s.Root, true, "pins", owner)
	if err != nil {
		return err
	}
	defer dir.Close()
	target := filepath.Join(s.Root, "pins", owner, name)
	if fi, err := dir.Lstat(name); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrNotPlain, target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, tmpName, err := createRootTempFile(dir, ".pin-")
	if err != nil {
		return err
	}
	cleanup := func() { _ = dir.Remove(tmpName) }
	_, werr := f.WriteString(b.String())
	cerr := f.Close()
	if werr != nil || cerr != nil {
		cleanup()
		return errors.Join(werr, cerr)
	}
	if err := dir.Rename(tmpName, name); err != nil {
		cleanup()
		return err
	}
	return nil
}

// Unpin removes pins/<owner>/<name>; a missing pin is not an error.
func (s *Store) Unpin(owner, name string) error {
	if !isValidName(owner) || !isValidName(name) {
		return fmt.Errorf("cas: pin %q/%q: bad name", owner, name)
	}
	dir, err := openPlainDirRoot(s.Root, false, "pins", owner)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer dir.Close()
	target := filepath.Join(s.Root, "pins", owner, name)
	if fi, err := dir.Lstat(name); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrNotPlain, target)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		return nil
	} else {
		return err
	}
	err = dir.Remove(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// PinNames lists the pin names of owner.
func (s *Store) PinNames(owner string) []string {
	if !isValidName(owner) {
		return nil
	}
	dir := filepath.Join(s.Root, "pins", owner)
	if err := verifyNoSymlinkUnderRoot(s.Root, dir); err != nil {
		return nil
	}
	fi, err := os.Lstat(dir)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		out = append(out, e.Name())
	}
	return out
}

// Pinned is every digest named by any pin file. Unreadable lines are
// ignored (a torn pin file pins less, never more than it says).
func (s *Store) Pinned() (map[Digest]bool, error) {
	out := map[Digest]bool{}
	pinsDir := filepath.Join(s.Root, "pins")
	if err := verifyNoSymlinkUnderRoot(s.Root, pinsDir); err != nil {
		return out, err
	}
	fi, err := os.Lstat(pinsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return out, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return out, fmt.Errorf("%w: %s", ErrNotPlain, pinsDir)
	}
	err = filepath.WalkDir(pinsDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrNotPlain, p)
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		if err := verifyNoSymlinkUnderRoot(s.Root, p); err != nil {
			return err
		}
		f, err := openRegularNoFollow(p)
		if err != nil {
			if errors.Is(err, ErrNotPlain) {
				return err
			}
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if dg, err := ParseDigest(strings.TrimSpace(sc.Text())); err == nil {
				out[dg] = true
			}
		}
		return nil
	})
	return out, err
}

// GCReport is what one GC pass did.
type GCReport struct {
	Evicted      []Digest
	FreedBytes   int64
	KeptPinned   int
	StaleTmp     int
	NamespaceUse map[string]int64 // bytes after the pass
}

type accessRec struct {
	d    Digest
	path string
	at   time.Time
	size int64
}

// TmpMaxAge is how long an abandoned file in tmp/ (an interrupted write or
// a partial download nobody resumed) is kept.
const TmpMaxAge = 7 * 24 * time.Hour

// GC is crash-only LRU eviction per namespace (section 10.3): within each
// namespace over its quota, the least recently used unpinned objects are
// deleted, object first and access record second, until the namespace fits.
// A pinned object is never deleted, including one pinned while the pass
// runs (Pin waits for it). Old files in tmp/ go too.
func (s *Store) GC(quotas map[string]int64) (GCReport, error) {
	rep := GCReport{NamespaceUse: map[string]int64{}}
	if err := s.evict(quotas, &rep); err != nil {
		return rep, err
	}
	tmpDir := filepath.Join(s.Root, "tmp")
	if err := verifyNoSymlinkUnderRoot(s.Root, tmpDir); err != nil {
		return rep, err
	}
	tfi, terr := os.Lstat(tmpDir)
	if terr != nil {
		if errors.Is(terr, os.ErrNotExist) {
			return rep, nil
		}
		return rep, terr
	}
	if tfi.Mode()&os.ModeSymlink != 0 || !tfi.IsDir() {
		return rep, fmt.Errorf("%w: %s", ErrNotPlain, tmpDir)
	}
	tmps, err := os.ReadDir(tmpDir)
	if err != nil {
		return rep, err
	}
	for _, e := range tmps {
		if e.Type()&os.ModeSymlink != 0 {
			return rep, fmt.Errorf("%w: %s", ErrNotPlain, filepath.Join(tmpDir, e.Name()))
		}
		fi, err := e.Info()
		if err == nil && s.Now().Sub(fi.ModTime()) > TmpMaxAge {
			if os.RemoveAll(filepath.Join(tmpDir, e.Name())) == nil {
				rep.StaleTmp++
			}
		}
	}
	return rep, nil
}

// evict is GC's LRU part, under pinMu from reading the pins to the last
// removal.
func (s *Store) evict(quotas map[string]int64, rep *GCReport) error {
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	pinned, err := s.Pinned()
	if err != nil {
		return err
	}
	if s.afterPinned != nil {
		s.afterPinned()
	}
	accessDir := filepath.Join(s.Root, "access")
	if err := verifyNoSymlinkUnderRoot(s.Root, accessDir); err != nil {
		return err
	}
	afi, aerr := os.Lstat(accessDir)
	if aerr != nil {
		if errors.Is(aerr, os.ErrNotExist) {
			return nil
		}
		return aerr
	}
	if afi.Mode()&os.ModeSymlink != 0 || !afi.IsDir() {
		return fmt.Errorf("%w: %s", ErrNotPlain, accessDir)
	}
	nss, err := os.ReadDir(accessDir)
	if err != nil {
		return err
	}
	for _, nsEnt := range nss {
		nsPath := filepath.Join(accessDir, nsEnt.Name())
		if nsEnt.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrNotPlain, nsPath)
		}
		if !nsEnt.IsDir() {
			continue
		}
		ns := nsEnt.Name()
		var recs []accessRec
		var total int64
		root := nsPath
		if err := verifyNoSymlinkUnderRoot(s.Root, root); err != nil {
			return err
		}
		werr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				return err
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %s", ErrNotPlain, p)
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("%w: %s", ErrNotPlain, p)
			}
			if err := verifyNoSymlinkUnderRoot(s.Root, p); err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			algo, h, _ := strings.Cut(filepath.ToSlash(rel), "/")
			dg, perr := ParseDigest(algo + ":" + h)
			if perr != nil {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			objPath := s.Path(dg)
			if err := verifyNoSymlinkUnderRoot(s.Root, objPath); err != nil {
				return err
			}
			ofi, err := os.Lstat(objPath)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					if s.hasChunkIndex(dg) {
						// d6-cas-v1 chunked blobs keep chunks via chunk-index/<d> rather than objects/<d>.
						return nil
					}
					if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
						return rerr
					}
					return nil
				}
				return err
			}
			if ofi.Mode()&os.ModeSymlink != 0 || !ofi.Mode().IsRegular() {
				return fmt.Errorf("%w: %s", ErrNotPlain, objPath)
			}
			recs = append(recs, accessRec{dg, p, fi.ModTime(), ofi.Size()})
			total += ofi.Size()
			return nil
		})
		if werr != nil {
			return werr
		}
		quota, ok := quotas[ns]
		if ok {
			sort.Slice(recs, func(i, j int) bool { return recs[i].at.Before(recs[j].at) })
			for _, r := range recs {
				if total <= quota {
					break
				}
				if pinned[r.d] {
					rep.KeptPinned++
					continue
				}
				objPath := s.Path(r.d)
				if err := verifyNoSymlinkUnderRoot(s.Root, objPath); err != nil {
					return err
				}
				if err := verifyNoSymlinkUnderRoot(s.Root, r.path); err != nil {
					return err
				}
				if err := os.Remove(objPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err := os.Remove(r.path); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				total -= r.size
				rep.FreedBytes += r.size
				rep.Evicted = append(rep.Evicted, r.d)
			}
		}
		rep.NamespaceUse[ns] = total
	}
	return nil
}
