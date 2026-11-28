package cas

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._:-]{0,127}$`)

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
	cur := absRoot
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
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
	return filepath.Join(s.Root, "objects", d.Algo, d.Hex[:2], d.Hex)
}

func (s *Store) accessPath(ns string, d Digest) string {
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
	fi, err := os.Lstat(filepath.Join(s.Root, "chunk-index", d.Algo, d.Hex[:2], d.Hex))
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

func verifyReader(r io.Reader, d Digest) (int64, error) {
	h, err := d.NewHash()
	if err != nil {
		return 0, err
	}
	n, err := io.CopyBuffer(h, r, make([]byte, 64<<10))
	if err != nil {
		return n, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != d.Hex {
		return n, &MismatchError{Want: d, Got: got}
	}
	return n, nil
}

// Touch records a use of d in namespace ns (the LRU clock is the store's,
// not atime), refusing symlinks under access/.
func (s *Store) Touch(ns string, d Digest) error {
	if !nameRE.MatchString(ns) {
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

// Commit verifies the file at tmpPath against want and moves it into
// objects/ (mode 0444, rename, no fsync), recording a use in ns. A file that
// does not hash to want is removed and a *MismatchError returned.
func (s *Store) Commit(ns, tmpPath string, want Digest) (string, error) {
	res, err := s.CommitWithStats(ns, tmpPath, want)
	return res.Path, err
}

// CommitWithStats verifies tmpPath against want with O_NOFOLLOW, deduplicates
// if already stored validly on disk, and records access in ns.
func (s *Store) CommitWithStats(ns, tmpPath string, want Digest) (PutResult, error) {
	if !nameRE.MatchString(ns) {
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
		return PutResult{}, err
	}
	fClosed := false
	closeF := func() {
		if !fClosed {
			fClosed = true
			_ = f.Close()
		}
	}
	defer closeF()

	n, verr := verifyReader(f, want)
	if verr != nil {
		closeF()
		_ = os.Remove(tmpPath)
		return PutResult{}, verr
	}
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
	if err := s.Touch(ns, want); err != nil {
		return PutResult{}, err
	}
	return PutResult{Path: dst, Digest: want, Size: n, Deduped: false}, nil
}

// Put stores the bytes of r under want, verifying them on the way in.
func (s *Store) Put(ns string, r io.Reader, want Digest) (string, error) {
	res, err := s.PutWithStats(ns, r, want)
	return res.Path, err
}

// PutWithStats stores r under want and reports byte count and deduplication hit.
func (s *Store) PutWithStats(ns string, r io.Reader, want Digest) (PutResult, error) {
	if _, err := want.NewHash(); err != nil {
		return PutResult{}, err
	}
	if !nameRE.MatchString(ns) {
		return PutResult{}, fmt.Errorf("cas: namespace %q", ns)
	}
	if s.Has(want) {
		if fi, err := os.Lstat(s.Path(want)); err == nil && fi.Mode().IsRegular() {
			if err := s.Touch(ns, want); err != nil {
				return PutResult{}, err
			}
			return PutResult{Path: s.Path(want), Digest: want, Size: fi.Size(), Deduped: true}, nil
		}
	}
	f, err := s.TempFile("put-*")
	if err != nil {
		return PutResult{}, err
	}
	_, werr := io.CopyBuffer(f, r, make([]byte, 64<<10))
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(f.Name())
		return PutResult{}, errors.Join(werr, cerr)
	}
	return s.CommitWithStats(ns, f.Name(), want)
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

// Pin writes pins/<owner>/<name>: one digest per line (tmp + rename). It
// never interleaves with a GC pass (see pinMu).
func (s *Store) Pin(owner, name string, ds []Digest) error {
	if !nameRE.MatchString(owner) || !nameRE.MatchString(name) {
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
	dir := filepath.Join(s.Root, "pins", owner)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".pin-*")
	if err != nil {
		return err
	}
	_, werr := f.WriteString(b.String())
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(f.Name())
		return errors.Join(werr, cerr)
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

// Unpin removes pins/<owner>/<name>; a missing pin is not an error.
func (s *Store) Unpin(owner, name string) error {
	err := os.Remove(filepath.Join(s.Root, "pins", owner, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// PinNames lists the pin names of owner.
func (s *Store) PinNames(owner string) []string {
	ents, _ := os.ReadDir(filepath.Join(s.Root, "pins", owner))
	var out []string
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out
}

// Pinned is every digest named by any pin file. Unreadable lines are
// ignored (a torn pin file pins less, never more than it says).
func (s *Store) Pinned() (map[Digest]bool, error) {
	out := map[Digest]bool{}
	err := filepath.WalkDir(filepath.Join(s.Root, "pins"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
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
	tmps, _ := os.ReadDir(filepath.Join(s.Root, "tmp"))
	for _, e := range tmps {
		fi, err := e.Info()
		if err == nil && s.Now().Sub(fi.ModTime()) > TmpMaxAge {
			if os.RemoveAll(filepath.Join(s.Root, "tmp", e.Name())) == nil {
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
	nss, _ := os.ReadDir(filepath.Join(s.Root, "access"))
	for _, nsEnt := range nss {
		if !nsEnt.IsDir() {
			continue
		}
		ns := nsEnt.Name()
		var recs []accessRec
		var total int64
		root := filepath.Join(s.Root, "access", ns)
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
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
			ofi, err := os.Stat(s.Path(dg))
			if err != nil {
				if s.hasChunkIndex(dg) {
					// d6-cas-v1 chunked blobs keep chunks via chunk-index/<d> rather than objects/<d>.
					return nil
				}
				os.Remove(p) // the object is gone: its record names nothing
				return nil
			}
			recs = append(recs, accessRec{dg, p, fi.ModTime(), ofi.Size()})
			total += ofi.Size()
			return nil
		})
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
				if err := os.Remove(s.Path(r.d)); err != nil && !errors.Is(err, os.ErrNotExist) {
					continue
				}
				os.Remove(r.path)
				total -= r.size
				rep.FreedBytes += r.size
				rep.Evicted = append(rep.Evicted, r.d)
			}
		}
		rep.NamespaceUse[ns] = total
	}
	return nil
}
