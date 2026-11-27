package cas

import (
	"bufio"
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

// Open creates the layout under root (0700) if needed.
func Open(root string) (*Store, error) {
	for _, d := range []string{"objects", "chunk-index", "pins", "access", "tmp"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			return nil, err
		}
	}
	m := filepath.Join(root, Marker)
	fi, err := os.Lstat(m)
	switch {
	case err == nil:
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("cas: %s is not a plain regular file", m)
		}
	case errors.Is(err, os.ErrNotExist):
		if err := os.WriteFile(m, []byte("spawn-cas v1\n"), 0o600); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	return &Store{Root: root, Now: time.Now}, nil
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

// Has reports whether the object exists (not that it verifies).
func (s *Store) Has(d Digest) bool {
	fi, err := os.Stat(s.Path(d))
	return err == nil && fi.Mode().IsRegular()
}

func (s *Store) hasChunkIndex(d Digest) bool {
	if len(d.Hex) < 2 {
		return false
	}
	fi, err := os.Lstat(filepath.Join(s.Root, "chunk-index", d.Algo, d.Hex[:2], d.Hex))
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular()
}

// Verify re-hashes the stored object.
func (s *Store) Verify(d Digest) error {
	f, err := os.Open(s.Path(d))
	if err != nil {
		return err
	}
	defer f.Close()
	return verifyReader(f, d)
}

func verifyReader(r io.Reader, d Digest) error {
	h, err := d.NewHash()
	if err != nil {
		return err
	}
	if _, err := io.CopyBuffer(h, r, make([]byte, 64<<10)); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != d.Hex {
		return &MismatchError{Want: d, Got: got}
	}
	return nil
}

// Touch records a use of d in namespace ns (the LRU clock is the store's,
// not atime).
func (s *Store) Touch(ns string, d Digest) error {
	if !nameRE.MatchString(ns) {
		return fmt.Errorf("cas: namespace %q", ns)
	}
	p := s.accessPath(ns, d)
	now := s.Now()
	if err := os.Chtimes(p, now, now); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		return err
	}
	return os.Chtimes(p, now, now)
}

// TempFile creates a file in tmp/.
func (s *Store) TempFile(pattern string) (*os.File, error) {
	return os.CreateTemp(filepath.Join(s.Root, "tmp"), pattern)
}

// Commit verifies the file at tmpPath against want and moves it into
// objects/ (mode 0444, rename, no fsync), recording a use in ns. A file that
// does not hash to want is removed and a *MismatchError returned.
func (s *Store) Commit(ns, tmpPath string, want Digest) (string, error) {
	f, err := os.Open(tmpPath)
	if err != nil {
		return "", err
	}
	err = verifyReader(f, want)
	f.Close()
	if err != nil {
		os.Remove(tmpPath)
		return "", err
	}
	dst := s.Path(want)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(tmpPath, 0o444); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return "", err
	}
	return dst, s.Touch(ns, want)
}

// Put stores the bytes of r under want, verifying them on the way in.
func (s *Store) Put(ns string, r io.Reader, want Digest) (string, error) {
	if _, err := want.NewHash(); err != nil {
		return "", err
	}
	if s.Has(want) {
		return s.Path(want), s.Touch(ns, want)
	}
	f, err := s.TempFile("put-*")
	if err != nil {
		return "", err
	}
	_, werr := io.CopyBuffer(f, r, make([]byte, 64<<10))
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(f.Name())
		return "", errors.Join(werr, cerr)
	}
	return s.Commit(ns, f.Name(), want)
}

// PutBytes stores b under its sha256 digest.
func (s *Store) PutBytes(ns string, b []byte) (Digest, error) {
	d := SHA256Of(b)
	_, err := s.Put(ns, strings.NewReader(string(b)), d)
	return d, err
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
