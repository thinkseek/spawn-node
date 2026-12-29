package cas

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// MarkerFile marks an initialized d6-cas-v1 root directory.
	MarkerFile       = ".spawn-cas"
	markerTempPrefix = ".spawn-cas.tmp-"
	markerContent    = "spawn-cas v1\n"
	lockFileName     = ".lock"

	// Canonical CAS namespaces.
	NSBlob = "blob"
	NSTree = "tree"
)

var markerInitSeq atomic.Uint64

// LayoutDirs lists the top-level subdirectories under a d6-cas-v1 CAS root.
var LayoutDirs = []string{"objects", "chunk-index", "pins", "access", "tmp"}

// Store manages a d6-cas-v1 content-addressed storage directory.
type Store struct {
	root     string
	readOnly bool
	seq      atomic.Uint64
}

// DirStatus describes a layout subdirectory observed during read-only inspection.
type DirStatus struct {
	Exists    bool   `json:"exists"`
	IsDir     bool   `json:"is_dir"`
	IsSymlink bool   `json:"is_symlink"`
	Error     string `json:"error,omitempty"`
}

// InspectReport describes the read-only health and layout of a CAS root directory.
type InspectReport struct {
	Path            string               `json:"path"`
	Exists          bool                 `json:"exists"`
	IsDir           bool                 `json:"is_dir"`
	IsSymlink       bool                 `json:"is_symlink"`
	Initialized     bool                 `json:"initialized"`
	MarkerValid     bool                 `json:"marker_valid"`
	MarkerError     string               `json:"marker_error,omitempty"`
	Layout          map[string]DirStatus `json:"layout"`
	ObjectCount     int                  `json:"object_count"`
	ChunkIndexCount int                  `json:"chunk_index_count"`
	PinCount        int                  `json:"pin_count"`
	TmpCount        int                  `json:"tmp_count"`
	Healthy         bool                 `json:"healthy"`
	Issues          []string             `json:"issues,omitempty"`
}

// IsValidName reports whether name matches [A-Za-z0-9_][A-Za-z0-9._:-]{0,127}.
func IsValidName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	first := name[0]
	if !isASCIIAlnum(first) && first != '_' {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlnum(c) && c != '.' && c != '_' && c != ':' && c != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func checkName(what, name string) error {
	if !IsValidName(name) {
		return fmt.Errorf("%w: %s %q", ErrBadName, what, name)
	}
	return nil
}

// Open initializes or opens an existing d6-cas-v1 Store at root.
// An existing non-empty directory without a valid .spawn-cas marker is rejected.
func Open(root string) (*Store, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("%w: empty root path", ErrNotCas)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	s := &Store{root: absRoot}

	fi, err := os.Lstat(absRoot)
	switch {
	case err == nil:
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s", ErrNotPlain, absRoot)
		}
	case os.IsNotExist(err):
		if err := os.MkdirAll(absRoot, 0o700); err != nil {
			return nil, err
		}
		fi, err = os.Lstat(absRoot)
		if err != nil {
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s", ErrNotPlain, absRoot)
		}
	default:
		return nil, err
	}

	markerPath := filepath.Join(absRoot, MarkerFile)
	if err := ensureMarkerInitialized(absRoot, markerPath); err != nil {
		return nil, err
	}

	for _, dir := range LayoutDirs {
		if err := ensurePlainDir(filepath.Join(absRoot, dir), 0o700); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// OpenReadOnly opens an existing initialized d6-cas-v1 Store strictly read-only.
// Missing directories or directories lacking a valid .spawn-cas marker are
// rejected without creating or modifying any files on disk.
func OpenReadOnly(root string) (*Store, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("%w: empty root path", ErrNotCas)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(absRoot)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("%w: %s", ErrNotPlain, absRoot)
	}
	markerPath := filepath.Join(absRoot, MarkerFile)
	mfi, err := os.Lstat(markerPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s missing %s", ErrNotCas, absRoot, MarkerFile)
		}
		return nil, err
	}
	if mfi.Mode()&os.ModeSymlink != 0 || !mfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotPlain, markerPath)
	}
	if err := verifyMarkerFile(markerPath); err != nil {
		return nil, err
	}
	return &Store{root: absRoot, readOnly: true}, nil
}

func ensureMarkerInitialized(absRoot, markerPath string) error {
	const maxAttempts = 200
	for attempt := 0; attempt < maxAttempts; attempt++ {
		markerFI, err := os.Lstat(markerPath)
		switch {
		case err == nil:
			if markerFI.Mode()&os.ModeSymlink != 0 || !markerFI.Mode().IsRegular() {
				return fmt.Errorf("%w: %s", ErrNotPlain, markerPath)
			}
			return verifyMarkerFile(markerPath)
		case !os.IsNotExist(err):
			return err
		}

		entries, rerr := os.ReadDir(absRoot)
		if rerr != nil {
			return rerr
		}
		if len(entries) == 0 {
			return writeMarkerFile(absRoot, markerPath)
		}

		sawMarker := false
		sawNonTemp := false
		for _, entry := range entries {
			name := entry.Name()
			if name == MarkerFile {
				sawMarker = true
				break
			}
			if !strings.HasPrefix(name, markerTempPrefix) {
				sawNonTemp = true
			}
		}
		if sawMarker {
			continue
		}
		if sawNonTemp {
			if _, merr := os.Lstat(markerPath); merr == nil {
				continue
			}
			return fmt.Errorf("%w: %s has no %s and is not empty", ErrNotCas, absRoot, MarkerFile)
		}
		// Only transient markerTempPrefix files from concurrent Open() calls exist; wait briefly.
		time.Sleep(2 * time.Millisecond)
	}
	return fmt.Errorf("%w: %s has no %s and is not empty", ErrNotCas, absRoot, MarkerFile)
}

func verifyMarkerFile(path string) error {
	f, err := openRegularNoFollowReadOnly(path)
	if err != nil {
		return err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return err
	}
	if string(buf) != markerContent {
		return fmt.Errorf("%w: invalid %s marker contents", ErrNotCas, MarkerFile)
	}
	return nil
}

func writeMarkerFile(absRoot, markerPath string) error {
	pid := strconv.Itoa(os.Getpid())
	var (
		f       *os.File
		tmpPath string
		err     error
	)
	for {
		n := markerInitSeq.Add(1)
		tmpPath = filepath.Join(absRoot, markerTempPrefix+pid+"-"+strconv.FormatUint(n, 10))
		f, err = createExclusiveNoFollow(tmpPath, 0o600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return err
		}
		break
	}
	defer func() {
		_ = removeMissingOK(tmpPath)
	}()

	if _, err := io.WriteString(f, markerContent); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o444); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	if err := os.Link(tmpPath, markerPath); err != nil {
		if os.IsExist(err) {
			return checkAndVerifyMarker(markerPath)
		}
		if _, lerr := os.Lstat(markerPath); lerr == nil {
			return checkAndVerifyMarker(markerPath)
		} else if !os.IsNotExist(lerr) {
			return lerr
		}
		if rerr := os.Rename(tmpPath, markerPath); rerr != nil {
			if _, lerr := os.Lstat(markerPath); lerr == nil {
				return checkAndVerifyMarker(markerPath)
			}
			return rerr
		}
	}
	return checkAndVerifyMarker(markerPath)
}

func checkAndVerifyMarker(markerPath string) error {
	fi, err := os.Lstat(markerPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrNotPlain, markerPath)
	}
	return verifyMarkerFile(markerPath)
}

func ensurePlainDir(path string, perm os.FileMode) error {
	err := os.Mkdir(path, perm)
	if err != nil && !os.IsExist(err) {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: %s", ErrNotPlain, path)
	}
	return nil
}

// Root returns the normalized CAS root path.
func (s *Store) Root() string { return s.root }

// ObjectsDir returns <root>/objects.
func (s *Store) ObjectsDir() string { return filepath.Join(s.root, "objects") }

// ChunkIndexDir returns <root>/chunk-index.
func (s *Store) ChunkIndexDir() string { return filepath.Join(s.root, "chunk-index") }

// PinsDir returns <root>/pins.
func (s *Store) PinsDir() string { return filepath.Join(s.root, "pins") }

// AccessDir returns <root>/access.
func (s *Store) AccessDir() string { return filepath.Join(s.root, "access") }

// TmpDir returns <root>/tmp.
func (s *Store) TmpDir() string { return filepath.Join(s.root, "tmp") }

// ObjectPath returns <root>/objects/sha256/<2 hex>/<64 hex>.
func (s *Store) ObjectPath(d Digest) string {
	return filepath.Join(s.root, "objects", d.Algo(), d.Shard(), d.Hex())
}

// ChunkIndexPath returns <root>/chunk-index/sha256/<2 hex>/<64 hex>.
func (s *Store) ChunkIndexPath(d Digest) string {
	return filepath.Join(s.root, "chunk-index", d.Algo(), d.Shard(), d.Hex())
}

// PinPath returns <root>/pins/<name> after validating name.
func (s *Store) PinPath(name string) (string, error) {
	if err := checkName("pin", name); err != nil {
		return "", err
	}
	return filepath.Join(s.root, "pins", name), nil
}

// AccessPath returns <root>/access/<namespace>/sha256/<64 hex>.
func (s *Store) AccessPath(namespace string, d Digest) (string, error) {
	if err := checkName("namespace", namespace); err != nil {
		return "", err
	}
	return filepath.Join(s.root, "access", namespace, d.Algo(), d.Hex()), nil
}

func (s *Store) objectShardDir(d Digest) (string, error) {
	if err := ensurePlainDir(filepath.Join(s.root, "objects"), 0o700); err != nil {
		return "", err
	}
	algoDir := filepath.Join(s.root, "objects", d.Algo())
	if err := ensurePlainDir(algoDir, 0o700); err != nil {
		return "", err
	}
	shardDir := filepath.Join(algoDir, d.Shard())
	if err := ensurePlainDir(shardDir, 0o700); err != nil {
		return "", err
	}
	return shardDir, nil
}

func (s *Store) chunkIndexShardDir(d Digest) (string, error) {
	if err := ensurePlainDir(filepath.Join(s.root, "chunk-index"), 0o700); err != nil {
		return "", err
	}
	algoDir := filepath.Join(s.root, "chunk-index", d.Algo())
	if err := ensurePlainDir(algoDir, 0o700); err != nil {
		return "", err
	}
	shardDir := filepath.Join(algoDir, d.Shard())
	if err := ensurePlainDir(shardDir, 0o700); err != nil {
		return "", err
	}
	return shardDir, nil
}

func (s *Store) tempFile(prefix string) (*os.File, string, error) {
	if err := checkName("temp prefix", prefix); err != nil {
		return nil, "", err
	}
	if err := ensurePlainDir(s.TmpDir(), 0o700); err != nil {
		return nil, "", err
	}
	pid := strconv.Itoa(os.Getpid())
	for {
		n := s.seq.Add(1)
		path := filepath.Join(s.TmpDir(), prefix+"-"+pid+"-"+strconv.FormatUint(n, 10))
		f, err := createExclusiveNoFollow(path, 0o600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return nil, "", err
		}
		return f, path, nil
	}
}

// Has reports whether d exists as a plain regular file under objects/.
func (s *Store) Has(d Digest) bool {
	fi, err := os.Lstat(s.ObjectPath(d))
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular()
}

// HasChunkIndex reports whether a chunk index exists for d under chunk-index/.
func (s *Store) HasChunkIndex(d Digest) bool {
	fi, err := os.Lstat(s.ChunkIndexPath(d))
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular()
}

// HasBlob reports whether d is present either as a single object or via chunk-index/.
func (s *Store) HasBlob(d Digest) bool {
	return s.Has(d) || s.HasChunkIndex(d)
}

// openPlainDir opens the directory named by parts under s.root through
// os.Root, rejecting a symlink or non-directory at every component and
// checking each opened directory is the inode lstat saw.
func (s *Store) openPlainDir(parts ...string) (*os.Root, error) {
	cur, err := os.OpenRoot(s.root)
	if err != nil {
		return nil, err
	}
	for i, part := range parts {
		display := filepath.Join(append([]string{s.root}, parts[:i+1]...)...)
		fi, err := cur.Lstat(part)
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

func (s *Store) openRootRegular(parts ...string) (*os.File, error) {
	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: empty object path", ErrNotPlain)
	}
	dir, err := s.openPlainDir(parts[:len(parts)-1]...)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	name := parts[len(parts)-1]
	display := filepath.Join(append([]string{s.root}, parts...)...)
	fi, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotPlain, display)
	}
	f, err := openRootRegularFile(dir, name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s", ErrNotPlain, display)
	}
	ffi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(fi, ffi) {
		f.Close()
		return nil, fmt.Errorf("%w: %s", ErrNotPlain, display)
	}
	return f, nil
}

func (s *Store) removeRootFile(parts ...string) {
	if len(parts) == 0 {
		return
	}
	dir, err := s.openPlainDir(parts[:len(parts)-1]...)
	if err != nil {
		return
	}
	defer dir.Close()
	name := parts[len(parts)-1]
	fi, err := dir.Lstat(name)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return
	}
	_ = dir.Remove(name)
}

func (s *Store) removeObject(d Digest) {
	s.removeRootFile("objects", d.Algo(), d.Shard(), d.Hex())
}

// OpenObject opens the stored object for reading without following
// symlinks at any path component.
func (s *Store) OpenObject(d Digest) (*os.File, error) {
	return s.openRootRegular("objects", d.Algo(), d.Shard(), d.Hex())
}

// Verify re-hashes the stored object at d and returns ErrMismatch if corrupted.
// Nothing is removed.
func (s *Store) Verify(d Digest) error {
	f, err := s.OpenObject(d)
	if err != nil {
		return err
	}
	defer f.Close()
	got, _, err := SHA256Reader(f)
	if err != nil {
		return err
	}
	if got != d {
		return fmt.Errorf("%w: want %s, got %s", ErrMismatch, d, got)
	}
	return nil
}

// Read returns the verified bytes of object d. If the stored object fails
// SHA-256 verification and the Store is writable, the corrupt file is removed
// and ErrMismatch is returned; read-only Stores never delete objects.
func (s *Store) Read(d Digest) ([]byte, error) {
	f, err := s.OpenObject(d)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	got := SHA256Of(data)
	if got != d {
		if !s.readOnly {
			s.removeObject(d)
		}
		return nil, fmt.Errorf("%w: want %s, got %s", ErrMismatch, d, got)
	}
	return data, nil
}

// Touch updates or creates the access marker for digest d in namespace.
func (s *Store) Touch(namespace string, d Digest) error {
	if s.readOnly {
		return ErrReadOnly
	}
	path, err := s.AccessPath(namespace, d)
	if err != nil {
		return err
	}
	if err := ensurePlainDir(s.AccessDir(), 0o700); err != nil {
		return err
	}
	nsDir := filepath.Join(s.AccessDir(), namespace)
	if err := ensurePlainDir(nsDir, 0o700); err != nil {
		return err
	}
	algoDir := filepath.Join(nsDir, d.Algo())
	if err := ensurePlainDir(algoDir, 0o700); err != nil {
		return err
	}
	f, err := openTouchNoFollow(path)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	now := time.Now()
	return os.Chtimes(path, now, now)
}

// PutBytes stores data under its SHA-256 digest and records access in namespace.
func (s *Store) PutBytes(namespace string, data []byte) (Digest, error) {
	if s.readOnly {
		return Digest{}, ErrReadOnly
	}
	if err := checkName("namespace", namespace); err != nil {
		return Digest{}, err
	}
	d := SHA256Of(data)
	if _, err := s.putHashedBytes(namespace, data, d); err != nil {
		return Digest{}, err
	}
	return d, nil
}

// existingObjectValid re-hashes the stored object at d without following
// symlinks and reports whether its bytes still match d.
func (s *Store) existingObjectValid(d Digest) bool {
	f, err := s.OpenObject(d)
	if err != nil {
		return false
	}
	defer f.Close()
	got, _, err := SHA256Reader(f)
	return err == nil && got == d
}

// Put streams r, verifies that its SHA-256 equals want, stores it in objects/
// mode 0444, and records access in namespace.
func (s *Store) Put(namespace string, r io.Reader, want Digest) (string, error) {
	if s.readOnly {
		return "", ErrReadOnly
	}
	if err := checkName("namespace", namespace); err != nil {
		return "", err
	}
	target := s.ObjectPath(want)
	if s.Has(want) && s.existingObjectValid(want) {
		if err := s.Touch(namespace, want); err != nil {
			return "", err
		}
		return target, nil
	}

	f, staged, err := s.tempFile("put")
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = removeMissingOK(staged)
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), r); err != nil {
		_ = f.Close()
		return "", err
	}
	var got Digest
	h.Sum(got.raw[:0])
	if got != want {
		_ = f.Close()
		return "", fmt.Errorf("%w: want %s, got %s", ErrMismatch, want, got)
	}
	if err := f.Chmod(0o444); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if _, err := s.objectShardDir(want); err != nil {
		return "", err
	}
	if err := publishFile(staged, target, &want); err != nil {
		return "", err
	}
	cleanup = false
	_ = removeMissingOK(staged)
	if err := s.Touch(namespace, want); err != nil {
		return "", err
	}
	return target, nil
}

func (s *Store) putHashedBytes(namespace string, data []byte, d Digest) (string, error) {
	if s.readOnly {
		return "", ErrReadOnly
	}
	if err := checkName("namespace", namespace); err != nil {
		return "", err
	}
	target := s.ObjectPath(d)
	if s.Has(d) && s.existingObjectValid(d) {
		if err := s.Touch(namespace, d); err != nil {
			return "", err
		}
		return target, nil
	}
	if err := s.stageAndPublish("obj", data, target, &d, func() error {
		_, err := s.objectShardDir(d)
		return err
	}); err != nil {
		return "", err
	}
	if err := s.Touch(namespace, d); err != nil {
		return "", err
	}
	return target, nil
}

func (s *Store) putChunkIndex(fileID Digest, encoded []byte) (string, error) {
	if s.readOnly {
		return "", ErrReadOnly
	}
	if len(encoded) > ChunkMax {
		return "", fmt.Errorf("%w: chunk index %d exceeds %d", ErrTooLarge, len(encoded), ChunkMax)
	}
	target := s.ChunkIndexPath(fileID)
	if s.HasChunkIndex(fileID) {
		return target, nil
	}
	if err := s.stageAndPublish("idx", encoded, target, nil, func() error {
		_, err := s.chunkIndexShardDir(fileID)
		return err
	}); err != nil {
		return "", err
	}
	return target, nil
}

func (s *Store) stageAndPublish(prefix string, data []byte, target string, want *Digest, ensureDir func() error) error {
	f, staged, err := s.tempFile(prefix)
	if err != nil {
		return err
	}
	defer func() {
		_ = removeMissingOK(staged)
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o444); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := ensureDir(); err != nil {
		return err
	}
	return publishFile(staged, target, want)
}

// publishFile installs staged at target atomically. When want is non-nil
// (objects), an existing plain regular target is re-hashed first: only a
// matching object is deduped, while a corrupt same-digest object is
// atomically replaced by renamed staged bytes. Symlink or non-regular targets
// are refused. want is nil for chunk indexes, which keep plain dedupe.
func publishFile(staged, target string, want *Digest) error {
	err := os.Link(staged, target)
	if err == nil {
		return nil
	}
	if !os.IsExist(err) {
		// Fallback when the underlying filesystem does not support hard links.
		if _, lerr := os.Lstat(target); lerr == nil {
			// Target exists: handle as an existing object below.
		} else if os.IsNotExist(lerr) {
			return os.Rename(staged, target)
		} else {
			return lerr
		}
	}
	if err := ensureExistingRegular(target); err != nil {
		return err
	}
	if want == nil {
		return nil
	}
	f, oerr := openRegularNoFollowReadOnly(target)
	if oerr != nil {
		if errors.Is(oerr, os.ErrNotExist) {
			if lerr := os.Link(staged, target); lerr == nil {
				return nil
			}
			return os.Rename(staged, target)
		}
		return oerr
	}
	got, _, verr := SHA256Reader(f)
	_ = f.Close()
	if verr == nil && got == *want {
		return nil
	}
	// Corrupt existing object: atomically replace it with the verified bytes.
	return os.Rename(staged, target)
}

func ensureExistingRegular(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrNotPlain, path)
	}
	return nil
}

// Pin binds name in pins/<name> to digest d under pins/.lock.
func (s *Store) Pin(name string, d Digest) error {
	if s.readOnly {
		return ErrReadOnly
	}
	pinPath, err := s.PinPath(name)
	if err != nil {
		return err
	}
	if err := ensurePlainDir(s.PinsDir(), 0o700); err != nil {
		return err
	}
	lockPath := filepath.Join(s.PinsDir(), lockFileName)
	lf, err := openOrCreateLockNoFollow(lockPath)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := flockExclusive(lf); err != nil {
		return err
	}
	defer funlock(lf)

	f, staged, err := s.tempFile("pin")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = removeMissingOK(staged)
		}
	}()
	if _, err := io.WriteString(f, d.String()+"\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o444); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(staged, pinPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ReadPin reads the digest bound to pins/<name>.
func (s *Store) ReadPin(name string) (Digest, error) {
	pinPath, err := s.PinPath(name)
	if err != nil {
		return Digest{}, err
	}
	f, err := openRegularNoFollowReadOnly(pinPath)
	if err != nil {
		return Digest{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return Digest{}, err
	}
	return ParseDigest(strings.TrimSpace(string(raw)))
}

// Unpin removes pins/<name> under pins/.lock, ignoring a missing pin.
func (s *Store) Unpin(name string) error {
	if s.readOnly {
		return ErrReadOnly
	}
	pinPath, err := s.PinPath(name)
	if err != nil {
		return err
	}
	if err := ensurePlainDir(s.PinsDir(), 0o700); err != nil {
		return err
	}
	lockPath := filepath.Join(s.PinsDir(), lockFileName)
	lf, err := openOrCreateLockNoFollow(lockPath)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := flockExclusive(lf); err != nil {
		return err
	}
	defer funlock(lf)
	return removeMissingOK(pinPath)
}

func removeMissingOK(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Inspect checks a CAS root directory strictly read-only without creating or
// mutating any files or directories.
func Inspect(root string) InspectReport {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = filepath.Clean(root)
	}
	rep := InspectReport{
		Path:   absRoot,
		Layout: make(map[string]DirStatus, len(LayoutDirs)),
	}
	for _, d := range LayoutDirs {
		rep.Layout[d] = DirStatus{}
	}

	fi, err := os.Lstat(absRoot)
	if err != nil {
		if os.IsNotExist(err) {
			rep.Issues = append(rep.Issues, "cas root does not exist")
		} else {
			rep.Issues = append(rep.Issues, err.Error())
		}
		return rep
	}
	rep.Exists = true
	rep.IsSymlink = fi.Mode()&os.ModeSymlink != 0
	rep.IsDir = !rep.IsSymlink && fi.IsDir()
	if !rep.IsDir {
		if rep.IsSymlink {
			rep.Issues = append(rep.Issues, "cas root is a symlink")
		} else {
			rep.Issues = append(rep.Issues, "cas root is not a directory")
		}
		return rep
	}

	markerPath := filepath.Join(absRoot, MarkerFile)
	mfi, merr := os.Lstat(markerPath)
	switch {
	case merr == nil:
		if mfi.Mode()&os.ModeSymlink != 0 || !mfi.Mode().IsRegular() {
			rep.MarkerError = fmt.Sprintf("%s is not a plain regular file", MarkerFile)
			rep.Issues = append(rep.Issues, rep.MarkerError)
		} else if err := verifyMarkerFile(markerPath); err != nil {
			rep.MarkerError = err.Error()
			rep.Issues = append(rep.Issues, rep.MarkerError)
		} else {
			rep.MarkerValid = true
			rep.Initialized = true
		}
	case os.IsNotExist(merr):
		entries, rerr := os.ReadDir(absRoot)
		if rerr != nil {
			rep.MarkerError = rerr.Error()
		} else if len(entries) == 0 {
			rep.MarkerError = fmt.Sprintf("empty directory missing %s marker", MarkerFile)
		} else {
			rep.MarkerError = fmt.Sprintf("non-empty directory missing %s marker", MarkerFile)
		}
		rep.Issues = append(rep.Issues, rep.MarkerError)
	default:
		rep.MarkerError = merr.Error()
		rep.Issues = append(rep.Issues, rep.MarkerError)
	}

	for _, name := range LayoutDirs {
		p := filepath.Join(absRoot, name)
		st := inspectDir(p)
		rep.Layout[name] = st
		if st.Error != "" {
			rep.Issues = append(rep.Issues, name+": "+st.Error)
		}
	}

	if rep.Layout["objects"].IsDir {
		n, objIssues := countShardedRegularFiles(filepath.Join(absRoot, "objects", "sha256"))
		rep.ObjectCount = n
		rep.Issues = append(rep.Issues, objIssues...)
	}
	if rep.Layout["chunk-index"].IsDir {
		n, idxIssues := countShardedRegularFiles(filepath.Join(absRoot, "chunk-index", "sha256"))
		rep.ChunkIndexCount = n
		rep.Issues = append(rep.Issues, idxIssues...)
	}
	if rep.Layout["pins"].IsDir {
		if entries, err := os.ReadDir(filepath.Join(absRoot, "pins")); err == nil {
			for _, e := range entries {
				if e.Name() == lockFileName {
					continue
				}
				if e.Type().IsRegular() {
					rep.PinCount++
				}
			}
		} else {
			rep.Issues = append(rep.Issues, "pins: "+err.Error())
		}
	}
	if rep.Layout["tmp"].IsDir {
		if entries, err := os.ReadDir(filepath.Join(absRoot, "tmp")); err == nil {
			rep.TmpCount = len(entries)
		} else {
			rep.Issues = append(rep.Issues, "tmp: "+err.Error())
		}
	}

	rep.Healthy = rep.IsDir && rep.Initialized && rep.MarkerValid && len(rep.Issues) == 0
	return rep
}

func inspectDir(path string) DirStatus {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DirStatus{Exists: false, Error: "missing"}
		}
		return DirStatus{Exists: false, Error: err.Error()}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return DirStatus{Exists: true, IsSymlink: true, Error: "symlink refused"}
	}
	if !fi.IsDir() {
		return DirStatus{Exists: true, IsDir: false, Error: "not a directory"}
	}
	return DirStatus{Exists: true, IsDir: true}
}

func countShardedRegularFiles(algoDir string) (int, []string) {
	fi, err := os.Lstat(algoDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, []string{algoDir + ": " + err.Error()}
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return 0, []string{algoDir + ": not a plain directory"}
	}
	shards, err := os.ReadDir(algoDir)
	if err != nil {
		return 0, []string{algoDir + ": " + err.Error()}
	}
	count := 0
	var issues []string
	for _, sh := range shards {
		if sh.Type()&os.ModeSymlink != 0 || !sh.IsDir() {
			issues = append(issues, filepath.Join(algoDir, sh.Name())+": non-plain shard entry")
			continue
		}
		items, err := os.ReadDir(filepath.Join(algoDir, sh.Name()))
		if err != nil {
			issues = append(issues, filepath.Join(algoDir, sh.Name())+": "+err.Error())
			continue
		}
		for _, item := range items {
			if item.Type().IsRegular() {
				count++
			} else if item.Type()&os.ModeSymlink != 0 {
				issues = append(issues, filepath.Join(algoDir, sh.Name(), item.Name())+": symlink object refused")
			}
		}
	}
	return count, issues
}
