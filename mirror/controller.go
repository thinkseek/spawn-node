package mirror

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/thinkseek/spawn-node/cas"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/untar"
	"github.com/thinkseek/spawn-node/proto"
)

// DefaultScenariosDir is where the controller pack keeps the scenarios
// directory the gate is given.
const DefaultScenariosDir = "rsi/scenarios"

// ScenariosMismatchError is a controller pack whose scenarios directory
// does not hash to the grant's scenarios_sha256.
type ScenariosMismatchError struct{ Want, Got string }

func (e *ScenariosMismatchError) Error() string {
	return fmt.Sprintf("controller pack: scenarios_sha256 %s, grant says %s", e.Got, e.Want)
}

// ValidRelDir reports a relative slash path with no empty, "." or ".."
// segment.
func ValidRelDir(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == "" || s == "." || s == ".." {
			return false
		}
	}
	return true
}

// Controller is an unpacked or materialized, verified controller snapshot.
type Controller struct {
	Dir             string // controllers/<hex> or tree-<hex>: read-only
	ScenariosSHA256 string // tree_sha256_v1 of Dir/<scenarios>
	LockFile        string // "package-lock.json" or "pnpm-lock.yaml", "" if absent
	LockSHA256      string // sha256 of web/<LockFile>, "" if absent
}

// MaxWebLockBytes caps a controller web lockfile read (8 MiB).
const MaxWebLockBytes = 8 << 20

// ReadWebLockFile reads web/<name> under dir without following symlinks:
// the root and web directory are opened through os.Root with O_DIRECTORY
// (rejecting a symlink or non-directory at every step without blocking on a
// FIFO), the lockfile is opened with O_NOFOLLOW|O_NONBLOCK, the opened
// regular file must match its Lstat identity, and it must not exceed
// MaxWebLockBytes.
func ReadWebLockFile(dir, name string) ([]byte, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return nil, fmt.Errorf("web lockfile name %q", name)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	webPath := filepath.Join(dir, "web")
	webDir, err := openPlainDirInRoot(root, "web", webPath)
	if err != nil {
		return nil, err
	}
	defer webDir.Close()
	p := filepath.Join(webPath, name)
	lfi, err := webDir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("web lockfile %s is not a plain regular file", p)
	}
	// O_NONBLOCK prevents blocking if the entry is swapped to a FIFO after
	// Lstat; O_NOFOLLOW refuses a symlink swapped in at the final component.
	f, err := webDir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ENXIO) {
			return nil, fmt.Errorf("web lockfile %s is not a plain regular file", p)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("web lockfile %s is not a regular file", p)
	}
	if fi.Size() < 0 || fi.Size() > MaxWebLockBytes {
		return nil, fmt.Errorf("web lockfile %s exceeds %d bytes", p, MaxWebLockBytes)
	}
	lfi2, err := webDir.Lstat(name)
	if err != nil || lfi2.Mode()&os.ModeSymlink != 0 || !lfi2.Mode().IsRegular() || !os.SameFile(fi, lfi2) || !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("web lockfile %s is not a plain regular file", p)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxWebLockBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > MaxWebLockBytes {
		return nil, fmt.Errorf("web lockfile %s exceeds %d bytes", p, MaxWebLockBytes)
	}
	return b, nil
}

// openPlainDirInRoot opens a single child directory of root without
// following symlinks (Lstat + O_DIRECTORY open through "name/." + SameFile
// checks) and without blocking if a FIFO was swapped in.
func openPlainDirInRoot(root *os.Root, name, display string) (*os.Root, error) {
	lfi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlink component %s", display)
	}
	if !lfi.IsDir() {
		if lfi.Mode().IsRegular() {
			// A regular file named web/ has no lockfile inside it.
			return nil, &os.PathError{Op: "open", Path: display, Err: syscall.ENOTDIR}
		}
		return nil, fmt.Errorf("web directory %s is not a plain directory", display)
	}
	next, err := root.OpenRoot(name + "/.")
	if err != nil {
		if errors.Is(err, syscall.ENOTDIR) {
			return nil, &os.PathError{Op: "open", Path: display, Err: syscall.ENOTDIR}
		}
		return nil, err
	}
	nfi, err := next.Stat(".")
	if err != nil || !nfi.IsDir() || !os.SameFile(lfi, nfi) {
		next.Close()
		return nil, fmt.Errorf("symlink component %s", display)
	}
	lfi2, err := root.Lstat(name)
	if err != nil || lfi2.Mode()&os.ModeSymlink != 0 || !lfi2.IsDir() || !os.SameFile(lfi, lfi2) {
		next.Close()
		return nil, fmt.Errorf("symlink component %s", display)
	}
	return next, nil
}

func detectWebLock(dir string) (string, string, error) {
	for _, name := range []string{"package-lock.json", "pnpm-lock.yaml"} {
		b, err := ReadWebLockFile(dir, name)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			continue
		}
		if err != nil {
			return "", "", fmt.Errorf("web/%s: %w", name, err)
		}
		return name, proto.SHA256Hex(b), nil
	}
	return "", "", nil
}

func prepareControllerDir(cacheRoot, cacheKey, label string, populate func(staging string) error) (string, error) {
	if err := os.MkdirAll(cacheRoot, 0o700); err != nil {
		return "", err
	}
	lock, err := os.OpenFile(filepath.Join(cacheRoot, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return "", err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	dir := filepath.Join(cacheRoot, cacheKey)
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return "", fmt.Errorf("%s: %s is not a plain directory", label, dir)
		}
		if err := cas.MakeReadOnly(dir); err != nil {
			// Existing promoted cache dir: leave it intact on a transient
			// freeze failure rather than deleting it.
			return "", fmt.Errorf("%s: %w", label, err)
		}
		return dir, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	staging, err := os.MkdirTemp(cacheRoot, ".staging-")
	if err != nil {
		return "", err
	}
	err = populate(staging)
	if err == nil {
		// Rename first: a read-only directory cannot be moved.
		err = os.Rename(staging, dir)
		if err == nil {
			if err = cas.MakeReadOnly(dir); err != nil {
				_ = cas.RemoveTree(dir)
			}
		}
	}
	if err != nil {
		cas.RemoveTree(staging)
		return "", fmt.Errorf("%s: %w", label, err)
	}
	return dir, nil
}

func finishController(dir, label, scenariosDir, want string) (*Controller, error) {
	got, err := proto.TreeSHA256V1(filepath.Join(dir, filepath.FromSlash(scenariosDir)), false)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	if want != "" && got != want {
		return nil, &ScenariosMismatchError{Want: want, Got: got}
	}
	lockFile, lockSHA, err := detectWebLock(dir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	return &Controller{
		Dir:             dir,
		ScenariosSHA256: got,
		LockFile:        lockFile,
		LockSHA256:      lockSHA,
	}, nil
}

// PrepareController unpacks the controller pack at packPath (already
// verified against its digest) into cacheRoot/<hex> once, made read-only,
// and recomputes scenarios_sha256 over <scenariosDir> with the algorithm of
// integrate/inputs.rs (tree_sha256_v1). want, when not empty, must match.
func PrepareController(packPath string, digest cas.Digest, cacheRoot, scenariosDir, want string) (*Controller, error) {
	if !ValidRelDir(scenariosDir) {
		return nil, fmt.Errorf("controller pack: scenarios directory %q", scenariosDir)
	}
	dir, err := prepareControllerDir(cacheRoot, digest.Hex, "controller pack", func(staging string) error {
		f, err := os.Open(packPath)
		if err != nil {
			return err
		}
		defer f.Close()
		return untar.Extract(f, staging, untar.Options{MaxBytes: 1 << 30})
	})
	if err != nil {
		return nil, err
	}
	return finishController(dir, "controller pack", scenariosDir, want)
}

// PrepareControllerFromTree materializes a d6-cas-v1 spawn-tree-v1 digest from
// casRoot (opened strictly read-only) into cacheRoot/tree-<hex> once, makes
// it read-only, and verifies scenarios_sha256 over <scenariosDir>.
func PrepareControllerFromTree(casRoot string, treeDigest d6cas.Digest, cacheRoot, scenariosDir, want string) (*Controller, error) {
	if !ValidRelDir(scenariosDir) {
		return nil, fmt.Errorf("controller tree: scenarios directory %q", scenariosDir)
	}
	dir, err := prepareControllerDir(cacheRoot, "tree-"+treeDigest.Hex(), "controller tree", func(staging string) error {
		store, err := d6cas.OpenReadOnly(casRoot)
		if err != nil {
			return err
		}
		_, err = store.MaterializeTree(treeDigest, staging)
		return err
	})
	if err != nil {
		return nil, err
	}
	return finishController(dir, "controller tree", scenariosDir, want)
}
