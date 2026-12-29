package mirror

import (
	"errors"
	"fmt"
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

func detectWebLock(dir string) (string, string) {
	for _, name := range []string{"package-lock.json", "pnpm-lock.yaml"} {
		if b, err := os.ReadFile(filepath.Join(dir, "web", name)); err == nil {
			return name, proto.SHA256Hex(b)
		}
	}
	return "", ""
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
	lockFile, lockSHA := detectWebLock(dir)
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
