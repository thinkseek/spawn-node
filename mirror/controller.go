package mirror

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/thinkseek/spawn-node/cas"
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

// Controller is an unpacked, verified controller pack.
type Controller struct {
	Dir             string // controllers/<hex>: read-only
	ScenariosSHA256 string // tree_sha256_v1 of Dir/<scenarios>
	LockSHA256      string // sha256 of web/package-lock.json, "" if absent
}

// PrepareController unpacks the controller pack at packPath (already
// verified against its digest) into cacheRoot/<hex> once, made read-only,
// and recomputes scenarios_sha256 over <scenariosDir> with the algorithm of
// integrate/inputs.rs (tree_sha256_v1). want, when not empty, must match.
func PrepareController(packPath string, digest cas.Digest, cacheRoot, scenariosDir, want string) (*Controller, error) {
	if !ValidRelDir(scenariosDir) {
		return nil, fmt.Errorf("controller pack: scenarios directory %q", scenariosDir)
	}
	dir := filepath.Join(cacheRoot, digest.Hex)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(cacheRoot, 0o700); err != nil {
			return nil, err
		}
		staging, err := os.MkdirTemp(cacheRoot, ".staging-")
		if err != nil {
			return nil, err
		}
		f, err := os.Open(packPath)
		if err != nil {
			return nil, err
		}
		err = untar.Extract(f, staging, untar.Options{MaxBytes: 1 << 30})
		f.Close()
		if err == nil {
			// Rename first: a read-only directory cannot be moved.
			err = os.Rename(staging, dir)
			if err == nil {
				err = cas.MakeReadOnly(dir)
			}
		}
		if err != nil {
			cas.RemoveTree(staging)
			if _, serr := os.Stat(dir); serr != nil {
				return nil, fmt.Errorf("controller pack: %w", err)
			}
		}
	}
	got, err := proto.TreeSHA256V1(filepath.Join(dir, filepath.FromSlash(scenariosDir)), false)
	if err != nil {
		return nil, fmt.Errorf("controller pack: %w", err)
	}
	if want != "" && got != want {
		return nil, &ScenariosMismatchError{Want: want, Got: got}
	}
	c := &Controller{Dir: dir, ScenariosSHA256: got}
	if b, err := os.ReadFile(filepath.Join(dir, "web", "package-lock.json")); err == nil {
		c.LockSHA256 = proto.SHA256Hex(b)
	}
	return c, nil
}
