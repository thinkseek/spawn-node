package gatetoolchain

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

var (
	requiredBins   = []string{"bwrap", "rustc", "cargo", "rustdoc", "node", "pnpm", "git", "jq", "python3"}
	requiredPGBins = []string{"postgres", "initdb", "pg_ctl", "psql", "createdb", "dropdb"}
)

// QuickInspectActive checks the active control-plane-pushed release pointed to
// by <dir>/current when it carries a valid .verified-<sha256> marker inside
// <dir>/releases/<version>, falling back to strict QuickInspect(spec, root)
// otherwise. Use this for operator diagnostics (doctor) where config.json holds
// an older bootstrap seed superseded by a verified control-plane push.
func QuickInspectActive(spec Spec, root string) *InspectReport {
	if err := spec.Validate(); err != nil {
		return QuickInspect(spec, root)
	}
	dir, cur := spec.ResolveDir(root), spec.ActiveDir(root)
	if dir == "" {
		return QuickInspect(spec, root)
	}
	link, err := os.Readlink(cur)
	if err != nil {
		return QuickInspect(spec, root)
	}
	const prefix = "releases/"
	if !strings.HasPrefix(link, prefix) {
		return QuickInspect(spec, root)
	}
	activeVer := strings.TrimPrefix(link, prefix)
	if activeVer == spec.Version || activeVer == "" || activeVer == "." || activeVer == ".." || strings.Contains(activeVer, "/") || !versionRE.MatchString(activeVer) {
		return QuickInspect(spec, root)
	}
	if m, ok := readAnyVerifiedMarker(filepath.Join(dir, "releases", activeVer), activeVer); ok {
		eff := spec
		eff.Version, eff.SHA256 = m.Version, m.SHA256
		return QuickInspect(eff, root)
	}
	return QuickInspect(spec, root)
}

func readAnyVerifiedMarker(releaseDir, version string) (verifiedMarker, bool) {
	ents, err := os.ReadDir(releaseDir)
	if err != nil {
		return verifiedMarker{}, false
	}
	const pfx = ".verified-"
	for _, e := range ents {
		if e.IsDir() || !strings.HasPrefix(e.Name(), pfx) {
			continue
		}
		sha := strings.TrimPrefix(e.Name(), pfx)
		if !sha256RE.MatchString(sha) {
			continue
		}
		if m, ok := readVerifiedMarker(filepath.Join(releaseDir, e.Name()), version, sha); ok {
			return m, true
		}
	}
	return verifiedMarker{}, false
}

// QuickInspect performs a fast, read-only health check of the configured bundle.
func QuickInspect(spec Spec, root string) *InspectReport {
	dir, cur := spec.ResolveDir(root), spec.ActiveDir(root)
	rep := &InspectReport{Version: spec.Version, Dir: dir, ActiveDir: cur}
	if err := spec.Validate(); err != nil {
		rep.Issues = append(rep.Issues, "invalid gate_toolchain spec: "+err.Error())
		return rep
	}
	if dir == "" {
		rep.Issues = append(rep.Issues, "gate_toolchain install dir unresolved")
		return rep
	}
	releaseDir, wantRel := filepath.Join(dir, "releases", spec.Version), path.Join("releases", spec.Version)
	if link, err := os.Readlink(cur); err != nil {
		rep.Issues = append(rep.Issues, fmt.Sprintf("active symlink %s missing (%v)", cur, err))
	} else {
		rep.CurrentLink = link
		if link != wantRel {
			curReal, e1 := filepath.EvalSymlinks(cur)
			relReal, e2 := filepath.EvalSymlinks(releaseDir)
			if e1 != nil || e2 != nil || curReal != relReal {
				rep.Issues = append(rep.Issues, fmt.Sprintf("current symlink points to %q, want %q", link, wantRel))
			}
		}
	}
	if m, ok := readVerifiedMarker(filepath.Join(releaseDir, ".verified-"+spec.SHA256), spec.Version, spec.SHA256); ok {
		rep.Verified, rep.ProbeSHA256 = true, m.ProbeSHA256
	} else {
		rep.Issues = append(rep.Issues, fmt.Sprintf("release %s missing verified marker for sha256 %s (run spawn-node toolchain sync)", spec.Version, spec.SHA256[:12]))
	}
	inspectRoot := cur
	if _, err := os.Stat(inspectRoot); err != nil {
		inspectRoot = releaseDir
	}
	for _, b := range requiredBins {
		if !isExec(filepath.Join(inspectRoot, "bin", b)) {
			rep.Missing = append(rep.Missing, "bin/"+b)
		}
	}
	for _, b := range requiredPGBins {
		if !isExec(filepath.Join(inspectRoot, "pg", "bin", b)) {
			rep.Missing = append(rep.Missing, "pg/bin/"+b)
		}
	}
	if len(rep.Missing) > 0 {
		rep.Issues = append(rep.Issues, "missing bundle executables: "+strings.Join(rep.Missing, ", "))
	}
	if bad, err := findLLVMJIT(inspectRoot); err != nil {
		rep.Issues = append(rep.Issues, "pg/lib scan failed: "+err.Error())
	} else if len(bad) > 0 {
		rep.Issues = append(rep.Issues, "forbidden llvmjit.so present under pg/lib: "+strings.Join(bad, ", "))
	}
	sort.Strings(rep.Issues)
	rep.Ready = len(rep.Issues) == 0
	return rep
}

func isExec(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}

func findLLVMJIT(bundleDir string) ([]string, error) {
	pgLib := filepath.Join(bundleDir, "pg", "lib")
	if _, err := os.Stat(pgLib); os.IsNotExist(err) {
		return nil, nil
	}
	var found []string
	err := filepath.WalkDir(pgLib, func(p string, d fs.DirEntry, werr error) error {
		if werr == nil && d.Name() == "llvmjit.so" {
			if rel, rerr := filepath.Rel(bundleDir, p); rerr == nil {
				found = append(found, filepath.ToSlash(rel))
			} else {
				found = append(found, p)
			}
		}
		return werr
	})
	return found, err
}
