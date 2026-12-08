package cas

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Result retention (section 10.3).
const (
	AckedResultKeep   = 24 * time.Hour
	UnackedResultKeep = 7 * 24 * time.Hour
	// AckedMarker is created in a result directory when the ledger has
	// acknowledged it (or fenced it): its mtime starts the 24 h clock.
	AckedMarker = ".acked"
)

// GCResults removes results/<job>.<epoch>/ directories: 24 h after the
// marker AckedMarker appeared, or 7 days after the directory was last
// written when it was never acknowledged. Directories named in held (a
// running job or an unacknowledged result this process advertises) are
// never touched. It returns the names removed.
func GCResults(resultsDir string, held map[string]bool, now time.Time) []string {
	ents, _ := os.ReadDir(resultsDir)
	var removed []string
	for _, e := range ents {
		if !e.IsDir() || held[e.Name()] {
			continue
		}
		dir := filepath.Join(resultsDir, e.Name())
		keep, since := UnackedResultKeep, time.Time{}
		if fi, err := os.Stat(filepath.Join(dir, AckedMarker)); err == nil {
			keep, since = AckedResultKeep, fi.ModTime()
		} else if fi, err := e.Info(); err == nil {
			since = fi.ModTime()
		}
		if !since.IsZero() && now.Sub(since) > keep {
			if RemoveTree(dir) == nil {
				removed = append(removed, e.Name())
			}
		}
	}
	return removed
}

// VersionsFile lists, newest first, the versions of a versioned directory
// (cargo-homes/<R>, web-deps/<W>) that were made current.
const VersionsFile = ".versions"

// ReadVersions reads dir/.versions, newest first.
func ReadVersions(dir string) []string {
	f, err := os.Open(filepath.Join(dir, VersionsFile))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v := strings.TrimSpace(sc.Text()); v != "" && isValidName(v) {
			out = append(out, v)
		}
	}
	return out
}

// PushVersion makes v the current version of dir (tmp + rename).
func PushVersion(dir, v string) error {
	list := []string{v}
	for _, o := range ReadVersions(dir) {
		if o != v && len(list) < 16 {
			list = append(list, o)
		}
	}
	f, err := os.CreateTemp(dir, ".versions-*")
	if err != nil {
		return err
	}
	_, werr := f.WriteString(strings.Join(list, "\n") + "\n")
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(f.Name())
		return errors.Join(werr, cerr)
	}
	return os.Rename(f.Name(), filepath.Join(dir, VersionsFile))
}

// GCVersions keeps the current version of dir and the one before it, and
// any version in inUse (a running job's R or W); every other version and
// every abandoned staging directory (".staging-*" older than an hour) is
// removed. It returns the names removed.
func GCVersions(dir string, inUse map[string]bool, now time.Time) []string {
	return GCVersionsKeep(dir, inUse, now, 2)
}

// GCVersionsKeep keeps the newest keep versions listed in .versions (none
// when keep <= 0) plus any version in inUse, removing other version
// directories and abandoned ".staging-*" directories older than an hour.
func GCVersionsKeep(dir string, inUse map[string]bool, now time.Time, keep int) []string {
	kept := map[string]bool{}
	if keep > 0 {
		for i, v := range ReadVersions(dir) {
			if i < keep {
				kept[v] = true
			}
		}
	}
	ents, _ := os.ReadDir(dir)
	var removed []string
	for _, e := range ents {
		name := e.Name()
		if !e.IsDir() {
			continue
		}
		if strings.HasPrefix(name, ".staging-") {
			if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > time.Hour {
				if RemoveTree(filepath.Join(dir, name)) == nil {
					removed = append(removed, name)
				}
			}
			continue
		}
		if strings.HasPrefix(name, ".") || kept[name] || inUse[name] {
			continue
		}
		if RemoveTree(filepath.Join(dir, name)) == nil {
			removed = append(removed, name)
		}
	}
	return removed
}

// RemoveTree removes a tree that may have been made read-only (0555
// directories, 0444 files): it gives the owner write permission on each
// directory first.
func RemoveTree(dir string) error {
	err := os.RemoveAll(dir)
	if err == nil {
		return nil
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// MakeReadOnly sets every directory under root to 0555 and every regular
// file to 0444 (0555 when it was executable). Symlinks are left alone.
func MakeReadOnly(root string) error {
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			dirs = append(dirs, p)
		case d.Type().IsRegular():
			fi, err := d.Info()
			if err != nil {
				return err
			}
			mode := os.FileMode(0o444)
			if fi.Mode()&0o111 != 0 {
				mode = 0o555
			}
			return os.Chmod(p, mode)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- { // children before parents
		if err := os.Chmod(dirs[i], 0o555); err != nil {
			return err
		}
	}
	return nil
}
