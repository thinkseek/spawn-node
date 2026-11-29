// Package nodegc reclaims what jobs and agent sessions leave on a node:
// agent job scratch (<job_id>.<epoch> under agent_work_root), TMPDIR
// leftovers (spawn-*, pr<digit>*: worktrees, PR probes) and Spawn-owned
// Tier-0 tmpfs directories (spawn-*), which hold RAM until removed.
//
// It fails closed. An entry goes only when every file in it is the
// daemon's own (its uid; plain files, directories and symlinks on the
// target's filesystem, no mount point inside), untouched for its target's
// TTL, named by no lease the node holds, used by no live process (cwd,
// root, executable, open or mapped file, from /proc), and holding no
// locked file (flock or fcntl, from /proc/locks); a tree larger than the
// walk budget, or one that cannot be read whole, stays. Where the platform
// has no /proc to show processes, locks and mounts, nothing goes.
//
// Removal never follows a symlink and never leaves the entry's filesystem
// or its owner's files: each directory is opened below its parent
// (os.Root), checked to be the inode its Lstat named, given owner write
// through its own handle, emptied the same way and unlinked, so an entry
// swapped for a symlink after it was judged is refused, not followed.
package nodegc

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// ErrUnsupported is ReadLive's error on a platform without /proc.
var ErrUnsupported = errors.New("nodegc: no process and lock view on this platform")

// Bounds of a sweep.
const (
	// DefaultMaxEntries is the most entries one candidate's walk inspects.
	DefaultMaxEntries = 1 << 20
	// MaxListed bounds Report.Removed.
	MaxListed = 32
)

// Kind is what a target's entries are, which says which are candidates.
type Kind uint8

const (
	// Scratch entries are <job_id>.<epoch> directories agent jobs worked in.
	Scratch Kind = iota
	// Temp entries are TMPDIR's spawn-* and pr<digit>* (pr572-probe):
	// what agent sessions leave behind.
	Temp
	// L0 entries are a Tier-0 tmpfs's spawn-* directories.
	L0
)

// candidate reports whether name is one of k's entries.
func (k Kind) candidate(name string) bool {
	switch k {
	case Scratch:
		i := strings.LastIndexByte(name, '.')
		if i < 0 || !proto.ValidJobID(name[:i]) {
			return false
		}
		epoch, err := proto.ParseDecimal(name[i+1:])
		return err == nil && epoch > 0
	case Temp:
		return spawnName(name) || len(name) > 2 && name[:2] == "pr" && name[2] >= '0' && name[2] <= '9'
	case L0:
		return spawnName(name)
	}
	return false
}

func spawnName(name string) bool {
	return len(name) > len("spawn-") && strings.HasPrefix(name, "spawn-")
}

// Target is one directory whose entries the sweep judges.
type Target struct {
	Dir  string
	Kind Kind
	// TTL: an entry with anything modified more recently stays.
	TTL time.Duration
}

// FileID names a file by device and inode, as stat reports them.
type FileID struct{ Dev, Ino uint64 }

// Live is what proves an entry in use, or not the daemon's to walk.
type Live struct {
	// Paths are the cwd, root, executable, open and mapped files of every
	// process the daemon may inspect (its uid's, or all as root).
	Paths []string
	// Locked are the files someone holds a flock or fcntl lock on.
	Locked map[FileID]bool
	// Mounts are the mount points of the daemon's mount namespace: an
	// entry holding one is never walked or removed (removing through a
	// bind mount would take its source's files with it).
	Mounts []string
}

// uses reports whether a live process works in p: one of its paths is p
// or lies below it.
func (l Live) uses(p string) bool {
	return slices.ContainsFunc(l.Paths, func(q string) bool { return within(q, p) })
}

// mounted reports whether a mount point is p or lies below it.
func (l Live) mounted(p string) bool {
	return slices.ContainsFunc(l.Mounts, func(m string) bool { return within(m, p) })
}

// within reports whether p is dir or lies below it.
func within(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// resolve is p with its symlinks resolved through its deepest existing
// ancestor, the rest rejoined: a kept directory not made yet under a
// symlinked parent (agent_work_root under /tmp -> /private/tmp) still
// matches the real paths the sweep walks.
func resolve(p string) string {
	p = filepath.Clean(p)
	var rest []string
	for d := p; ; d = filepath.Dir(d) {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			return filepath.Join(append([]string{r}, rest...)...)
		}
		if filepath.Dir(d) == d {
			return p
		}
		rest = append([]string{filepath.Base(d)}, rest...)
	}
}

// Config is one sweep.
type Config struct {
	// Targets are swept in order: the tier under pressure first.
	Targets []Target
	// Leases are the "<job_id>.<epoch>" of every lease the node holds; an
	// entry whose name contains one is that lease's.
	Leases []string
	// Keep are the node's own directories (state root, work_root,
	// agent_work_root), made yet or not: an entry that is or holds one is
	// never a candidate, even when its name matches (--root /tmp/spawn-node).
	Keep []string
	// UID is the daemon's: only an entry all of whose files are its own is
	// a candidate.
	UID int
	// DryRun judges and counts, and removes nothing.
	DryRun bool
	// Enough, when set, is asked before each candidate; true stops the
	// sweep (the pressure it ran for is relieved).
	Enough func() bool
	// Live reads the process and lock view (default ReadLive).
	Live func() (Live, error)
	// MaxEntries bounds each candidate's walk (default DefaultMaxEntries).
	MaxEntries int
	// Now is the clock (default time.Now).
	Now func() time.Time
}

// Report is what one sweep did, or would do when dry. Every scanned entry
// is counted once: Scanned = Reclaimed + Failed + the Skipped counts.
type Report struct {
	DryRun             bool
	Scanned            int
	Reclaimed          int
	ReclaimedBytes     int64 // apparent size of the regular files removed
	Failed             int   // removal failed (part may be gone)
	SkippedActiveLease int
	SkippedLiveProcess int
	SkippedLocked      int
	SkippedWithinTTL   int
	SkippedNotOwned    int      // a file in it is another user's
	SkippedUnsafe      int      // a special file, another filesystem or a mount point in it, unreadable, or over the walk budget
	SkippedUnverified  int      // no process and lock view to prove it unused
	Stopped            bool     // Enough ended the sweep early
	Removed            []string // the first MaxListed reclaimed, in sweep order: the audit trail
}

// verdict is the judgement of one entry.
type verdict uint8

const (
	reclaim verdict = iota
	activeLease
	liveProcess
	locked
	withinTTL
	notOwned
	unsafe
	unverified
)

func (r *Report) skip(v verdict) {
	switch v {
	case activeLease:
		r.SkippedActiveLease++
	case liveProcess:
		r.SkippedLiveProcess++
	case locked:
		r.SkippedLocked++
	case withinTTL:
		r.SkippedWithinTTL++
	case notOwned:
		r.SkippedNotOwned++
	case unsafe:
		r.SkippedUnsafe++
	case unverified:
		r.SkippedUnverified++
	}
}

// view is what a sweep reads once, for all its targets.
type view struct {
	live    Live
	liveErr error
	now     time.Time
	keep    []string
}

// Sweep judges every candidate of every target and removes those it may.
func Sweep(cfg Config) Report {
	if cfg.Live == nil {
		cfg.Live = ReadLive
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultMaxEntries
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	rep := Report{DryRun: cfg.DryRun}
	v := view{now: cfg.Now()}
	v.live, v.liveErr = cfg.Live()
	for _, k := range cfg.Keep {
		v.keep = append(v.keep, resolve(k))
	}
	for _, t := range cfg.Targets {
		if sweepTarget(cfg, v, t, &rep) {
			break
		}
	}
	return rep
}

// sweepTarget judges t's candidates and removes those it may, listing and
// removing through one handle on t's directory; it reports whether Enough
// stopped the sweep.
func sweepTarget(cfg Config, v view, t Target, rep *Report) bool {
	// Real paths: /proc shows processes' paths resolved.
	dir, err := filepath.EvalSymlinks(t.Dir)
	if err != nil {
		return false
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	dfi, err := root.Stat(".")
	if err != nil {
		return false
	}
	dirID, _ := fileID(dfi)
	ents, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return false
	}
	c := checks{dev: dirID.Dev, uid: cfg.UID, cutoff: v.now.Add(-t.TTL), locked: v.live.Locked}
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		if !t.Kind.candidate(e.Name()) || slices.ContainsFunc(v.keep, func(k string) bool { return within(k, p) }) {
			continue
		}
		if cfg.Enough != nil && cfg.Enough() {
			rep.Stopped = true
			return true
		}
		rep.Scanned++
		verdict, id, size := judge(cfg, v, c, p)
		if verdict != reclaim {
			rep.skip(verdict)
			continue
		}
		if !cfg.DryRun {
			if err := remove(root, e.Name(), id, cfg.UID); err != nil {
				rep.Failed++
				continue
			}
		}
		rep.Reclaimed++
		rep.ReclaimedBytes += size
		if len(rep.Removed) < MaxListed {
			rep.Removed = append(rep.Removed, p)
		}
	}
	return false
}

// judge decides one candidate, cheapest checks first, and returns the file
// id it judged (what removal must find) and the bytes it would free.
func judge(cfg Config, v view, c checks, p string) (verdict, FileID, int64) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() && !fi.Mode().IsRegular() {
		return unsafe, FileID{}, 0
	}
	if uid, ok := owner(fi); !ok || uid != cfg.UID {
		return notOwned, FileID{}, 0
	}
	name := filepath.Base(p)
	for _, l := range cfg.Leases {
		if strings.Contains(name, l) {
			return activeLease, FileID{}, 0
		}
	}
	switch {
	case v.liveErr != nil:
		return unverified, FileID{}, 0
	case v.live.mounted(p):
		return unsafe, FileID{}, 0
	case v.live.uses(p):
		return liveProcess, FileID{}, 0
	}
	return inspect(p, c, cfg.MaxEntries)
}

// checks are what every file of a candidate must pass.
type checks struct {
	dev    uint64 // the target directory's filesystem
	uid    int
	cutoff time.Time
	locked map[FileID]bool
}

// entry judges one file of a candidate (its Lstat): another filesystem
// (a submount, a bind mount from another device) is unsafe, another
// user's file not owned, a file modified after the cutoff within its TTL.
func (c checks) entry(fi fs.FileInfo) verdict {
	id, ok := fileID(fi)
	uid, owned := owner(fi)
	switch {
	case !ok || !owned || id.Dev != c.dev:
		return unsafe
	case uid != c.uid:
		return notOwned
	case fi.ModTime().After(c.cutoff):
		return withinTTL
	case c.locked[id]:
		return locked
	}
	return reclaim
}

// inspect walks p without following symlinks, checking every file: the
// first that fails decides, and a tree that cannot be read whole or holds
// more than max entries is unsafe. It returns p's file id and, when
// reclaimable, the bytes of its regular files.
func inspect(p string, c checks, max int) (verdict, FileID, int64) {
	v, n := reclaim, 0
	var top FileID
	var size int64
	err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if n++; n > max {
			v = unsafe
			return fs.SkipAll
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if path == p {
			top, _ = fileID(fi)
		}
		if v = c.entry(fi); v != reclaim {
			return fs.SkipAll
		}
		if fi.Mode().IsRegular() {
			size += fi.Size()
		}
		return nil
	})
	switch {
	case err != nil:
		return unsafe, top, 0
	case v != reclaim:
		return v, top, 0
	}
	return reclaim, top, size
}

// Errors of a removal that met something it may not touch.
var (
	errChanged  = errors.New("nodegc: entry changed since it was judged")
	errBoundary = errors.New("nodegc: entry on another filesystem or of another user")
)

// remove removes parent's entry name, which judge saw as id.
func remove(parent *os.Root, name string, id FileID, uid int) error {
	fi, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if got, ok := fileID(fi); !ok || got != id {
		return errChanged
	}
	return removeEntry(parent, name, fi, id.Dev, uid)
}

// removeEntry removes parent's entry name, whose Lstat is fi, staying on
// dev and among uid's files. A directory is opened below parent (os.Root:
// openat, never outside it), checked to be fi's inode (OpenRoot follows a
// symlink swapped in meanwhile; the check refuses it), given owner rwx
// through its own handle (fchmod: no path is resolved again), emptied
// entry by entry and unlinked; anything else is unlinked, a symlink as
// itself.
func removeEntry(parent *os.Root, name string, fi fs.FileInfo, dev uint64, uid int) error {
	id, ok := fileID(fi)
	if o, owned := owner(fi); !ok || !owned || id.Dev != dev || o != uid {
		return errBoundary
	}
	if !fi.IsDir() {
		return parent.Remove(name)
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	ents, err := openedDir(dir, id)
	if err != nil {
		return err
	}
	for _, e := range ents {
		efi, err := dir.Lstat(e.Name())
		if err != nil {
			return err
		}
		if err := removeEntry(dir, e.Name(), efi, dev, uid); err != nil {
			return err
		}
	}
	return parent.Remove(name)
}

// openedDir checks that dir is the directory id, gives its owner rwx
// through its own handle, and lists it.
func openedDir(dir *os.Root, id FileID) ([]fs.DirEntry, error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if got, ok := fileID(fi); !ok || got != id {
		return nil, errChanged
	}
	if perm := fi.Mode().Perm(); perm&0o700 != 0o700 {
		if err := f.Chmod(perm | 0o700); err != nil {
			return nil, err
		}
	}
	return f.ReadDir(-1)
}
