// Package nodegc reclaims what jobs and agent sessions leave on a node:
// agent job scratch (<job_id>.<epoch> under agent_work_root), TMPDIR
// leftovers (spawn-*, pr<digit>*: worktrees, PR probes) and Spawn-owned
// Tier-0 tmpfs directories (spawn-*), which hold RAM until removed.
//
// It fails closed. An entry goes only when it is the daemon's own (its uid,
// a plain directory or file), untouched for its target's TTL, named by no
// lease the node holds, used by no live process (cwd, root, executable or
// open file, from /proc), and holds no locked file (flock or fcntl, from
// /proc/locks); a tree larger than the walk budget, or one that cannot be
// read whole, stays. Where the platform has no /proc to show processes and
// locks, nothing goes.
package nodegc

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/cas"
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

// Live is what proves an entry in use.
type Live struct {
	// Paths are the cwd, root, executable and open files of every
	// process the daemon may inspect (its uid's, or all as root).
	Paths []string
	// Locked are the files someone holds a flock or fcntl lock on.
	Locked map[FileID]bool
}

// uses reports whether a live process works in p: one of its paths is p
// or lies below it.
func (l Live) uses(p string) bool {
	return slices.ContainsFunc(l.Paths, func(q string) bool { return within(q, p) })
}

// within reports whether p is dir or lies below it.
func within(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// Config is one sweep.
type Config struct {
	// Targets are swept in order: the tier under pressure first.
	Targets []Target
	// Leases are the "<job_id>.<epoch>" of every lease the node holds; an
	// entry whose name contains one is that lease's.
	Leases []string
	// Keep are the node's own directories (state root, work_root,
	// agent_work_root): an entry that is or holds one is never a candidate,
	// even when its name matches (--root /tmp/spawn-node).
	Keep []string
	// UID is the daemon's: only its own entries are candidates.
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
	SkippedNotOwned    int
	SkippedUnsafe      int      // not a plain file or directory, unreadable, or over the walk budget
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
	live, liveErr := cfg.Live()
	now := cfg.Now()
	keep := make([]string, 0, len(cfg.Keep))
	for _, k := range cfg.Keep {
		if r, err := filepath.EvalSymlinks(k); err == nil {
			k = r
		}
		keep = append(keep, filepath.Clean(k))
	}
	for _, t := range cfg.Targets {
		// Real paths: /proc shows processes' paths resolved.
		dir, err := filepath.EvalSymlinks(t.Dir)
		if err != nil {
			continue
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			p := filepath.Join(dir, e.Name())
			if !t.Kind.candidate(e.Name()) || slices.ContainsFunc(keep, func(k string) bool { return within(k, p) }) {
				continue
			}
			if cfg.Enough != nil && cfg.Enough() {
				rep.Stopped = true
				return rep
			}
			rep.Scanned++
			v, size := judge(cfg, live, liveErr, now.Add(-t.TTL), p)
			if v != reclaim {
				rep.skip(v)
				continue
			}
			if !cfg.DryRun {
				if err := cas.RemoveTree(p); err != nil {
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
	}
	return rep
}

// judge decides one candidate, cheapest checks first, and returns the
// bytes it would free.
func judge(cfg Config, live Live, liveErr error, cutoff time.Time, p string) (verdict, int64) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() && !fi.Mode().IsRegular() {
		return unsafe, 0
	}
	if uid, ok := owner(fi); !ok || uid != cfg.UID {
		return notOwned, 0
	}
	name := filepath.Base(p)
	for _, l := range cfg.Leases {
		if strings.Contains(name, l) {
			return activeLease, 0
		}
	}
	if liveErr != nil {
		return unverified, 0
	}
	if live.uses(p) {
		return liveProcess, 0
	}
	return inspect(p, cutoff, live.Locked, cfg.MaxEntries)
}

// inspect walks p without following symlinks: it stays when anything in
// it was modified after cutoff or is locked, and is unsafe when it cannot
// be read whole or holds more than max entries; otherwise it is
// reclaimable, freeing the bytes of its regular files.
func inspect(p string, cutoff time.Time, lockedFiles map[FileID]bool, max int) (verdict, int64) {
	v, n := reclaim, 0
	var size int64
	err := filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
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
		id, ok := fileID(fi)
		switch {
		case !ok:
			v = unsafe
		case fi.ModTime().After(cutoff):
			v = withinTTL
		case lockedFiles[id]:
			v = locked
		default:
			if fi.Mode().IsRegular() {
				size += fi.Size()
			}
			return nil
		}
		return fs.SkipAll
	})
	if err != nil {
		return unsafe, 0
	}
	return v, size
}
