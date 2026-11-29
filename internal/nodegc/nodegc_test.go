//go:build unix

package nodegc_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/nodegc"
)

var (
	now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	old = now.Add(-48 * time.Hour)
)

// tree makes files (path → content) under dir, every entry modified at
// mtime; a path ending in "/" is a directory.
func tree(t *testing.T, dir string, mtime time.Time, files map[string]string) {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(dir, p)
		if strings.HasSuffix(p, "/") {
			if err := os.MkdirAll(full, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	touchAll(t, dir, mtime)
}

// touchAll sets the mtime of dir and everything below it.
func touchAll(t *testing.T, dir string, mtime time.Time) {
	t.Helper()
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return err
		}
		return os.Chtimes(p, mtime, mtime)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func fileID(t *testing.T, p string) nodegc.FileID {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	return nodegc.FileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// checkCounts holds the report's invariant: every scanned entry is counted
// once.
func checkCounts(t *testing.T, r nodegc.Report) {
	t.Helper()
	sum := r.Reclaimed + r.Failed + r.SkippedActiveLease + r.SkippedLiveProcess + r.SkippedLocked +
		r.SkippedWithinTTL + r.SkippedNotOwned + r.SkippedUnsafe + r.SkippedUnverified
	if r.Scanned != sum {
		t.Fatalf("scanned %d, counted %d: %+v", r.Scanned, sum, r)
	}
}

// One sweep of a TMPDIR holding every kind of entry: only the abandoned
// ones go (an orphan worktree, a PR probe, a stray file); a lease's, a
// live process's, a locked one, a fresh one, a symlink and a tree over the
// walk budget stay, each counted under its reason; names that are not
// Spawn's and the node's own directories are never candidates.
func TestSweepFailClosed(t *testing.T) {
	dir := realDir(t)
	tree(t, dir, old, map[string]string{
		"spawn-orphan/wt/src/main.rs":         "fn main() {}\n", // 13 bytes
		"pr572-probe/out.txt":                 "probe",          // 5 bytes
		"spawn-stray":                         "x",              // a plain file: 1 byte
		"spawn-wt-gate-abcdefgh.3/Cargo.toml": "[package]",
		"spawn-live/target/debug/build.log":   "log",
		"spawn-locked/pg/postmaster.pid":      "4242",
		"spawn-fresh/a/b/c.txt":               "new",
		"spawn-big/1":                         "", "spawn-big/2": "", "spawn-big/3": "", "spawn-big/4": "", "spawn-big/5": "", "spawn-big/6": "", "spawn-big/7": "", "spawn-big/8": "",
		"keepme/spawn-x":            "not a candidate: not Spawn's name at the top",
		"prx/a":                     "not a candidate: pr without a digit",
		"spawn-/a":                  "not a candidate: no suffix",
		"spawn-node/state/node.key": "the node's own root",
		"spawn-holder/work/state":   "holds the node's work root",
	})
	if err := os.Symlink("/", filepath.Join(dir, "spawn-link")); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(dir, "spawn-fresh/a/b/c.txt")
	if err := os.Chtimes(fresh, now.Add(-time.Minute), now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	live := nodegc.Live{
		Paths:  []string{filepath.Join(dir, "spawn-live/target/debug/build.log"), "/usr/bin/cargo"},
		Locked: map[nodegc.FileID]bool{fileID(t, filepath.Join(dir, "spawn-locked/pg/postmaster.pid")): true},
	}
	rep := nodegc.Sweep(nodegc.Config{
		Targets:    []nodegc.Target{{Dir: dir, Kind: nodegc.Temp, TTL: 24 * time.Hour}},
		Leases:     []string{"gate-abcdefgh.3"},
		Keep:       []string{filepath.Join(dir, "spawn-node"), filepath.Join(dir, "spawn-holder/work")},
		UID:        os.Getuid(),
		Live:       func() (nodegc.Live, error) { return live, nil },
		MaxEntries: 8,
		Now:        func() time.Time { return now },
	})
	checkCounts(t, rep)
	want := nodegc.Report{
		Scanned: 9, Reclaimed: 3, ReclaimedBytes: 13 + 5 + 1,
		SkippedActiveLease: 1, SkippedLiveProcess: 1, SkippedLocked: 1, SkippedWithinTTL: 1, SkippedUnsafe: 2,
		Removed: []string{filepath.Join(dir, "pr572-probe"), filepath.Join(dir, "spawn-orphan"), filepath.Join(dir, "spawn-stray")},
	}
	if !reflect.DeepEqual(rep, want) {
		t.Fatalf("report\n%+v\nwant\n%+v", rep, want)
	}
	for _, gone := range []string{"spawn-orphan", "pr572-probe", "spawn-stray"} {
		if exists(filepath.Join(dir, gone)) {
			t.Errorf("%s not removed", gone)
		}
	}
	for _, kept := range []string{"spawn-wt-gate-abcdefgh.3", "spawn-live", "spawn-locked/pg/postmaster.pid", "spawn-fresh/a/b/c.txt",
		"spawn-big/8", "spawn-link", "keepme", "prx", "spawn-", "spawn-node/state/node.key", "spawn-holder/work/state"} {
		if !exists(filepath.Join(dir, kept)) {
			t.Errorf("%s removed", kept)
		}
	}
	if !exists("/usr") {
		t.Fatal("the symlink's target went")
	}
}

// Dry run judges and counts exactly as a real sweep, and removes nothing.
func TestSweepDryRun(t *testing.T) {
	dir := realDir(t)
	tree(t, dir, old, map[string]string{"spawn-a/f": "12345", "spawn-b/g": "1", "spawn-c/h": ""})
	if err := os.Chtimes(filepath.Join(dir, "spawn-c/h"), now, now); err != nil {
		t.Fatal(err)
	}
	cfg := nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.L0, TTL: time.Hour}},
		UID:     os.Getuid(), DryRun: true,
		Live: func() (nodegc.Live, error) { return nodegc.Live{}, nil },
		Now:  func() time.Time { return now },
	}
	dry := nodegc.Sweep(cfg)
	checkCounts(t, dry)
	if !dry.DryRun || dry.Reclaimed != 2 || dry.ReclaimedBytes != 6 || dry.SkippedWithinTTL != 1 {
		t.Fatalf("dry run: %+v", dry)
	}
	for _, e := range []string{"spawn-a/f", "spawn-b/g", "spawn-c/h"} {
		if !exists(filepath.Join(dir, e)) {
			t.Fatalf("dry run removed %s", e)
		}
	}
	cfg.DryRun = false
	wet := nodegc.Sweep(cfg)
	dry.DryRun = false
	if !reflect.DeepEqual(wet, dry) {
		t.Fatalf("the real sweep differs from its dry run:\n%+v\n%+v", wet, dry)
	}
}

// Without a process and lock view (darwin, or /proc unreadable) nothing
// goes: every owned, unleased candidate is unverified.
func TestSweepUnverifiedRemovesNothing(t *testing.T) {
	dir := realDir(t)
	tree(t, dir, old, map[string]string{"spawn-a/f": "x", "spawn-b/g": "y", "spawn-gate-abcdefgh.3/x": "z"})
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.Temp, TTL: time.Hour}},
		Leases:  []string{"gate-abcdefgh.3"},
		UID:     os.Getuid(),
		Live:    func() (nodegc.Live, error) { return nodegc.Live{}, nodegc.ErrUnsupported },
		Now:     func() time.Time { return now },
	})
	checkCounts(t, rep)
	if rep.Reclaimed != 0 || rep.SkippedUnverified != 2 || rep.SkippedActiveLease != 1 {
		t.Fatalf("%+v", rep)
	}
	for _, e := range []string{"spawn-a", "spawn-b", "spawn-gate-abcdefgh.3"} {
		if !exists(filepath.Join(dir, e)) {
			t.Fatalf("%s removed without proof it is unused", e)
		}
	}
}

// Entries of another uid are never candidates for removal.
func TestSweepNotOwned(t *testing.T) {
	dir := realDir(t)
	tree(t, dir, old, map[string]string{"spawn-a/f": "x", "pr1/g": "y"})
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.Temp, TTL: time.Hour}},
		UID:     os.Getuid() + 1,
		Live:    func() (nodegc.Live, error) { return nodegc.Live{}, nil },
		Now:     func() time.Time { return now },
	})
	checkCounts(t, rep)
	if rep.SkippedNotOwned != 2 || rep.Reclaimed != 0 || !exists(filepath.Join(dir, "spawn-a")) {
		t.Fatalf("%+v", rep)
	}
}

// Targets are swept in order, the tier under pressure first, and Enough
// stops the sweep as soon as the pressure is relieved: here after the
// first Tier-0 directory, so the disk tier is not touched.
func TestSweepOrderAndEnough(t *testing.T) {
	shm, tmp := realDir(t), realDir(t)
	tree(t, shm, old, map[string]string{"spawn-l0-a/blob": "aaaa", "spawn-l0-b/blob": "bbbb", "pr7/x": "not an L0 candidate"})
	tree(t, tmp, old, map[string]string{"spawn-tmp/x": "x"})
	removed := 0
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: shm, Kind: nodegc.L0, TTL: time.Hour}, {Dir: tmp, Kind: nodegc.Temp, TTL: time.Hour}},
		UID:     os.Getuid(),
		Enough: func() bool {
			removed++
			return removed > 1
		},
		Live: func() (nodegc.Live, error) { return nodegc.Live{}, nil },
		Now:  func() time.Time { return now },
	})
	checkCounts(t, rep)
	if !rep.Stopped || rep.Reclaimed != 1 || !reflect.DeepEqual(rep.Removed, []string{filepath.Join(shm, "spawn-l0-a")}) {
		t.Fatalf("%+v", rep)
	}
	if !exists(filepath.Join(shm, "spawn-l0-b")) || !exists(filepath.Join(tmp, "spawn-tmp")) || !exists(filepath.Join(shm, "pr7")) {
		t.Fatal("swept past Enough, or an L0 target's non-spawn entry")
	}
}

// Agent scratch: <job_id>.<epoch> with a valid job id and epoch over 0.
func TestScratchCandidates(t *testing.T) {
	dir := realDir(t)
	tree(t, dir, old, map[string]string{
		"gate-abcdefgh.3/x": "x", "agent-0123456789.12/y": "y",
		"gate-abcdefgh.0/x": "epoch 0", "gate-ab.1/x": "job id too short", "Gate-ABCDEFGH.1/x": "upper case",
		"gate-abcdefgh/x": "no epoch", "spawn-x/x": "not scratch", "gate-abcdefgh.1x/x": "epoch not a number",
	})
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.Scratch, TTL: time.Hour}},
		UID:     os.Getuid(),
		Live:    func() (nodegc.Live, error) { return nodegc.Live{}, nil },
		Now:     func() time.Time { return now },
	})
	want := []string{filepath.Join(dir, "agent-0123456789.12"), filepath.Join(dir, "gate-abcdefgh.3")}
	if rep.Scanned != 2 || !reflect.DeepEqual(rep.Removed, want) {
		t.Fatalf("%+v", rep)
	}
}

// A removal that fails is counted, and the sweep goes on.
func TestSweepRemovalFails(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root removes from a read-only directory")
	}
	dir := realDir(t)
	tree(t, dir, old, map[string]string{"spawn-a/f": "x"})
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.Temp, TTL: time.Hour}, {Dir: filepath.Join(dir, "missing"), Kind: nodegc.Temp}},
		UID:     os.Getuid(),
		Live:    func() (nodegc.Live, error) { return nodegc.Live{}, nil },
		Now:     func() time.Time { return now },
	})
	checkCounts(t, rep)
	if rep.Failed != 1 || rep.Reclaimed != 0 {
		t.Fatalf("%+v", rep)
	}
}

// The report lists at most MaxListed removals, and counts them all.
func TestSweepRemovedBounded(t *testing.T) {
	dir := realDir(t)
	files := map[string]string{}
	for i := range nodegc.MaxListed + 8 {
		files[filepath.Join("spawn-"+strings.Repeat("x", i+1), "f")] = "x"
	}
	tree(t, dir, old, files)
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.L0, TTL: time.Hour}},
		UID:     os.Getuid(),
		Live:    func() (nodegc.Live, error) { return nodegc.Live{}, nil },
		Now:     func() time.Time { return now },
	})
	if rep.Reclaimed != nodegc.MaxListed+8 || len(rep.Removed) != nodegc.MaxListed {
		t.Fatalf("reclaimed %d, listed %d", rep.Reclaimed, len(rep.Removed))
	}
}

// The live view is required: a sweep whose view fails keeps everything.
func TestSweepViewError(t *testing.T) {
	dir := realDir(t)
	tree(t, dir, old, map[string]string{"spawn-a/f": "x"})
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.L0, TTL: time.Hour}},
		UID:     os.Getuid(),
		Live:    func() (nodegc.Live, error) { return nodegc.Live{}, errors.New("/proc/locks: EACCES") },
		Now:     func() time.Time { return now },
	})
	if rep.SkippedUnverified != 1 || !exists(filepath.Join(dir, "spawn-a/f")) {
		t.Fatalf("%+v", rep)
	}
}

// The default view: /proc on Linux, where an orphan goes; elsewhere none,
// so nothing goes (unverified).
func TestDefaultView(t *testing.T) {
	dir := realDir(t)
	tree(t, dir, old, map[string]string{"spawn-a/f": "x"})
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.L0, TTL: time.Hour}},
		UID:     os.Getuid(),
		Now:     func() time.Time { return now },
	})
	_, err := nodegc.ReadLive()
	switch {
	case runtime.GOOS == "linux" && (err != nil || rep.Reclaimed != 1):
		t.Fatalf("Linux: %+v, view %v", rep, err)
	case runtime.GOOS != "linux" && (!errors.Is(err, nodegc.ErrUnsupported) || rep.SkippedUnverified != 1 || !exists(filepath.Join(dir, "spawn-a/f"))):
		t.Fatalf("%s: %+v, view %v", runtime.GOOS, rep, err)
	}
}

// A symlink in a candidate is removed as itself, never followed: neither
// the directory it names nor that directory's mode changes, and read-only
// directories of the candidate's own still go.
func TestSweepNeverFollowsSymlinks(t *testing.T) {
	base := realDir(t)
	outside := filepath.Join(base, "outside")
	tree(t, outside, old, map[string]string{"keep.txt": "precious"})
	if err := os.Chmod(outside, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(outside, 0o700) })
	dir := filepath.Join(base, "tmp")
	tree(t, dir, old, map[string]string{"spawn-a/ro/deep/f": "x"})
	for link, target := range map[string]string{"spawn-a/abs": outside, "spawn-a/rel": "../../outside", "spawn-a/ro/up": "../../../outside/keep.txt"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, ro := range []string{"spawn-a/ro/deep", "spawn-a/ro"} {
		if err := os.Chmod(filepath.Join(dir, ro), 0o555); err != nil {
			t.Fatal(err)
		}
	}
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.L0, TTL: time.Hour}},
		UID:     os.Getuid(),
		Live:    func() (nodegc.Live, error) { return nodegc.Live{}, nil },
		Now:     func() time.Time { return time.Now().Add(48 * time.Hour) }, // a symlink's own mtime cannot be set back
	})
	checkCounts(t, rep)
	if rep.Reclaimed != 1 || exists(filepath.Join(dir, "spawn-a")) {
		t.Fatalf("the candidate was not removed: %+v", rep)
	}
	fi, err := os.Stat(outside)
	if err != nil || fi.Mode().Perm() != 0o555 {
		t.Fatalf("the directory a symlink named changed: %v %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(outside, "keep.txt")); err != nil || string(b) != "precious" {
		t.Fatalf("a file a symlink named was touched: %q %v", b, err)
	}
}

// A candidate holding a mount point of the daemon's namespace is never
// walked or removed: a bind mount there would take its source with it.
func TestSweepKeepsMountPoints(t *testing.T) {
	dir := realDir(t)
	tree(t, dir, old, map[string]string{"spawn-holds/mnt/f": "on another filesystem", "spawn-is/f": "x", "spawn-plain/f": "x"})
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: dir, Kind: nodegc.L0, TTL: time.Hour}},
		UID:     os.Getuid(),
		Live: func() (nodegc.Live, error) {
			return nodegc.Live{Mounts: []string{"/", filepath.Join(dir, "spawn-holds", "mnt"), filepath.Join(dir, "spawn-is")}}, nil
		},
		Now: func() time.Time { return now },
	})
	checkCounts(t, rep)
	if rep.SkippedUnsafe != 2 || rep.Reclaimed != 1 || !exists(filepath.Join(dir, "spawn-holds/mnt/f")) || !exists(filepath.Join(dir, "spawn-is/f")) {
		t.Fatalf("%+v", rep)
	}
}

// A kept directory not made yet, under a symlinked parent, still protects
// the real directory that will hold it (agent_work_root under /tmp, which
// resolves to /private/tmp on darwin).
func TestSweepKeepNotMadeYet(t *testing.T) {
	base := realDir(t)
	real := filepath.Join(base, "real")
	tree(t, real, old, map[string]string{"spawn-node/state/node.key": "k", "spawn-orphan/f": "x"})
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	rep := nodegc.Sweep(nodegc.Config{
		Targets: []nodegc.Target{{Dir: link, Kind: nodegc.Temp, TTL: time.Hour}},
		Keep:    []string{filepath.Join(link, "spawn-node", "agent-work", "not", "made")},
		UID:     os.Getuid(),
		Live:    func() (nodegc.Live, error) { return nodegc.Live{}, nil },
		Now:     func() time.Time { return now },
	})
	if rep.Scanned != 1 || rep.Reclaimed != 1 || !exists(filepath.Join(real, "spawn-node/state/node.key")) {
		t.Fatalf("the node's own root was a candidate: %+v", rep)
	}
}
