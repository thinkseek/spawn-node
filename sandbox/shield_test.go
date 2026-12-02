package sandbox

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func realTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func mustMkdir(t *testing.T, ps ...string) {
	t.Helper()
	for _, p := range ps {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func mustLink(t *testing.T, to, at string) {
	t.Helper()
	if err := os.Symlink(to, at); err != nil {
		t.Fatal(err)
	}
}

// Review round 15 (P1-1b): walkChain reads every symlink on the way
// (absolute, relative, chained, with ..) and ends at the canonical path.
func TestWalkChain(t *testing.T) {
	base := realTemp(t)
	mustMkdir(t, filepath.Join(base, "opt", "tools", "bin"), filepath.Join(base, "home", "real_slot"))
	mustLink(t, filepath.Join(base, "opt", "tools"), filepath.Join(base, "tools")) // absolute
	mustLink(t, "../home/real_slot", filepath.Join(base, "opt", "slot"))           // relative, ..
	mustLink(t, "opt/slot", filepath.Join(base, "chain"))                          // to a link
	links, real, err := walkChain(filepath.Join(base, "tools", "bin"))
	if err != nil || real != filepath.Join(base, "opt", "tools", "bin") || len(links) != 1 || links[0].Path != filepath.Join(base, "tools") || links[0].Target != filepath.Join(base, "opt", "tools") {
		t.Fatalf("absolute: %v %q %v", links, real, err)
	}
	links, real, err = walkChain(filepath.Join(base, "chain"))
	if err != nil || real != filepath.Join(base, "home", "real_slot") || len(links) != 2 ||
		links[0] != (shieldLink{filepath.Join(base, "chain"), "opt/slot"}) || links[1] != (shieldLink{filepath.Join(base, "opt", "slot"), "../home/real_slot"}) {
		t.Fatalf("chained: %v %q %v", links, real, err)
	}
	if r, _ := filepath.EvalSymlinks(filepath.Join(base, "chain")); r != real {
		t.Fatalf("walk %q, kernel %q", real, r)
	}
	if _, _, err := walkChain(filepath.Join(base, "missing", "x")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if err := os.WriteFile(filepath.Join(base, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := walkChain(filepath.Join(base, "file", "x")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("below a file: %v", err)
	}
	mustLink(t, "loop", filepath.Join(base, "loop"))
	if _, _, err := walkChain(filepath.Join(base, "loop")); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("loop: %v", err)
	}
}

// Review round 15 (P1-1b): of a kept path through an alias in a shield,
// the alias is recreated (a link) and only its real target is bound back,
// at its real path, in whichever shield holds it; a target outside every
// shield is not bound at all (the alias reaches it, masks and all).
func TestPlanShieldsLinksAndRealTargets(t *testing.T) {
	base := realTemp(t)
	tmp, home, opt := filepath.Join(base, "tmp"), filepath.Join(base, "home"), filepath.Join(base, "opt")
	mustMkdir(t, filepath.Join(home, "real_slot"), filepath.Join(opt, "tools", "secret"), filepath.Join(home, ".cargo", "bin"), tmp)
	mustLink(t, filepath.Join(home, "real_slot"), filepath.Join(tmp, "work_alias"))
	mustLink(t, filepath.Join(opt, "tools"), filepath.Join(tmp, "tools"))
	roots := []string{tmp, home}
	set, err := planShields(roots, []string{
		filepath.Join(tmp, "work_alias"), filepath.Join(home, "real_slot"),
		filepath.Join(tmp, "tools"), filepath.Join(home, ".cargo", "bin"), filepath.Join(home, ".cargo", "bin", "x-missing"),
		filepath.Join(home, ".cargo"), // holds .cargo/bin: that one comes with it
	})
	if err != nil {
		t.Fatal(err)
	}
	wantLinks := []shieldLink{{filepath.Join(tmp, "tools"), filepath.Join(opt, "tools")}, {filepath.Join(tmp, "work_alias"), filepath.Join(home, "real_slot")}}
	if !slices.Equal(set.Links, wantLinks) {
		t.Errorf("links %v, want %v", set.Links, wantLinks)
	}
	wantTargets := []string{filepath.Join(home, ".cargo"), filepath.Join(home, "real_slot")}
	if !slices.Equal(set.Targets, wantTargets) {
		t.Errorf("targets %v, want %v", set.Targets, wantTargets)
	}
	if in := set.within(tmp); len(in.Targets) != 0 || len(in.Links) != 2 {
		t.Errorf("within tmp: %+v", in)
	}
	if in := set.within(home); len(in.Links) != 0 || len(in.Targets) != 2 {
		t.Errorf("within home: %+v", in)
	}
	// A kept path resolving to a shield root (or above) binds nothing.
	mustLink(t, tmp, filepath.Join(home, "to-tmp"))
	mustLink(t, "/", filepath.Join(home, "to-root"))
	set, err = planShields(roots, []string{filepath.Join(home, "to-tmp"), filepath.Join(home, "to-root"), tmp})
	if err != nil || len(set.Targets) != 0 || len(set.Links) != 2 {
		t.Fatalf("to a root: %+v %v", set, err)
	}
	// A link inside a bound target is there already.
	mustLink(t, filepath.Join(home, "real_slot"), filepath.Join(home, ".cargo", "slot-link"))
	set, err = planShields(roots, []string{filepath.Join(home, ".cargo"), filepath.Join(home, ".cargo", "slot-link")})
	if err != nil || len(set.Links) != 0 || !slices.Equal(set.Targets, wantTargets) {
		t.Fatalf("link in a target: %+v %v", set, err)
	}
	if set, _ := planShields(nil, []string{filepath.Join(tmp, "work_alias")}); !set.empty() {
		t.Fatalf("no shield: %+v", set)
	}
}

// Review round 15 (P1-3): only the slot's path, and the directories on the
// way to it, may be in /dev/shm; its contents and a link's target are not
// looked into.
func TestAssertOnlyChain(t *testing.T) {
	shm := realTemp(t)
	slot := filepath.Join(shm, "a", "slot")
	mustMkdir(t, filepath.Join(slot, "inside"))
	other := realTemp(t)
	mustLink(t, other, filepath.Join(shm, "alias"))
	set := shieldSet{Links: []shieldLink{{filepath.Join(shm, "alias"), other}}, Targets: []string{slot}}
	if err := assertOnlyChain(shm, set); err != nil {
		t.Fatal(err)
	}
	if err := assertOnlyChain(shm, shieldSet{Targets: []string{slot}}); err == nil || !strings.Contains(err.Error(), "alias") {
		t.Fatalf("an unlisted link passed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shm, "a", "host-seg"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := assertOnlyChain(shm, set); err == nil || !strings.Contains(err.Error(), "host-seg") {
		t.Fatalf("a sibling of the slot passed: %v", err)
	}
	empty := realTemp(t)
	if err := assertOnlyChain(empty, shieldSet{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(empty, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := assertOnlyChain(empty, shieldSet{}); err == nil {
		t.Fatal("an entry in an empty shm passed")
	}
	if err := assertOnlyChain(filepath.Join(empty, "missing"), shieldSet{}); err != nil {
		t.Fatalf("unlistable: %v", err)
	}
}

// Review round 16 (P2-2): a relative link through a directory nothing
// else puts back (tools -> hop/../real-tools) is recreated pointing at its
// target as resolved, so it never dangles on the shield's tmpfs; walkChain
// itself still reports the link as read.
func TestPlanShieldsLinkThroughDotDotRecreatedResolved(t *testing.T) {
	base := realTemp(t)
	tmp, outside := filepath.Join(base, "tmp"), filepath.Join(base, "opt", "real")
	mustMkdir(t, filepath.Join(tmp, "hop"), filepath.Join(tmp, "real-tools"), filepath.Join(base, "opt", "hop2"), outside)
	mustLink(t, "hop/../real-tools", filepath.Join(tmp, "tools"))
	mustLink(t, "../opt/hop2/../real", filepath.Join(tmp, "ext"))
	links, real, err := walkChain(filepath.Join(tmp, "tools"))
	if err != nil || real != filepath.Join(tmp, "real-tools") || len(links) != 1 || links[0].Target != "hop/../real-tools" {
		t.Fatalf("walk: %v %q %v", links, real, err)
	}
	set, err := planShields([]string{tmp}, []string{filepath.Join(tmp, "tools"), filepath.Join(tmp, "ext")})
	if err != nil {
		t.Fatal(err)
	}
	want := []shieldLink{{filepath.Join(tmp, "ext"), outside}, {filepath.Join(tmp, "tools"), filepath.Join(tmp, "real-tools")}}
	if !slices.Equal(set.Links, want) || !slices.Equal(set.Targets, []string{filepath.Join(tmp, "real-tools")}) {
		t.Fatalf("set %+v, want links %v", set, want)
	}
	if slices.Contains(set.Targets, filepath.Join(tmp, "hop")) {
		t.Fatal("hop bound back")
	}
}

// Review round 17 (P2-1): a link carried by a kept target's bind as read
// (pg/bin -> ../hop/../real-bin, the whole pg kept) passes through hop:
// hop is made again empty (Dirs), never bound; assertOnlyChain allows it
// empty only.
func TestPlanShieldsCarriedLinkTraversalDirs(t *testing.T) {
	base := realTemp(t)
	home := filepath.Join(base, "home")
	pg, hop, realBin := filepath.Join(home, "pg"), filepath.Join(home, "hop"), filepath.Join(home, "real-bin")
	mustMkdir(t, pg, hop, realBin)
	mustLink(t, "../hop/../real-bin", filepath.Join(pg, "bin"))
	set, err := planShields([]string{home}, []string{pg, filepath.Join(pg, "bin")})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(set.Targets, []string{pg, realBin}) || len(set.Links) != 0 || !slices.Equal(set.Dirs, []string{hop}) {
		t.Fatalf("set %+v", set)
	}
	if in := set.within(home); !slices.Equal(in.Dirs, []string{hop}) {
		t.Fatalf("within: %+v", in)
	}
	// On a copy of the shield as it is made: hop empty passes, hop with a
	// host file in it does not.
	shield := realTemp(t)
	copySet := shieldSet{Targets: []string{filepath.Join(shield, "pg")}, Dirs: []string{filepath.Join(shield, "hop")}}
	mustMkdir(t, filepath.Join(shield, "pg"), filepath.Join(shield, "hop"))
	if err := assertOnlyChain(shield, copySet); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shield, "hop", "secret"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := assertOnlyChain(shield, copySet); err == nil {
		t.Fatal("a file in a traversal dir passed")
	}
	if got := traversed(filepath.Join(pg, "bin"), "/nonexistent/x/../y"); len(got) != 0 {
		t.Fatalf("traversed through nothing: %v", got)
	}
}

// Review round 18 (P2-2): a carried link whose target goes through a
// symlink hop, then a directory and back (pg/bin ->
// ../hop1/mid/../real-bin, hop1 -> hopdir): mid, past the hop, is made
// again (Dirs), and the hop itself is recreated (a link on the kept
// path's chain).
func TestPlanShieldsCarriedLinkThroughSymlinkHop(t *testing.T) {
	base := realTemp(t)
	home := filepath.Join(base, "home")
	pg, hopdir := filepath.Join(home, "pg"), filepath.Join(home, "hopdir")
	mustMkdir(t, pg, filepath.Join(hopdir, "mid"), filepath.Join(hopdir, "real-bin"))
	mustLink(t, "hopdir", filepath.Join(home, "hop1"))
	mustLink(t, "../hop1/mid/../real-bin", filepath.Join(pg, "bin"))
	if got := traversed(filepath.Join(pg, "bin"), "../hop1/mid/../real-bin"); !slices.Equal(got, []string{hopdir, filepath.Join(hopdir, "mid")}) {
		t.Fatalf("traversed %v", got)
	}
	set, err := planShields([]string{home}, []string{pg, filepath.Join(pg, "bin")})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(set.Dirs, filepath.Join(hopdir, "mid")) || !slices.Contains(set.Targets, filepath.Join(hopdir, "real-bin")) ||
		!slices.Contains(set.Links, shieldLink{filepath.Join(home, "hop1"), hopdir}) {
		t.Fatalf("set %+v", set)
	}
	mustLink(t, "loop2", filepath.Join(home, "loop1"))
	mustLink(t, "loop1", filepath.Join(home, "loop2"))
	if got := traversed(filepath.Join(pg, "x"), "../loop1/a/b"); len(got) != 0 {
		t.Fatalf("a loop: %v", got)
	}
}

// Review round 19 (P2-3): a kept link outside every shield, read on the
// host's side as written, whose target goes through a symlink hop inside
// a shield, into a directory there and back out with "..": that
// directory is made again in the shield (the link resolves in the
// sandbox), the hop recreated, the real directory bound back.
func TestPlanShieldsExternalLinkThroughSymlinkHop(t *testing.T) {
	base := realTemp(t)
	home, ext := filepath.Join(base, "home"), filepath.Join(base, "ext")
	hopdir := filepath.Join(home, "hopdir")
	mustMkdir(t, ext, filepath.Join(hopdir, "mid"), filepath.Join(hopdir, "real-bin"))
	mustLink(t, "hopdir", filepath.Join(home, "hop1"))
	mustLink(t, home+"/hop1/mid/../real-bin", filepath.Join(ext, "bin"))
	set, err := planShields([]string{home}, []string{filepath.Join(ext, "bin")})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(set.Dirs, []string{hopdir, filepath.Join(hopdir, "mid")}) || !slices.Equal(set.Targets, []string{filepath.Join(hopdir, "real-bin")}) ||
		!slices.Equal(set.Links, []shieldLink{{filepath.Join(home, "hop1"), hopdir}}) {
		t.Fatalf("set %+v", set)
	}
}

// Review round 23 (P1-3): walk stops where a component cannot be read
// (a mode-0000 directory), each symlink before it followed: where it got
// (the real directory) and what is left, so a mask behind it is placed
// at its real target, not at the link.
func TestWalkStopsWhereUnreachable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-0 directories")
	}
	base := realTemp(t)
	locked := filepath.Join(base, "locked")
	mustMkdir(t, filepath.Join(locked, "inner"))
	mustLink(t, filepath.Join(locked, "inner", "x"), filepath.Join(base, "mlink"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	_, at, rest, err := walk(filepath.Join(base, "mlink"))
	if !errors.Is(err, fs.ErrPermission) || at != locked || !slices.Equal(rest, []string{"inner", "x"}) {
		t.Fatalf("at %q rest %q %v", at, rest, err)
	}
	if _, real, err := walkChain(filepath.Join(base, "mlink")); err == nil || real != "" {
		t.Fatalf("walkChain: %q %v", real, err)
	}
}
