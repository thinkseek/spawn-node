package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
)

// shieldLink is a symlink met inside a shield on the way to a kept path:
// recreated on the shield's fresh tmpfs, never bound (a bind of its
// target would be a second view of it, one the masks on the target do not
// cover). It is made pointing at its target as resolved (planShields): a
// relative target through a directory nothing else puts back
// (hop/../real) would dangle on the tmpfs.
type shieldLink struct {
	Path   string // where it is (its parent resolved)
	Target string // what it says, as read (walkChain); as resolved (planShields)
}

// shieldSet is what of the shields is put back, found before any is
// mounted: the symlinks met inside a shield on the way to each kept path
// (Links), and each kept path's real directory or file, as it resolves,
// when that lies inside a shield (Targets, bound back there).
type shieldSet struct {
	Links   []shieldLink
	Targets []string
}

// maxLinks is how many symlinks a kept path may pass through.
const maxLinks = 40

// walkChain follows p from / one component at a time, reading each
// symlink itself (none is followed by the kernel): links are the symlinks
// met, in order, and real is where p ends, its canonical path. A missing
// component is an error wrapping fs.ErrNotExist.
func walkChain(p string) (links []shieldLink, real string, err error) {
	if !filepath.IsAbs(p) {
		return nil, "", fmt.Errorf("%s: not absolute", p)
	}
	rest := strings.Split(p, "/")
	cur := "/"
	for hops := 0; len(rest) > 0; {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		}
		next := filepath.Join(cur, c) // ".." is cur's parent: cur is real
		fi, err := os.Lstat(next)
		if errors.Is(err, syscall.ENOTDIR) {
			err = &fs.PathError{Op: "lstat", Path: next, Err: fs.ErrNotExist}
		}
		if err != nil {
			return nil, "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops++; hops > maxLinks {
			return nil, "", &fs.PathError{Op: "walk", Path: p, Err: syscall.ELOOP}
		}
		t, err := os.Readlink(next)
		if err != nil {
			return nil, "", err
		}
		links = append(links, shieldLink{Path: next, Target: t})
		if filepath.IsAbs(t) {
			cur = "/"
		}
		rest = append(strings.Split(t, "/"), rest...)
	}
	return links, cur, nil
}

// inRoots reports p strictly below one of roots.
func inRoots(roots []string, p string) bool {
	return slices.ContainsFunc(roots, func(r string) bool { return p != r && WithinDir(r, p) })
}

// planShields walks each kept path (walkChain) and keeps, of what lies
// strictly inside one of roots (the shields as they resolve), the
// symlinks met (each to its target as resolved) and the real paths
// reached; a kept path that does not
// exist is left out. Both sorted, deduplicated; a target inside another
// target is left out (it comes with that one's bind), and so is a link
// inside a target (it is there already).
func planShields(roots, keep []string) (shieldSet, error) {
	var set shieldSet
	if len(roots) == 0 {
		return set, nil
	}
	seenL := map[string]bool{}
	for _, k := range keep {
		links, real, err := walkChain(k)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return shieldSet{}, fmt.Errorf("keep %s: %w", k, err)
		}
		for _, l := range links {
			if inRoots(roots, l.Path) && !seenL[l.Path] {
				seenL[l.Path] = true
				// The kept path resolved through it: so does it.
				r, err := filepath.EvalSymlinks(l.Path)
				if err != nil {
					return shieldSet{}, fmt.Errorf("keep %s: link %s: %w", k, l.Path, err)
				}
				set.Links = append(set.Links, shieldLink{Path: l.Path, Target: r})
			}
		}
		if inRoots(roots, real) && !slices.Contains(set.Targets, real) {
			set.Targets = append(set.Targets, real)
		}
	}
	sort.Strings(set.Targets)
	var targets []string
	for _, t := range set.Targets {
		if !slices.ContainsFunc(targets, func(o string) bool { return WithinDir(o, t) }) {
			targets = append(targets, t)
		}
	}
	set.Targets = targets
	set.Links = slices.DeleteFunc(set.Links, func(l shieldLink) bool {
		return slices.ContainsFunc(targets, func(t string) bool { return WithinDir(t, l.Path) })
	})
	sort.Slice(set.Links, func(a, b int) bool { return set.Links[a].Path < set.Links[b].Path })
	return set, nil
}

// within is set restricted to what lies strictly inside dir.
func (s shieldSet) within(dir string) shieldSet {
	var out shieldSet
	for _, l := range s.Links {
		if l.Path != dir && WithinDir(dir, l.Path) {
			out.Links = append(out.Links, l)
		}
	}
	for _, t := range s.Targets {
		if t != dir && WithinDir(dir, t) {
			out.Targets = append(out.Targets, t)
		}
	}
	return out
}

// empty reports nothing put back.
func (s shieldSet) empty() bool { return len(s.Links) == 0 && len(s.Targets) == 0 }

// assertOnlyChain: below dir there is nothing but the paths of set (its
// links and targets, inside dir) and the directories on the way to them;
// a target's contents and a link's target are not looked into. A dir
// that cannot be listed lists nothing.
func assertOnlyChain(dir string, set shieldSet) error {
	allowed := map[string]bool{}
	leaf := map[string]bool{}
	add := func(p string) {
		leaf[p] = true
		for q := p; q != dir && WithinDir(dir, q); q = filepath.Dir(q) {
			allowed[q] = true
		}
	}
	in := set.within(dir)
	for _, l := range in.Links {
		add(l.Path)
	}
	for _, t := range in.Targets {
		add(t)
	}
	var walk func(d string) error
	walk = func(d string) error {
		f, err := os.Open(d)
		if err != nil {
			return nil
		}
		names, err := f.Readdirnames(-1)
		f.Close()
		if err != nil {
			return nil
		}
		for _, n := range names {
			p := filepath.Join(d, n)
			if !allowed[p] {
				return fmt.Errorf("%s: reachable inside the sandbox", p)
			}
			if leaf[p] {
				continue
			}
			if fi, err := os.Lstat(p); err == nil && fi.IsDir() {
				if err := walk(p); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(dir)
}
