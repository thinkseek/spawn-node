package sandbox

import (
	"io/fs"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// Review round 17 (P1-3): mountinfo gives each mount its filesystem's
// device and the directory of it shown (root), fdinfo the mount of a
// handle; with them a path's place in its filesystem is found, so a bind
// mount of a directory (or of one above it) at another path is seen as
// what it is.
func TestMountIdentityParsing(t *testing.T) {
	mi := "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"40 22 8:17 / /data00 rw,relatime shared:2 - ext4 /dev/sdb1 rw\n" +
		"41 22 8:17 /home/u /bindhome rw,relatime shared:2 - ext4 /dev/sdb1 rw\n" +
		"42 22 8:17 /home/u/.cargo /keep\\040dir rw - ext4 /dev/sdb1 rw\n" +
		"43 22 0:45 / /tmp rw,nosuid - tmpfs tmpfs rw\n"
	ms, err := parseMountinfo(strings.NewReader(mi))
	if err != nil || len(ms) != 5 || ms[2].Dev != "8:17" || ms[2].Root != "/home/u" || ms[3].MountPoint != "/keep dir" || ms[3].Root != "/home/u/.cargo" {
		t.Fatalf("%+v %v", ms, err)
	}
	if id, err := fdinfoMntID([]byte("pos:\t0\nflags:\t012100000\nmnt_id:\t41\nino:\t123\n")); err != nil || id != "41" {
		t.Fatalf("mnt_id %q %v", id, err)
	}
	if _, err := fdinfoMntID([]byte("pos:\t0\n")); err == nil {
		t.Fatal("no mnt_id passed")
	}
	sb := func(m mountEntry, p string) string {
		t.Helper()
		s, ok := superblockPath(m, p)
		if !ok {
			t.Fatalf("%s not on %s", p, m.MountPoint)
		}
		return s
	}
	home := fileID{Path: "/data00/home/u", Dev: 1, Ino: 10, SBDev: "8:17", SBPath: sb(ms[1], "/data00/home/u")}
	bindHome := fileID{Path: "/bindhome", Dev: 1, Ino: 10, SBDev: "8:17", SBPath: sb(ms[2], "/bindhome")}
	bindCargo := fileID{Path: "/keep dir/registry", Dev: 1, Ino: 30, SBDev: "8:17", SBPath: sb(ms[3], "/keep dir/registry")}
	cargo := fileID{Path: "/data00/home/u/.cargo", Dev: 1, Ino: 20, SBDev: "8:17", SBPath: "/home/u/.cargo"}
	other := fileID{Path: "/tmp/x", Dev: 2, Ino: 10, SBDev: "0:45", SBPath: sb(ms[4], "/tmp/x")}
	if home.SBPath != "/home/u" || bindHome.SBPath != "/home/u" || bindCargo.SBPath != "/home/u/.cargo/registry" || other.SBPath != "/x" {
		t.Fatalf("superblock paths %q %q %q %q", home.SBPath, bindHome.SBPath, bindCargo.SBPath, other.SBPath)
	}
	if !bindHome.holds(home) || !home.holds(bindHome) {
		t.Error("a bind of the home is the home")
	}
	if !cargo.overlaps(bindCargo) || bindCargo.holds(cargo) || !cargo.holds(bindCargo) {
		t.Error("a bind below ~/.cargo is under it")
	}
	if home.overlaps(other) || other.overlaps(home) {
		t.Error("another filesystem with an equal inode number overlapped")
	}
	if (fileID{Path: "/a", Dev: 3, Ino: 1}).holds(fileID{Path: "/b", Dev: 3, Ino: 1}) != true {
		t.Error("one inode at two paths is one file")
	}
	if _, ok := superblockPath(ms[1], "/elsewhere"); ok {
		t.Error("a path off the mount placed")
	}
}

// Review round 18 (P1-2): a kept directory is bound back with MS_REC, so
// every mount at or below it comes along: one that is (a bind of) a
// guarded directory, or is over or under a mask, fails the plan, read
// from mountinfo by place in its filesystem as well as by path.
func TestMountBelowKeptConflicts(t *testing.T) {
	mi := "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"40 22 8:17 / /data00 rw - ext4 /dev/sdb1 rw\n" +
		"50 40 8:17 /home/u /data00/work/keep/alias rw - ext4 /dev/sdb1 rw\n" +
		"51 40 8:17 /secrets/a /data00/work/keep2/deep/m rw - ext4 /dev/sdb1 rw\n" +
		"52 40 0:50 / /data00/work/keep3/scratch rw - tmpfs tmpfs rw\n" +
		"53 40 8:17 /home/u/.cargo/registry /data00/work/keep4/reg rw - ext4 /dev/sdb1 rw\n" +
		"54 40 8:17 /work/keep5 /data00/work/keep5 rw - ext4 /dev/sdb1 rw\n"
	ms, err := parseMountinfo(strings.NewReader(mi))
	if err != nil {
		t.Fatal(err)
	}
	home := fileID{Path: "/data00/home/u", SBDev: "8:17", SBPath: "/home/u"}
	cargo := fileID{Path: "/data00/home/u/.cargo", SBDev: "8:17", SBPath: "/home/u/.cargo"}
	secrets := fileID{Path: "/data00/secrets", SBDev: "8:17", SBPath: "/secrets"}
	kept := func(p string) []fileID {
		return []fileID{{Path: p, SBDev: "8:17", SBPath: strings.TrimPrefix(p, "/data00")}}
	}
	if got := mountsBelow(ms, "/data00/work/keep"); len(got) != 1 || got[0].Path != "/data00/work/keep/alias" || got[0].SBPath != "/home/u" {
		t.Fatalf("below keep: %+v", got)
	}
	if got := mountsBelow(ms, "/data00/work/kee"); len(got) != 0 {
		t.Fatalf("a sibling prefix counted: %+v", got)
	}
	if got := mountsBelow(ms, "/data00/work/keep5"); len(got) != 1 {
		t.Fatalf("a mount at the kept path itself left out: %+v", got)
	}
	for _, c := range []struct {
		keep string
		bad  bool
	}{
		{"/data00/work/keep", true},   // a bind of the home below it
		{"/data00/work/keep2", true},  // a bind from inside a mask, deep below it
		{"/data00/work/keep3", false}, // another filesystem's scratch
		{"/data00/work/keep4", true},  // under ~/.cargo, a mask here
		{"/data00/work/keep5", false}, // itself, nothing guarded in it
	} {
		err := mountBelowConflict(ms, kept(c.keep), []fileID{home}, []fileID{secrets, cargo})
		if (err != nil) != c.bad {
			t.Errorf("%s: conflict %v, want %v", c.keep, err, c.bad)
		}
	}
	// Each rule alone: the bind of the home below keep is guarded, and
	// it holds the ~/.cargo mask (over a mask, not only under one).
	if mountBelowConflict(ms, kept("/data00/work/keep"), []fileID{home}, nil) == nil {
		t.Error("a bind of a guarded directory below a kept path passed")
	}
	if mountBelowConflict(ms, kept("/data00/work/keep"), nil, []fileID{cargo}) == nil {
		t.Error("a mount over a mask below a kept path passed")
	}
}

// Review round 19 (P1-2): a mount below an allowed path (the slot or a
// kept one) bound from inside a guarded directory, whatever its path, is
// refused unless what it shows is allowed: the slot's own bind back, or a
// kept directory shown again below another; an alias of an unkept part
// of the home is not.
func TestMountBelowFromInsideGuarded(t *testing.T) {
	mi := "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"40 22 8:17 / /home rw - ext4 /dev/sdb1 rw\n" +
		"43 22 0:45 / /tmp rw - tmpfs tmpfs rw\n" +
		"60 40 8:17 /u/.ssh /home/u/.cargo/bin/x rw - ext4 /dev/sdb1 rw\n" +
		"61 43 0:45 /secret /tmp/slot/x rw - tmpfs tmpfs rw\n" +
		"62 43 0:45 /slot /tmp/slot rw - tmpfs tmpfs rw\n" +
		"63 40 8:17 /u/shared /home/u/dir/s rw - ext4 /dev/sdb1 rw\n" +
		"64 22 8:17 /u/.ssh /opt/alias rw - ext4 /dev/sdb1 rw\n" +
		"65 22 8:17 /u/.ssh /opt/alias2 rw - ext4 /dev/sdb1 rw\n" +
		"66 40 8:17 /u/.ssh /home/u/dir2 rw - ext4 /dev/sdb1 rw\n"
	ms, err := parseMountinfo(strings.NewReader(mi))
	if err != nil {
		t.Fatal(err)
	}
	home := fileID{Path: "/home/u", SBDev: "8:17", SBPath: "/u"}
	tmp := fileID{Path: "/tmp", SBDev: "0:45", SBPath: "/"}
	guarded := []fileID{home, tmp}
	cargoBin := fileID{Path: "/home/u/.cargo/bin", SBDev: "8:17", SBPath: "/u/.cargo/bin"}
	slot := fileID{Path: "/tmp/slot", SBDev: "0:45", SBPath: "/slot"}
	dir := fileID{Path: "/home/u/dir", SBDev: "8:17", SBPath: "/u/dir"}
	shared := fileID{Path: "/home/u/shared", SBDev: "8:17", SBPath: "/u/shared"}
	alias := fileID{Path: "/opt/alias", SBDev: "8:17", SBPath: "/u/.ssh"}
	alias2 := fileID{Path: "/opt/alias2", SBDev: "8:17", SBPath: "/u/.ssh"}
	sshAsDir := fileID{Path: "/home/u/dir2", SBDev: "8:17", SBPath: "/u/.ssh"}
	ssh := fileID{Path: "/home/u/.ssh", SBDev: "8:17", SBPath: "/u/.ssh"}
	for _, c := range []struct {
		name    string
		allowed []fileID
		bad     bool
	}{
		{"unkept ~/.ssh bound inside kept ~/.cargo/bin", []fileID{cargoBin}, true},
		{"unkept /tmp/secret bound inside the slot", []fileID{slot}, true},
		{"kept ~/shared bound inside kept ~/dir", []fileID{dir, shared}, false},
		{"~/dir without ~/shared kept", []fileID{dir}, true},
		{"/opt/alias bound from unkept ~/.ssh", []fileID{alias}, true},
		{"two kept aliases of unkept ~/.ssh", []fileID{alias, alias2}, true},
		{"a kept home dir that is a bind of ~/.ssh", []fileID{sshAsDir}, true},
		{"the alias with ~/.ssh kept where it is", []fileID{alias, ssh}, false},
	} {
		err := mountBelowConflict(ms, c.allowed, guarded, nil)
		if (err != nil) != c.bad {
			t.Errorf("%s: %v, want a conflict %v", c.name, err, c.bad)
		}
	}
	// The slot's own bind back, alone (the mount at /tmp/slot/x left out).
	if err := mountBelowConflict(append(slices.Clone(ms[:3]), ms[5]), []fileID{slot}, guarded, nil); err != nil {
		t.Errorf("the slot bound back at its own path: %v", err)
	}
	if !ssh.placedIn(home) || alias.placedIn(home) || sshAsDir.placedIn(home) || !slot.placedIn(tmp) ||
		(fileID{Path: "/home/x", SBDev: "8:17", SBPath: "/x"}).placedIn(home) {
		t.Error("placedIn")
	}
	if !home.sbHolds(fileID{Path: "/elsewhere", SBDev: "8:17", SBPath: "/u/.ssh"}) || home.sbHolds(fileID{Path: "/home/u/x", SBDev: "8:1", SBPath: "/x"}) {
		t.Error("sbHolds goes by path")
	}
}

// Review round 20 (P1-1): another filesystem mounted below a guarded
// directory (~/vol) is guarded on its own: an alias of a part of it below
// an allowed path, or a kept path that is such an alias, is refused; a
// kept path on it where it is, or the whole of it kept, is allowed.
func TestGuardedMountsAcrossFilesystems(t *testing.T) {
	base := "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"40 22 8:17 / /home rw - ext4 /dev/sdb1 rw\n" +
		"43 22 0:45 / /tmp rw - tmpfs tmpfs rw\n" +
		"70 40 0:60 / /home/u/vol rw - tmpfs tmpfs rw\n"
	home := fileID{Path: "/home/u", SBDev: "8:17", SBPath: "/u"}
	slot := fileID{Path: "/tmp/slot", SBDev: "0:45", SBPath: "/slot"}
	vol := fileID{Path: "/home/u/vol", SBDev: "0:60", SBPath: "/"}
	volBin := fileID{Path: "/home/u/vol/bin", SBDev: "0:60", SBPath: "/bin"}
	keepAlias := fileID{Path: "/home/u/keep", SBDev: "0:60", SBPath: "/secret"}
	leak := "71 43 0:60 /secret /tmp/slot/leak rw - tmpfs tmpfs rw\n"
	for _, c := range []struct {
		name    string
		mounts  string
		allowed []fileID
		bad     bool
	}{
		{"~/vol/secret aliased below the slot", leak, []fileID{slot}, true},
		{"a kept ~/keep that is a bind of ~/vol/secret", "72 40 0:60 /secret /home/u/keep rw - tmpfs tmpfs rw\n", []fileID{keepAlias}, true},
		{"kept ~/vol/bin bound back where it is", "73 70 0:60 /bin /home/u/vol/bin rw - tmpfs tmpfs rw\n", []fileID{slot, volBin}, false},
		{"kept ~/vol/bin, ~/vol/secret below the slot", leak, []fileID{slot, volBin}, true},
		{"the whole of ~/vol kept, bound back", "74 40 0:60 / /home/u/vol rw - tmpfs tmpfs rw\n", []fileID{slot, vol}, false},
	} {
		ms, err := parseMountinfo(strings.NewReader(base + c.mounts))
		if err != nil {
			t.Fatal(err)
		}
		guarded := guardedMounts(ms, []fileID{home}, c.allowed)
		if err := mountBelowConflict(ms, c.allowed, guarded, nil); (err != nil) != c.bad {
			t.Errorf("%s: %v, want a conflict %v", c.name, err, c.bad)
		}
	}
	ms, _ := parseMountinfo(strings.NewReader(base))
	if g := guardedMounts(ms, []fileID{home}, []fileID{slot}); len(g) != 2 || g[1].Path != "/home/u/vol" || g[1].SBDev != "0:60" {
		t.Fatalf("~/vol not guarded: %+v", g)
	}
	if g := guardedMounts(ms, []fileID{home}, []fileID{vol}); len(g) != 1 {
		t.Fatalf("~/vol kept whole, still guarded: %+v", g)
	}
	if g := guardedMounts(ms, []fileID{{Path: "/home", SBDev: "8:17", SBPath: "/"}}, nil); len(g) != 2 {
		t.Fatalf("the root's own mount counted below it: %+v", g)
	}
}

// Review round 21 (P1): another filesystem mounted below a mask (a vault
// below ~/.creds) is masked on its own: a mount of a part of it below an
// allowed path is over a mask, though not on the mask root's filesystem;
// nothing below a mask is left out, even below an allowed path.
func TestMaskMountsBelowMasks(t *testing.T) {
	mi := "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"40 22 8:17 / /home rw - ext4 /dev/sdb1 rw\n" +
		"43 22 0:45 / /tmp rw - tmpfs tmpfs rw\n" +
		"70 40 0:70 / /home/u/.creds/vault rw - tmpfs tmpfs rw\n" +
		"71 43 0:70 /k /tmp/slot/x rw - tmpfs tmpfs rw\n"
	ms, err := parseMountinfo(strings.NewReader(mi))
	if err != nil {
		t.Fatal(err)
	}
	creds := fileID{Path: "/home/u/.creds", SBDev: "8:17", SBPath: "/u/.creds"}
	slot := fileID{Path: "/tmp/slot", SBDev: "0:45", SBPath: "/slot"}
	masks := maskMounts(ms, []fileID{creds})
	if len(masks) != 2 || masks[1].Path != "/home/u/.creds/vault" || masks[1].SBDev != "0:70" || masks[1].SBPath != "/" {
		t.Fatalf("mask mounts %+v", masks)
	}
	if err := mountBelowConflict(ms, []fileID{slot}, nil, []fileID{creds}); err != nil {
		t.Fatalf("the mask root alone conflicts: %v", err)
	}
	if err := mountBelowConflict(ms, []fileID{slot}, nil, masks); err == nil {
		t.Fatal("a part of the vault below the slot passed")
	}
	// Below an allowed path, still masked (guardedMounts would leave it).
	keep := fileID{Path: "/home/u/.creds/vault", SBDev: "0:70", SBPath: "/"}
	if got := maskMounts(ms, []fileID{creds}); len(got) != 2 {
		t.Fatalf("mask mounts with %v kept: %+v", keep, got)
	}
	if got := guardedMounts(ms, []fileID{creds}, []fileID{keep}); len(got) != 1 {
		t.Fatalf("guarded mounts: a kept mount still guarded: %+v", got)
	}
}

// Review round 22 (P1): every place a mount shows a mask's files, anywhere
// in the namespace, is looked up as the gate would: hidden (the mask
// mounted over it, under a shield, unreachable) it passes; reaching the
// mask's files (an alias outside the slot, kept paths and shields, or a
// bind of a parent exposing it, or a shield re-exposed) it fails.
func TestVisibleMaskAliases(t *testing.T) {
	rootfs := "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
	secret := fileID{Path: "/etc/secret", SBDev: "8:1", SBPath: "/etc/secret"}
	ssh := fileID{Path: "/home/u/.ssh", SBDev: "8:1", SBPath: "/home/u/.ssh"}
	vault := fileID{Path: "/etc/secret/vault", SBDev: "0:70", SBPath: "/"}
	maskTmpfs := fileID{Path: "/etc/secret", SBDev: "0:99", SBPath: "/"}
	// lookup is the final namespace: each path to what it reaches, or
	// ENOENT/EACCES (no entry).
	lookup := func(reach map[string]fileID, denied ...string) func(string) (fileID, error) {
		return func(p string) (fileID, error) {
			if slices.Contains(denied, p) {
				return fileID{}, &fs.PathError{Op: "open", Path: p, Err: syscall.EACCES}
			}
			if id, ok := reach[p]; ok {
				return id, nil
			}
			return fileID{}, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
		}
	}
	parse := func(mi string) []mountEntry {
		ms, err := parseMountinfo(strings.NewReader(mi))
		if err != nil {
			t.Fatal(err)
		}
		return ms
	}
	// 1. "/" holds the mask, mounted over (ro000): hidden.
	ms := parse(rootfs)
	al := maskAliases(ms, []fileID{secret})
	if len(al) != 1 || al[0].path != "/etc/secret" {
		t.Fatalf("aliases %+v", al)
	}
	if err := visibleMaskAlias(al, lookup(map[string]fileID{"/etc/secret": maskTmpfs}), nil); err != nil {
		t.Fatalf("a covered mask: %v", err)
	}
	// 2. "/" holds ~/.ssh under the shield of ~: not there (hidden); the
	// same, re-exposed (the shield binding it back): visible.
	al = maskAliases(ms, []fileID{ssh})
	if err := visibleMaskAlias(al, lookup(nil), nil); err != nil {
		t.Fatalf("a shielded mask: %v", err)
	}
	if err := visibleMaskAlias(al, lookup(map[string]fileID{"/home/u/.ssh": ssh}), nil); err == nil {
		t.Fatal("a re-exposed mask passed")
	}
	// 3. A bind of a masked filesystem's part at /var/alias, outside slot,
	// kept paths and shields: visible; at its own place below the mask
	// (mode 000): unreachable.
	ms = parse(rootfs +
		"70 22 0:70 / /etc/secret/vault rw - tmpfs tmpfs rw\n" +
		"71 22 0:70 /k /var/alias rw - tmpfs tmpfs rw\n")
	al = maskAliases(ms, []fileID{secret, vault})
	if !slices.ContainsFunc(al, func(a maskAlias) bool { return a.path == "/var/alias" && a.mask == vault }) {
		t.Fatalf("/var/alias not an alias of the vault: %+v", al)
	}
	reach := map[string]fileID{"/etc/secret": maskTmpfs, "/var/alias": {Path: "/var/alias", SBDev: "0:70", SBPath: "/k"}}
	if err := visibleMaskAlias(al, lookup(reach, "/etc/secret/vault"), nil); err == nil || !strings.Contains(err.Error(), "/var/alias") {
		t.Fatalf("an external alias of a masked submount: %v", err)
	}
	delete(reach, "/var/alias")
	if err := visibleMaskAlias(al, lookup(reach, "/etc/secret/vault"), nil); err != nil {
		t.Fatalf("the alias hidden: %v", err)
	}
	// 4. A bind of /etc at /mnt/etc exposes the masked /etc/secret at
	// /mnt/etc/secret.
	ms = parse(rootfs + "72 22 8:1 /etc /mnt/etc rw - ext4 /dev/sda1 rw\n")
	al = maskAliases(ms, []fileID{secret})
	if !slices.ContainsFunc(al, func(a maskAlias) bool { return a.path == "/mnt/etc/secret" }) {
		t.Fatalf("/mnt/etc/secret not an alias: %+v", al)
	}
	reach = map[string]fileID{"/etc/secret": maskTmpfs, "/mnt/etc/secret": {Path: "/mnt/etc/secret", SBDev: "8:1", SBPath: "/etc/secret"}}
	if err := visibleMaskAlias(al, lookup(reach), nil); err == nil {
		t.Fatal("a parent bind exposing the mask passed")
	}
	// The alias path reaching another directory of that filesystem (the
	// directory there replaced): not the mask's files.
	reach["/mnt/etc/secret"] = fileID{Path: "/mnt/etc/secret", SBDev: "8:1", SBPath: "/etc/other"}
	if err := visibleMaskAlias(al, lookup(reach), nil); err != nil {
		t.Fatalf("another directory of the filesystem: %v", err)
	}
	// Another filesystem, or another part of this one: no alias.
	ms = parse(rootfs + "73 22 8:1 /var/lib /srv rw - ext4 /dev/sda1 rw\n" + "74 22 0:45 / /tmp rw - tmpfs tmpfs rw\n")
	if al := maskAliases(ms, []fileID{secret}); len(al) != 1 {
		t.Fatalf("unrelated mounts taken for aliases: %+v", al)
	}
	// A lookup failing otherwise fails closed.
	if err := visibleMaskAlias([]maskAlias{{path: "/x", mask: secret}}, func(string) (fileID, error) { return fileID{}, syscall.EIO }, nil); err == nil {
		t.Fatal("an EIO lookup passed")
	}
}

// Review round 23 (P1-1): a file mask is an empty stub bound over the file
// and unlinked; a handle on it is "<mount point> (deleted)" to the kernel.
// Its place is the stub mount's root: not the masked file (hidden), while
// an alias still reaching the file is visible.
func TestDeletedBindPlace(t *testing.T) {
	m := mountEntry{ID: "90", Dev: "0:99", Root: "/.spawn-node-mask-empty//deleted", MountPoint: "/run/user/1/bus"}
	if p, ok := deletedBindPlace(m, "/run/user/1/bus (deleted)"); !ok || p != "/.spawn-node-mask-empty/deleted" {
		t.Fatalf("place %q %v", p, ok)
	}
	for _, k := range []string{"/run/user/1/bus", "/run/user/1/other (deleted)", "/run/user/1/bus (deleted) (deleted)"} {
		if _, ok := deletedBindPlace(m, k); ok {
			t.Errorf("%q placed on the stub mount", k)
		}
	}
	bus := fileID{Path: "/run/user/1/bus", SBDev: "0:45", SBPath: "/bus"}
	stub := fileID{Path: "/run/user/1/bus", SBDev: m.Dev, SBPath: "/.spawn-node-mask-empty/deleted"}
	al := []maskAlias{{path: "/run/user/1/bus", mask: bus}, {path: "/var/alias", mask: bus}}
	reach := map[string]fileID{"/run/user/1/bus": stub}
	lookup := func(p string) (fileID, error) {
		if id, ok := reach[p]; ok {
			return id, nil
		}
		return fileID{}, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
	}
	if err := visibleMaskAlias(al, lookup, nil); err != nil {
		t.Fatalf("the masked file: %v", err)
	}
	reach["/var/alias"] = fileID{Path: "/var/alias", SBDev: "0:45", SBPath: "/bus"}
	if err := visibleMaskAlias(al, lookup, nil); err == nil {
		t.Fatal("an alias of the masked file passed")
	}
}

// Review round 26 (P1-1): a shielded directory shown elsewhere is visible
// unless a kept path placed in it puts that very part back (the slot, a
// kept path of the home): covered by place, never by path alone.
func TestShieldAliasCoveredOnlyByKeptPlace(t *testing.T) {
	gate := fileID{Path: "/l1/spawn-node/gate", SBDev: "8:1", SBPath: "/l1/spawn-node/gate"}
	slot := fileID{Path: "/l1/spawn-node/gate/g01", SBDev: "8:1", SBPath: "/l1/spawn-node/gate/g01"}
	reach := map[string]fileID{
		"/pub/slot":    {Path: "/pub/slot", SBDev: "8:1", SBPath: "/l1/spawn-node/gate/g01"},
		"/pub/sibling": {Path: "/pub/sibling", SBDev: "8:1", SBPath: "/l1/spawn-node/gate/g02"},
		"/pub/gate":    {Path: "/pub/gate", SBDev: "8:1", SBPath: "/l1/spawn-node/gate"},
	}
	lookup := func(p string) (fileID, error) { return reach[p], nil }
	allowed := []fileID{slot}
	covered := func(a maskAlias, id fileID) bool {
		return slices.ContainsFunc(allowed, func(al fileID) bool { return al.placedIn(a.mask) && al.sbHolds(id) })
	}
	if err := visibleMaskAlias([]maskAlias{{path: "/pub/slot", mask: gate}}, lookup, covered); err != nil {
		t.Fatalf("the slot shown again: %v", err)
	}
	for _, p := range []string{"/pub/sibling", "/pub/gate"} {
		if err := visibleMaskAlias([]maskAlias{{path: p, mask: gate}}, lookup, covered); err == nil {
			t.Errorf("%s passed", p)
		}
	}
	// The slot's identity not placed in the shield (an alias kept): covers
	// nothing.
	allowed = []fileID{{Path: "/elsewhere/g01", SBDev: "8:1", SBPath: "/l1/spawn-node/gate/g01"}}
	if err := visibleMaskAlias([]maskAlias{{path: "/pub/slot", mask: gate}}, lookup, covered); err == nil {
		t.Error("an allowed path not placed in the shield covered it")
	}
}
