package agentexec

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// Audit 110 P1-1: a lease directory under a KeepMaskDirs root is honored
// only when no symlink below the root redirects it and its resolved form
// is the canonical lease dir, never an arbitrary symlink target (such as
// another lease directory).
func TestKeepLeaseMaskRootSymlinkBypassAndAncestorAudit110(t *testing.T) {
	base := realDir(t)
	keepRoot := filepath.Join(base, "keep")
	ownLease := filepath.Join(keepRoot, "leases", "l1")
	otherLease := filepath.Join(keepRoot, "leases", "other")
	ownHome := filepath.Join(ownLease, "home")
	otherHome := filepath.Join(otherLease, "home")
	for _, d := range []string{ownHome, otherHome} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ex := &Executor{cfg: Config{Home: t.TempDir(), KeepAgentSocket: filepath.Join(keepRoot, "ka.sock")}}
	if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Dir: ownLease, Home: ownHome}); err != nil {
		t.Fatalf("valid lease under keep root rejected: %v", err)
	}
	// A lease.Dir symlink to another lease directory must be refused (old
	// code added the symlink target to leaseForms and accepted its home).
	linkDir := filepath.Join(keepRoot, "leases", "l1-link")
	if err := os.Symlink(otherLease, linkDir); err != nil {
		t.Fatal(err)
	}
	for name, lease := range map[string]*KeepLease{
		"symlinked dir, home via link": {LeaseID: "l", Dir: linkDir, Home: filepath.Join(linkDir, "home")},
		"symlinked dir, home via real": {LeaseID: "l", Dir: linkDir, Home: otherHome},
	} {
		if err := ex.validateKeepLeaseHome(lease); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A symlink inside the lease directory escaping to a sibling lease is
	// refused through its resolved form.
	escape := filepath.Join(ownLease, "escape")
	if err := os.Symlink(otherLease, escape); err != nil {
		t.Fatal(err)
	}
	if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Dir: ownLease,
		Home: filepath.Join(escape, "home")}); err == nil {
		t.Error("home escaping via symlink to sibling lease accepted")
	}

	// A valid lease under a KeepMaskDirs root with a symlinked ancestor
	// (e.g. symlinked XDG_RUNTIME_DIR or /var -> /private/var) is accepted:
	// the canonical/clean lease dir is inside the mask root and no symlink
	// sits below it.
	realBase := realDir(t)
	realKeep := filepath.Join(realBase, "real-keep")
	symLink := filepath.Join(t.TempDir(), "link-root")
	if err := os.Symlink(realBase, symLink); err != nil {
		t.Fatal(err)
	}
	symKeep := filepath.Join(symLink, "real-keep")
	symLease := filepath.Join(symKeep, "leases", "l2")
	symHome := filepath.Join(symLease, "home")
	realLease := filepath.Join(realKeep, "leases", "l2")
	realHome := filepath.Join(realLease, "home")
	if err := os.MkdirAll(realHome, 0o700); err != nil {
		t.Fatal(err)
	}
	ex2 := &Executor{cfg: Config{Home: t.TempDir(), KeepAgentSocket: filepath.Join(symKeep, "ka.sock")}}
	if err := ex2.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Dir: symLease, Home: symHome}); err != nil {
		t.Fatalf("valid lease under symlinked keep root rejected: %v", err)
	}
	if err := ex2.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Dir: symLease, Home: realHome}); err != nil {
		t.Fatalf("canonical lease home under symlinked keep root rejected: %v", err)
	}
	siblingHome := filepath.Join(realKeep, "leases", "sib", "home")
	if err := os.MkdirAll(siblingHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ex2.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Dir: symLease,
		Home: filepath.Join(symKeep, "leases", "sib", "home")}); err == nil {
		t.Error("sibling lease under symlinked keep root accepted")
	}
	// A symlink below the symlinked KeepMaskDirs root is refused even when
	// the root itself is reached through a symlinked ancestor.
	if err := os.Symlink(filepath.Join(realKeep, "leases", "sib"), filepath.Join(realKeep, "leases", "l2-link")); err != nil {
		t.Fatal(err)
	}
	if err := ex2.validateKeepLeaseHome(&KeepLease{LeaseID: "l",
		Dir: filepath.Join(symKeep, "leases", "l2-link"), Home: filepath.Join(symKeep, "leases", "sib", "home")}); err == nil {
		t.Error("symlink below symlinked keep root accepted")
	}
}

// Audit 110 P2-4: a Keep lease home reached through a symlinked parent
// root is canonicalized before PinHome, and the canonical path is used
// consistently (pin.Check(st.home) succeeds).
func TestKeepLeaseSymlinkedParentRootCanonicalizedAudit110(t *testing.T) {
	realParent := realDir(t)
	realKeep := filepath.Join(realParent, "keep")
	if err := os.MkdirAll(realKeep, 0o700); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(t.TempDir(), "link-parent")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}
	srv := startFakeKeepServer(t)
	srv.dir = realKeep
	const leaseID = "l-symlink-home"
	lexicalHome := filepath.Join(linkParent, "keep", leaseID, "home")
	realHome := filepath.Join(realKeep, leaseID, "home")
	srv.nextLease = KeepLease{LeaseID: leaseID, EntryID: "e1", Kind: "claude_cli", Home: lexicalHome}
	ex := newKeepExec(t, srv, &scriptHerdr{}, "claude", "claude-main", func(c *Config) {
		c.Home = filepath.Join(t.TempDir(), "node-home")
	})
	st, khome, err := ex.acquireKeepForJobCtx(context.Background(), &proto.Grant{JobID: "j-sym"},
		proto.AgentGrantInputs{Engine: "claude"}, "claude-main", t.TempDir())
	if err != nil {
		t.Fatalf("lease home via symlinked parent rejected: %v", err)
	}
	if khome != realHome || !st.pin.Pinned() {
		t.Fatalf("lease home = %q, want canonical %q (pin %+v)", khome, realHome, st.pin)
	}
	if err := st.pin.Check(khome); err != nil {
		t.Fatalf("pin.Check(canonical home) = %v", err)
	}
	st.pin.Close()
	releaseKeepLease(ex.keep, st.lease.LeaseID, ex.cfg.Logf)

	// Ephemeral proxy homes under a symlinked job/L1 parent root are
	// canonicalized too.
	realRoot := realDir(t)
	realJob := filepath.Join(realRoot, "job")
	if err := os.MkdirAll(realJob, 0o700); err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(t.TempDir(), "link-root")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatal(err)
	}
	srv2 := startFakeKeepServer(t)
	srv2.nextLease, srv2.nextKey = KeepLease{LeaseID: "l-ephemeral-sym", Kind: "claude_proxy", BaseURL: "https://relay.test"}, "sk-x"
	ex2 := newKeepExec(t, srv2, &scriptHerdr{}, "claude", "claude-main", func(c *Config) {
		c.Home = filepath.Join(t.TempDir(), "node-home")
	})
	st2, ehome, err := ex2.acquireKeepForJobCtx(context.Background(), &proto.Grant{JobID: "j-eph"},
		proto.AgentGrantInputs{Engine: "claude"}, "claude-main", filepath.Join(linkRoot, "job"))
	if err != nil {
		t.Fatalf("ephemeral home via symlinked parent rejected: %v", err)
	}
	wantHome := filepath.Join(realJob, "home")
	if ehome != wantHome || st2.ephemeralHome != wantHome || !st2.pin.Pinned() {
		t.Fatalf("ephemeral home = %q (state %q), want canonical %q", ehome, st2.ephemeralHome, wantHome)
	}
	if err := st2.pin.Check(wantHome); err != nil {
		t.Fatalf("pin.Check(canonical ephemeral home) = %v", err)
	}
	st2.pin.Close()
	releaseKeepLease(ex2.keep, st2.lease.LeaseID, ex2.cfg.Logf)

	// A symlink at the pinned home leaf itself is still rejected.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	jobLink := filepath.Join(realRoot, "job-link")
	if err := os.MkdirAll(jobLink, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(jobLink, "home")); err != nil {
		t.Fatal(err)
	}
	srv3 := startFakeKeepServer(t)
	srv3.nextLease, srv3.nextKey = KeepLease{LeaseID: "l-ephemeral-leaf", Kind: "claude_proxy", BaseURL: "https://relay.test"}, "sk-y"
	ex3 := newKeepExec(t, srv3, &scriptHerdr{}, "claude", "claude-main", func(c *Config) {
		c.Home = filepath.Join(t.TempDir(), "node-home")
	})
	if _, _, err := ex3.acquireKeepForJobCtx(context.Background(), &proto.Grant{JobID: "j-leaf"},
		proto.AgentGrantInputs{Engine: "claude"}, "claude-main", jobLink); err == nil {
		t.Fatal("ephemeral home symlink leaf accepted")
	}
}

// Audit 110 P2-3: failover to the same EntryID closes the backup lease's
// home pin (no leaked directory FD).
func TestKeepFailoverSameEntryClosesPinAudit110(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.leases = []KeepLease{
		{LeaseID: "l-same-1", EntryID: "e1", Kind: "agy_cli", Home: filepath.Join(srv.dir, "l-same-1", "home")},
		{LeaseID: "l-same-2", EntryID: "e1", Kind: "agy_cli", Home: filepath.Join(srv.dir, "l-same-2", "home")},
	}
	herdr := &scriptHerdr{screen: "RESOURCE_EXHAUSTED: quota reached. Resets in 31h35m16s\n", exits: []int{1}}
	resDir := filepath.Join(t.TempDir(), "res")
	job, err := newKeepOneshotExec(t, srv, herdr, "agy", "agy-main").Start(newKeepOneshotGrant("agent-same-entry", "agy"), resDir)
	mustOK(t, err)
	<-job.Done()
	if n := openFDsUnder(filepath.Join(srv.dir, "l-same-2")); n < 0 {
		t.Skip("/proc/self/fd unavailable")
	} else if n != 0 {
		t.Fatalf("%d open file descriptors still point at the rejected same-entry lease home", n)
	}
}

func openFDsUnder(dir string) int {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	n := 0
	for _, e := range ents {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && strings.Contains(target, dir) {
			n++
		}
	}
	return n
}
