package agentexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

// Audit 94 P1-1: Keep lease validation protects forbid_readable_paths, gate
// slots, L1 job trees, XDG herdr, runtime spawn/credentials, guardian
// workdirs (active and retired) and retired engine homes, and permits paths
// under a KeepMaskDirs root only inside the lease's own directory.
func TestKeepLeaseProtectedRootsParityAudit94(t *testing.T) {
	home := t.TempDir()
	xdgConfig := t.TempDir()
	xdgRuntime := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdgConfig)
	t.Setenv("XDG_RUNTIME_DIR", xdgRuntime)
	forbidden := filepath.Join(t.TempDir(), "forbidden")
	workRoot := t.TempDir()
	l1 := t.TempDir()
	root := t.TempDir()
	herdrDir := t.TempDir()
	keepDir := t.TempDir()
	guardianCustom := filepath.Join(t.TempDir(), "guardian-work")
	retiredGuardian := filepath.Join(t.TempDir(), "retired-guardian")
	retiredEngineHome := filepath.Join(t.TempDir(), "retired-engine-home")
	tr := tiers.New(tiers.Config{L1Roots: []string{l1}})
	ex := &Executor{cfg: Config{
		Home:                home,
		WorkRoot:            workRoot,
		ForbidReadablePaths: []string{forbidden},
		ProtectedRoots:      NodeRootPrivatePaths(root),
		Tiers:               tr,
		HerdrSocket:         filepath.Join(herdrDir, "hc.sock"),
		KeepAgentSocket:     filepath.Join(keepDir, "ka.sock"),
		KeepProtected: func() []string {
			return []string{guardianCustom, retiredGuardian, retiredEngineHome}
		},
	}}
	uid := strconv.Itoa(os.Getuid())
	for name, bad := range map[string]string{
		"forbid readable":      filepath.Join(forbidden, "x"),
		"gate slot":            filepath.Join(workRoot, "w", "g01"),
		"l1 gate job":          filepath.Join(l1, "spawn-node", "gate", "j.1"),
		"l1 agent job":         filepath.Join(l1, "spawn-node", "agent", "j.1"),
		"xdg herdr":            filepath.Join(xdgConfig, "herdr", "x"),
		"xdg runtime spawn":    filepath.Join(xdgRuntime, "spawn", "x"),
		"xdg runtime creds":    filepath.Join(xdgRuntime, "credentials", "x"),
		"run user spawn":       filepath.Join("/run/user", uid, "spawn", "x"),
		"run user credentials": filepath.Join("/run/user", uid, "credentials", "x"),
		"guardian workdir":     filepath.Join(guardianCustom, "x"),
		"retired guardian":     filepath.Join(retiredGuardian, "x"),
		"retired engine home":  filepath.Join(retiredEngineHome, "x"),
		"keep mask sibling":    filepath.Join(keepDir, "other-lease", "home"),
		"keep mask root":       keepDir,
	} {
		if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Home: bad}); err == nil {
			t.Errorf("%s (%s) accepted as Keep lease home", name, bad)
		}
	}
	// A lease's own directory inside a KeepMaskDirs root is permitted.
	leaseDir := filepath.Join(keepDir, "leases", "l1")
	ownHome := filepath.Join(leaseDir, "home")
	if err := os.MkdirAll(ownHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Dir: leaseDir, Home: ownHome}); err != nil {
		t.Errorf("lease's own dir under keep root rejected: %v", err)
	}
	if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Dir: leaseDir,
		Home: filepath.Join(keepDir, "sibling", "home")}); err == nil {
		t.Error("sibling lease directory under keep root accepted")
	}
	// CredentialMaskPaths is the shared SSOT for the runtime credential paths.
	creds := CredentialMaskPaths(home, os.Environ())
	for _, want := range []string{
		filepath.Join("/run/user", uid, "spawn"),
		filepath.Join("/run/user", uid, "credentials"),
		filepath.Join(xdgRuntime, "spawn"),
		filepath.Join(xdgRuntime, "credentials"),
	} {
		if !slices.Contains(creds, want) {
			t.Errorf("CredentialMaskPaths lacks runtime credential path %s: %v", want, creds)
		}
	}
}

// Audit 94 P1-1: engine homes retired across more than one reload stay
// protected (not only the boot and latest homes).
func TestKeepLeaseRetiredEngineHomesAccumulateAudit94(t *testing.T) {
	h1 := filepath.Join(t.TempDir(), "h1")
	h2 := filepath.Join(t.TempDir(), "h2")
	h3 := filepath.Join(t.TempDir(), "h3")
	ex := &Executor{cfg: Config{Home: t.TempDir()}}
	ex.UpdateEngineHomes(map[string]string{"claude": h1}, nil)
	ex.UpdateEngineHomes(map[string]string{"claude": h2}, nil)
	ex.UpdateRuntime(map[string]string{"claude": h3}, nil, nil)
	for _, h := range []string{h1, h2, h3} {
		if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Home: filepath.Join(h, "x")}); err == nil {
			t.Errorf("retired/active engine home %s accepted as Keep lease home", h)
		}
	}
}

// Audit 94 P1-2: a Keep lease home is pinned when acquired (failing on a
// swap), and the launch propagates the pin to agent-wrap.
func TestKeepLeaseHomePinnedAudit94(t *testing.T) {
	srv := startFakeKeepServer(t)
	homeDir := filepath.Join(srv.dir, "l-pin", "home")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srv.nextLease = KeepLease{LeaseID: "l-pin", Kind: "claude_cli", Home: homeDir}
	herdr := &scriptHerdr{}
	ex := newKeepExec(t, srv, herdr, "claude", "claude-main", func(c *Config) {
		c.Home = filepath.Join(t.TempDir(), "node-home")
	})
	st, khome, err := ex.acquireKeepForJobCtx(context.Background(), &proto.Grant{JobID: "j-pin"},
		proto.AgentGrantInputs{Engine: "claude"}, "claude-main", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if khome != homeDir || !st.pin.Pinned() {
		t.Fatalf("lease home = %q pin=%+v, want pinned %s", khome, st.pin, homeDir)
	}
	if err := st.pin.Check(homeDir); err != nil {
		t.Fatalf("fresh pin check: %v", err)
	}
	if err := os.Rename(homeDir, homeDir+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := st.pin.Check(homeDir); !errors.Is(err, ErrHomeMoved) {
		t.Fatalf("swapped Keep home check = %v, want ErrHomeMoved", err)
	}
	st.pin.Close()
	releaseKeepLease(ex.keep, st.lease.LeaseID, ex.cfg.Logf)

	// A launched Keep job carries the pin to agent-wrap.
	srv2 := startFakeKeepServer(t)
	home2 := filepath.Join(srv2.dir, "l-launch-pin", "home")
	if err := os.MkdirAll(home2, 0o700); err != nil {
		t.Fatal(err)
	}
	srv2.nextLease = KeepLease{LeaseID: "l-launch-pin", Kind: "claude_cli", Home: home2}
	zero := 0
	herdr2 := &scriptHerdr{screen: "ok\n", exitCode: &zero}
	ex2 := newKeepExec(t, srv2, herdr2, "claude", "claude-main", func(c *Config) {
		c.Home = filepath.Join(t.TempDir(), "node-home")
	})
	job, err := ex2.Start(newKeepGrant("job-pin-0001", "claude"), filepath.Join(t.TempDir(), "res"))
	if err != nil {
		t.Fatal(err)
	}
	<-job.Done()
	argv := herdr2.req.Argv
	joined := strings.Join(argv, " ")
	for _, flag := range []string{"--home-dev", "--home-ino", "--home " + home2} {
		if !strings.Contains(joined, flag) {
			t.Errorf("Keep launch argv lacks %q: %v", flag, argv)
		}
	}
}

// Audit 94 P2-8: resolveAdoptPath fails closed on dangling, looping and
// unreadable symlinks instead of falling back lexically inside JobDir.
func TestResolveAdoptPathDanglingSymlinkAudit94(t *testing.T) {
	base := realDir(t)
	job := filepath.Join(base, "job")
	if err := os.MkdirAll(job, 0o700); err != nil {
		t.Fatal(err)
	}
	// Dangling symlink to a missing target outside the job dir.
	outside := filepath.Join(base, "outside")
	snap := filepath.Join(job, "snap")
	if err := os.Symlink(filepath.Join(outside, "missing"), snap); err != nil {
		t.Fatal(err)
	}
	if err := validateAdoptedSnapshotDir(job, snap); err == nil {
		t.Fatal("dangling snapshot symlink accepted")
	}
	if _, err := resolveAdoptPath(snap); err == nil {
		t.Fatal("resolveAdoptPath accepted dangling symlink")
	}
	// Symlink loop.
	loopA := filepath.Join(job, "loop-a")
	loopB := filepath.Join(job, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	if err := validateAdoptedSnapshotDir(job, loopA); err == nil {
		t.Fatal("looping snapshot symlink accepted")
	}
	// A genuinely uncreated, non-symlink child is still allowed.
	if err := validateAdoptedSnapshotDir(job, filepath.Join(job, "new", "child")); err != nil {
		t.Errorf("uncreated snapshot child rejected: %v", err)
	}
	// A symlink to an existing directory outside job dir escapes.
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	escape := filepath.Join(job, "escape")
	if err := os.Symlink(outside, escape); err != nil {
		t.Fatal(err)
	}
	if err := validateAdoptedSnapshotDir(job, escape); err == nil {
		t.Fatal("snapshot symlink escaping job dir accepted")
	}
}
