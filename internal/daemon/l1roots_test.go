package daemon

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

// l1Node is a node's tiers over kept, its leases in state, and its
// former L1 roots retained as startup does (persisted, the leases' and
// launches' job directories); dev, when set, reads devices (n.rootDev).
func l1Node(t *testing.T, state, kept string, m *leases.Manager, dev func(string) (uint64, error)) *Node {
	t.Helper()
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
	}
	n := &Node{stateDir: state, logf: t.Logf, Leases: m, rootDev: dev, Tiers: tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: []string{kept},
		Statfs: statfs, FloorL1: func() uint64 { return 0 }})}
	persisted, err := loadL1Roots(state)
	if err != nil {
		t.Fatal(err)
	}
	launchDirs, err := agentexec.LaunchJobDirs(filepath.Join(state, agentexec.LaunchesFile))
	if err != nil {
		t.Fatal(err)
	}
	dirs := m.JobDirs()
	for _, d := range launchDirs {
		dirs = append(dirs, d)
	}
	if err := n.retainFormerRoots([]string{kept}, persisted, dirs, t.Logf); err != nil {
		t.Fatal(err)
	}
	if err := n.persistL1Roots(); err != nil { // as the boot does
		t.Fatal(err)
	}
	n.jailMasks = func(c *Config) (agentexec.MaskSet, error) { return n.jailMaskSet(agentexec.MaskSet{}, c) }
	return n
}

// masked fails unless root's job directories are among the L1 roots (what
// every gate shields and masks: executor.prepare) and the agent jail's
// masks, as want says.
func masked(t *testing.T, n *Node, kept, root string, want bool) {
	t.Helper()
	got := slices.Contains(n.Tiers.L1Roots(), root)
	m, err := n.jailMasks(&Config{L1Roots: []string{kept}})
	if err != nil {
		t.Fatal(err)
	}
	all := m.Masks()
	jailed := slices.Contains(all, filepath.Join(root, "spawn-node", "agent")) && slices.Contains(all, filepath.Join(root, "spawn-node", "gate")) &&
		slices.Contains(all, filepath.Join(root, "spawn-node"))
	if got != want || jailed != want {
		t.Fatalf("%s in L1Roots %v, jailed %v; want %v (%v)", root, got, jailed, want, n.Tiers.L1Roots())
	}
}

// addFinished adds a finished, unacknowledged lease whose job directory
// is dir.
func addFinished(t *testing.T, m *leases.Manager, jobID string, epoch uint64, dir string) proto.JobEpoch {
	t.Helper()
	_, primary, _ := ed25519.GenerateKey(nil)
	g := proto.Grant{V: 1, JobID: jobID, LeaseEpoch: epoch, NodeID: "node-1", Kind: proto.JobKindAgent, ExpiresMs: 1,
		Cost: map[string]int64{"agent_claude": 1}, Inputs: json.RawMessage(`{}`)}
	raw, _ := json.Marshal(g)
	if err := m.Add(&g, proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(ed25519.Sign(primary, proto.GrantSigningInput(raw)))},
		"b1", nil, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	m.SetJobDir(jobID, epoch, dir)
	je := proto.JobEpoch{JobID: jobID, LeaseEpoch: epoch}
	m.MarkFinished(je, 0)
	return je
}

// persistedPaths are the paths of state's L1RootsFile.
func persistedPaths(t *testing.T, state string) []string {
	t.Helper()
	rs, err := loadL1Roots(state)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rs {
		out = append(out, r.Path)
	}
	return out
}

// Review round 28 (P1), (a): a completed agent job whose lease is not
// acknowledged yet, its directory (out/) on an L1 root since removed from
// l1_roots: that root stays among the L1 roots (gates and agent jails
// mask it) across a restart; once acknowledged, the sweep removes the
// directory and releases the root (persisted too).
func TestCompletedJobKeepsRemovedRootMaskedUntilSwept(t *testing.T) {
	root := t.TempDir()
	state, results := filepath.Join(root, "state"), filepath.Join(root, "state", "results")
	kept, removed := filepath.Join(root, "l1-now"), filepath.Join(root, "removed-ssd")
	_ = os.MkdirAll(state, 0o700)
	m, err := leases.Open(state, results, leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	jobDir := filepath.Join(removed, "spawn-node", "agent", "agent-0123456789.2")
	if err := os.MkdirAll(filepath.Join(jobDir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	je := addFinished(t, m, "agent-0123456789", 2, jobDir)
	m.Close()

	// The restart: the root is no longer configured, the lease finished
	// and unacknowledged.
	m, err = leases.Open(state, results, leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	n := l1Node(t, state, kept, m, nil)
	masked(t, n, kept, removed, true)
	if err := n.persistL1Roots(); err != nil {
		t.Fatal(err)
	}
	if rm := n.sweepJobDirs(); len(rm) != 0 {
		t.Fatalf("swept an unacknowledged job's directory: %v", rm)
	}
	masked(t, n, kept, removed, true)
	// Another restart: still masked (persisted, and the lease).
	masked(t, l1Node(t, state, kept, m, nil), kept, removed, true)

	m.AckResult(je)
	if rm := n.sweepJobDirs(); !slices.Equal(rm, []string{jobDir}) {
		t.Fatalf("swept %v", rm)
	}
	if _, err := os.Stat(jobDir); !os.IsNotExist(err) {
		t.Fatalf("the job directory: %v", err)
	}
	masked(t, n, kept, removed, false)
	if slices.Contains(persistedPaths(t, state), removed) {
		t.Fatalf("persisted %v", persistedPaths(t, state))
	}
}

// Review rounds 28 (P1, b) and 29 (P1-1): a job directory left unswept on
// a former L1 root (its lease acknowledged, the node restarted before the
// sweep): the persisted root stays masked until the sweep removes it. A
// former root not there at all (its disk not mounted), or that cannot be
// read, is kept masked too.
func TestPersistedFormerRootMaskedUntilSwept(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	kept, former, gone := filepath.Join(root, "l1-now"), filepath.Join(root, "former"), filepath.Join(root, "unmounted")
	_ = os.MkdirAll(state, 0o700)
	left := filepath.Join(former, "spawn-node", "gate", "gate-0123456789.4")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	n0 := &Node{}
	fdev, err := n0.statRootDev(former)
	if err != nil {
		t.Fatal(err)
	}
	gdev := uint64(77)
	if err := saveL1Roots(state, []persistedL1Root{{Path: former, Dev: &fdev}, {Path: gone, Dev: &gdev}, {Path: kept}}); err != nil {
		t.Fatal(err)
	}
	m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	n := l1Node(t, state, kept, m, nil)
	masked(t, n, kept, former, true)
	masked(t, n, kept, gone, true)
	if rm := n.sweepJobDirs(); !slices.Equal(rm, []string{left}) {
		t.Fatalf("swept %v", rm)
	}
	masked(t, n, kept, former, false)
	masked(t, n, kept, gone, true)
	if _, err := os.Lstat(gone); !os.IsNotExist(err) {
		t.Fatalf("a directory made on the unmounted root: %v", err)
	}
	// An unreadable former root's job directory: kept masked.
	if os.Getuid() != 0 {
		if err := os.MkdirAll(filepath.Join(former, "spawn-node", "agent"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(former, "spawn-node", "agent"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(filepath.Join(former, "spawn-node", "agent"), 0o700) })
		if err := saveL1Roots(state, []persistedL1Root{{Path: former, Dev: &fdev}, {Path: kept}}); err != nil {
			t.Fatal(err)
		}
		n = l1Node(t, state, kept, m, nil)
		if !slices.Contains(n.Tiers.L1Roots(), former) {
			t.Fatalf("an unreadable former root dropped: %v", n.Tiers.L1Roots())
		}
	}
}

// Review round 29 (P1-1): a former L1 root whose disk is not mounted (its
// path gone, or an empty mount point on another device) stays retained
// across a restart and after its lease is acknowledged: masked by path,
// with no directory made on it, and nothing on the wrong disk swept. Once
// its disk is back (the device recorded) with a job directory left on it,
// both masks hold, the sweep removes that directory, and only then is the
// root released (l1-roots.json too).
func TestUnmountedFormerRootStaysMaskedUntilRemounted(t *testing.T) {
	for _, how := range []string{"gone", "empty mount point"} {
		t.Run(how, func(t *testing.T) {
			root := t.TempDir()
			state, results := filepath.Join(root, "state"), filepath.Join(root, "state", "results")
			kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data09")
			_ = os.MkdirAll(state, 0o700)
			const disk, other = uint64(9009), uint64(1)
			mounted := false
			dev := func(r string) (uint64, error) {
				if r != former {
					return (&Node{}).statRootDev(r)
				}
				if _, err := os.Stat(r); err != nil {
					return 0, err
				}
				if mounted {
					return disk, nil
				}
				return other, nil
			}
			d := disk
			if err := saveL1Roots(state, []persistedL1Root{{Path: former, Dev: &d}}); err != nil {
				t.Fatal(err)
			}
			m, err := leases.Open(state, results, leases.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			jobDir := filepath.Join(former, "spawn-node", "agent", "agent-0123456789.5")
			je := addFinished(t, m, "agent-0123456789", 5, jobDir)
			var decoy string
			if how == "empty mount point" {
				// What is at the path now: another disk, with a directory
				// shaped like a job's (never the former root's to sweep).
				decoy = filepath.Join(former, "spawn-node", "gate", "gate-0123456789.6")
				if err := os.MkdirAll(decoy, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			n := l1Node(t, state, kept, m, dev)
			masked(t, n, kept, former, true)
			m.AckResult(je)
			n.sweepJobDirs()
			masked(t, n, kept, former, true)
			masked(t, l1Node(t, state, kept, m, dev), kept, former, true) // across a restart
			switch how {
			case "gone":
				if _, err := os.Lstat(former); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a directory made on the unmounted root: %v", err)
				}
			default:
				if _, err := os.Stat(decoy); err != nil {
					t.Fatalf("swept on another disk: %v", err)
				}
				if _, err := os.Lstat(filepath.Join(former, "spawn-node", "agent")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a directory made on another disk: %v", err)
				}
				_ = os.RemoveAll(former)
			}
			if !slices.Contains(persistedPaths(t, state), former) {
				t.Fatalf("persisted %v", persistedPaths(t, state))
			}
			// The disk back, a job directory left on it.
			mounted = true
			if err := os.MkdirAll(filepath.Join(jobDir, "out"), 0o700); err != nil {
				t.Fatal(err)
			}
			masked(t, n, kept, former, true)
			if rm := n.sweepJobDirs(); !slices.Equal(rm, []string{jobDir}) {
				t.Fatalf("swept %v", rm)
			}
			masked(t, n, kept, former, false)
			if slices.Contains(persistedPaths(t, state), former) {
				t.Fatalf("persisted after the release: %v", persistedPaths(t, state))
			}
		})
	}
}

// Review rounds 28 (P1) and 29 (P1-1): a lease whose job directory is on
// a former L1 root keeps that root masked with nothing there (its disk
// not mounted): retained at startup, never released while the lease is
// held, nor once acknowledged while the disk is away.
func TestLeaseKeepsFormerRootWithoutItsDirectory(t *testing.T) {
	root := t.TempDir()
	state, results := filepath.Join(root, "state"), filepath.Join(root, "state", "results")
	kept, removed := filepath.Join(root, "l1-now"), filepath.Join(root, "unmounted")
	_ = os.MkdirAll(state, 0o700)
	m, err := leases.Open(state, results, leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	je := addFinished(t, m, "agent-0123456789", 3, filepath.Join(removed, "spawn-node", "agent", "agent-0123456789.3"))
	n := l1Node(t, state, kept, m, nil)
	if !slices.Contains(n.Tiers.L1Roots(), removed) {
		t.Fatalf("a leased former root dropped: %v", n.Tiers.L1Roots())
	}
	n.sweepJobDirs()
	if !slices.Contains(n.Tiers.L1Roots(), removed) {
		t.Fatalf("released while its lease is held: %v", n.Tiers.L1Roots())
	}
	m.AckResult(je)
	n.sweepJobDirs()
	if !slices.Contains(n.Tiers.L1Roots(), removed) {
		t.Fatalf("released while its disk is away: %v", n.Tiers.L1Roots())
	}
	// Review round 30 (P1-1): an empty mount point at its path (no device
	// recorded, no spawn-node there) is not its disk: kept, no device
	// noted for it, nothing made there.
	if err := os.Mkdir(removed, 0o700); err != nil {
		t.Fatal(err)
	}
	n.sweepJobDirs()
	if !slices.Contains(n.Tiers.L1Roots(), removed) || n.rootDevOf(removed) != nil {
		t.Fatalf("an empty mount point taken for its disk: %v, dev %v", n.Tiers.L1Roots(), n.rootDevOf(removed))
	}
	if ents, err := os.ReadDir(removed); err != nil || len(ents) != 0 {
		t.Fatalf("made on the mount point: %v %v", ents, err)
	}
	// Its disk back (its spawn-node there, nothing left in it): released.
	if err := os.MkdirAll(filepath.Join(removed, "spawn-node", "agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	n.sweepJobDirs()
	if slices.Contains(n.Tiers.L1Roots(), removed) {
		t.Fatalf("kept once drained: %v", n.Tiers.L1Roots())
	}
}

// Review round 29 (P1-2, P2-2): l1-roots.json that cannot be decoded, is
// null, not an array, or holds an empty or relative path: an error; a
// save that cannot replace it: an error.
func TestL1RootsFileStrict(t *testing.T) {
	state := t.TempDir()
	for _, body := range []string{"{", "null", `{"path":"/x"}`, `[{"path":""}]`, `[{"path":"rel"}]`, `["/x"]`} {
		if err := os.WriteFile(filepath.Join(state, L1RootsFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := loadL1Roots(state); err == nil {
			t.Errorf("%q read as %v", body, got)
		}
	}
	if err := os.WriteFile(filepath.Join(state, L1RootsFile), []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := loadL1Roots(state); err != nil || len(got) != 0 {
		t.Fatalf("[]: %v %v", got, err)
	}
	blocked := t.TempDir()
	if err := os.MkdirAll(filepath.Join(blocked, L1RootsFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveL1Roots(blocked, []persistedL1Root{{Path: "/x"}}); err == nil {
		t.Fatal("a save over a non-empty directory passed")
	}
}

// Review round 30 (P1-1): a former root first seen as an empty mount
// point (a lease's directory on it, no spawn-node there) gets no device
// noted from the disk under it: once its lease is acknowledged it stays
// retained, nothing is made on it; with its spawn-node back it is released.
func TestEmptyMountPointGetsNoDevice(t *testing.T) {
	root := t.TempDir()
	state, results := filepath.Join(root, "state"), filepath.Join(root, "state", "results")
	kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data07")
	for _, d := range []string{state, former} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m, err := leases.Open(state, results, leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	je := addFinished(t, m, "agent-0123456789", 4, filepath.Join(former, "spawn-node", "agent", "agent-0123456789.4"))
	n := l1Node(t, state, kept, m, nil)
	if n.rootDevOf(former) != nil {
		t.Fatalf("device %d noted for an empty mount point", *n.rootDevOf(former))
	}
	m.AckResult(je)
	n.sweepJobDirs()
	n2 := l1Node(t, state, kept, m, nil) // across a restart too
	for _, n := range []*Node{n, n2} {
		if !slices.Contains(n.Tiers.L1Roots(), former) || n.rootDevOf(former) != nil {
			t.Fatalf("taken for its disk: %v, dev %v", n.Tiers.L1Roots(), n.rootDevOf(former))
		}
	}
	if ents, err := os.ReadDir(former); err != nil || len(ents) != 0 {
		t.Fatalf("made on the mount point: %v %v", ents, err)
	}
	if err := os.MkdirAll(filepath.Join(former, "spawn-node", "gate"), 0o700); err != nil {
		t.Fatal(err)
	}
	n2.sweepJobDirs()
	if slices.Contains(n2.Tiers.L1Roots(), former) || slices.Contains(persistedPaths(t, state), former) {
		t.Fatalf("kept once drained: %v, persisted %v", n2.Tiers.L1Roots(), persistedPaths(t, state))
	}
}
