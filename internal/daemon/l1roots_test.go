package daemon

import (
	"crypto/ed25519"
	"encoding/json"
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
// launches' job directories).
func l1Node(t *testing.T, state, kept string, m *leases.Manager) *Node {
	t.Helper()
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
	}
	n := &Node{stateDir: state, logf: t.Logf, Leases: m, Tiers: tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: []string{kept},
		Statfs: statfs, FloorL1: func() uint64 { return 0 }})}
	persisted, err := loadL1Roots(state)
	if err != nil {
		t.Fatal(err)
	}
	launchDirs := agentexec.LaunchJobDirs(filepath.Join(state, agentexec.LaunchesFile))
	dirs := m.JobDirs()
	for _, d := range launchDirs {
		dirs = append(dirs, d)
	}
	n.retainFormerRoots([]string{kept}, persisted, dirs, t.Logf)
	n.jailMasks = func(c *Config) (agentexec.MaskSet, error) { return n.jailMaskSet(agentexec.MaskSet{}, c) }
	return n
}

// masked fails unless root's job directories are among the L1 roots (what
// every gate shields and masks: executor.prepare) and the agent jail's
// masks.
func masked(t *testing.T, n *Node, kept, root string, want bool) {
	t.Helper()
	got := slices.Contains(n.Tiers.L1Roots(), root)
	m, err := n.jailMasks(&Config{L1Roots: []string{kept}})
	if err != nil {
		t.Fatal(err)
	}
	all := m.Masks()
	jailed := slices.Contains(all, filepath.Join(root, "spawn-node", "agent")) && slices.Contains(all, filepath.Join(root, "spawn-node", "gate"))
	if got != want || jailed != want {
		t.Fatalf("%s in L1Roots %v, jailed %v; want %v (%v)", root, got, jailed, want, n.Tiers.L1Roots())
	}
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
	_, primary, _ := ed25519.GenerateKey(nil)
	g := proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, NodeID: "node-1", Kind: proto.JobKindAgent, ExpiresMs: 1,
		Cost: map[string]int64{"agent_claude": 1}, Inputs: json.RawMessage(`{}`)}
	raw, _ := json.Marshal(g)
	if err := m.Add(&g, proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(ed25519.Sign(primary, proto.GrantSigningInput(raw)))},
		"b1", nil, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	jobDir := filepath.Join(removed, "spawn-node", "agent", "agent-0123456789.2")
	if err := os.MkdirAll(filepath.Join(jobDir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	m.SetJobDir(g.JobID, g.LeaseEpoch, jobDir)
	je := proto.JobEpoch{JobID: g.JobID, LeaseEpoch: g.LeaseEpoch}
	m.MarkFinished(je, 0)
	m.Close()

	// The restart: the root is no longer configured, the lease finished
	// and unacknowledged.
	m, err = leases.Open(state, results, leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	n := l1Node(t, state, kept, m)
	masked(t, n, kept, removed, true)
	n.persistL1Roots()
	if rm := n.sweepJobDirs(); len(rm) != 0 {
		t.Fatalf("swept an unacknowledged job's directory: %v", rm)
	}
	masked(t, n, kept, removed, true)
	// Another restart: still masked (persisted, and the lease).
	masked(t, l1Node(t, state, kept, m), kept, removed, true)

	m.AckResult(je)
	if rm := n.sweepJobDirs(); !slices.Equal(rm, []string{jobDir}) {
		t.Fatalf("swept %v", rm)
	}
	if _, err := os.Stat(jobDir); !os.IsNotExist(err) {
		t.Fatalf("the job directory: %v", err)
	}
	masked(t, n, kept, removed, false)
	if persisted, err := loadL1Roots(state); err != nil || slices.Contains(persisted, removed) {
		t.Fatalf("persisted %v %v", persisted, err)
	}
}

// Review round 28 (P1), (b): a job directory left unswept on a former L1
// root (its lease acknowledged, the node restarted before the sweep):
// the persisted root stays masked until the sweep removes it. A former
// root not there at all (a disk unmounted) and referenced by nothing is
// dropped; one that cannot be read is kept masked.
func TestPersistedFormerRootMaskedUntilSwept(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	kept, former, gone := filepath.Join(root, "l1-now"), filepath.Join(root, "former"), filepath.Join(root, "unmounted")
	_ = os.MkdirAll(state, 0o700)
	left := filepath.Join(former, "spawn-node", "gate", "gate-0123456789.4")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveL1Roots(state, []string{former, gone, kept}); err != nil {
		t.Fatal(err)
	}
	m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	n := l1Node(t, state, kept, m)
	masked(t, n, kept, former, true)
	if slices.Contains(n.Tiers.L1Roots(), gone) {
		t.Fatalf("an absent former root kept: %v", n.Tiers.L1Roots())
	}
	if rm := n.sweepJobDirs(); !slices.Equal(rm, []string{left}) {
		t.Fatalf("swept %v", rm)
	}
	masked(t, n, kept, former, false)
	// An unreadable former root's job directory: kept masked.
	if os.Getuid() != 0 {
		if err := os.MkdirAll(filepath.Join(former, "spawn-node", "agent"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(former, "spawn-node", "agent"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(filepath.Join(former, "spawn-node", "agent"), 0o700) })
		if err := saveL1Roots(state, []string{former, kept}); err != nil {
			t.Fatal(err)
		}
		n = l1Node(t, state, kept, m)
		if !slices.Contains(n.Tiers.L1Roots(), former) {
			t.Fatalf("an unreadable former root dropped: %v", n.Tiers.L1Roots())
		}
	}
	// A persisted file that cannot be decoded: an error.
	if err := os.WriteFile(filepath.Join(state, L1RootsFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadL1Roots(state); err == nil {
		t.Fatal("a corrupt l1-roots.json read")
	}
}

// Review round 28 (P1): a lease whose job directory is on a former L1
// root keeps that root masked even with nothing there (its directory
// gone, the disk not mounted): retained at startup, never released by a
// sweep while the lease is held; released once it is acknowledged.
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
	_, primary, _ := ed25519.GenerateKey(nil)
	g := proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 3, NodeID: "node-1", Kind: proto.JobKindAgent, ExpiresMs: 1,
		Cost: map[string]int64{"agent_claude": 1}, Inputs: json.RawMessage(`{}`)}
	raw, _ := json.Marshal(g)
	if err := m.Add(&g, proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(ed25519.Sign(primary, proto.GrantSigningInput(raw)))},
		"b1", nil, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	m.SetJobDir(g.JobID, g.LeaseEpoch, filepath.Join(removed, "spawn-node", "agent", "agent-0123456789.3"))
	je := proto.JobEpoch{JobID: g.JobID, LeaseEpoch: g.LeaseEpoch}
	m.MarkFinished(je, 0)
	n := l1Node(t, state, kept, m)
	if !slices.Contains(n.Tiers.L1Roots(), removed) {
		t.Fatalf("a leased former root dropped: %v", n.Tiers.L1Roots())
	}
	n.sweepJobDirs()
	if !slices.Contains(n.Tiers.L1Roots(), removed) {
		t.Fatalf("released while its lease is held: %v", n.Tiers.L1Roots())
	}
	m.AckResult(je)
	n.sweepJobDirs()
	if slices.Contains(n.Tiers.L1Roots(), removed) {
		t.Fatalf("kept after the acknowledgement: %v", n.Tiers.L1Roots())
	}
}
