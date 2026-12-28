package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/safedir"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/spec"
	"github.com/thinkseek/spawn-node/tiers"
)

// l1Node is a node's tiers over kept, its leases in state, and its
// former L1 roots retained as startup does (persisted, the leases' and
// launches' job directories), L1RootsFile saved as the boot saves it;
// fsOf, when set, reads filesystems and mounts (n.fsOf).
func l1Node(t *testing.T, state, kept string, m *leases.Manager, fsOf safedir.FSIDFunc) *Node {
	t.Helper()
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 39, AvailBytes: 1 << 39}, nil
	}
	n := &Node{stateDir: state, logf: t.Logf, Leases: m, fsOf: fsOf, Tiers: tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: []string{kept},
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
	if err := n.checkConfiguredRoots([]string{kept}, persisted); err != nil {
		t.Fatal(err)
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
// masks and former roots, as want says.
func masked(t *testing.T, n *Node, kept, root string, want bool) {
	t.Helper()
	got := slices.Contains(n.Tiers.L1Roots(), root)
	m, err := n.jailMasks(&Config{L1Roots: []string{kept}})
	if err != nil {
		t.Fatal(err)
	}
	all := m.Masks()
	jailed := slices.Contains(all, filepath.Join(root, "spawn-node", "agent")) && slices.Contains(all, filepath.Join(root, "spawn-node", "gate")) &&
		slices.Contains(all, filepath.Join(root, "spawn-node")) && slices.Contains(m.FormerRoots, root)
	if got != want || jailed != want {
		t.Fatalf("%s in L1Roots %v, jailed %v; want %v (%v)", root, got, jailed, want, n.Tiers.L1Roots())
	}
}

type testDirJob struct {
	dir  string
	done chan struct{}
}

func (j *testDirJob) Pgid() int             { return 0 }
func (j *testDirJob) Done() <-chan struct{} { return j.done }
func (j *testDirJob) ExitCode() int         { return 0 }
func (j *testDirJob) JobDir() string        { return j.dir }

// addFinished adds a finished, unacknowledged lease whose job directory
// is dir.
func addFinished(t *testing.T, m *leases.Manager, jobID string, epoch uint64, dir string) proto.JobEpoch {
	t.Helper()
	_, primary, _ := ed25519.GenerateKey(nil)
	g := proto.Grant{V: 1, JobID: jobID, LeaseEpoch: epoch, NodeID: "node-1", Kind: proto.JobKindAgent, ExpiresMs: 1,
		Cost: map[string]int64{"agent_claude": 1}, Inputs: json.RawMessage(`{}`)}
	raw, _ := json.Marshal(g)
	job := &testDirJob{dir: dir, done: make(chan struct{})}
	if err := m.Add(&g, proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(ed25519.Sign(primary, proto.GrantSigningInput(raw)))},
		"b1", job, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	je := proto.JobEpoch{JobID: jobID, LeaseEpoch: epoch}
	m.MarkFinished(je, 0)
	return je
}

// persisted is state's L1RootsFile by path.
func persisted(t *testing.T, state string) map[string]string {
	t.Helper()
	rs, err := loadL1Roots(state)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rs {
		out[r.Path] = r.ID
	}
	return out
}

func persistedPaths(t *testing.T, state string) []string {
	t.Helper()
	return slices.Sorted(func(yield func(string) bool) {
		for p := range persisted(t, state) {
			if !yield(p) {
				return
			}
		}
	})
}

// stampID makes root's spawn-node directory and its id (as a configured
// root gets them) and returns the id.
func stampID(t *testing.T, root string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "spawn-node"), 0o700); err != nil {
		t.Fatal(err)
	}
	h, err := openL1(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	id, err := h.ensureID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// writeID writes id as root's (a disk stamped elsewhere).
func writeID(t *testing.T, root, id string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "spawn-node"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "spawn-node", RootIDFile), []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mkdirs(t *testing.T, ds ...string) {
	t.Helper()
	for _, d := range ds {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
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
	jobDir := filepath.Join(removed, "spawn-node", "agent", "agent-0123456789.2")
	mkdirs(t, filepath.Join(jobDir, "out"))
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

// Review rounds 28 (P1, b), 29 (P1-1) and 31 (P1-1): a job directory left
// unswept on a former L1 root (its lease acknowledged, the node restarted
// before the sweep): the persisted root, its id the one on its disk,
// stays masked until the sweep removes it. A former root not there at all
// (its disk not mounted), or that cannot be read, is kept masked too.
// Configured roots get their id, persisted.
func TestPersistedFormerRootMaskedUntilSwept(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	kept, former, gone := filepath.Join(root, "l1-now"), filepath.Join(root, "former"), filepath.Join(root, "unmounted")
	_ = os.MkdirAll(state, 0o700)
	left := filepath.Join(former, "spawn-node", "gate", "gate-0123456789.4")
	mkdirs(t, left)
	fid := stampID(t, former)
	gid := strings.Repeat("7", 32)
	if err := saveL1Roots(state, []persistedL1Root{{Path: former, ID: fid}, {Path: gone, ID: gid}, {Path: kept}}); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, filepath.Join(kept, "spawn-node")) // persisted without an id: its spawn-node must be there (round 33)
	m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	n := l1Node(t, state, kept, m, nil)
	masked(t, n, kept, former, true)
	masked(t, n, kept, gone, true)
	if p := persisted(t, state); !validRootID(p[kept]) || p[former] != fid || p[gone] != gid {
		t.Fatalf("persisted %v", p)
	}
	if b, err := os.ReadFile(filepath.Join(kept, "spawn-node", RootIDFile)); err != nil || string(b) != persisted(t, state)[kept]+"\n" {
		t.Fatalf("the configured root's id: %q %v", b, err)
	}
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
		agent := filepath.Join(former, "spawn-node", "agent")
		mkdirs(t, agent)
		if err := os.Chmod(agent, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(agent, 0o700) })
		if err := saveL1Roots(state, []persistedL1Root{{Path: former, ID: fid}, {Path: kept}}); err != nil {
			t.Fatal(err)
		}
		n = l1Node(t, state, kept, m, nil)
		if !slices.Contains(n.Tiers.L1Roots(), former) {
			t.Fatalf("an unreadable former root dropped: %v", n.Tiers.L1Roots())
		}
	}
}

// Review rounds 29 (P1-1) and 31 (P1-1): a former L1 root whose disk is
// not there (its path gone; an empty mount point; another disk mounted
// there, with a job directory of its own and no id or another id) stays
// retained across a restart and after its lease is acknowledged: masked,
// nothing swept or made on what is there. With its own disk back (its id
// there), the directory left on it is swept and the root released.
func TestUnmountedFormerRootStaysMaskedUntilRemounted(t *testing.T) {
	for _, how := range []string{"gone", "empty mount point", "another disk, no id", "another disk, another id"} {
		t.Run(how, func(t *testing.T) {
			root := t.TempDir()
			state, results := filepath.Join(root, "state"), filepath.Join(root, "state", "results")
			kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data09")
			_ = os.MkdirAll(state, 0o700)
			id := strings.Repeat("9", 32)
			if err := saveL1Roots(state, []persistedL1Root{{Path: former, ID: id}}); err != nil {
				t.Fatal(err)
			}
			m, err := leases.Open(state, results, leases.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			jobDir := filepath.Join(former, "spawn-node", "agent", "agent-0123456789.5")
			je := addFinished(t, m, "agent-0123456789", 5, jobDir)
			// What is at the path now: a directory shaped like a job's,
			// never the former root's to sweep.
			decoy := filepath.Join(former, "spawn-node", "gate", "gate-0123456789.6")
			switch how {
			case "empty mount point":
				mkdirs(t, former)
			case "another disk, no id":
				mkdirs(t, decoy)
			case "another disk, another id":
				mkdirs(t, decoy)
				writeID(t, former, strings.Repeat("a", 32))
			}
			n := l1Node(t, state, kept, m, nil)
			masked(t, n, kept, former, true)
			m.AckResult(je)
			n.sweepJobDirs()
			masked(t, n, kept, former, true)
			masked(t, l1Node(t, state, kept, m, nil), kept, former, true) // across a restart
			switch how {
			case "gone":
				if _, err := os.Lstat(former); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a directory made on the unmounted root: %v", err)
				}
			case "empty mount point":
				if ents, err := os.ReadDir(former); err != nil || len(ents) != 0 {
					t.Fatalf("made on the mount point: %v %v", ents, err)
				}
			default:
				if _, err := os.Stat(decoy); err != nil {
					t.Fatalf("swept on another disk: %v", err)
				}
				if _, err := os.Lstat(filepath.Join(former, "spawn-node", "agent")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a directory made on another disk: %v", err)
				}
				if how == "another disk, no id" {
					if _, err := os.Lstat(filepath.Join(former, "spawn-node", RootIDFile)); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("an id stamped on another disk: %v", err)
					}
				}
			}
			if persisted(t, state)[former] != id {
				t.Fatalf("persisted %v", persisted(t, state))
			}
			// Its own disk back, a job directory left on it.
			_ = os.RemoveAll(former)
			writeID(t, former, id)
			mkdirs(t, filepath.Join(jobDir, "out"))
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

// Review round 31 (P1-1), (a): a root's identity is its id, not its
// device number: across a reboot that renumbers devices (every device
// read differs from the last boot's), a former root with its id is still
// its own disk: swept and released; and a configured root keeps its id.
func TestRootIDSurvivesDeviceRenumbering(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data07")
	_ = os.MkdirAll(state, 0o700)
	left := filepath.Join(former, "spawn-node", "agent", "agent-0123456789.3")
	mkdirs(t, left)
	m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	boot := func(dev uint64) safedir.FSIDFunc {
		return func(string, *os.Root) (safedir.FSID, error) { return safedir.FSID{Dev: dev, Mnt: 1}, nil }
	}
	je := addFinished(t, m, "agent-0123456789", 3, left)
	l1Node(t, state, kept, m, boot(64769))
	ids := persisted(t, state)
	if !validRootID(ids[former]) || !validRootID(ids[kept]) {
		t.Fatalf("ids %v", ids)
	}
	m.AckResult(je)
	// The reboot: other device numbers.
	n2 := l1Node(t, state, kept, m, boot(66305))
	masked(t, n2, kept, former, true) // a directory is left on it
	if rm := n2.sweepJobDirs(); !slices.Equal(rm, []string{left}) {
		t.Fatalf("swept %v", rm)
	}
	masked(t, n2, kept, former, false)
	if p := persisted(t, state); p[kept] != ids[kept] {
		t.Fatalf("the configured root's id changed: %v, was %v", p, ids)
	}
}

// Review rounds 31 and 32 (P1-1, P1-2), (b)/(a): a separate mount at a
// former root's gate or agent directory, or at a job directory itself,
// is never swept, and keeps the root retained: on another device, and
// as a bind mount on the same device (only its mount differs), nothing
// in it is removed, nothing claimed.
func TestSweepRefusesSeparateMountAtJobKind(t *testing.T) {
	for _, how := range []string{"another device", "bind mount"} {
		for _, kind := range []string{"gate", "agent", "agent/agent-0123456789.3"} {
			t.Run(how+" "+kind, func(t *testing.T) {
				root := t.TempDir()
				state := filepath.Join(root, "state")
				kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data07")
				_ = os.MkdirAll(state, 0o700)
				left := filepath.Join(former, "spawn-node", "agent", "agent-0123456789.3")
				if kind == "gate" {
					left = filepath.Join(former, "spawn-node", "gate", "gate-0123456789.3")
				}
				mkdirs(t, left)
				inside := filepath.Join(left, "data")
				if err := os.WriteFile(inside, []byte("the mount's"), 0o600); err != nil {
					t.Fatal(err)
				}
				id := stampID(t, former)
				if err := saveL1Roots(state, []persistedL1Root{{Path: former, ID: id}}); err != nil {
					t.Fatal(err)
				}
				m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
				if err != nil {
					t.Fatal(err)
				}
				defer m.Close()
				mount := filepath.Join(former, "spawn-node", kind)
				other := safedir.FSID{Dev: 2, Mnt: 1}
				if how == "bind mount" {
					other = safedir.FSID{Dev: 1, Mnt: 2}
				}
				fsOf := func(p string, _ *os.Root) (safedir.FSID, error) {
					if p == mount || strings.HasPrefix(p, mount+"/") {
						return other, nil
					}
					return safedir.FSID{Dev: 1, Mnt: 1}, nil
				}
				n := l1Node(t, state, kept, m, fsOf)
				if rm := n.sweepJobDirs(); len(rm) != 0 {
					t.Fatalf("swept %v across a mount", rm)
				}
				if b, err := os.ReadFile(inside); err != nil || string(b) != "the mount's" {
					t.Fatalf("the mount's file: %q %v", b, err)
				}
				masked(t, n, kept, former, true)
				if !slices.Contains(persistedPaths(t, state), former) {
					t.Fatalf("released: %v", persistedPaths(t, state))
				}
				if ents, _ := os.ReadDir(filepath.Dir(left)); len(ents) != 1 || ents[0].Name() != filepath.Base(left) {
					t.Fatalf("claimed across a mount: %v", ents)
				}
			})
		}
	}
}

// Review rounds 29-31 (P1-1), (c): a former root known only from a
// lease's job directory, its disk not mounted: retained, no id learnt,
// nothing made; once its disk is mounted (its spawn-node directory
// there, no id yet) the id is adopted, stamped and persisted while the
// lease still holds it; acknowledged, it is swept and released.
func TestUnknownRootAdoptsIDOnceMounted(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data06")
	_ = os.MkdirAll(state, 0o700)
	m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	jobDir := filepath.Join(former, "spawn-node", "agent", "agent-0123456789.4")
	je := addFinished(t, m, "agent-0123456789", 4, jobDir)
	n := l1Node(t, state, kept, m, nil)
	n.sweepJobDirs()
	masked(t, n, kept, former, true)
	if id, ok := persisted(t, state)[former]; !ok || id != "" || n.rootID(former) != "" {
		t.Fatalf("persisted %v, known %q", persisted(t, state), n.rootID(former))
	}
	mkdirs(t, former) // an empty mount point: still nothing
	n.sweepJobDirs()
	if ents, _ := os.ReadDir(former); len(ents) != 0 || n.rootID(former) != "" {
		t.Fatalf("made on the mount point: %v, id %q", ents, n.rootID(former))
	}
	mkdirs(t, filepath.Join(jobDir, "out")) // its disk mounted
	n.sweepJobDirs()
	b, err := os.ReadFile(filepath.Join(former, "spawn-node", RootIDFile))
	id := strings.TrimSpace(string(b))
	if err != nil || !validRootID(id) || persisted(t, state)[former] != id || n.rootID(former) != id {
		t.Fatalf("id %q (%v), persisted %v", b, err, persisted(t, state))
	}
	if _, err := os.Stat(jobDir); err != nil {
		t.Fatalf("swept while leased: %v", err)
	}
	m.AckResult(je)
	if rm := n.sweepJobDirs(); !slices.Equal(rm, []string{jobDir}) {
		t.Fatalf("swept %v", rm)
	}
	masked(t, n, kept, former, false)
}

// Review round 31 (P1-1), (d): the sweep reads, claims and removes
// through the directories it opened: a spawn-node directory moved away
// and replaced at its path between the open and the claim (a remount)
// has its own job directory removed where it now is, and the one put at
// the path is never touched. A bind mount inside a claimed job directory
// (the same device, another mount) is never descended into nor removed.
func TestSweepWorksThroughHeldDirectories(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data05")
	_ = os.MkdirAll(state, 0o700)
	name := "agent-0123456789.2"
	left := filepath.Join(former, "spawn-node", "agent", name)
	inner := filepath.Join(left, "mnt")
	mkdirs(t, filepath.Join(left, "out"), inner)
	if err := os.WriteFile(filepath.Join(inner, "keep"), []byte("other disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(former, "spawn-node", "gate", "gate-0123456789.1")
	mkdirs(t, other)
	id := stampID(t, former)
	if err := saveL1Roots(state, []persistedL1Root{{Path: former, ID: id}}); err != nil {
		t.Fatal(err)
	}
	m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	fsOf := func(p string, _ *os.Root) (safedir.FSID, error) {
		if strings.HasSuffix(filepath.Dir(p), sweepPrefix+name) && filepath.Base(p) == "mnt" || strings.Contains(p, "/mnt/") {
			return safedir.FSID{Dev: 1, Mnt: 2}, nil // a bind mount: the same device
		}
		return safedir.FSID{Dev: 1, Mnt: 1}, nil
	}
	n := l1Node(t, state, kept, m, fsOf)
	moved := filepath.Join(root, "moved")
	n.beforeClaim = func() {
		if err := os.Rename(filepath.Join(former, "spawn-node"), moved); err != nil {
			t.Fatal(err)
		}
		mkdirs(t, left, other) // put at the path: never touched
		writeID(t, former, id)
	}
	if rm := n.sweepJobDirs(); len(rm) != 2 {
		t.Fatalf("swept %v", rm)
	}
	for _, p := range []string{left, other, filepath.Join(former, "spawn-node", RootIDFile)} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("touched at the path: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(moved, "gate", "gate-0123456789.1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the moved directory's gate job: %v", err)
	}
	gone := filepath.Join(moved, "agent", sweepPrefix+name)
	if _, err := os.Stat(filepath.Join(gone, "out")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("its out/: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(gone, "mnt", "keep")); err != nil || string(b) != "other disk" {
		t.Fatalf("crossed into a mount: %q %v", b, err)
	}
}

// Review round 29 (P1-1): a former root with a lease's job directory on
// it, its disk away (no directory at all), stays retained after the
// lease is acknowledged; an empty mount point at its path changes
// nothing (no id learnt, nothing made); its disk back (its spawn-node
// there, nothing left in it), it is released.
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
	mkdirs(t, removed)
	n.sweepJobDirs()
	if !slices.Contains(n.Tiers.L1Roots(), removed) || n.rootID(removed) != "" {
		t.Fatalf("an empty mount point taken for its disk: %v, id %q", n.Tiers.L1Roots(), n.rootID(removed))
	}
	if ents, err := os.ReadDir(removed); err != nil || len(ents) != 0 {
		t.Fatalf("made on the mount point: %v %v", ents, err)
	}
	mkdirs(t, filepath.Join(removed, "spawn-node", "agent"))
	n.sweepJobDirs()
	if slices.Contains(n.Tiers.L1Roots(), removed) {
		t.Fatalf("kept once drained: %v", n.Tiers.L1Roots())
	}
}

// Review rounds 29 (P2-2) and 31 (P2-2): L1RootsFile is read strictly:
// none is no root; anything else not an array of objects each with an
// absolute path (once) and, when set, an id is an error. A save that
// cannot replace it fails.
func TestL1RootsFileStrict(t *testing.T) {
	state := t.TempDir()
	for _, body := range []string{"{", "null", `{"path":"/x"}`, `[{"path":""}]`, `[{"path":"rel"}]`, `["/x"]`,
		`[null]`, `[{"path":"/x"},null]`, `[[]]`, `[{"path":"/x"},{"path":"/x/"}]`, `[{"path":"/x","id":"nothex"}]`,
		`[{"path":"/x","id":null}]`, `[{"path":"/x","id":""}]`, `[{"path":"/x","id":7}]`} {
		if err := os.WriteFile(filepath.Join(state, L1RootsFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := loadL1Roots(state); err == nil {
			t.Errorf("%q read as %v", body, got)
		}
	}
	id := strings.Repeat("0f", 16)
	if err := os.WriteFile(filepath.Join(state, L1RootsFile), []byte(`[{"path":"/x/","id":"`+id+`"},{"path":"/y"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := loadL1Roots(state); err != nil || !slices.Equal(got, []persistedL1Root{{Path: "/x", ID: id}, {Path: "/y"}}) {
		t.Fatalf("read %v %v", got, err)
	}
	blocked := t.TempDir()
	mkdirs(t, filepath.Join(blocked, L1RootsFile, "x"))
	if err := saveL1Roots(blocked, []persistedL1Root{{Path: "/x"}}); err == nil {
		t.Fatal("a save over a non-empty directory passed")
	}
}

// Review round 31 (P1-1): a root's id file is made once, 0600, and read
// strictly: one that is not a regular file, or not an id, is an error.
func TestRootIDFile(t *testing.T) {
	root := t.TempDir()
	id := stampID(t, root)
	p := filepath.Join(root, "spawn-node", RootIDFile)
	if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != 0o600 || !validRootID(id) {
		t.Fatalf("%v %v %q", fi, err, id)
	}
	if again := stampID(t, root); again != id {
		t.Fatalf("made again: %s, was %s", again, id)
	}
	for name, setup := range map[string]func(){
		"not an id": func() { _ = os.WriteFile(p, []byte("x\n"), 0o600) },
		"a symlink": func() { _ = os.Symlink(filepath.Join(root, "elsewhere"), p) },
		"a dir":     func() { _ = os.Mkdir(p, 0o700) },
	} {
		_ = os.RemoveAll(p)
		setup()
		h, err := openL1(root, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := h.readID(); err == nil {
			t.Errorf("%s read as %q", name, got)
		}
		h.close()
	}
	// A symlinked spawn-node directory is not a root's.
	other := t.TempDir()
	mkdirs(t, filepath.Join(other, "real"))
	if err := os.Symlink(filepath.Join(other, "real"), filepath.Join(other, "spawn-node")); err != nil {
		t.Fatal(err)
	}
	if _, err := openL1(other, nil); err == nil {
		t.Fatal("a symlinked spawn-node opened")
	}
}

// Review round 32 (P1-2), (b): the release asks the spawn-node directory
// the sweep holds, never one opened again by path: swapped (between the
// open and the claim) for an empty directory with the same id, a former
// root whose own directory still holds something stays retained.
func TestReleaseAsksHeldDirectory(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data04")
	_ = os.MkdirAll(state, 0o700)
	mkdirs(t, filepath.Join(former, "spawn-node", "agent", "not-a-job")) // never claimed: occupied
	id := stampID(t, former)
	if err := saveL1Roots(state, []persistedL1Root{{Path: former, ID: id}}); err != nil {
		t.Fatal(err)
	}
	m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	n := l1Node(t, state, kept, m, nil)
	n.beforeClaim = func() {
		if err := os.Rename(filepath.Join(former, "spawn-node"), filepath.Join(root, "moved")); err != nil {
			t.Fatal(err)
		}
		mkdirs(t, filepath.Join(former, "spawn-node", "agent"))
		writeID(t, former, id)
	}
	n.sweepJobDirs()
	masked(t, n, kept, former, true)
	if !slices.Contains(persistedPaths(t, state), former) {
		t.Fatalf("released over an empty stand-in: %v", persistedPaths(t, state))
	}
}

// Review round 32 (P2-3): an id learnt that a sweep could not save (the
// state directory not writable then) stays unsaved and is saved by the
// next sweep.
func TestUnsavedRootIDSavedByNextSweep(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data03")
	_ = os.MkdirAll(state, 0o700)
	m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	jobDir := filepath.Join(former, "spawn-node", "agent", "agent-0123456789.4")
	addFinished(t, m, "agent-0123456789", 4, jobDir)
	n := l1Node(t, state, kept, m, nil)
	if n.l1Unsaved() {
		t.Fatal("unsaved after the boot's save")
	}
	mkdirs(t, jobDir) // its disk mounted: the id is adopted at the sweep
	block := filepath.Join(state, L1RootsFile+".part", "x")
	mkdirs(t, block)
	n.sweepJobDirs()
	id := n.rootID(former)
	if !validRootID(id) || persisted(t, state)[former] != "" || !n.l1Unsaved() {
		t.Fatalf("id %q, persisted %v, unsaved %v", id, persisted(t, state), n.l1Unsaved())
	}
	_ = os.RemoveAll(filepath.Dir(block))
	n.sweepJobDirs()
	if persisted(t, state)[former] != id || n.l1Unsaved() {
		t.Fatalf("persisted %v, unsaved %v", persisted(t, state), n.l1Unsaved())
	}
}

// Review round 32 (P2-4): a jail that could not be built at boot (a
// former root's mount point missing: unattended agents off) is rebuilt
// once a sweep releases that root: the agent executor gets the jail, the
// spec its agent capacity again.
func TestReleasedRootRebuildsJail(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data02")
	_ = os.MkdirAll(state, 0o700)
	m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	jobDir := filepath.Join(former, "spawn-node", "agent", "agent-0123456789.6")
	je := addFinished(t, m, "agent-0123456789", 6, jobDir)
	n := l1Node(t, state, kept, m, nil)
	n.cfg = &Config{L1Roots: []string{kept}, AgentEngineHomes: map[string]string{"claude": filepath.Join(root, "homes", "claude")}}
	n.AgentExecutor, err = agentexec.New(agentexec.Config{WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_claude": 0}})
	if err != nil {
		t.Fatal(err)
	}
	// The probe fails while a former root cannot be masked (its path
	// missing), as the real jail's does (ErrFormerRootUnmasked).
	n.buildJail = func(_ context.Context, c *Config) (*agentexec.Jail, string) {
		return n.jailFor(c, func(ms agentexec.MaskSet) (*agentexec.Jail, string) {
			for _, r := range ms.FormerRoots {
				if _, err := os.Stat(r); err != nil {
					return nil, ""
				}
			}
			return &agentexec.Jail{Bwrap: "/usr/bin/bwrap", FormerRoots: ms.FormerRoots}, "bwrap 0.11.0"
		}, t.Logf)
	}
	configured := &spec.Spec{CapacitiesTotal: spec.Ordered[int64]{{K: "agent_claude", V: 2}}}
	n.specBase = func(*Config) (*spec.Spec, error) { return configured, nil }
	n.reprobe = func(_ context.Context, base *spec.Spec, _ *Config, version string) (*spec.Spec, map[string]string) {
		eff := base.Clone()
		if version == "" {
			eff.CapacitiesTotal = spec.Ordered[int64]{{K: "agent_claude", V: 0}}
		}
		return eff, map[string]string{"claude": "/bin/claude"}
	}
	jail, version := n.buildJail(context.Background(), n.cfg)
	if jail != nil {
		t.Fatal("built over a missing former root")
	}
	n.base, _ = n.reprobe(context.Background(), configured, n.cfg, version)
	n.sweepJobDirs() // the root still missing, its lease held: nothing changes
	if n.AgentExecutor.Jail() != nil || agentCapacitiesFromSpec(n.base)["agent_claude"] != 0 {
		t.Fatal("rebuilt while the root is still retained")
	}
	mkdirs(t, filepath.Join(jobDir, "out")) // the disk back
	m.AckResult(je)
	if rm := n.sweepJobDirs(); !slices.Equal(rm, []string{jobDir}) {
		t.Fatalf("swept %v", rm)
	}
	masked(t, n, kept, former, false)
	if j := n.AgentExecutor.Jail(); j == nil || len(j.FormerRoots) != 0 || n.jailVersion != "bwrap 0.11.0" {
		t.Fatalf("jail %+v, version %q", j, n.jailVersion)
	}
	if got := agentCapacitiesFromSpec(n.base)["agent_claude"]; got != 2 {
		t.Fatalf("agent capacity %d", got)
	}
}

// Review round 33 (P1-1): after startup, the job directories of a
// configured root are made only on its own disk, through its spawn-node
// directory opened and its id checked: its disk gone, swapped for an
// empty mount point or for another disk, the agent jail's mask set and a
// gate's job directories (EnsureL1JobDirs) fail closed, nothing made.
func TestConfiguredJobDirsOnlyOnItsDisk(t *testing.T) {
	for _, how := range []string{"gone", "empty mount point", "another disk"} {
		t.Run(how, func(t *testing.T) {
			root := t.TempDir()
			state := filepath.Join(root, "state")
			kept := filepath.Join(root, "l1-now")
			_ = os.MkdirAll(state, 0o700)
			m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			n := l1Node(t, state, kept, m, nil)
			if gate, _, err := n.ensureConfiguredJobDirs([]string{kept}); err != nil || len(gate) != 1 {
				t.Fatalf("on its disk: %v %v", gate, err)
			}
			if err := os.Rename(kept, filepath.Join(root, "unmounted")); err != nil {
				t.Fatal(err)
			}
			switch how {
			case "empty mount point":
				mkdirs(t, kept)
			case "another disk":
				writeID(t, kept, strings.Repeat("e", 32))
			}
			if _, err := n.jailMasks(&Config{L1Roots: []string{kept}}); err == nil {
				t.Fatal("jail masks built off its disk")
			}
			if _, _, err := n.ensureConfiguredJobDirs([]string{kept}); err == nil {
				t.Fatal("gate job directories made off its disk")
			}
			for _, kind := range jobKinds {
				if _, err := os.Lstat(filepath.Join(kept, "spawn-node", kind)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s made off its disk: %v", kind, err)
				}
			}
			if how == "empty mount point" {
				if ents, _ := os.ReadDir(kept); len(ents) != 0 {
					t.Fatalf("made on the mount point: %v", ents)
				}
			}
		})
	}
}

// Review round 33 (P1-2): a drained former root is released (unmasked by
// path) only if its path still opens to the very spawn-node directory the
// sweep held, on the same mount, and drained: replaced during the sweep
// (another directory with the same id, with or without unswept job
// directories; the same directory mounted elsewhere) it stays retained
// and masked. Unchanged and empty, it is released.
func TestReleaseRechecksPathBeforeUnmask(t *testing.T) {
	for _, how := range []string{"unchanged", "replaced, same id, unswept job", "replaced, same id, empty", "another mount"} {
		t.Run(how, func(t *testing.T) {
			root := t.TempDir()
			state := filepath.Join(root, "state")
			kept, former := filepath.Join(root, "l1-now"), filepath.Join(root, "data01")
			_ = os.MkdirAll(state, 0o700)
			// A job directory no lease holds: retained at boot, removed by
			// the sweep, which then finds the root drained.
			mkdirs(t, filepath.Join(former, "spawn-node", "agent", "agent-0123456789.5"))
			id := stampID(t, former)
			if err := saveL1Roots(state, []persistedL1Root{{Path: former, ID: id}}); err != nil {
				t.Fatal(err)
			}
			m, err := leases.Open(state, filepath.Join(state, "results"), leases.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			var moved atomic.Bool
			fsOf := func(p string, r *os.Root) (safedir.FSID, error) {
				if moved.Load() && strings.HasPrefix(p, former+"/") {
					return safedir.FSID{Dev: 1, Mnt: 9}, nil
				}
				return safedir.FSID{Dev: 1, Mnt: 1}, nil
			}
			n := l1Node(t, state, kept, m, fsOf)
			if !slices.Contains(n.Tiers.L1Roots(), former) {
				t.Fatal("not retained at boot")
			}
			n.beforeRelease = func() {
				switch how {
				case "unchanged":
				case "another mount":
					moved.Store(true)
				default:
					if err := os.Rename(filepath.Join(former, "spawn-node"), filepath.Join(root, "old")); err != nil {
						t.Fatal(err)
					}
					writeID(t, former, id)
					mkdirs(t, filepath.Join(former, "spawn-node", "agent"))
					if how == "replaced, same id, unswept job" {
						mkdirs(t, filepath.Join(former, "spawn-node", "agent", "agent-0123456789.7"))
					}
				}
			}
			n.sweepJobDirs()
			want := how != "unchanged"
			masked(t, n, kept, former, want)
			if slices.Contains(persistedPaths(t, state), former) != want {
				t.Fatalf("persisted %v", persistedPaths(t, state))
			}
		})
	}
}

// rejailNode is a node whose jail rebuilds succeed, alternating versions
// "v1"/"v2", the spec probed for a version giving agent_claude 1 or 2;
// labels, when set, go in every probed spec.
func rejailNode(t *testing.T, labels []string) *Node {
	t.Helper()
	n := &Node{logf: t.Logf, Loop: &heartbeat.Loop{}}
	n.cfg = &Config{AgentEngineHomes: map[string]string{"claude": "/homes/claude"}}
	var err error
	n.AgentExecutor, err = agentexec.New(agentexec.Config{WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_claude": 0}})
	if err != nil {
		t.Fatal(err)
	}
	var builds atomic.Int64
	n.buildJail = func(context.Context, *Config) (*agentexec.Jail, string) {
		v := "v" + strconv.FormatInt(builds.Add(1)%2+1, 10)
		return &agentexec.Jail{Bwrap: "/usr/bin/bwrap"}, v
	}
	n.specBase = func(*Config) (*spec.Spec, error) { return &spec.Spec{Name: "n"}, nil }
	n.reprobe = func(_ context.Context, base *spec.Spec, _ *Config, version string) (*spec.Spec, map[string]string) {
		eff := base.Clone()
		cap := int64(1)
		if version == "v2" {
			cap = 2
		}
		eff.CapacitiesTotal = spec.Ordered[int64]{{K: "agent_claude", V: cap}}
		eff.Labels = labels
		return eff, map[string]string{"claude": "/bin/claude"}
	}
	n.base = &spec.Spec{Name: "n"}
	b, err := n.base.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	n.Loop.SetSpecPools(b, nil)
	return n
}

// publishedCap is agent_claude in the spec the loop publishes.
func publishedCap(t *testing.T, n *Node) int64 {
	t.Helper()
	b, _ := n.Loop.SpecPools()
	var sp spec.Spec
	if err := json.Unmarshal(b, &sp); err != nil {
		t.Fatal(err)
	}
	v, _ := sp.CapacitiesTotal.Get("agent_claude")
	return v
}

// Review round 33 (P2-4 of R31): the jail a release rebuilds and the spec
// probed for it are committed as one between two beats: no commit while
// a beat holds Loop.Between; and seen from between beats, the jail's
// version and the spec published always agree (never the new runtime
// with the old spec).
func TestRejailAfterReleaseCommitsAtomically(t *testing.T) {
	n := rejailNode(t, nil)
	done := make(chan struct{})
	n.Loop.Between(func() {
		go func() { n.rejailAfterRelease(context.Background()); close(done) }()
		time.Sleep(50 * time.Millisecond)
		if n.AgentExecutor.Jail() != nil || n.jailVersion != "" || publishedCap(t, n) != 0 {
			t.Error("committed while a beat held the loop")
		}
	})
	<-done
	if n.AgentExecutor.Jail() == nil || publishedCap(t, n) != 2 || n.jailVersion != "v2" {
		t.Fatalf("jail %v, version %q, published %d", n.AgentExecutor.Jail(), n.jailVersion, publishedCap(t, n))
	}
	stop := make(chan struct{})
	var bad atomic.Int64
	observed := make(chan struct{})
	go func() {
		defer close(observed)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n.Loop.Between(func() {
				want := int64(1)
				if n.jailVersion == "v2" {
					want = 2
				}
				if publishedCap(t, n) != want {
					bad.Add(1)
				}
			})
		}
	}()
	for range 40 {
		n.rejailAfterRelease(context.Background())
	}
	close(stop)
	<-observed
	if bad.Load() != 0 {
		t.Fatalf("%d beats saw the jail's version and the spec apart", bad.Load())
	}
}

// Review round 33 (P2-4 of R31): a probed spec that does not encode (over
// 64 KiB) changes nothing: jail, version, base, capacities and the spec
// published all as they were.
func TestRejailAfterReleaseSpecFailureChangesNothing(t *testing.T) {
	n := rejailNode(t, []string{strings.Repeat("x", 70_000)})
	base := n.base
	before, _ := n.Loop.SpecPools()
	n.rejailAfterRelease(context.Background())
	after, _ := n.Loop.SpecPools()
	if n.AgentExecutor.Jail() != nil || n.jailVersion != "" || n.base != base || string(after) != string(before) {
		t.Fatalf("jail %v, version %q, base changed %v, spec changed %v", n.AgentExecutor.Jail(), n.jailVersion, n.base != base, string(after) != string(before))
	}
}
