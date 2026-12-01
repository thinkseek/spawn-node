package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/internal/nodegc"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/proto"
)

const gib = 1 << 30

// splitHost puts "/" (50 GiB available) and the node's state root (its own
// 1 TiB filesystem, 500 GiB available) apart, with 64 GiB of RAM: each
// readiness reason can be brought about alone.
func splitHost(root string) *fakehost.Host {
	return fakehost.New(fmt.Sprintf("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n2 1 8:16 / %s rw - xfs /dev/sdb rw\n", root)).
		Size("/", 100*gib, 50*gib, 50*gib).
		Size(root, 1<<40, 500*gib, 500*gib).
		SetMemory(hostmem.Sample{TotalBytes: 64 * gib, AvailBytes: 48 * gib}, nil)
}

// drainLedger answers every beat: it records it, offers sg while offer is
// set and no beat lists the job yet, renews leases, and acknowledges
// results the gateway took.
func (n *node) drainLedger(job string, sg proto.SignedGrant, offer *atomic.Bool) {
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		a := proto.Ack{NextBeatMs: 50, LeaseTTLS: 90}
		listed := len(n.gw.Results()) > 0
		for _, l := range hb.Leases {
			listed = listed || l.JobID == job
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		for _, p := range hb.LeaseResultsPending {
			listed = true
			if len(n.gw.Results()) > 0 {
				a.AckedResults = append(a.AckedResults, p)
			}
		}
		if offer.Load() && !listed {
			a.Grants = []proto.SignedGrant{sg}
		}
		return n.gw.Ack(a)
	}
}

func (n *node) beatCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.beats)
}

// beatsSince waits for k beats after the first i and returns them.
func (n *node) beatsSince(i, k int) []proto.Heartbeat {
	n.t.Helper()
	eventually(n.t, 10*time.Second, fmt.Sprintf("%d beats", k), func() bool { return n.beatCount() >= i+k })
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]proto.Heartbeat(nil), n.beats[i:]...)
}

// waitBeat waits for a beat, sent from now on, that satisfies ok.
func (n *node) waitBeat(what string, ok func(proto.Heartbeat) bool) proto.Heartbeat {
	n.t.Helper()
	from := n.beatCount()
	var found proto.Heartbeat
	eventually(n.t, 10*time.Second, what, func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, hb := range n.beats[from:] {
			if ok(hb) {
				found = hb
				return true
			}
		}
		return false
	})
	return found
}

func (n *node) logged(sub string) bool {
	n.logsMu.Lock()
	defer n.logsMu.Unlock()
	return strings.Contains(n.logs.String(), sub)
}

// The node drains itself before a job could die of ENOSPC or bring the OOM
// killer, and comes back by itself: each reason alone turns its beats
// "draining" with that reason; grants answered meanwhile are refused (no
// lease, no job); back over its floor but under 5/4 of it the node stays
// drained; at 5/4 it beats idle again and the grant offered runs to its
// result.
func TestSelfDrainAndRecoveryEndToEnd(t *testing.T) {
	setMem := func(avail uint64) func(*node) {
		return func(n *node) { n.host.SetMemory(hostmem.Sample{TotalBytes: 64 * gib, AvailBytes: avail}, nil) }
	}
	setMissing := func(m ...string) func(*node) {
		return func(n *node) { n.mu.Lock(); n.missing = m; n.mu.Unlock() }
	}
	for _, c := range []struct {
		name               string
		reason             proto.UnreadyReason
		low, between, back func(*node)
	}{
		{"root disk", proto.UnreadyDiskLowRoot, // default floor 4 GiB
			func(n *node) { n.host.SetAvail("/", gib) },
			func(n *node) { n.host.SetAvail("/", 4*gib+gib/2) },
			func(n *node) { n.host.SetAvail("/", 5*gib) }},
		{"node data disk", proto.UnreadyDiskLowWorkdir, // default floor 16 GiB
			func(n *node) { n.host.SetAvail(n.root, gib) },
			func(n *node) { n.host.SetAvail(n.root, 18*gib) },
			func(n *node) { n.host.SetAvail(n.root, 20*gib) }},
		{"memory", proto.UnreadyMemLow, // W2: default floor max(4 GiB, 64 GiB/16) = 4 GiB, clears at 8 GiB
			setMem(gib), setMem(7 * gib), setMem(8 * gib)},
		{"gate executor", proto.UnreadyExecutorMissing,
			setMissing("bwrap", "cargo"), nil, setMissing()},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("TMPDIR", t.TempDir()) // the GC's TMPDIR target: never the real one
			n := newNode(t)
			n.host = splitHost(n.root)
			job := "gate-0123456789ab-k3x9q2ma"
			var offer atomic.Bool
			n.drainLedger(job, n.grantFor(job, 1, okGate), &offer)
			n.start()
			n.waitBeat("an idle beat", func(hb proto.Heartbeat) bool { return hb.State == "idle" && hb.UnreadyReasons == nil })

			c.low(n)
			want := []proto.UnreadyReason{c.reason}
			drained := func(hb proto.Heartbeat) bool {
				return hb.State == "draining" && reflect.DeepEqual(hb.UnreadyReasons, want)
			}
			n.waitBeat("a draining beat", drained)
			offer.Store(true)
			steady := func(what string) {
				for _, hb := range n.beatsSince(n.beatCount(), 4) {
					if !drained(hb) || len(hb.Leases) != 0 || len(hb.LeaseResultsPending) != 0 {
						t.Fatalf("%s: beat %s %v with leases %v: want draining %v and no job", what, hb.State, hb.UnreadyReasons, hb.Leases, want)
					}
				}
			}
			steady("under the floor")
			if !n.logged("grant not accepted: unready (" + string(c.reason) + ")") {
				t.Fatal("the grants were not refused as unready")
			}
			if c.between != nil {
				c.between(n)
				steady("over the floor, under where it clears")
			}

			c.back(n)
			n.waitBeat("a ready beat", func(hb proto.Heartbeat) bool {
				return hb.State != "draining" && hb.UnreadyReasons == nil
			})
			eventually(t, 30*time.Second, "the grant offered runs once ready", func() bool { return len(n.gw.Results()) == 1 })
			if !n.logged(string(c.reason) + " cleared") {
				t.Fatal("recovery not logged")
			}
		})
	}
}

// The beat carries the storage telemetry: memory flat, the disks, and the
// advisory to move TMPDIR off "/" to the roomier node data disk.
func TestBeatCarriesStorage(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	n := newNode(t)
	n.host = splitHost(n.root)
	var offer atomic.Bool
	n.drainLedger("gate-0123456789ab-k3x9q2ma", proto.SignedGrant{}, &offer)
	n.start()
	hb := n.waitBeat("a beat with storage telemetry", func(hb proto.Heartbeat) bool { return hb.Memory != nil })
	if hb.Memory.MemTotalBytes != 64*gib || hb.Memory.MemAvailBytes != 48*gib || hb.Memory.EphemeralRAMBudgetBytes != 16*gib {
		t.Fatalf("memory %+v", hb.Memory)
	}
	if len(hb.Disks) != 2 || hb.Disks[0].MountPoint != "/" || hb.Disks[1].MountPoint != n.root || hb.Disks[1].Role != proto.DiskData {
		t.Fatalf("disks %+v", hb.Disks)
	}
	want := &proto.RootDiskMisuse{Paths: []string{proto.PathTmpdir}, Recommend: n.root}
	if !reflect.DeepEqual(hb.RootDiskMisuse, want) {
		t.Fatalf("advisory %+v, want %+v", hb.RootDiskMisuse, want)
	}
	if !n.logged("placement: tmpdir on the root disk") {
		t.Fatal("the advisory was not logged at start")
	}
}

// Under memory pressure (available memory under twice its floor, the node
// still ready) the GC sweeps the Tier-0 tmpfs at once, fail-closed: an
// orphan an hour untouched goes; a fresh directory, one a process works in,
// and one a held lease names stay. Without /proc (darwin) nothing goes.
func TestMemoryPressureSweepsTier0(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	n := newNode(t)
	shm, err := filepath.EvalSymlinks(t.TempDir()) // stands for /dev/shm
	if err != nil {
		t.Fatal(err)
	}
	n.host = fakehost.New(fmt.Sprintf("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n2 1 0:24 / %s rw,nosuid,nodev - tmpfs tmpfs rw\n", shm)).
		Size("/", 1<<40, 900*gib, 900*gib).
		Size(shm, 64*gib, 60*gib, 60*gib).
		SetMemory(hostmem.Sample{TotalBytes: 64 * gib, AvailBytes: 48 * gib}, nil)
	job := "gate-0123456789ab-k3x9q2ma"
	old := time.Now().Add(-3 * time.Hour)
	for _, d := range []string{"spawn-orphan", "spawn-fresh", "spawn-live", "spawn-wt-" + job + ".1"} {
		p := filepath.Join(shm, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "blob"), []byte("tier-0"), 0o600); err != nil {
			t.Fatal(err)
		}
		if d != "spawn-fresh" {
			for _, q := range []string{filepath.Join(p, "blob"), p} {
				if err := os.Chtimes(q, old, old); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	child := exec.Command("sleep", "60")
	child.Dir = filepath.Join(shm, "spawn-live")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })

	var offer atomic.Bool // readiness runs with each beat: beat every 50 ms
	n.drainLedger(job, proto.SignedGrant{}, &offer)
	d := n.start()
	if err := d.Leases.Add(&proto.Grant{JobID: job, LeaseEpoch: 1, Kind: "gate"}, proto.SignedGrant{}, "test", nil, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	n.host.SetMemory(hostmem.Sample{TotalBytes: 64 * gib, AvailBytes: 6 * gib}, nil) // floor 4 GiB: pressure, still ready
	eventually(t, 10*time.Second, "a memory pressure sweep", func() bool { return n.logged("gc: memory pressure sweep") })

	exists := func(d string) bool { _, err := os.Stat(filepath.Join(shm, d, "blob")); return err == nil }
	if !exists("spawn-fresh") || !exists("spawn-live") || !exists("spawn-wt-"+job+".1") {
		t.Fatal("the sweep removed a fresh, live or leased Tier-0 directory")
	}
	if runtime.GOOS == "linux" {
		audit := fmt.Sprintf("gc: removed %q", []string{filepath.Join(shm, "spawn-orphan")})
		if exists("spawn-orphan") || !n.logged("scanned 4, swept 1") || !n.logged("1 within TTL, 1 leased, 1 live") || !n.logged(audit) {
			t.Fatalf("Linux: the orphan was not swept, or the counts are off:\n%s", n.logs.String())
		}
	} else if !exists("spawn-orphan") || !n.logged("scanned 4, swept 0") || !n.logged("3 unverified") {
		t.Fatalf("%s: removed without a process view, or the counts are off:\n%s", runtime.GOOS, n.logs.String())
	}
	if hb := n.waitBeat("a beat", func(proto.Heartbeat) bool { return true }); hb.State != "active" || hb.UnreadyReasons != nil {
		t.Fatalf("under pressure, over the floor: beat %s %v, want active", hb.State, hb.UnreadyReasons)
	}
}

// Disk pressure the sweep does not relieve leaves the store a quarter of
// its quotas: the pass readiness kicks evicts the least recently used down
// to it. Once the disk has room again, passes keep the full quotas, with
// disk pressure asked for (relieved by the time the store is collected)
// or without.
func TestGCQuarterQuotasUnderDiskPressure(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	n := newNode(t)
	n.host = splitHost(n.root)
	var offer atomic.Bool // readiness runs with each beat: beat every 50 ms
	n.drainLedger("gate-0123456789ab-k3x9q2ma", proto.SignedGrant{}, &offer)
	const object, quota = 1 << 10, 16 << 10
	d := n.startWith(func(o *Options) { o.Quotas = map[string]int64{cas.NSArtifacts: quota} })
	seq := 0
	put := func(k int) []cas.Digest {
		var ds []cas.Digest
		for range k {
			seq++
			dg, err := d.Store.PutBytes(cas.NSArtifacts, bytes.Repeat([]byte{byte(seq)}, object))
			if err != nil {
				t.Fatal(err)
			}
			ds = append(ds, dg)
		}
		return ds
	}
	held := func(ds []cas.Digest) (kept []cas.Digest) {
		for _, dg := range ds {
			if d.Store.Has(dg) {
				kept = append(kept, dg)
			}
		}
		return kept
	}

	ds := put(quota / object)       // the full quota: nothing to evict
	n.host.SetAvail(n.root, 20*gib) // under twice the 16 GiB work floor, over it: pressure, the node still ready
	eventually(t, 10*time.Second, "a disk pressure pass evicting to a quarter", func() bool {
		return n.logged(fmt.Sprintf("gc: evicted %d objects", quota/object*3/4))
	})
	kept := held(ds)
	if len(kept) != quota/4/object {
		t.Fatalf("%d of %d objects kept under disk pressure, want %d (a quarter of the quota)", len(kept), len(ds), quota/4/object)
	}

	n.host.SetAvail(n.root, 500*gib)
	ds = append(kept, put(quota/object-len(kept))...) // the full quota again
	for _, p := range []readiness.Pressure{{Disk: true}, {}} {
		d.GCOnce(p, t.Logf)
		if got := held(ds); len(got) != len(ds) {
			t.Fatalf("pressure %+v with room again: %d of %d objects kept, want all (the full quotas)", p, len(got), len(ds))
		}
	}
	if cas.DefaultQuotas[cas.NSArtifacts] != 20<<30 {
		t.Fatal("the pass changed cas.DefaultQuotas")
	}
}

// The sweep's targets, the tier under pressure first with the shorter TTL:
// memory disks as Tier-0 (L0), TMPDIR in the tier of the filesystem it is
// on (never as L0 when it is the tmpfs itself), agent scratch on disk.
func TestGCTargets(t *testing.T) {
	h := fakehost.New(`
1 0 8:2 / / rw - ext4 /dev/sda2 rw
2 1 0:24 / /dev/shm rw - tmpfs tmpfs rw
3 1 0:25 / /run/user/1000 rw - tmpfs tmpfs rw
4 1 8:16 / /data rw - xfs /dev/sdb rw
`).Size("/", 100*gib, 50*gib, 50*gib).Size("/dev/shm", 64*gib, 64*gib, 64*gib).
		Size("/run/user/1000", 8*gib, 8*gib, 8*gib).Size("/data", 1<<40, 1<<39, 1<<39)
	const day, hour = ScratchTTL, PressureTTL
	l0 := func(dir string, ttl time.Duration) nodegc.Target {
		return nodegc.Target{Dir: dir, Kind: nodegc.L0, TTL: ttl}
	}
	tmp := func(dir string, ttl time.Duration) nodegc.Target {
		return nodegc.Target{Dir: dir, Kind: nodegc.Temp, TTL: ttl}
	}
	scratch := func(ttl time.Duration) nodegc.Target {
		return nodegc.Target{Dir: "/data/agent-work", Kind: nodegc.Scratch, TTL: ttl}
	}
	for _, c := range []struct {
		name   string
		tmpDir string
		p      readiness.Pressure
		want   []nodegc.Target
	}{
		{"idle", "/tmp", readiness.Pressure{}, []nodegc.Target{l0("/dev/shm", day), tmp("/tmp", day), scratch(day)}},
		{"memory pressure", "/tmp", readiness.Pressure{Memory: true}, []nodegc.Target{l0("/dev/shm", hour), tmp("/tmp", day), scratch(day)}},
		{"disk pressure", "/tmp", readiness.Pressure{Disk: true}, []nodegc.Target{tmp("/tmp", hour), scratch(hour), l0("/dev/shm", day)}},
		{"both", "/tmp", readiness.Pressure{Disk: true, Memory: true}, []nodegc.Target{l0("/dev/shm", hour), tmp("/tmp", hour), scratch(hour)}},
		{"TMPDIR on the tmpfs", "/dev/shm/tmp", readiness.Pressure{Memory: true},
			[]nodegc.Target{l0("/dev/shm", hour), tmp("/dev/shm/tmp", hour), scratch(day)}},
		{"TMPDIR is the tmpfs", "/dev/shm", readiness.Pressure{Disk: true},
			[]nodegc.Target{scratch(hour), tmp("/dev/shm", day)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := &Node{disks: h, tmpDir: c.tmpDir, agentWork: "/data/agent-work"}
			if got := n.gcTargets(c.p); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("targets\n%+v\nwant\n%+v", got, c.want)
			}
		})
	}
}

// The readiness floors are whole GiB from 0 (the default) to 1 PiB.
func TestLoadConfigFloors(t *testing.T) {
	dir := t.TempDir()
	load := func(body string) (*Config, error) {
		p := filepath.Join(dir, "node.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(p)
	}
	c, err := load(`{"root_min_free_gb":8,"work_min_free_gb":64,"mem_min_free_gb":32}`)
	if err != nil {
		t.Fatal(err)
	}
	if f := c.Floors(); f != (readiness.Floors{Root: 8 * gib, Work: 64 * gib, Mem: 32 * gib}) {
		t.Fatalf("floors %+v", f)
	}
	if c, err := load(`{}`); err != nil || c.Floors() != (readiness.Floors{}) {
		t.Fatalf("no floors: %+v, %v (want the defaults)", c, err)
	}
	for _, bad := range []string{`{"root_min_free_gb":-1}`, `{"work_min_free_gb":1048577}`, `{"mem_min_free_gb":-5}`} {
		if _, err := load(bad); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: %v, want ErrInvalidConfig", bad, err)
		}
	}
}
