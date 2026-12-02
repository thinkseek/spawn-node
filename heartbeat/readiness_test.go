package heartbeat

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// readinessScript is a scripted Readiness answer.
type readinessScript struct {
	mu sync.Mutex
	rs []proto.UnreadyReason
}

func (r *readinessScript) set(rs ...proto.UnreadyReason) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rs = rs
}

func (r *readinessScript) check() []proto.UnreadyReason {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]proto.UnreadyReason(nil), r.rs...)
}

// beatOf builds a beat and parses it as the gateway does (strict).
func beatOf(t *testing.T, h *harness) (proto.Heartbeat, []byte) {
	t.Helper()
	body, fits, err := h.loop.BuildBeat(proto.EdgeTimer)
	if err != nil || !fits {
		t.Fatalf("beat: fits %v, %v", fits, err)
	}
	hb, err := proto.ParseHeartbeat(body)
	if err != nil {
		t.Fatalf("the gateway refuses the beat: %v\n%s", err, body)
	}
	return hb, body
}

// An unready node beats "draining" with its sorted reasons, refuses the
// grants of an answer that comes back while it is unready (the pre-claim
// check runs again, so room lost between the beat and its answer counts),
// and once ready beats idle and takes grants again: readiness is not the
// monotonic lifecycle drain.
func TestUnreadyBeatsDrainingAndRefusesGrants(t *testing.T) {
	ready := &readinessScript{}
	h := newHarness(t, opts{script: `sleep 300`, cfg: func(c *Config) { c.Readiness = ready.check }})
	defer h.mgr.StopAll()

	if hb, body := beatOf(t, h); hb.State != "idle" || bytes.Contains(body, []byte("unready_reasons")) {
		t.Fatalf("a ready node beats %s: %s", hb.State, body)
	}

	ready.set(proto.UnreadyMemLow, proto.UnreadyDiskLowRoot, proto.UnreadyMemLow)
	hb, _ := beatOf(t, h)
	want := []proto.UnreadyReason{proto.UnreadyDiskLowRoot, proto.UnreadyMemLow}
	if hb.State != "draining" || !reflect.DeepEqual(hb.UnreadyReasons, want) {
		t.Fatalf("unready node beats %s %v, want draining %v", hb.State, hb.UnreadyReasons, want)
	}
	if got := h.loop.Snapshot().Unready; !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot unready %v, want %v", got, want)
	}

	// The beat goes out ready; the disk fills before the answer is read.
	ready.set()
	var beatState string
	h.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, _ []byte) fakegw.Reply {
		beatState = hb.State
		ready.set(proto.UnreadyDiskLowWorkdir)
		return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, Grants: []proto.SignedGrant{h.grant("gate-unready-0001", 1, "")}})
	}
	if out := h.loop.cycle(context.Background(), proto.EdgeTimer); out.kind != beatOK {
		t.Fatalf("cycle: %v", out.err)
	}
	if beatState != "idle" {
		t.Fatalf("beat state %q, want idle", beatState)
	}
	if r, _ := h.mgr.Snapshot(); len(r) != 0 {
		t.Fatalf("an unready node took a grant: %v", r)
	}

	ready.set()
	h.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, _ []byte) fakegw.Reply {
		beatState = hb.State
		return h.gw.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90, Grants: []proto.SignedGrant{h.grant("gate-ready-00001", 1, "")}})
	}
	h.loop.cycle(context.Background(), proto.EdgeTimer)
	if r, _ := h.mgr.Snapshot(); beatState != "idle" || len(r) != 1 {
		t.Fatalf("recovered node: beat %q, %d leases, want idle and 1", beatState, len(r))
	}
	if hb, _ := beatOf(t, h); hb.State != "active" || len(hb.UnreadyReasons) != 0 || h.loop.Snapshot().Drain {
		t.Fatalf("recovered node beats %s %v (drain %v)", hb.State, hb.UnreadyReasons, h.loop.Snapshot().Drain)
	}
}

func n252Storage() Storage {
	return Storage{
		Memory: &proto.Memory{MemTotalBytes: 2 << 40, MemAvailBytes: 1843 << 30, EphemeralRAMBudgetBytes: 1331 << 30},
		Disks: []proto.Disk{
			{MountPoint: "/", FSType: "ext4", Role: proto.DiskRoot, TotalBytes: 99 << 30, AvailBytes: 300 << 20, UsedPct: 100},
			{MountPoint: "/data00", FSType: "xfs", Role: proto.DiskData, TotalBytes: 3_500_000_000_000, AvailBytes: 1_680_000_000_000, UsedPct: 52},
			{MountPoint: "/data01", FSType: "xfs", Role: proto.DiskData, TotalBytes: 3_500_000_000_000, AvailBytes: 3_290_000_000_000, UsedPct: 6},
			{MountPoint: "/dev/shm", FSType: "tmpfs", Role: proto.DiskMemory, TotalBytes: 1 << 40, AvailBytes: 1 << 40},
		},
		RootDiskMisuse: &proto.RootDiskMisuse{Paths: []string{proto.PathCAS, proto.PathTmpdir}, Recommend: "/data01"},
	}
}

// The storage telemetry rides in the beat, memory flat, and parses back
// whole; without it the beat carries none of its keys; a part that fails
// validation leaves the beat (logged once) and the rest stays.
func TestStorageTelemetryInBeat(t *testing.T) {
	newKeys := []string{`"mem_total_bytes"`, `"mem_avail_bytes"`, `"ephemeral_ram_budget_bytes"`, `"disks"`, `"root_disk_misuse"`, `"unready_reasons"`}
	plain := newHarness(t, opts{})
	if _, body := beatOf(t, plain); containsAny(body, newKeys) {
		t.Fatalf("a beat without readiness or storage carries new keys: %s", body)
	}

	var mu sync.Mutex
	st := n252Storage()
	var logs []string
	h := newHarness(t, opts{cfg: func(c *Config) {
		c.Storage = func() Storage { mu.Lock(); defer mu.Unlock(); return st }
		c.Logf = func(f string, a ...any) { mu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); mu.Unlock() }
	}})
	hb, body := beatOf(t, h)
	want := n252Storage()
	if !reflect.DeepEqual(hb.Memory, want.Memory) || !reflect.DeepEqual(hb.Disks, want.Disks) || !reflect.DeepEqual(hb.RootDiskMisuse, want.RootDiskMisuse) {
		t.Fatalf("storage telemetry did not round-trip:\n%s", body)
	}
	flat := fmt.Sprintf(`"mem_total_bytes":%d,"mem_avail_bytes":%d,"ephemeral_ram_budget_bytes":%d`,
		want.Memory.MemTotalBytes, want.Memory.MemAvailBytes, want.Memory.EphemeralRAMBudgetBytes)
	if !bytes.Contains(body, []byte(flat)) ||
		!bytes.Contains(body, []byte(`"root_disk_misuse":{"paths":["cas","tmpdir"],"recommend":"/data01"}`)) {
		t.Fatalf("memory not flat or advisory not as sent:\n%s", body)
	}

	mu.Lock()
	st.Memory = &proto.Memory{MemTotalBytes: 1 << 30, MemAvailBytes: 2 << 30} // available over the total
	st.Disks = append(st.Disks, proto.Disk{MountPoint: "data", FSType: "xfs", Role: proto.DiskData})
	mu.Unlock()
	for range 2 {
		hb, body = beatOf(t, h)
		if hb.Memory != nil || hb.Disks != nil || !reflect.DeepEqual(hb.RootDiskMisuse, want.RootDiskMisuse) {
			t.Fatalf("invalid telemetry not left out, or the valid part lost:\n%s", body)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	dropped := 0
	for _, l := range logs {
		if strings.Contains(l, "storage telemetry left out") {
			dropped++
		}
	}
	if dropped != 1 {
		t.Fatalf("logged the dropped telemetry %d times, want once: %q", dropped, logs)
	}
}

func containsAny(b []byte, keys []string) bool {
	for _, k := range keys {
		if bytes.Contains(b, []byte(k)) {
			return true
		}
	}
	return false
}

// A beat near 4 KiB drops the leases' phase and elapsed_s before the disk
// telemetry (disks and root_disk_misuse, M5); memory and unready_reasons
// stay.
func TestOversizeBeatDropsPhaseBeforeDisks(t *testing.T) {
	st := n252Storage()
	for i := len(st.Disks); i < proto.MaxBeatDisks; i++ {
		st.Disks = append(st.Disks, proto.Disk{MountPoint: fmt.Sprintf("/data%02d/%0240d", i, i), FSType: "xfs", Role: proto.DiskData, TotalBytes: 1 << 40})
	}
	h := newHarness(t, opts{cfg: func(c *Config) {
		c.Storage = func() Storage { return st }
		c.Readiness = func() []proto.UnreadyReason { return []proto.UnreadyReason{proto.UnreadyMemLow} }
	}})
	var sawPhaseOnly bool
	for i := 0; ; i++ {
		if i == 100 {
			t.Fatal("the disks never dropped")
		}
		g := &proto.Grant{JobID: fmt.Sprintf("gate-%059d", i), LeaseEpoch: 1, Kind: "gate"}
		if err := h.mgr.Add(g, proto.SignedGrant{}, h.loop.cfg.BootID, nil, time.Now(), time.Hour); err != nil {
			t.Fatal(err)
		}
		hb, body := beatOf(t, h)
		disks, phase := hb.Disks != nil, bytes.Contains(body, []byte(`"phase"`))
		if phase != bytes.Contains(body, []byte(`"elapsed_s"`)) {
			t.Fatalf("phase and elapsed_s not dropped together:\n%s", body)
		}
		if hb.Memory == nil || len(hb.UnreadyReasons) != 1 || hb.State != "draining" {
			t.Fatalf("memory or unready_reasons trimmed:\n%s", body)
		}
		if disks != (hb.RootDiskMisuse != nil) {
			t.Fatalf("disks and root_disk_misuse not dropped together:\n%s", body)
		}
		if phase && !disks {
			t.Fatalf("the disks dropped before phase:\n%s", body)
		}
		if !phase && disks {
			sawPhaseOnly = true
		}
		if !disks {
			break
		}
	}
	if !sawPhaseOnly {
		t.Fatal("no beat dropped phase and elapsed_s alone")
	}
}
