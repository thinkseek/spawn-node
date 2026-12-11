package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/proto"
)

// roomyHost is one roomy "/" and 64 GiB of RAM, most of it available.
func roomyHost() *fakehost.Host {
	return fakehost.New("1 0 8:2 / / rw - ext4 /dev/sda2 rw").
		Size("/", 1<<40, 900<<30, 900<<30).
		SetMemory(hostmem.Sample{TotalBytes: 64 << 30, AvailBytes: 48 << 30}, nil)
}

// TestMain points status, doctor and every daemon a test runs at a roomy
// scripted host: no test depends on the disks or memory of the machine
// running it.
func TestMain(m *testing.M) {
	h := roomyHost()
	probeDisks, probeMemory = h, h.Memory
	os.Exit(m.Run())
}

// hermeticProbes points a test daemon's storage and gate probes at a roomy
// scripted host and a complete gate executor.
func hermeticProbes(o *daemon.Options) {
	h := roomyHost()
	o.Disks, o.Memory = h, h.Memory
	o.ProbeGate = func() []string { return nil }
	if o.Config.HerdrSocket == "" && o.HerdrClient == nil {
		o.Config.HerdrSocket = filepath.Join(o.Root, "no-herdr", "default.sock") // never the host's live spawn-hc
	}
}

// rootDeviceTempDir is a fresh directory on the scripted host's "/" (and
// TMPDIR there too): N252's own TMPDIR=/data01 is /data01 on its script,
// so a plain t.TempDir() would not stand for node data on the root disk.
func rootDeviceTempDir(t *testing.T, h *fakehost.Host) string {
	t.Helper()
	rootDev, err := h.Dev("/")
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	for _, base := range []string{os.TempDir(), "/tmp", "/var/tmp", home} {
		if base == "" || !filepath.IsAbs(base) {
			continue
		}
		if d, err := h.Dev(base); err != nil || d != rootDev {
			continue
		}
		dir, err := os.MkdirTemp(base, "spawn-node-doctor-")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		t.Setenv("TMPDIR", base)
		return dir
	}
	t.Skip("no writable directory on the scripted host's root device")
	return ""
}

func useHost(t *testing.T, h *fakehost.Host) {
	t.Helper()
	prevDisks, prevMemory := probeDisks, probeMemory
	t.Cleanup(func() { probeDisks, probeMemory = prevDisks, prevMemory })
	probeDisks, probeMemory = h, h.Memory
	prevBwrap := probeBwrap
	t.Cleanup(func() { probeBwrap = prevBwrap })
	probeBwrap = func(_ context.Context, runExec bool) bwrapReport {
		return bwrapReport{Found: true, Path: "/usr/bin/bwrap", Probed: runExec, Runnable: runExec}
	}
}

// On N252, status and doctor show what the beat carries: memory, the five
// real filesystems, and the advisory to move the CAS, work_root and TMPDIR
// off the full root disk to /data01; the root disk under its floor makes
// the node unhealthy, so doctor --strict fails.
func TestDoctorStorageN252(t *testing.T) {
	h := fakehost.N252()
	useHost(t, h)
	root := rootDeviceTempDir(t, h)
	casDir := filepath.Join(root, "cas")
	if _, err := d6cas.Open(casDir); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", root, "--json", "--strict"}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("doctor --strict on a full root disk: exit %d, want %d\n%s%s", code, exitFailure, out.String(), errb.String())
	}
	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	s := rep.Storage
	if rep.Healthy || s == nil || s.Ready || !rep.CAS.Healthy {
		t.Fatalf("a full root disk: healthy %v, storage %+v", rep.Healthy, s)
	}
	if want := []proto.UnreadyReason{proto.UnreadyDiskLowRoot, proto.UnreadyDiskLowWorkdir}; !reflect.DeepEqual(s.UnreadyReasons, want) {
		t.Fatalf("unready %v, want %v", s.UnreadyReasons, want)
	}
	want := &proto.RootDiskMisuse{Paths: []string{proto.PathCAS, proto.PathTmpdir, proto.PathWorkRoot}, Recommend: "/data01"}
	if !reflect.DeepEqual(s.RootDiskMisuse, want) {
		t.Fatalf("advisory %+v, want %+v", s.RootDiskMisuse, want)
	}
	var mounts []string
	for _, d := range s.Disks {
		mounts = append(mounts, d.MountPoint)
	}
	if strings.Join(mounts, " ") != "/ /data00 /data01 /dev/shm /boot/efi" {
		t.Fatalf("disks %v", mounts)
	}
	if s.Memory == nil || s.Memory.MemTotalBytes != fakehost.N252MemTotal || s.Memory.EphemeralRAMBudgetBytes != (1843-512)<<30 {
		t.Fatalf("memory %+v", s.Memory)
	}

	out.Reset()
	if code := run([]string{"status", "--root", root}, nil, &out, &errb); code != exitOK {
		t.Fatalf("status exit %d: %s", code, errb.String())
	}
	for _, line := range []string{
		"healthy: false",
		"storage: ready=false mem_total=2048.0GiB mem_avail=1843.0GiB ephemeral_ram_budget=1331.0GiB",
		`disk: mount="/" fs=ext4 role=root read_only=false total=99.0GiB avail=0.3GiB used=100%`,
		`disk: mount="/data01" fs=xfs role=data read_only=false total=3259.6GiB avail=3064.1GiB used=6%`,
		`disk: mount="/dev/shm" fs=tmpfs role=memory`,
		`root_disk_misuse: paths=cas,tmpdir,work_root recommend="/data01"`,
		"storage_unready: disk_low_root,disk_low_workdir",
	} {
		if !strings.Contains(out.String(), line) {
			t.Fatalf("status text lacks %q:\n%s", line, out.String())
		}
	}
}

// The readiness floors come from the config: root_min_free_gb for "/",
// work_min_free_gb for the state root's filesystem, mem_min_free_gb for
// available memory.
func TestDoctorStorageConfigFloors(t *testing.T) {
	root := t.TempDir()
	useHost(t, fakehost.New(fmt.Sprintf("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n2 1 8:16 / %s rw - xfs /dev/sdb rw\n", root)).
		Size("/", 100<<30, 50<<30, 50<<30).
		Size(root, 1<<40, 100<<30, 100<<30).
		SetMemory(hostmem.Sample{TotalBytes: 64 << 30, AvailBytes: 48 << 30}, nil))
	for _, c := range []struct {
		floors string
		want   []proto.UnreadyReason
	}{
		{`"root_min_free_gb":60,"work_min_free_gb":200,"mem_min_free_gb":50`,
			[]proto.UnreadyReason{proto.UnreadyDiskLowRoot, proto.UnreadyDiskLowWorkdir, proto.UnreadyMemLow}},
		{`"root_min_free_gb":10,"work_min_free_gb":50,"mem_min_free_gb":8`, nil},
	} {
		cfgPath := filepath.Join(t.TempDir(), "node.json")
		if err := os.WriteFile(cfgPath, []byte(`{"sandbox":"namespace",`+c.floors+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		if code := run([]string{"status", "--root", root, "--config", cfgPath, "--json"}, nil, &out, &errb); code != exitOK {
			t.Fatalf("status exit %d: %s", code, errb.String())
		}
		var rep diagnosticReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(rep.Storage.UnreadyReasons, c.want) || rep.Storage.Ready != (c.want == nil) {
			t.Fatalf("floors {%s}: unready %v (ready %v), want %v", c.floors, rep.Storage.UnreadyReasons, rep.Storage.Ready, c.want)
		}
	}
}
