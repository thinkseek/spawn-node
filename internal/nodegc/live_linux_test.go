package nodegc

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestParseLocks(t *testing.T) {
	got, err := parseLocks([]byte(`1: FLOCK  ADVISORY  WRITE 2341 08:01:1835023 0 EOF
2: -> POSIX  ADVISORY  WRITE 2342 08:01:1835023 0 EOF
3: POSIX  ADVISORY  READ 2343 103:02:42 128 255
4: OFDLCK ADVISORY  WRITE -1 00:2b:9 0 EOF
5: LEASE  ACTIVE    READ 2344 fd:00:77 0 EOF
`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[FileID]bool{
		{Dev: mkdev(8, 1), Ino: 1835023}: true,
		{Dev: mkdev(0x103, 2), Ino: 42}:  true,
		{Dev: mkdev(0, 0x2b), Ino: 9}:    true,
		{Dev: mkdev(0xfd, 0), Ino: 77}:   true,
	}
	if len(got) != len(want) {
		t.Fatalf("parsed %v, want %v", got, want)
	}
	for id := range want {
		if !got[id] {
			t.Fatalf("parsed %v, missing %v", got, id)
		}
	}
	for _, bad := range []string{"1: FLOCK ADVISORY WRITE 2341\n", "1: FLOCK ADVISORY WRITE 2341 08:01 0 EOF\n", "1: FLOCK ADVISORY WRITE 2341 zz:01:5 0 EOF\n", "1: FLOCK ADVISORY WRITE 2341 08:01:x 0 EOF\n"} {
		if _, err := parseLocks([]byte(bad)); err == nil {
			t.Errorf("parsed %q, want an error (a lock view read wrong proves nothing)", bad)
		}
	}
}

// mkdev agrees with the kernel's st_dev encoding: known values, and a real
// file's device taken apart and put back together.
func TestMkdev(t *testing.T) {
	for _, c := range []struct{ major, minor, dev uint64 }{
		{8, 1, 0x801}, {259, 3, 0x10303}, {0, 0x2b, 0x2b}, {8, 300, 44 | 8<<8 | 256<<12}, {0x1000, 0, 1 << 44},
	} {
		if got := mkdev(c.major, c.minor); got != c.dev {
			t.Errorf("mkdev(%d, %d) = %#x, want %#x", c.major, c.minor, got, c.dev)
		}
	}
	var st syscall.Stat_t
	if err := syscall.Stat(os.Args[0], &st); err != nil {
		t.Fatal(err)
	}
	dev := uint64(st.Dev)
	major := (dev>>8)&0xfff | (dev>>32)&^0xfff
	minor := dev&0xff | (dev>>12)&^0xff
	if mkdev(major, minor) != dev {
		t.Fatalf("st_dev %#x does not round-trip", dev)
	}
}

// The real view on Linux: a process working in a candidate keeps it, a
// file someone holds open keeps its tree, a flock shows in the lock view,
// and an orphan beside them goes.
func TestReadLiveKeepsLiveSandboxes(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"spawn-cwd", "spawn-held", "spawn-orphan"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, d, "f"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	held, err := os.Open(filepath.Join(dir, "spawn-held", "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	child := exec.Command("sleep", "60")
	child.Dir = filepath.Join(dir, "spawn-cwd")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	old := time.Now().Add(-48 * time.Hour)
	for _, d := range []string{"spawn-cwd", "spawn-held", "spawn-orphan"} {
		for _, p := range []string{filepath.Join(dir, d, "f"), filepath.Join(dir, d)} {
			if err := os.Chtimes(p, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}

	live, err := ReadLive()
	if err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(dir, "spawn-held", "f"), &st); err != nil {
		t.Fatal(err)
	}
	if !live.Locked[FileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}] {
		t.Fatal("the flock is not in the lock view")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(live.Paths, child.Dir) {
		if time.Now().After(deadline) {
			t.Fatalf("the child's cwd %s is not in the view", child.Dir)
		}
		time.Sleep(20 * time.Millisecond)
		if live, err = ReadLive(); err != nil {
			t.Fatal(err)
		}
	}

	rep := Sweep(Config{Targets: []Target{{Dir: dir, Kind: L0, TTL: time.Hour}}, UID: os.Getuid()})
	if rep.Reclaimed != 1 || rep.SkippedLiveProcess != 2 || len(rep.Removed) != 1 || rep.Removed[0] != filepath.Join(dir, "spawn-orphan") {
		t.Fatalf("%+v", rep)
	}
	for _, d := range []string{"spawn-cwd/f", "spawn-held/f"} {
		if _, err := os.Stat(filepath.Join(dir, d)); err != nil {
			t.Fatalf("a live sandbox was swept: %v", err)
		}
	}
}
