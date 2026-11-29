package nodegc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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

func TestMappedFiles(t *testing.T) {
	got := mappedFiles([]byte(`55d6c6c5a000-55d6c6c5c000 r--p 00000000 08:01 1835023                    /usr/bin/cat
7f2c4c000000-7f2c4c021000 rw-p 00000000 00:00 0
7f2c4c021000-7f2c4c042000 r--s 00000000 00:2b 9                          /dev/shm/spawn-x/blob (deleted)
7f2c4c042000-7f2c4c043000 r--p 00000000 08:01 42                         /tmp/spawn-y/with space/f
7f2c4c043000-7f2c4c044000 r--p 00000000 08:01 43                         /tmp/spawn-z/new\012line
7ffd0a1b2000-7ffd0a1d3000 rw-p 00000000 00:00 0                          [stack]
7ffd0a1f4000-7ffd0a1f6000 r-xp 00000000 00:00 0                          [vdso]
`))
	want := []string{"/usr/bin/cat", "/dev/shm/spawn-x/blob (deleted)", "/tmp/spawn-y/with space/f", "/tmp/spawn-z/new\nline"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed %q, want %q", got, want)
	}
}

// TestHelperMapAndWait is not a test: run as a child with NODEGC_MAP_FILE
// set, it maps that file, closes the descriptor, says so and waits.
func TestHelperMapAndWait(t *testing.T) {
	f := os.Getenv("NODEGC_MAP_FILE")
	if f == "" {
		return
	}
	fd, err := syscall.Open(f, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		os.Exit(2)
	}
	if _, err := syscall.Mmap(fd, 0, 1, syscall.PROT_READ, syscall.MAP_SHARED); err != nil {
		os.Exit(3)
	}
	if err := syscall.Close(fd); err != nil {
		os.Exit(4)
	}
	fmt.Println("mapped")
	time.Sleep(time.Minute)
	os.Exit(0)
}

// A file a live process mapped and whose descriptor it closed is in use:
// only /proc/<pid>/maps shows it, and the sweep keeps its directory.
func TestReadLiveKeepsMappedFiles(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(dir, "spawn-mapped", "blob")
	if err := os.MkdirAll(filepath.Dir(blob), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blob, []byte("mapped page"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	for _, p := range []string{blob, filepath.Dir(blob)} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	child := exec.Command(os.Args[0], "-test.run=^TestHelperMapAndWait$")
	child.Env = append(os.Environ(), "NODEGC_MAP_FILE="+blob)
	child.Dir = "/"
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "mapped\n" {
		t.Fatalf("the helper did not map the file: %q %v", line, err)
	}
	fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if l, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", child.Process.Pid, fd.Name())); l == blob {
			t.Fatal("the helper still holds a descriptor: the test would not isolate the mapping")
		}
	}
	live, err := ReadLive()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(live.Paths, blob) {
		t.Fatal("the mapped file is not in the view")
	}
	rep := Sweep(Config{Targets: []Target{{Dir: dir, Kind: L0, TTL: time.Hour}}, UID: os.Getuid()})
	if rep.SkippedLiveProcess != 1 || rep.Reclaimed != 0 {
		t.Fatalf("%+v", rep)
	}
	if _, err := os.Stat(blob); err != nil {
		t.Fatalf("a mapped file was swept: %v", err)
	}
}

// TestHelperSweepWithSubmount is not a test: run as a child in a new user
// and mount namespace with NODEGC_SUBMOUNT set, it mounts a tmpfs inside
// two candidates, sweeps (once with the real view, once with a view that
// misses the mounts, so the walk's device check alone must refuse) and
// prints the report.
func TestHelperSweepWithSubmount(t *testing.T) {
	dir := os.Getenv("NODEGC_SUBMOUNT")
	if dir == "" {
		return
	}
	fail := func(err error) { fmt.Println("helper:", err); os.Exit(2) }
	old := time.Now().Add(-48 * time.Hour)
	for _, c := range []string{"spawn-viewed", "spawn-walked"} {
		mnt := filepath.Join(dir, c, "mnt")
		if err := syscall.Mount("tmpfs", mnt, "tmpfs", 0, "size=1m"); err != nil {
			fmt.Println("helper: mount:", err)
			os.Exit(3) // the namespace may not mount here
		}
		if err := os.WriteFile(filepath.Join(mnt, "f"), []byte("another filesystem"), 0o600); err != nil {
			fail(err)
		}
		for _, p := range []string{filepath.Join(mnt, "f"), mnt} {
			if err := os.Chtimes(p, old, old); err != nil {
				fail(err)
			}
		}
	}
	sweep := func(view func() (Live, error)) Report {
		return Sweep(Config{Targets: []Target{{Dir: dir, Kind: L0, TTL: time.Hour}}, UID: os.Getuid(), Live: view})
	}
	reps := map[string]Report{"real view": sweep(ReadLive)}
	reps["view without mounts"] = sweep(func() (Live, error) { l, err := ReadLive(); l.Mounts = nil; return l, err })
	if err := json.NewEncoder(os.Stdout).Encode(reps); err != nil {
		fail(err)
	}
	os.Exit(0)
}

// A real submount inside a candidate (a tmpfs, in a user and mount
// namespace) keeps it: the mount view refuses it, and so does the walk's
// device check when the view misses the mount; nothing on the mounted
// filesystem is touched, while an orphan beside them goes.
func TestSweepRefusesRealSubmount(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	for _, d := range []string{"spawn-viewed/mnt", "spawn-walked/mnt", "spawn-orphan"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "spawn-orphan", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := filepath.Walk(dir, func(p string, _ os.FileInfo, err error) error {
		if err != nil || p == dir {
			return err
		}
		return os.Chtimes(p, old, old)
	}); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestHelperSweepWithSubmount$")
	child.Env = append(os.Environ(), "NODEGC_SUBMOUNT="+dir)
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := child.Output()
	var ee *exec.ExitError
	switch {
	case err != nil && !errors.As(err, &ee):
		t.Skipf("user and mount namespaces unavailable here: %v", err)
	case err != nil && ee.ExitCode() == 3:
		t.Skipf("the namespace cannot mount here: %s", out)
	case err != nil:
		t.Fatalf("helper: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var reps map[string]Report
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &reps); err != nil {
		t.Fatalf("helper output %q: %v", out, err)
	}
	real := reps["real view"]
	if real.Scanned != 3 || real.SkippedUnsafe != 2 || real.Reclaimed != 1 {
		t.Fatalf("real view: %+v", real)
	}
	blind := reps["view without mounts"]
	if blind.Scanned != 2 || blind.SkippedUnsafe != 2 || blind.Reclaimed != 0 {
		t.Fatalf("view without mounts: %+v", blind)
	}
	for _, d := range []string{"spawn-viewed/mnt", "spawn-walked/mnt"} {
		if _, err := os.Stat(filepath.Join(dir, d)); err != nil {
			t.Fatalf("%s: a candidate holding a submount was removed: %v", d, err)
		}
	}
}
