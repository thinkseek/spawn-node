//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary act as `spawn-node sandbox-init`.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == MountProbeHelper {
		os.Exit(RunMountProbe())
	}
	if len(os.Args) > 1 && os.Args[1] == "sandbox-init" {
		os.Exit(RunInit())
	}
	if len(os.Args) > 2 && os.Args[1] == "mount-run" {
		// Review rounds 17 and 20: in a user and mount namespace of its
		// own, make the mounts asked (mountOps), then run the plan (a
		// JSON file) in the sandbox from there and print its outcome.
		if err := mountOps(os.Args[3:]); err != nil {
			fmt.Println("MOUNT-FAILED", err)
			os.Exit(2)
		}
		b, _ := os.ReadFile(os.Args[2])
		var plan Plan
		if err := json.Unmarshal(b, &plan); err != nil {
			fmt.Println("PLAN", err)
			os.Exit(2)
		}
		exe, _ := os.Executable()
		var out bytes.Buffer
		p, err := Namespace{Exe: exe}.Start(context.Background(), &plan, &out, &out)
		if err != nil {
			fmt.Println("START", err)
			os.Exit(2)
		}
		<-p.Done()
		o, _ := json.Marshal(p.Outcome())
		fmt.Printf("OUTCOME %s\nOUTPUT %q\n", o, out.String())
		os.Exit(0)
	}
	if len(os.Args) > 2 && os.Args[1] == "connect-probe" {
		// Review rounds 13-14: inside a gate, try each Unix socket.
		for _, sock := range os.Args[2:] {
			if c, err := net.Dial("unix", sock); err == nil {
				c.Close()
				fmt.Println("CONNECTED", sock)
			} else {
				fmt.Println("REFUSED", sock, err)
			}
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func userNamespacesWork(t *testing.T) {
	t.Helper()
	cmd := exec.Command("/bin/true")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
	}
	if err := cmd.Run(); err != nil {
		t.Skipf("user namespaces unavailable here (probe P1 fails): %v", err)
	}
	// P2: clone can succeed while mount(2) inside the namespace is denied
	// (EPERM/EACCES under locked-down CI LSMs); exercise the real mount so
	// such a host skips. Any other probe failure is a real defect and must
	// fail loudly instead of masquerading as an environmental skip.
	if err := ProbeUnprivilegedMount(); err != nil {
		if errors.Is(err, ErrUnprivilegedMountDenied) {
			t.Skipf("unprivileged mounts unavailable here (probe P2 fails): %v", err)
		}
		t.Fatalf("sandbox mount probe failed unexpectedly: %v", err)
	}
	if os.Getuid() == 0 {
		t.Skip("run as a normal user: as root the ro000 assertion is moot (CAP_DAC_OVERRIDE in the parent namespace)")
	}
}

// The real Tier 1 helper: sized tmpfs, ro000 masks that stay unreadable and
// cannot be chmod-ed open, every capability dropped, no_new_privs, an IPC
// namespace of its own (Review round 12, P1-2), the gate
// as a child, and the verdict read before the namespace ends.
func TestNamespaceSandbox(t *testing.T) {
	userNamespacesWork(t)
	hostIPC, err := os.Readlink("/proc/self/ns/ipc")
	if err != nil {
		t.Fatal(err)
	}
	// Review round 13 (P1-2): the host's /dev/shm (POSIX shared memory,
	// a filesystem) is not the gate's: a host entry is not seen inside.
	marker := filepath.Join("/dev/shm", "spawn-node-test-"+strconv.Itoa(os.Getpid()))
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatalf("host /dev/shm: %v", err)
	}
	t.Cleanup(func() { os.Remove(marker) })
	root := t.TempDir()
	slot := filepath.Join(root, "w", "g00")
	secret := filepath.Join(root, "secret")
	state := filepath.Join(root, "state")
	for _, d := range []string{slot, secret, state} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(secret, "PG_VERSION"), []byte("16"), 0o600)
	os.WriteFile(filepath.Join(state, "node.key"), []byte("k"), 0o600)
	script := strings.Join([]string{
		`set -u`,
		`echo "mounts: $(grep -c " $SLOT " /proc/self/mountinfo)"`,
		`df -k "$SLOT" | tail -1 | awk '{print "size_kb:", $2}'`,
		`cat "$SECRET/PG_VERSION" 2>/dev/null && echo LEAK-secret`,
		`cat "$STATE/node.key" 2>/dev/null && echo LEAK-state`,
		`chmod 755 "$SECRET" 2>/dev/null && echo LEAK-chmod`,
		`grep -E '^(CapEff|CapPrm|CapBnd|CapAmb|NoNewPrivs)' /proc/self/status`,
		`echo "oom_score_adj: $(cat /proc/self/oom_score_adj)"`,
		`[ "$(readlink /proc/self/ns/ipc)" = "$HOSTIPC" ] && echo LEAK-ipc-namespace`,
		`ls -A /dev/shm 2>/dev/null | grep -q . && echo LEAK-dev-shm`,
		`( : > /dev/shm/x ) 2>/dev/null && echo LEAK-dev-shm-writable`,
		`printf '{"v":1,"verdict":"accepted"}\n' > o/verdict`,
		`exit 0`,
	}, "\n")
	plan := &Plan{
		Slot: slot, TmpfsMB: 64, Mask: []string{secret, state, filepath.Join(root, "missing")},
		Mkdirs: []string{"o", "t"}, Argv: []string{"sh", "-c", script},
		Env:     []string{"PATH=/usr/bin:/bin", "SLOT=" + slot, "SECRET=" + secret, "STATE=" + state, "HOSTIPC=" + hostIPC},
		Verdict: "o/verdict",
	}
	exe, _ := os.Executable()
	var out, errb bytes.Buffer
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("helper hung")
	}
	o := p.Outcome()
	t.Logf("stdout:\n%s\nstderr:\n%s", out.String(), errb.String())
	if o.WrapperError != "" || o.ExitCode == nil || *o.ExitCode != 0 {
		t.Fatalf("outcome %+v", o)
	}
	if string(o.Verdict) != "{\"v\":1,\"verdict\":\"accepted\"}\n" {
		t.Fatalf("verdict %q", o.Verdict)
	}
	s := out.String()
	if strings.Contains(s, "LEAK") {
		t.Fatal("a masked path was readable or writable inside the sandbox")
	}
	if !strings.Contains(s, "size_kb: 65536") {
		t.Errorf("slot tmpfs not sized 64 MiB")
	}
	for _, want := range []string{"CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1", "oom_score_adj: " + strconv.Itoa(GateOOMScoreAdj)} {
		if !strings.Contains(s, want) {
			t.Errorf("job status lacks %q", want)
		}
	}
	// Nothing leaked to the host: the slot is an empty directory again.
	if ents, _ := os.ReadDir(slot); len(ents) != 0 {
		t.Errorf("slot not empty on the host: %v", ents)
	}
}

// The gate runs in its own PID namespace with a fresh procfs: it cannot
// enumerate, address or signal any host process (spawn-node, keep-agent,
// herdr, another gate).
func TestNamespacePIDNamespaceBlocksHostSignals(t *testing.T) {
	userNamespacesWork(t)
	hostNS, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		t.Fatal(err)
	}
	hostPID := os.Getpid()
	if hostPID < 100 {
		hostPID = os.Getppid()
	}
	hostPPID := os.Getppid()
	root := t.TempDir()
	slot := filepath.Join(root, "w", "gpid")
	if err := os.MkdirAll(slot, 0o700); err != nil {
		t.Fatal(err)
	}
	script := strings.Join([]string{
		fmt.Sprintf(`[ "$(readlink /proc/self/ns/pid)" = %q ] && echo LEAK-pidns`, hostNS),
		fmt.Sprintf(`kill -0 %d 2>/dev/null && echo LEAK-kill-host`, hostPID),
		fmt.Sprintf(`kill -0 %d 2>/dev/null && echo LEAK-kill-parent`, hostPPID),
		fmt.Sprintf(`[ -e /proc/%d ] && echo LEAK-proc-host`, hostPID),
		fmt.Sprintf(`[ $$ = %d ] && echo LEAK-self-pid`, hostPID),
		`echo "self=$$ ppid=$PPID"`,
		`printf '{"v":1,"verdict":"accepted"}
' > o/verdict`,
		`exit 0`,
	}, "\n")
	plan := &Plan{
		Slot: slot, TmpfsMB: 16, Mkdirs: []string{"o"},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin"}, Verdict: "o/verdict",
	}
	exe, _ := os.Executable()
	var out, errb bytes.Buffer
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("helper hung")
	}
	o := p.Outcome()
	if o.WrapperError != "" || o.ExitCode == nil || *o.ExitCode != 0 {
		t.Fatalf("unexpected outcome: %+v stderr=%s", o, errb.String())
	}
	s := out.String()
	if strings.Contains(s, "LEAK") {
		t.Fatalf("gate reached the host PID namespace: %q", s)
	}
	if !strings.Contains(s, "ppid=1") {
		t.Fatalf("gate is not a child of the PID 1 helper: %q", s)
	}
}

// A mask that cannot hide a path fails the job closed before it starts.
func TestNamespaceMaskNotADirectory(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	slot := filepath.Join(root, "g01")
	os.MkdirAll(slot, 0o700)
	f := filepath.Join(root, "file")
	os.WriteFile(f, []byte("x"), 0o600)
	plan := &Plan{Slot: slot, TmpfsMB: 16, Mask: []string{f}, Argv: []string{"sh", "-c", "echo RAN"}, Env: []string{"PATH=/usr/bin:/bin"}, Verdict: "v"}
	exe, _ := os.Executable()
	var out bytes.Buffer
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &out)
	if err != nil {
		t.Fatal(err)
	}
	<-p.Done()
	if o := p.Outcome(); o.WrapperError != ErrMount || o.Started || strings.Contains(out.String(), "RAN") {
		t.Fatalf("%+v %q", o, out.String())
	}
}

func TestNamespaceMaterializeTree(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	casDir := filepath.Join(root, "cas")
	treeDigest, _ := buildTestCASTree(t, casDir)

	slot := filepath.Join(root, "w", "g02")
	secret := filepath.Join(root, "secret")
	for _, d := range []string{slot, secret} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(secret, "node.key"), []byte("secret"), 0o600)

	plan := &Plan{
		Slot:        slot,
		TmpfsMB:     64,
		Mask:        []string{secret},
		Mkdirs:      []string{"c", "o", "t"},
		Materialize: []Materialize{{CASRoot: casDir, Tree: treeDigest.String(), Dst: "c"}},
		Argv:        []string{"sh", "-c", "cat \"$SECRET/node.key\" 2>/dev/null && exit 9; exec \"" + filepath.Join(slot, "c", "run.sh") + "\""},
		Env:         []string{"PATH=" + os.Getenv("PATH"), "SECRET=" + secret},
		Verdict:     "o/verdict",
	}
	exe, _ := os.Executable()
	var out, errb bytes.Buffer
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("helper hung")
	}
	o := p.Outcome()
	if o.WrapperError != "" || o.ExitCode == nil || *o.ExitCode != 0 || out.String() != "mat-ok\n" || string(o.Verdict) != "{\"v\":1,\"verdict\":\"accepted\"}\n" {
		t.Fatalf("unexpected namespace outcome=%+v stdout=%q stderr=%q", o, out.String(), errb.String())
	}
	if ents, _ := os.ReadDir(slot); len(ents) != 0 {
		t.Fatalf("slot not empty on host: %v", ents)
	}
}

func TestNamespaceReapsSetsidDescendantOnExit(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	slot := filepath.Join(root, "w", "g03")
	if err := os.MkdirAll(slot, 0o700); err != nil {
		t.Fatal(err)
	}
	// The pid goes out on stdout: "/" (the host's temp dir with it) is
	// read-only inside the gate. A unique argv marker lets the host find
	// the namespaced descendant through host /proc (its namespace pid is
	// not its host pid).
	marker := fmt.Sprintf("spawn-ns-reap-%d-%d", os.Getpid(), time.Now().UnixNano())
	script := `setsid sh -c 'trap "" TERM; while :; do sleep 1; done' "` + marker + `" </dev/null >/dev/null 2>&1 &
echo "detached $!"
printf '{"v":1,"verdict":"accepted"}\n' > o/verdict
sleep 1
exit 0
`
	plan := &Plan{
		Slot:    slot,
		TmpfsMB: 32,
		Mkdirs:  []string{"o", "t"},
		Argv:    []string{"sh", "-c", script},
		Env:     []string{"PATH=/usr/bin:/bin"},
		Verdict: "o/verdict",
	}
	exe, _ := os.Executable()
	var out, errb bytes.Buffer
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(hostProcPIDsWithArg(marker)) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if len(hostProcPIDsWithArg(marker)) == 0 {
		t.Fatalf("setsid descendant with marker %q never started", marker)
	}
	select {
	case <-p.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("helper hung")
	}
	o := p.Outcome()
	if o.WrapperError != "" || o.ExitCode == nil || *o.ExitCode != 0 {
		t.Fatalf("unexpected outcome: %+v stderr=%s", o, errb.String())
	}
	if _, ok := strings.CutPrefix(strings.TrimSpace(out.String()), "detached "); !ok {
		t.Fatalf("no detached pid on stdout: %q", out.String())
	}
	if pids := hostProcPIDsWithArg(marker); len(pids) != 0 {
		t.Fatalf("setsid descendant %v survived sandbox helper exit", pids)
	}
}

// hostProcPIDsWithArg finds host processes whose argv contains arg.
func hostProcPIDsWithArg(arg string) []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		for _, part := range bytes.Split(cmdline, []byte{0}) {
			if string(part) == arg {
				out = append(out, pid)
				break
			}
		}
	}
	return out
}

// Killing the namespace helper can interrupt its normal ReapDescendants
// path. Process.Done must still wait for the per-job subreaper, not just
// the group leader. An ordinary bounded background task is enough to check
// adoption: only the helper is killed, so no group signal cleans up for it.
func TestNamespaceReapsAdoptedChildBeforeDone(t *testing.T) {
	userNamespacesWork(t)
	marker := fmt.Sprintf("spawn-ns-adopt-%d-%d", os.Getpid(), time.Now().UnixNano())
	plan := &Plan{Slot: t.TempDir(), TmpfsMB: 16, Verdict: "v", Env: []string{"PATH=/usr/bin:/bin"},
		Argv: []string{"sh", "-c", `sh -c 'trap "" TERM; while :; do sleep 1; done' "` + marker + `" & printf '%s\n' "$!"; wait`}}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	exe, _ := os.Executable()
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, w, os.Stderr)
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var child int
	if _, err := fmt.Fscanln(r, &child); err != nil || child <= 1 {
		t.Fatalf("gate did not report a child: pid=%d err=%v", child, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(hostProcPIDsWithArg(marker)) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if len(hostProcPIDsWithArg(marker)) == 0 {
		t.Fatalf("background child with marker %q never started", marker)
	}
	if err := syscall.Kill(p.Pid(), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("supervisor did not finish reaping")
	}
	if o := p.Outcome(); o.Signal == nil || *o.Signal != int(syscall.SIGKILL) || o.HasVerdict {
		t.Fatalf("killed helper outcome: %+v", o)
	}
	if pids := hostProcPIDsWithArg(marker); len(pids) != 0 {
		t.Fatalf("child %d/%v not reaped at Done", child, pids)
	}
}

// rootDeviceWritableDir is a directory on the root device this user may
// write on the host ("" when there is none).
func rootDeviceWritableDir() string {
	var root syscall.Stat_t
	if syscall.Stat("/", &root) != nil {
		return ""
	}
	home, _ := os.UserHomeDir()
	for _, d := range []string{home, "/var/tmp", "/tmp", os.TempDir()} {
		var st syscall.Stat_t
		if d == "" || syscall.Stat(d, &st) != nil || st.Dev != root.Dev {
			continue
		}
		f, err := os.CreateTemp(d, ".spawn-rw-host-")
		if err != nil {
			continue
		}
		f.Close()
		os.Remove(f.Name())
		return d
	}
	return ""
}

// H4 (§1.5): inside the gate "/" is read-only. A directory the user may
// write on the host's root device answers EROFS, while the slot stays
// writable.
func TestNamespaceRootReadOnly(t *testing.T) {
	userNamespacesWork(t)
	rw := rootDeviceWritableDir()
	if rw == "" {
		t.Skip("no user-writable directory on the root device")
	}
	root := t.TempDir()
	slot := filepath.Join(root, "g03")
	os.MkdirAll(slot, 0o700)
	probe := filepath.Join(rw, ".spawn-gate-rw-"+strconv.Itoa(os.Getpid()))
	t.Cleanup(func() { os.Remove(probe) })
	script := strings.Join([]string{
		`echo x > "$PROBE" && echo LEAK-root`,
		`echo ok > "$SLOT/o/slot-write" && echo SLOT-OK`,
		`printf '{"v":1,"verdict":"accepted"}\n' > "$SLOT/o/verdict"`,
	}, "\n")
	plan := &Plan{Slot: slot, TmpfsMB: 16, Mkdirs: []string{"o"}, Argv: []string{"sh", "-c", script},
		Env: []string{"PATH=/usr/bin:/bin", "PROBE=" + probe, "SLOT=" + slot}, Verdict: "o/verdict"}
	exe, _ := os.Executable()
	var out, errb bytes.Buffer
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("helper hung")
	}
	o := p.Outcome()
	if o.WrapperError != "" {
		t.Fatalf("outcome %+v stderr %q", o, errb.String())
	}
	if strings.Contains(out.String(), "LEAK-root") {
		t.Fatalf("the gate wrote %s on the root device", probe)
	}
	if !strings.Contains(errb.String(), "Read-only file system") {
		t.Fatalf("writing %s: %q, want EROFS", probe, errb.String())
	}
	if !strings.Contains(out.String(), "SLOT-OK") {
		t.Fatalf("the slot is not writable: %q %q", out.String(), errb.String())
	}
	if _, err := os.Stat(probe); !os.IsNotExist(err) {
		t.Fatalf("%s exists on the host", probe)
	}
}

// Round 11 (P1-1): an L1 slot (tmpfs_mb 0, the job's directory on a data
// mount) is a mount of its own: the gate writes there, and nowhere else on
// that mount (a sibling directory is EROFS), nor on another writable
// mount (/dev/shm, the temp directory's), nor "/".
func TestNamespaceL1SlotConfinesWritesToSlot(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	slot := filepath.Join(root, "l1", "spawn-node", "gate", "g04")
	sibling := filepath.Join(root, "l1", "spawn-node", "gate", "g05")
	for _, d := range []string{slot, sibling} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sibling, "secret"), []byte("sibling-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := strings.Join([]string{
		`echo kept > "$SLOT/kept" && echo SLOT-OK`,
		`echo x > "$SIBLING/leak" 2>/dev/null && echo LEAK-sibling`,
		`cat "$SIBLING/secret" 2>/dev/null && echo LEAK-read`,
		`ls "$SIBLING" 2>/dev/null | grep -q secret && echo LEAK-list`,
		`echo x > "$ROOTDIR/leak" 2>/dev/null && echo LEAK-parent`,
		`[ -w /dev/shm ] && echo x > /dev/shm/spawn-leak-$$ 2>/dev/null && echo LEAK-shm && rm -f /dev/shm/spawn-leak-$$`,
		`printf '{"v":1,"verdict":"accepted"}\n' > o/verdict`,
	}, "\n")
	plan := &Plan{
		Slot: slot, TmpfsMB: 0, Mkdirs: []string{"o"}, Argv: []string{"sh", "-c", script},
		// The slots' directory is shielded (as the executor does): only
		// this slot is put back, never a sibling's.
		Shields: []string{filepath.Dir(slot)},
		Env:     []string{"PATH=/usr/bin:/bin", "SLOT=" + slot, "SIBLING=" + sibling, "ROOTDIR=" + root},
		Verdict: "o/verdict",
	}
	exe, _ := os.Executable()
	var out, errb bytes.Buffer
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("helper hung")
	}
	o := p.Outcome()
	t.Logf("stdout:\n%s\nstderr:\n%s", out.String(), errb.String())
	if o.WrapperError != "" || o.ExitCode == nil || *o.ExitCode != 0 {
		t.Fatalf("outcome %+v", o)
	}
	s := out.String()
	if !strings.Contains(s, "SLOT-OK") || strings.Contains(s, "LEAK") || strings.Contains(s, "sibling-secret") {
		t.Fatalf("writes and reads: %q", s)
	}
	if b, err := os.ReadFile(filepath.Join(slot, "kept")); err != nil || string(b) != "kept\n" {
		t.Fatalf("the slot's write is not on the host: %q %v", b, err)
	}
	for _, p := range []string{filepath.Join(sibling, "leak"), filepath.Join(root, "leak")} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s was written", p)
		}
	}
}

// runPlan runs plan in the namespace helper and returns its outcome and
// output.
func runPlan(t *testing.T, plan *Plan) (Outcome, string) {
	t.Helper()
	exe, _ := os.Executable()
	var out bytes.Buffer
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &out)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(60 * time.Second):
		t.Fatal("helper hung")
	}
	return p.Outcome(), out.String()
}

// Review rounds 12-13 (P1-3): optional masks are resolved when the
// sandbox is made: a credential file reads empty and cannot be written, a
// directory lists nothing, a missing one passes, one holding the slot is
// left (the job runs); the host's files are untouched and the empty
// file's source is gone from the slot.
func TestNamespaceOptionalMasks(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	slot := filepath.Join(root, "g02")
	os.MkdirAll(slot, 0o700)
	netrc := filepath.Join(root, "home", ".netrc")
	creds := filepath.Join(root, "home", ".aws")
	os.MkdirAll(creds, 0o700)
	os.WriteFile(netrc, []byte("machine x password LEAK"), 0o600)
	os.WriteFile(filepath.Join(creds, "credentials"), []byte("LEAK"), 0o600)
	script := `cat "$NETRC"; echo "size=$(wc -c <"$NETRC")"; ( echo x >"$NETRC" ) 2>/dev/null && echo LEAK-writable; ls -A "$CREDS" 2>/dev/null; ls -A "$SLOT"; echo RAN`
	plan := &Plan{Slot: slot, TmpfsMB: 16, OptionalMasks: []string{netrc, creds, filepath.Join(root, "home", ".git-credentials"), root},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin", "NETRC=" + netrc, "CREDS=" + creds, "SLOT=" + slot}, Verdict: "v"}
	o, s := runPlan(t, plan)
	if !o.Started || strings.Contains(s, "LEAK") || strings.Contains(s, "credentials") || !strings.Contains(s, "size=0") ||
		strings.Contains(s, ".spawn-node-mask-empty") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
	if b, _ := os.ReadFile(netrc); string(b) != "machine x password LEAK" {
		t.Fatalf("host file changed: %q", b)
	}
}

// Review round 13 (P1-1): a spawn-hc socket (its directory, or the socket
// itself) given as an optional mask cannot be connected to from inside the
// gate; unmasked, it can (the probe works).
func TestNamespaceGateMasksHerdrSocketDir(t *testing.T) {
	userNamespacesWork(t)
	sockDir, err := os.MkdirTemp("/tmp", "hc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "herdr.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	exe, _ := os.Executable()
	for name, masks := range map[string][]string{"unmasked": nil, "directory": {sockDir}, "socket": {sock}} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			slot := filepath.Join(root, "g04")
			os.MkdirAll(slot, 0o700)
			o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, OptionalMasks: masks, Argv: []string{exe, "connect-probe", sock},
				Env: []string{"PATH=/usr/bin:/bin"}, Verdict: "v"})
			want := "REFUSED"
			if masks == nil {
				want = "CONNECTED"
			}
			if !o.Started || !strings.Contains(s, want) {
				t.Fatalf("%+v %q, want %s", o, s, want)
			}
		})
	}
}

// Review round 13 (P1-3): the node's home is shielded whole: a credential
// in it, one made there after the plan was, and an optional-mask alias
// retargeted after the plan was (masked as it resolves when the sandbox
// is made) are all unreadable; the Keep paths below the home (a
// toolchain) and the slot (an L1 directory or a tmpfs) are there.
func TestNamespaceShieldsHome(t *testing.T) {
	userNamespacesWork(t)
	for _, tmpfsMB := range []int64{0, 16} {
		t.Run(strconv.FormatInt(tmpfsMB, 10), func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			slot := filepath.Join(home, "w", "g03")
			tool := filepath.Join(home, ".cargo", "bin", "tool")
			for _, d := range []string{slot, filepath.Dir(tool), filepath.Join(home, ".ssh"), filepath.Join(root, "a"), filepath.Join(root, "b")} {
				os.MkdirAll(d, 0o700)
			}
			os.WriteFile(tool, []byte("TOOL\n"), 0o700)
			os.WriteFile(filepath.Join(home, ".ssh", "id"), []byte("LEAK-ssh"), 0o600)
			os.WriteFile(filepath.Join(root, "b", "secret"), []byte("LEAK-b"), 0o600)
			alias := filepath.Join(root, "alias")
			os.Symlink(filepath.Join(root, "a"), alias)
			script := `cat "$H/.ssh/id" 2>/dev/null; cat "$H/.claude/new" 2>/dev/null; cat "$ALIAS/secret" 2>/dev/null; cat "$TOOL"; ` +
				`echo ok > "$SLOT/o" && echo SLOT-WRITABLE; ls -A "$H"; echo RAN`
			plan := &Plan{Slot: slot, TmpfsMB: tmpfsMB, Shields: []string{home}, Keep: []string{filepath.Dir(filepath.Dir(tool)), "/usr/bin"},
				OptionalMasks: []string{alias, filepath.Join(root, "a")}, Argv: []string{"sh", "-c", script},
				Env: []string{"PATH=/usr/bin:/bin", "H=" + home, "ALIAS=" + alias, "TOOL=" + tool, "SLOT=" + slot}, Verdict: "v"}
			// After the plan: a new credential in the home, the alias
			// retargeted at a directory with a secret.
			os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
			os.WriteFile(filepath.Join(home, ".claude", "new"), []byte("LEAK-new"), 0o600)
			os.Remove(alias)
			os.Symlink(filepath.Join(root, "b"), alias)
			o, s := runPlan(t, plan)
			if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "TOOL") || !strings.Contains(s, "SLOT-WRITABLE") || !strings.Contains(s, "RAN") ||
				strings.Contains(s, ".ssh") || strings.Contains(s, ".claude") {
				t.Fatalf("%+v %q", o, s)
			}
		})
	}
}

// listenUnix serves a Unix socket at path (accepting and closing) until
// the test ends.
func listenUnix(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); os.Remove(path) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
}

// Review round 14 (P1-1): with the slot under /tmp, shielding /tmp hides
// an explicit spawn-hc socket directly in /tmp and a socket directory
// made there after the plan was; unshielded, both are reachable (and the
// slot under /tmp works either way).
func TestNamespaceShieldTmpHidesExplicitAndLateSockets(t *testing.T) {
	userNamespacesWork(t)
	exe, _ := os.Executable()
	tag := strconv.Itoa(os.Getpid())
	explicit := "/tmp/spawn-hc-" + tag + ".sock"
	listenUnix(t, explicit)
	slotRoot, err := os.MkdirTemp("/tmp", "spawn-slot-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(slotRoot) })
	for _, shielded := range []bool{false, true} {
		t.Run(strconv.FormatBool(shielded), func(t *testing.T) {
			slot := filepath.Join(slotRoot, "g"+strconv.FormatBool(shielded))
			os.MkdirAll(slot, 0o700)
			plan := &Plan{Slot: slot, TmpfsMB: 16, Mkdirs: []string{"o"}, Keep: []string{exe},
				Env: []string{"PATH=/usr/bin:/bin"}, Verdict: "o/verdict"}
			if shielded {
				plan.Shields, plan.OptionalMasks = []string{"/tmp"}, []string{explicit}
			}
			// Made after the plan: a socket directory under /tmp.
			late := filepath.Join("/tmp", "hc-late-"+tag+"-"+strconv.FormatBool(shielded))
			os.MkdirAll(late, 0o700)
			t.Cleanup(func() { os.RemoveAll(late) })
			listenUnix(t, filepath.Join(late, "herdr.sock"))
			plan.Argv = []string{exe, "connect-probe", explicit, filepath.Join(late, "herdr.sock")}
			o, s := runPlan(t, plan)
			want, other := "REFUSED", "CONNECTED"
			if !shielded {
				want, other = other, want
			}
			if !o.Started || strings.Count(s, want) != 2 || strings.Contains(s, other) {
				t.Fatalf("%+v %q, want both %s", o, s, want)
			}
		})
	}
}

// Review rounds 14-15 (P1-2; P1-3): /dev/shm is judged as the slot
// resolves, and in both directions holds nothing of the host's but the
// slot's path: (a) a slot spelled outside /dev/shm whose target lies in
// it is writable, and /dev/shm lists only the directory on the way to it
// (a host segment next to it hidden); (b) a slot spelled through an alias
// in /dev/shm whose target lies elsewhere is writable through the alias's
// literal path, and /dev/shm lists only the alias.
func TestNamespaceShmJudgedByResolvedSlot(t *testing.T) {
	userNamespacesWork(t)
	tag := strconv.Itoa(os.Getpid())
	marker := "/dev/shm/spawn-node-shm-marker-" + tag
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatalf("host /dev/shm: %v", err)
	}
	t.Cleanup(func() { os.Remove(marker) })
	script := `echo ok > o/w && echo SLOT-WRITABLE; echo ok > "$S/o/w2" && echo SPELLED-WRITABLE; ` +
		`test -e ` + marker + ` && echo SHM-HOST-VISIBLE; echo "SHM:$(ls -A /dev/shm | tr '\n' ' ')"; echo RAN`
	run := func(slot string) (Outcome, string) {
		return runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Mkdirs: []string{"o"}, Argv: []string{"sh", "-c", script},
			Env: []string{"PATH=/usr/bin:/bin", "S=" + slot}, Verdict: "o/verdict"})
	}
	ok := func(s, shm string) bool {
		return strings.Contains(s, "SLOT-WRITABLE") && strings.Contains(s, "SPELLED-WRITABLE") && strings.Contains(s, "RAN") &&
			!strings.Contains(s, "SHM-HOST-VISIBLE") && strings.Contains(s, "SHM:"+shm+" \n")
	}
	// (a) a link outside, its target in /dev/shm (two levels down).
	inShm := "/dev/shm/spawn-node-slot-" + tag
	os.MkdirAll(filepath.Join(inShm, "g"), 0o700)
	os.WriteFile(filepath.Join(inShm, "host-seg"), []byte("x"), 0o600) // next to the slot
	t.Cleanup(func() { os.RemoveAll(inShm) })
	link := filepath.Join(t.TempDir(), "slot")
	if err := os.Symlink(filepath.Join(inShm, "g"), link); err != nil {
		t.Fatal(err)
	}
	if o, s := run(link); !o.Started || !ok(s, filepath.Base(inShm)) {
		t.Fatalf("slot resolving into /dev/shm: %+v %q", o, s)
	}
	if o, s := runPlan(t, &Plan{Slot: link, TmpfsMB: 16, Argv: []string{"sh", "-c", `ls -A "$D"; echo RAN`},
		Env: []string{"PATH=/usr/bin:/bin", "D=" + inShm}, Verdict: "v"}); !o.Started || strings.Contains(s, "host-seg") || !strings.Contains(s, "RAN") {
		t.Fatalf("a host segment next to the slot: %+v %q", o, s)
	}
	// (b) spelled under /dev/shm, its target elsewhere.
	target := filepath.Join(t.TempDir(), "slot")
	os.MkdirAll(target, 0o700)
	alias := "/dev/shm/spawn-node-alias-" + tag
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(alias) })
	if o, s := run(alias); !o.Started || !ok(s, filepath.Base(alias)) {
		t.Fatalf("slot spelled under /dev/shm: %+v %q", o, s)
	}
	// L1 through the alias: the writes are the target's.
	if o, s := runPlan(t, &Plan{Slot: alias, TmpfsMB: 0, Argv: []string{"sh", "-c", `echo ok > "$S/out" && echo RAN`},
		Env: []string{"PATH=/usr/bin:/bin", "S=" + alias}, Verdict: "v"}); !o.Started || !strings.Contains(s, "RAN") {
		t.Fatalf("L1 slot through the alias: %+v %q", o, s)
	}
	if b, _ := os.ReadFile(filepath.Join(target, "out")); string(b) != "ok\n" {
		t.Fatalf("the write through the alias is not the target's: %q", b)
	}
}

// Review round 15 (P1-1): a slot spelled through an alias in one shield
// (tmp/work_alias) resolving into another (home/real_slot), both
// shielded: the alias is made again as a link, only the real slot is
// bound back; L0 populates through the alias and L1 writes reach the
// host's real slot; nothing else of either shield is visible.
func TestNamespaceShieldSlotAliasInsideTempToHome(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	tmp, home := filepath.Join(root, "tmp"), filepath.Join(root, "home")
	real := filepath.Join(home, "real_slot")
	os.MkdirAll(real, 0o700)
	os.MkdirAll(tmp, 0o700)
	os.WriteFile(filepath.Join(home, ".netrc"), []byte("LEAK-home"), 0o600)
	os.WriteFile(filepath.Join(tmp, "host-file"), []byte("LEAK-tmp"), 0o600)
	alias := filepath.Join(tmp, "work_alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	script := `test -L "$S" && echo ALIAS-IS-LINK; ls "$S/o" >/dev/null && echo POPULATED; echo ok > "$S/o/w" && echo ALIAS-WRITABLE; ` +
		`cat "$H/.netrc" "$T/host-file" 2>/dev/null; echo "TMP:$(ls -A "$T" | tr '\n' ' ')"; echo "HOME:$(ls -A "$H" | tr '\n' ' ')"; echo RAN`
	env := []string{"PATH=/usr/bin:/bin", "S=" + alias, "H=" + home, "T=" + tmp}
	for _, mb := range []int64{16, 0} {
		o, s := runPlan(t, &Plan{Slot: alias, TmpfsMB: mb, Mkdirs: []string{"o"}, Shields: []string{tmp, home},
			Argv: []string{"sh", "-c", script}, Env: env, Verdict: "o/verdict"})
		if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "ALIAS-IS-LINK") || !strings.Contains(s, "POPULATED") ||
			!strings.Contains(s, "ALIAS-WRITABLE") || !strings.Contains(s, "TMP:work_alias \n") || !strings.Contains(s, "HOME:real_slot \n") ||
			!strings.Contains(s, "RAN") {
			t.Fatalf("tmpfs_mb %d: %+v %q", mb, o, s)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(real, "o", "w")); string(b) != "ok\n" {
		t.Fatalf("the L1 write is not on the host's real slot: %q", b)
	}
}

// Review round 15 (P1-2): a kept path that is an alias in a shield
// (tmp/tools -> opt/tools) is made again as a link, never bound: a masked
// descendant of its target (opt/tools/secret) is masked through the alias
// too, the rest of the target reads through it.
func TestNamespaceShieldKeptAliasHidesMaskedDescendant(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	tmp, opt := filepath.Join(root, "tmp"), filepath.Join(root, "opt", "tools")
	os.MkdirAll(tmp, 0o700)
	os.MkdirAll(opt, 0o700)
	os.WriteFile(filepath.Join(opt, "secret"), []byte("LEAK-secret"), 0o600)
	os.WriteFile(filepath.Join(opt, "ok"), []byte("TOOL-OK"), 0o600)
	alias := filepath.Join(tmp, "tools")
	if err := os.Symlink(opt, alias); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(root, "g10")
	os.MkdirAll(slot, 0o700)
	script := `test -L "$A" && echo ALIAS-IS-LINK; cat "$A/secret" "$O/secret" 2>/dev/null; cat "$A/ok"; echo RAN`
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{tmp}, Keep: []string{alias},
		OptionalMasks: []string{filepath.Join(opt, "secret")}, Argv: []string{"sh", "-c", script},
		Env: []string{"PATH=/usr/bin:/bin", "A=" + alias, "O=" + opt}, Verdict: "v"})
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "ALIAS-IS-LINK") || !strings.Contains(s, "TOOL-OK") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 14 (P1-3a): kept paths nested in one another (tool,
// tool-extra, tool/git) are bound back once each where needed: no file
// below a bound-back directory is ever opened for writing, so the host's
// tool/git keeps its bytes.
func TestNamespaceShieldKeepsNestedToolsIntact(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	for _, d := range []string{"tool", "tool-extra"} {
		os.MkdirAll(filepath.Join(home, d), 0o700)
	}
	git := filepath.Join(home, "tool", "git")
	os.WriteFile(git, []byte("#!/bin/sh\necho GIT-BYTES\n"), 0o700)
	os.WriteFile(filepath.Join(home, "tool-extra", "x"), []byte("EXTRA"), 0o600)
	slot := filepath.Join(root, "g06")
	os.MkdirAll(slot, 0o700)
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home},
		Keep: []string{filepath.Join(home, "tool"), filepath.Join(home, "tool-extra"), git},
		Argv: []string{"sh", "-c", `cat "$G"; cat "$X"; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "G=" + git, "X=" + filepath.Join(home, "tool-extra", "x")}, Verdict: "v"})
	if !o.Started || !strings.Contains(s, "GIT-BYTES") || !strings.Contains(s, "EXTRA") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
	if b, _ := os.ReadFile(git); string(b) != "#!/bin/sh\necho GIT-BYTES\n" {
		t.Fatalf("the host's tool/git changed: %q", b)
	}
}

// Review round 14 (P1-3b): with only ~/.cargo/bin kept, the shield hides
// ~/.cargo's credentials, one there before the plan and one made after;
// a masked descendant of a kept directory named through a symlink (kept
// as the link) is hidden at the link and at its target.
func TestNamespaceShieldHidesCargoCredentialsAndSymlinkedKeepDescendant(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cargoBin := filepath.Join(home, ".cargo", "bin")
	tooldir := filepath.Join(home, "tooldir")
	for _, d := range []string{cargoBin, tooldir} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(cargoBin, "cargo"), []byte("CARGO-BIN"), 0o700)
	os.WriteFile(filepath.Join(home, ".cargo", "credentials.toml"), []byte("LEAK-old"), 0o600)
	os.WriteFile(filepath.Join(tooldir, "ok"), []byte("TOOL-OK"), 0o600)
	os.WriteFile(filepath.Join(tooldir, "secret"), []byte("LEAK-secret"), 0o600)
	link := filepath.Join(root, "tools")
	if err := os.Symlink(tooldir, link); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(root, "g07")
	os.MkdirAll(slot, 0o700)
	script := `cat "$H/.cargo/credentials.toml" "$H/.cargo/credentials" 2>/dev/null; cat "$H/.cargo/bin/cargo"; ` +
		`cat "$L/secret" "$H/tooldir/secret" 2>/dev/null; cat "$L/ok"; echo RAN`
	plan := &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home}, Keep: []string{cargoBin, link},
		OptionalMasks: []string{filepath.Join(link, "secret")}, Argv: []string{"sh", "-c", script},
		Env: []string{"PATH=/usr/bin:/bin", "H=" + home, "L=" + link}, Verdict: "v"}
	os.WriteFile(filepath.Join(home, ".cargo", "credentials"), []byte("LEAK-new"), 0o600) // after the plan
	o, s := runPlan(t, plan)
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "CARGO-BIN") || !strings.Contains(s, "TOOL-OK") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 14 (P1-3c): a slot spelled through a work_root alias
// outside the shielded home but resolving inside it stays the slot (bound
// back as it resolves: writable, its writes on the host); a kept
// PostgreSQL prefix in the home keeps bin, lib and share.
func TestNamespaceShieldKeepsAliasedSlotAndPGPrefix(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	wr := filepath.Join(home, "wr")
	pg := filepath.Join(home, "pg")
	for _, d := range []string{filepath.Join(wr, "g08"), filepath.Join(pg, "bin"), filepath.Join(pg, "lib"), filepath.Join(pg, "share")} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(pg, "lib", "libpq.so"), []byte("PG-LIB"), 0o600)
	os.WriteFile(filepath.Join(pg, "share", "postgres.bki"), []byte("PG-SHARE"), 0o600)
	os.WriteFile(filepath.Join(home, ".netrc"), []byte("LEAK"), 0o600)
	alias := filepath.Join(root, "work-root")
	if err := os.Symlink(wr, alias); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(alias, "g08")
	script := `echo ok > "$SLOT/out" && echo SLOT-WRITABLE; cat "$P/lib/libpq.so" "$P/share/postgres.bki"; cat "$H/.netrc" 2>/dev/null; echo RAN`
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 0, Shields: []string{home}, Keep: []string{pg},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin", "SLOT=" + slot, "P=" + pg, "H=" + home}, Verdict: "v"})
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "SLOT-WRITABLE") || !strings.Contains(s, "PG-LIB") ||
		!strings.Contains(s, "PG-SHARE") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
	if b, _ := os.ReadFile(filepath.Join(wr, "g08", "out")); string(b) != "ok\n" {
		t.Fatalf("the slot's write is not on the host: %q", b)
	}
}

// Review round 16 (P2-2): a kept relative alias through a directory
// nothing else puts back (tools -> hop/../real-tools) still reaches its
// target in the shield; hop itself is not there.
func TestNamespaceShieldKeptDotDotAliasResolves(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	tmp := filepath.Join(root, "tmp")
	os.MkdirAll(filepath.Join(tmp, "hop"), 0o700)
	os.MkdirAll(filepath.Join(tmp, "real-tools"), 0o700)
	os.WriteFile(filepath.Join(tmp, "real-tools", "ok"), []byte("TOOL-OK"), 0o600)
	os.WriteFile(filepath.Join(tmp, "hop", "x"), []byte("LEAK-hop"), 0o600)
	if err := os.Symlink("hop/../real-tools", filepath.Join(tmp, "tools")); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(root, "g13")
	os.MkdirAll(slot, 0o700)
	script := `test -L "$T/tools" && echo IS-LINK; cat "$T/tools/ok"; cat "$T/hop/x" 2>/dev/null; echo; echo "TMP:$(ls -A "$T" | tr '\n' ' ')"; echo RAN`
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{tmp}, Keep: []string{filepath.Join(tmp, "tools")},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin", "T=" + tmp}, Verdict: "v"})
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "IS-LINK") || !strings.Contains(s, "TOOL-OK") ||
		!strings.Contains(s, "TMP:real-tools tools \n") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 16 (P2-2): a slot spelled through a relative alias in
// /dev/shm going through a directory there (alias -> hop/../real) is
// writable through the alias; /dev/shm lists only the alias and the real
// slot, never hop.
func TestNamespaceShmDotDotAliasSlot(t *testing.T) {
	userNamespacesWork(t)
	tag := strconv.Itoa(os.Getpid())
	hop, real := "/dev/shm/spawn-node-hop-"+tag, "/dev/shm/spawn-node-real-"+tag
	alias := "/dev/shm/spawn-node-dd-" + tag
	for _, d := range []string{hop, real} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("host /dev/shm: %v", err)
		}
		t.Cleanup(func() { os.RemoveAll(d) })
	}
	if err := os.Symlink(filepath.Base(hop)+"/../"+filepath.Base(real), alias); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(alias) })
	script := `echo ok > "$S/o/w" && echo ALIAS-WRITABLE; echo "SHM:$(ls -A /dev/shm | sort | tr '\n' ' ')"; echo RAN`
	o, s := runPlan(t, &Plan{Slot: alias, TmpfsMB: 16, Mkdirs: []string{"o"}, Argv: []string{"sh", "-c", script},
		Env: []string{"PATH=/usr/bin:/bin", "S=" + alias}, Verdict: "o/verdict"})
	want := "SHM:" + filepath.Base(alias) + " " + filepath.Base(real) + " \n"
	if !o.Started || !strings.Contains(s, "ALIAS-WRITABLE") || !strings.Contains(s, want) || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q (want %q)", o, s, want)
	}
}

// Review round 17 (P2-1): the whole pg prefix kept, pg/bin a relative link
// through hop (../hop/../real-bin): pg/bin works in the shield, while the
// host's hop/secret stays hidden (hop is there, empty).
func TestNamespaceShieldKeptPrefixCarriedDotDotLink(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	pg := filepath.Join(home, "pg")
	for _, d := range []string{pg, filepath.Join(home, "hop"), filepath.Join(home, "real-bin")} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(home, "real-bin", "pg_ctl"), []byte("PG-CTL"), 0o600)
	os.WriteFile(filepath.Join(home, "hop", "secret"), []byte("LEAK-hop"), 0o600)
	if err := os.Symlink("../hop/../real-bin", filepath.Join(pg, "bin")); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(root, "g15")
	os.MkdirAll(slot, 0o700)
	script := `cat "$P/bin/pg_ctl"; echo; cat "$H/hop/secret" 2>/dev/null; echo "HOP:$(ls -A "$H/hop" | tr '\n' ' ')"; echo RAN`
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home}, Keep: []string{pg, filepath.Join(pg, "bin")},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin", "P=" + pg, "H=" + home}, Verdict: "v"})
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "PG-CTL") || !strings.Contains(s, "HOP:\n") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 17 (P1-1): a kept path over or under a sensitive mask (an
// alias of ~/.cargo/registry to an engine home, a PATH entry inside a
// credential directory) fails the sandbox closed before it mounts
// anything: the gate never runs.
func TestNamespaceKeptPathOverSensitiveMaskFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	engine := filepath.Join(root, "engines", "claude")
	os.MkdirAll(filepath.Join(home, ".cargo"), 0o700)
	os.MkdirAll(filepath.Join(home, ".ssh", "bin"), 0o700)
	os.MkdirAll(filepath.Join(engine, "sub"), 0o700)
	os.WriteFile(filepath.Join(engine, "token"), []byte("LEAK-engine"), 0o600)
	if err := os.Symlink(engine, filepath.Join(home, ".cargo", "registry")); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(root, "g16")
	os.MkdirAll(slot, 0o700)
	for name, keep := range map[string]string{
		"registry aliased to the engine home": filepath.Join(home, ".cargo", "registry"),
		"inside the engine home":              filepath.Join(engine, "sub"),
		"PATH in a credential directory":      filepath.Join(home, ".ssh", "bin"),
		"holding the engine home":             filepath.Join(root, "engines"),
	} {
		o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home}, Keep: []string{keep},
			SensitiveMasks: []string{engine, filepath.Join(home, ".ssh")},
			Argv:           []string{"sh", "-c", `cat "$E/token"; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "E=" + engine}, Verdict: "v"})
		if o.Started || o.WrapperError != ErrForbidden || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %+v %q", name, o, s)
		}
	}
	// Not kept: the engine home is masked however it lies.
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home}, SensitiveMasks: []string{engine},
		Argv: []string{"sh", "-c", `cat "$E/token" 2>/dev/null; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "E=" + engine}, Verdict: "v"})
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "RAN") {
		t.Fatalf("masked: %+v %q", o, s)
	}
}

// Review round 17 (P1-2): a forbid_readable_paths entry spelled through a
// link in the shielded home (home/ext_link -> an outside directory) is
// masked at its target, though the shield hides its only spelling.
func TestNamespaceMaskThroughShieldedLinkMasksTarget(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	secret := filepath.Join(root, "outside", "secret")
	os.MkdirAll(home, 0o700)
	os.MkdirAll(secret, 0o700)
	os.WriteFile(filepath.Join(secret, "key"), []byte("LEAK-key"), 0o600)
	if err := os.Symlink(secret, filepath.Join(home, "ext_link")); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(root, "g17")
	os.MkdirAll(slot, 0o700)
	script := `cat "$S/key" 2>/dev/null; echo "LS:$(ls -A "$S" 2>&1 | tr '\n' ' ')"; echo RAN`
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home}, Mask: []string{filepath.Join(home, "ext_link")},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin", "S=" + secret}, Verdict: "v"})
	if !o.Started || strings.Contains(s, "LEAK") || strings.Contains(s, "LS:key") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 17 (P1-3): a kept link repointed at a shield root after the
// plan was made (tools -> the shielded tmp) fails the sandbox closed: the
// shield stays, nothing runs.
func TestNamespaceKeptLinkRepointedToShieldFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	tmp, opt := filepath.Join(root, "tmp"), filepath.Join(root, "opt")
	os.MkdirAll(tmp, 0o700)
	os.MkdirAll(opt, 0o700)
	os.WriteFile(filepath.Join(tmp, "late.sock"), []byte("LEAK-tmp"), 0o600)
	link := filepath.Join(root, "tools")
	if err := os.Symlink(opt, link); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(root, "g18")
	os.MkdirAll(slot, 0o700)
	plan := &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{tmp}, Keep: []string{link},
		Argv: []string{"sh", "-c", `cat "$L/late.sock"; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "L=" + link}, Verdict: "v"}
	os.Remove(link)
	if err := os.Symlink(tmp, link); err != nil { // after the plan
		t.Fatal(err)
	}
	o, s := runPlan(t, plan)
	if o.Started || o.WrapperError != ErrForbidden || strings.Contains(s, "LEAK") {
		t.Fatalf("%+v %q", o, s)
	}
	// The same through plan.Guarded (the home, not a shield here).
	os.Remove(link)
	os.Symlink(opt, link)
	plan.Shields, plan.Guarded = nil, []string{opt}
	if o, s := runPlan(t, plan); o.Started || o.WrapperError != ErrForbidden {
		t.Fatalf("guarded: %+v %q", o, s)
	}
}

// Review round 17 (P1-3): a kept path that is a bind mount of a masked
// directory or of a guarded one (the same files at another path, made in
// a user and mount namespace the sandbox starts from) fails it closed.
func TestNamespaceKeptBindAliasFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home, engine, keepDir := filepath.Join(root, "home"), filepath.Join(root, "engine"), filepath.Join(root, "keepdir")
	for _, d := range []string{filepath.Join(home, "sub"), engine, keepDir} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(engine, "token"), []byte("LEAK-engine"), 0o600)
	slot := filepath.Join(root, "g19")
	os.MkdirAll(slot, 0o700)
	for name, c := range map[string]struct {
		src  string
		plan Plan
	}{
		"bind of a sensitive mask": {engine, Plan{SensitiveMasks: []string{engine}}},
		"bind of a mandatory mask": {engine, Plan{Mask: []string{engine}}},
		"bind of the guarded home": {home, Plan{Guarded: []string{home}}},
		"bind above the home":      {root, Plan{Guarded: []string{home}}},
	} {
		plan := c.plan
		plan.Slot, plan.TmpfsMB, plan.Keep = slot, 16, []string{keepDir}
		plan.Argv, plan.Env, plan.Verdict = []string{"sh", "-c", `cat "$K/token"; echo RAN`}, []string{"PATH=/usr/bin:/bin", "K=" + keepDir}, "v"
		s, err := bindRun(t, c.src, keepDir, &plan)
		if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %v %s", name, err, s)
		}
	}
}

// mountOps makes, in order, each of ops: "bind SRC DST" (recursive),
// "tmpfs DST", "file PATH CONTENT" (a directory made for it).
func mountOps(ops []string) error {
	for len(ops) > 0 {
		var err error
		switch {
		case ops[0] == "bind" && len(ops) >= 3:
			err = syscall.Mount(ops[1], ops[2], "", syscall.MS_BIND|syscall.MS_REC, "")
			ops = ops[3:]
		case ops[0] == "tmpfs" && len(ops) >= 2:
			err = syscall.Mount("tmpfs", ops[1], "tmpfs", 0, "mode=0755")
			ops = ops[2:]
		case ops[0] == "file" && len(ops) >= 3:
			if err = os.MkdirAll(filepath.Dir(ops[1]), 0o700); err == nil {
				err = os.WriteFile(ops[1], []byte(ops[2]), 0o600)
			}
			ops = ops[3:]
		default:
			return fmt.Errorf("op %q", ops)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// bindRun is mountRun with src bound at dst.
func bindRun(t *testing.T, src, dst string, plan *Plan) (string, error) {
	t.Helper()
	return mountRun(t, plan, "bind", src, dst)
}

// mountRun runs plan through mount-run: in a user and mount namespace of
// its own, as root there (uid and gid 0 mapped to ours: with any other id
// it has no capability in it, and a mount fails EPERM), ops are made
// (mountOps), then the sandbox started; its output is returned.
func mountRun(t *testing.T, plan *Plan, ops ...string) (string, error) {
	t.Helper()
	exe, _ := os.Executable()
	b, _ := json.Marshal(plan)
	pf := filepath.Join(t.TempDir(), "plan.json")
	os.WriteFile(pf, b, 0o600)
	cmd := exec.Command(exe, append([]string{"mount-run", pf}, ops...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Review round 18 (P1-2): a kept directory is bound back with MS_REC, so
// a mount inside it (here a bind of a masked or guarded directory at
// keepdir/sub) would come along: the sandbox fails closed before any
// mount, and nothing of it is read. A bind of an unrelated directory
// there does not stop it.
func TestNamespaceKeptNestedBindAliasFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home, engine, other := filepath.Join(root, "home"), filepath.Join(root, "engine"), filepath.Join(root, "other")
	keepDir := filepath.Join(home, "keepdir")
	sub := filepath.Join(keepDir, "sub")
	for _, d := range []string{sub, engine, other} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(engine, "token"), []byte("LEAK-engine"), 0o600)
	os.WriteFile(filepath.Join(home, "token"), []byte("LEAK-home"), 0o600)
	os.WriteFile(filepath.Join(other, "token"), []byte("OTHER"), 0o600)
	slot := filepath.Join(root, "g21")
	os.MkdirAll(slot, 0o700)
	for name, c := range map[string]struct {
		src  string
		plan Plan
		ok   bool
	}{
		"nested bind of a sensitive mask": {engine, Plan{SensitiveMasks: []string{engine}}, false},
		"nested bind of a mandatory mask": {engine, Plan{Mask: []string{engine}}, false},
		"nested bind of the guarded home": {home, Plan{Guarded: []string{home}}, false},
		"nested bind of the shield root":  {home, Plan{Shields: []string{home}}, false},
		"nested bind of nothing guarded":  {other, Plan{Guarded: []string{engine}, Mask: []string{engine}}, true},
	} {
		plan := c.plan
		plan.Slot, plan.TmpfsMB, plan.Keep = slot, 16, []string{keepDir}
		plan.Argv, plan.Env, plan.Verdict = []string{"sh", "-c", `cat "$S/token"; echo; echo RAN`}, []string{"PATH=/usr/bin:/bin", "S=" + sub}, "v"
		s, err := bindRun(t, c.src, sub, &plan)
		if c.ok {
			if err != nil || !strings.Contains(s, `"started":true`) || !strings.Contains(s, "OTHER") || !strings.Contains(s, "RAN") {
				t.Fatalf("%s: %v %s", name, err, s)
			}
			continue
		}
		if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %v %s", name, err, s)
		}
	}
}

// Review round 18 (P2-1): masks nested in one another, given parent
// first: the child is masked before its parent's mode-000 tmpfs makes it
// unreachable, the check passes over the child it cannot reach, and both
// stay unreadable while the sandbox runs.
func TestNamespaceNestedMasksParentFirst(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	parent := filepath.Join(root, "parent")
	child := filepath.Join(parent, "child")
	os.MkdirAll(child, 0o700)
	os.WriteFile(filepath.Join(parent, "p"), []byte("LEAK-parent"), 0o600)
	os.WriteFile(filepath.Join(child, "c"), []byte("LEAK-child"), 0o600)
	slot := filepath.Join(root, "g22")
	os.MkdirAll(slot, 0o700)
	script := `cat "$P/p" "$P/child/c" 2>/dev/null; ls "$P" "$P/child" 2>/dev/null; echo RAN`
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Mask: []string{parent, child},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin", "P=" + parent}, Verdict: "v"})
	if !o.Started || o.WrapperError != "" || strings.Contains(s, "LEAK") || strings.Contains(s, "child") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 18 (P2-2): the whole pg prefix kept, pg/bin a relative link
// through a symlink hop then hop2/.. (../hop1/hop2/../real-bin): pg/bin
// works in the shield, the host's hop2/secret stays hidden.
func TestNamespaceShieldCarriedLinkThroughSymlinkHop(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	pg, hopdir := filepath.Join(home, "pg"), filepath.Join(home, "hopdir")
	for _, d := range []string{pg, filepath.Join(hopdir, "hop2"), filepath.Join(hopdir, "real-bin")} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(hopdir, "real-bin", "pg_ctl"), []byte("PG-CTL"), 0o600)
	os.WriteFile(filepath.Join(hopdir, "hop2", "secret"), []byte("LEAK-hop2"), 0o600)
	if err := os.Symlink("hopdir", filepath.Join(home, "hop1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../hop1/hop2/../real-bin", filepath.Join(pg, "bin")); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(root, "g20")
	os.MkdirAll(slot, 0o700)
	script := `cat "$P/bin/pg_ctl"; echo; cat "$H/hopdir/hop2/secret" 2>/dev/null; echo RAN`
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home}, Keep: []string{pg, filepath.Join(pg, "bin")},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin", "P=" + pg, "H=" + home}, Verdict: "v"})
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "PG-CTL") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 19 (P1-2): a mount below a kept path bound from inside the
// guarded home, at whatever path: an unkept ~/.ssh bound inside a kept
// directory of the home, or a kept directory outside it that is itself a
// bind of ~/.ssh, fails closed; a kept ~/shared bound inside another kept
// directory of the home runs.
func TestNamespaceKeptBindFromInsideGuardedFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	ssh, shared, keepIn := filepath.Join(home, ".ssh"), filepath.Join(home, "shared"), filepath.Join(home, "keepdir")
	sub, alias := filepath.Join(keepIn, "sub"), filepath.Join(root, "alias")
	for _, d := range []string{ssh, shared, sub, alias} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(ssh, "token"), []byte("LEAK-ssh"), 0o600)
	os.WriteFile(filepath.Join(shared, "token"), []byte("SHARED"), 0o600)
	slot := filepath.Join(root, "g23")
	os.MkdirAll(slot, 0o700)
	for _, c := range []struct {
		name, src, dst string
		keep           []string
		ok             bool
	}{
		{"unkept ~/.ssh bound inside a kept home dir", ssh, sub, []string{keepIn}, false},
		{"a kept alias of ~/.ssh", ssh, alias, []string{alias}, false},
		{"kept ~/shared bound inside a kept home dir", shared, sub, []string{keepIn, shared}, true},
	} {
		plan := &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home}, Guarded: []string{home}, Keep: c.keep,
			Argv: []string{"sh", "-c", `cat "$D/token"; echo; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "D=" + c.dst}, Verdict: "v"}
		s, err := bindRun(t, c.src, c.dst, plan)
		if c.ok {
			if err != nil || !strings.Contains(s, `"started":true`) || !strings.Contains(s, "SHARED") || !strings.Contains(s, "RAN") {
				t.Fatalf("%s: %v %s", c.name, err, s)
			}
			continue
		}
		if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %v %s", c.name, err, s)
		}
	}
}

// Review round 19 (P2-3): a kept link outside the shield, read as
// written, through a symlink hop inside the shield, into a directory
// there and back out with "..": it resolves in the sandbox, and what else
// is in that directory on the host stays hidden.
func TestNamespaceExternalLinkThroughShieldHop(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home, ext := filepath.Join(root, "home"), filepath.Join(root, "ext")
	hopdir := filepath.Join(home, "hopdir")
	for _, d := range []string{ext, filepath.Join(hopdir, "mid"), filepath.Join(hopdir, "real-bin")} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(hopdir, "real-bin", "pg_ctl"), []byte("PG-CTL"), 0o600)
	os.WriteFile(filepath.Join(hopdir, "mid", "secret"), []byte("LEAK-mid"), 0o600)
	if err := os.Symlink("hopdir", filepath.Join(home, "hop1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home+"/hop1/mid/../real-bin", filepath.Join(ext, "bin")); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(root, "g24")
	os.MkdirAll(slot, 0o700)
	script := `cat "$E/bin/pg_ctl"; echo; cat "$H/hopdir/mid/secret" 2>/dev/null; echo RAN`
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home}, Keep: []string{filepath.Join(ext, "bin")},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin", "E=" + ext, "H=" + home}, Verdict: "v"})
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "PG-CTL") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review rounds 19 (P2-4) and 24 (P1): a mandatory mask that is a symlink
// through a directory the sandbox may not enter (mode 0000) cannot be
// placed (where its files are, or are bound, cannot be known): the
// sandbox fails closed (ErrMount) and runs nothing.
func TestNamespaceMaskThroughUnreadableDir(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	os.MkdirAll(filepath.Join(locked, "inner"), 0o700)
	os.WriteFile(filepath.Join(locked, "inner", "token"), []byte("LEAK-locked"), 0o600)
	mask := filepath.Join(root, "mlink")
	if err := os.Symlink(filepath.Join(locked, "inner"), mask); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	if _, err := filepath.EvalSymlinks(mask); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("the mask resolves here: %v", err)
	}
	slot := filepath.Join(root, "g25")
	os.MkdirAll(slot, 0o700)
	o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 16, Mask: []string{mask},
		Argv: []string{"sh", "-c", `cat "$M/token" 2>/dev/null; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "M=" + mask}, Verdict: "v"})
	if o.Started || o.WrapperError != ErrMount || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 20 (P1-1): another filesystem mounted below the guarded
// home (~/vol, a tmpfs) is guarded on its own: a part of it bound below a
// kept directory, or a kept path that is a bind of a part of it, fails
// closed; a kept directory on it, or the whole of it kept, runs.
func TestNamespaceGuardedSubmountAliasFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	vol, keepIn, alias := filepath.Join(home, "vol"), filepath.Join(home, "keepdir"), filepath.Join(home, "alias")
	for _, d := range []string{vol, filepath.Join(keepIn, "sub"), alias} {
		os.MkdirAll(d, 0o700)
	}
	slot := filepath.Join(root, "g26")
	os.MkdirAll(slot, 0o700)
	volOps := []string{"tmpfs", vol, "file", filepath.Join(vol, "secret", "token"), "LEAK-vol", "file", filepath.Join(vol, "bin", "token"), "VOL-BIN"}
	for _, c := range []struct {
		name string
		ops  []string
		keep []string
		read string
		ok   bool
	}{
		{"~/vol/secret bound below a kept dir", []string{"bind", filepath.Join(vol, "secret"), filepath.Join(keepIn, "sub")}, []string{keepIn}, filepath.Join(keepIn, "sub"), false},
		{"a kept alias of ~/vol/secret", []string{"bind", filepath.Join(vol, "secret"), alias}, []string{alias}, alias, false},
		{"kept ~/vol/bin", nil, []string{filepath.Join(vol, "bin")}, filepath.Join(vol, "bin"), true},
		{"the whole of ~/vol kept", nil, []string{vol}, filepath.Join(vol, "bin"), true},
	} {
		plan := &Plan{Slot: slot, TmpfsMB: 16, Shields: []string{home}, Guarded: []string{home}, Keep: c.keep,
			Argv: []string{"sh", "-c", `cat "$D/token"; echo; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "D=" + c.read}, Verdict: "v"}
		s, err := mountRun(t, plan, append(slices.Clone(volOps), c.ops...)...)
		if c.ok {
			if err != nil || !strings.Contains(s, `"started":true`) || !strings.Contains(s, "VOL-BIN") || !strings.Contains(s, "RAN") {
				t.Fatalf("%s: %v %s", c.name, err, s)
			}
			continue
		}
		if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %v %s", c.name, err, s)
		}
	}
}

// Review round 20 (P1-2): a Plan.Binds source is held from before any
// mount and bound from that handle; one with a mount inside it (a bind of
// a masked directory, or of a part of the guarded home) fails closed
// before anything runs; one with a mount of nothing guarded is bound,
// read-only, with it.
func TestNamespaceBindSourceSubmountFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	home, engine, other := filepath.Join(root, "home"), filepath.Join(root, "engine"), filepath.Join(root, "other")
	ssh, src := filepath.Join(home, ".ssh"), filepath.Join(root, "web", "node_modules")
	sub := filepath.Join(src, "sub")
	for _, d := range []string{ssh, engine, other, sub} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(engine, "token"), []byte("LEAK-engine"), 0o600)
	os.WriteFile(filepath.Join(ssh, "token"), []byte("LEAK-ssh"), 0o600)
	os.WriteFile(filepath.Join(other, "token"), []byte("OTHER"), 0o600)
	slot := filepath.Join(root, "g27")
	os.MkdirAll(slot, 0o700)
	for _, c := range []struct {
		name, from string
		plan       Plan
		ok         bool
	}{
		{"a masked dir inside the bind source", engine, Plan{Mask: []string{engine}}, false},
		{"a part of the guarded home inside the bind source", ssh, Plan{Guarded: []string{home}}, false},
		{"nothing guarded inside the bind source", other, Plan{Guarded: []string{home}, Mask: []string{engine}}, true},
	} {
		plan := c.plan
		plan.Slot, plan.TmpfsMB, plan.Binds = slot, 16, []Bind{{Src: src, Dst: "nm"}}
		plan.Argv, plan.Env, plan.Verdict = []string{"sh", "-c", `cat nm/sub/token; echo; touch nm/w 2>/dev/null && echo WROTE; echo RAN`}, []string{"PATH=/usr/bin:/bin"}, "v"
		s, err := bindRun(t, c.from, sub, &plan)
		if c.ok {
			if err != nil || !strings.Contains(s, `"started":true`) || !strings.Contains(s, "OTHER") || strings.Contains(s, "WROTE") || !strings.Contains(s, "RAN") {
				t.Fatalf("%s: %v %s", c.name, err, s)
			}
			continue
		}
		if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %v %s", c.name, err, s)
		}
	}
}

// Review round 21 (P1): another filesystem below a mask (a tmpfs vault
// below a masked directory) is masked on its own: a part of it bound
// below a kept directory, or a kept alias of it, fails closed, for a
// mandatory and for a sensitive mask.
func TestNamespaceMaskSubmountAliasFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	engine, keepIn, alias := filepath.Join(root, "engine"), filepath.Join(root, "keepdir"), filepath.Join(root, "alias")
	vault := filepath.Join(engine, "vault")
	for _, d := range []string{vault, filepath.Join(keepIn, "sub"), alias} {
		os.MkdirAll(d, 0o700)
	}
	slot := filepath.Join(root, "g28")
	os.MkdirAll(slot, 0o700)
	vaultOps := []string{"tmpfs", vault, "file", filepath.Join(vault, "k", "token"), "LEAK-vault"}
	for _, c := range []struct {
		name, dst string
		keep      []string
	}{
		{"a part of the vault bound below a kept dir", filepath.Join(keepIn, "sub"), []string{keepIn}},
		{"a kept alias of a part of the vault", alias, []string{alias}},
	} {
		for kind, masks := range map[string]Plan{"mandatory": {Mask: []string{engine}}, "sensitive": {SensitiveMasks: []string{engine}}} {
			plan := masks
			plan.Slot, plan.TmpfsMB, plan.Keep = slot, 16, c.keep
			plan.Argv, plan.Env, plan.Verdict = []string{"sh", "-c", `cat "$D/token"; echo; echo RAN`}, []string{"PATH=/usr/bin:/bin", "D=" + c.dst}, "v"
			s, err := mountRun(t, &plan, append(slices.Clone(vaultOps), "bind", filepath.Join(vault, "k"), c.dst)...)
			if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
				t.Fatalf("%s (%s mask): %v %s", c.name, kind, err, s)
			}
		}
	}
}

// Review round 21 (P2-1): a Plan.Binds destination is made and opened
// from the slot one component at a time, never through a symlink: a
// symlink in the slot (an L1 slot, where the job's files stay) pointing
// out of it, as the destination or on the way to it, fails the sandbox
// closed, and nothing is made or bound outside the slot.
func TestNamespaceBindDestinationSymlinkFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	src, outside := filepath.Join(root, "src"), filepath.Join(root, "outside")
	for _, d := range []string{src, outside} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(src, "token"), []byte("SRC"), 0o600)
	for i, dst := range []string{"nm", "nm/x"} {
		slot := filepath.Join(root, "g29-"+strconv.Itoa(i))
		os.MkdirAll(slot, 0o700)
		if err := os.Symlink(outside, filepath.Join(slot, "nm")); err != nil {
			t.Fatal(err)
		}
		o, s := runPlan(t, &Plan{Slot: slot, TmpfsMB: 0, Binds: []Bind{{Src: src, Dst: dst}},
			Argv: []string{"sh", "-c", `echo RAN`}, Env: []string{"PATH=/usr/bin:/bin"}, Verdict: "v"})
		if o.Started || o.WrapperError == "" || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %+v %q", dst, o, s)
		}
		if ents, _ := os.ReadDir(outside); len(ents) != 0 {
			t.Fatalf("%s: made outside the slot: %v", dst, ents)
		}
	}
}

// Review round 21 (P2-2): a mask path is masked only when it cannot be
// opened or is an empty directory: a readable file or a FIFO fails at
// once (never blocking), as does a directory with anything in it.
func TestAssertMaskedRefusesFilesAndFIFOs(t *testing.T) {
	root := t.TempDir()
	file, fifo, empty, full := filepath.Join(root, "file"), filepath.Join(root, "fifo"), filepath.Join(root, "empty"), filepath.Join(root, "full")
	os.WriteFile(file, []byte("x"), 0o600)
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(empty, 0o700)
	os.MkdirAll(full, 0o700)
	os.WriteFile(filepath.Join(full, "x"), nil, 0o600)
	for _, c := range []struct {
		p  string
		ok bool
	}{
		{file, false}, {fifo, false}, {full, false}, {empty, true}, {filepath.Join(root, "missing"), true}, {filepath.Join(file, "below"), true},
	} {
		done := make(chan error, 1)
		go func() { _, err := assertMasked([]string{c.p}); done <- err }()
		select {
		case err := <-done:
			if (err == nil) != c.ok {
				t.Errorf("%s: %v, want masked %v", c.p, err, c.ok)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: blocked", c.p)
		}
	}
	if os.Getuid() != 0 {
		os.Chmod(full, 0)
		defer os.Chmod(full, 0o700)
		if p, err := assertMasked([]string{full}); err != nil {
			t.Fatalf("an unreadable directory: %s %v", p, err)
		}
	}
}

// Review round 22 (P1): a mount made before the sandbox that shows a
// mask's files elsewhere, outside the slot, kept paths and shields (a
// bind of a part of a filesystem below a masked directory, or a bind of
// the masked directory's parent), fails the sandbox closed, for a
// mandatory and for a sensitive mask; with no such mount it runs, the
// mask unreadable.
func TestNamespaceExternalMaskSubmountAliasFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	parent := filepath.Join(root, "parent")
	engine := filepath.Join(parent, "engine")
	vault, outside, palias := filepath.Join(engine, "vault"), filepath.Join(root, "outside"), filepath.Join(root, "palias")
	for _, d := range []string{vault, outside, palias} {
		os.MkdirAll(d, 0o700)
	}
	slot := filepath.Join(root, "g30")
	os.MkdirAll(slot, 0o700)
	vaultOps := []string{"tmpfs", vault, "file", filepath.Join(vault, "k", "token"), "LEAK-vault"}
	script := `cat "$O/token" "$P/engine/vault/k/token" "$E/vault/k/token" 2>/dev/null; echo; echo RAN`
	for _, c := range []struct {
		name string
		ops  []string
		ok   bool
	}{
		{"a part of the vault bound outside", []string{"bind", filepath.Join(vault, "k"), outside}, false},
		{"the masked directory's parent bound elsewhere", []string{"bind", parent, palias}, false},
		{"no alias", nil, true},
	} {
		for kind, masks := range map[string]Plan{"mandatory": {Mask: []string{engine}}, "sensitive": {SensitiveMasks: []string{engine}}} {
			plan := masks
			plan.Slot, plan.TmpfsMB = slot, 16
			plan.Argv, plan.Env, plan.Verdict = []string{"sh", "-c", script}, []string{"PATH=/usr/bin:/bin", "O=" + outside, "P=" + palias, "E=" + engine}, "v"
			s, err := mountRun(t, &plan, append(slices.Clone(vaultOps), c.ops...)...)
			if c.ok {
				if err != nil || !strings.Contains(s, `"started":true`) || strings.Contains(s, "LEAK") || !strings.Contains(s, "RAN") {
					t.Fatalf("%s (%s mask): %v %s", c.name, kind, err, s)
				}
				continue
			}
			if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
				t.Fatalf("%s (%s mask): %v %s", c.name, kind, err, s)
			}
		}
	}
}

// Review round 23 (P1-1): a sensitive mask that is a regular file is
// hidden behind an unlinked empty stub: the sandbox runs, the file empty
// to the gate; a bind of that file elsewhere fails it closed.
func TestNamespaceSensitiveFileMaskAliasFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	creds := filepath.Join(root, "creds")
	token, outside := filepath.Join(creds, "token"), filepath.Join(root, "outside-token")
	os.MkdirAll(creds, 0o700)
	os.WriteFile(token, []byte("LEAK-token"), 0o600)
	slot := filepath.Join(root, "g31")
	os.MkdirAll(slot, 0o700)
	for _, c := range []struct {
		name string
		ops  []string
		ok   bool
	}{
		{"masked, no alias", []string{"file", outside, "PLAIN"}, true},
		{"the file bound elsewhere", []string{"file", outside, "", "bind", token, outside}, false},
	} {
		plan := &Plan{Slot: slot, TmpfsMB: 16, SensitiveMasks: []string{token},
			Argv: []string{"sh", "-c", `cat "$T" "$O" 2>/dev/null; echo; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "T=" + token, "O=" + outside}, Verdict: "v"}
		s, err := mountRun(t, plan, c.ops...)
		if c.ok {
			if err != nil || !strings.Contains(s, `"started":true`) || strings.Contains(s, "LEAK") || !strings.Contains(s, "PLAIN") || !strings.Contains(s, "RAN") {
				t.Fatalf("%s: %v %s", c.name, err, s)
			}
			continue
		}
		if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %v %s", c.name, err, s)
		}
	}
}

// Review round 23 (P1-2): an optional mask the sandbox mounts (one holding
// no needed path) bound elsewhere, outside the slot, kept paths and
// shields, fails the sandbox closed; one left unmasked because it holds
// a kept path or the slot (needed) is not checked, and the sandbox runs.
func TestNamespaceOptionalMaskAliasFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	opt, outside := filepath.Join(root, "opt"), filepath.Join(root, "outside")
	for _, d := range []string{opt, outside} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(opt, "token"), []byte("OPT-TOKEN"), 0o600)
	for i, c := range []struct {
		name     string
		keep     []string
		slotIn   bool
		ok       bool
		readable bool
	}{
		{"masked, bound elsewhere", nil, false, false, false},
		{"kept (left unmasked)", []string{opt}, false, true, true},
		{"holding the slot (left unmasked)", nil, true, true, true},
	} {
		slot := filepath.Join(root, "g32-"+strconv.Itoa(i))
		if c.slotIn {
			slot = filepath.Join(opt, "g32")
		}
		os.MkdirAll(slot, 0o700)
		plan := &Plan{Slot: slot, TmpfsMB: 16, OptionalMasks: []string{opt}, Keep: c.keep,
			Argv: []string{"sh", "-c", `cat "$O/token"; echo; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "O=" + outside}, Verdict: "v"}
		s, err := mountRun(t, plan, "bind", opt, outside)
		if c.ok {
			if err != nil || !strings.Contains(s, `"started":true`) || strings.Contains(s, "OPT-TOKEN") != c.readable || !strings.Contains(s, "RAN") {
				t.Fatalf("%s: %v %s", c.name, err, s)
			}
			continue
		}
		if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "OPT-TOKEN") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %v %s", c.name, err, s)
		}
	}
}

// Review rounds 23 (P1-3) and 24 (P1): a mandatory mask behind a mode-0000
// directory, bound elsewhere, fails the sandbox closed; with no alias it
// runs. Under mount-run the helper is root in its user namespace
// (CAP_DAC_OVERRIDE over our files) and reaches through the mode-0000
// directory: the mask is mounted as usual and the alias refused as any
// other. A helper that cannot reach it fails closed before any mount:
// TestPreflightUnreachableMandatoryMaskFailsClosed.
func TestNamespaceUnreachableMaskAliasFailsClosed(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	locked, exposed := filepath.Join(root, "locked"), filepath.Join(root, "exposed")
	inner := filepath.Join(locked, "inner")
	for _, d := range []string{inner, exposed} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(inner, "token"), []byte("LEAK-locked"), 0o600)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	slot := filepath.Join(root, "g33")
	os.MkdirAll(slot, 0o700)
	for _, c := range []struct {
		name string
		ops  []string
		ok   bool
	}{
		{"no alias", nil, true},
		{"bound elsewhere", []string{"bind", inner, exposed}, false},
	} {
		plan := &Plan{Slot: slot, TmpfsMB: 16, Mask: []string{inner},
			Argv: []string{"sh", "-c", `cat "$E/token" "$I/token" 2>/dev/null; echo; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "E=" + exposed, "I=" + inner}, Verdict: "v"}
		s, err := mountRun(t, plan, c.ops...)
		if c.ok {
			if err != nil || !strings.Contains(s, `"started":true`) || strings.Contains(s, "LEAK") || !strings.Contains(s, "RAN") {
				t.Fatalf("%s: %v %s", c.name, err, s)
			}
			continue
		}
		if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %v %s", c.name, err, s)
		}
	}
}

// Review round 23 (P1-2): the optional masks checked for aliases are the
// ones maskOptional mounts: not one holding a needed path, not one not
// there; each with the mounts below it.
func TestOptionalMaskIDsHonorNeeded(t *testing.T) {
	root := t.TempDir()
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	for _, d := range []string{a, filepath.Join(b, "slot")} {
		os.MkdirAll(d, 0o700)
	}
	ids, err := optionalMaskIDs([]string{a, b, filepath.Join(root, "missing")}, []string{filepath.Join(b, "slot")})
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0].Path != a || ids[0].SBDev == "" {
		t.Fatalf("ids %+v", ids)
	}
}

// Review round 24 (P1): a mandatory mask the helper cannot reach (behind a
// mode-0000 directory, spelled directly or through a symlink) fails the
// sandbox closed before any mount: resolveMasks and preflight return
// ErrMount wrapping the permission error.
func TestPreflightUnreachableMandatoryMaskFailsClosed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("run as a normal user: as root nothing is unreachable")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	inner := filepath.Join(locked, "inner")
	os.MkdirAll(inner, 0o700)
	link := filepath.Join(root, "mlink")
	if err := os.Symlink(inner, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	slot := filepath.Join(root, "slot")
	os.MkdirAll(slot, 0o700)
	for _, mask := range []string{inner, link} {
		if _, _, err := resolveMasks([]string{mask}); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("resolveMasks %s: %v, want a permission error", mask, err)
		}
		pre, code, err := preflight(&Plan{Slot: slot, Mask: []string{mask}}, slot, nil, "")
		if code != ErrMount || !errors.Is(err, os.ErrPermission) || pre.held != nil {
			t.Fatalf("preflight %s: %q %v (held %v)", mask, code, err, pre.held)
		}
	}
}

// TestPreflightUnreachableSensitiveMaskFailsClosed: a sensitive mask (a
// credential file, a socket) not reachable (EACCES on the way), named
// directly or through a link into a mode-0000 directory, fails preflight
// (ErrMount) holding nothing; one not there, a dangling link, or one below
// a regular file (ENOTDIR) is left.
func TestPreflightUnreachableSensitiveMaskFailsClosed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("run as a normal user: as root nothing is unreachable")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	os.MkdirAll(locked, 0o700)
	secret := filepath.Join(locked, "token")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "slink")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(root, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(root, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	slot := filepath.Join(root, "slot")
	os.MkdirAll(slot, 0o700)
	for _, m := range []string{secret, link} {
		if _, _, err := resolveSensitive([]string{m}); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("resolveSensitive %s: %v, want a permission error", m, err)
		}
		pre, code, err := preflight(&Plan{Slot: slot, SensitiveMasks: []string{m}}, slot, nil, "")
		if code != ErrMount || !errors.Is(err, os.ErrPermission) || pre.held != nil {
			t.Fatalf("preflight %s: %q %v (held %v)", m, code, err, pre.held)
		}
	}
	mount, check, err := resolveSensitive([]string{filepath.Join(root, "absent"), dangling, filepath.Join(plain, "below"), plain})
	if err != nil || !slices.Equal(mount, []string{plain}) || !slices.Contains(check, dangling) {
		t.Fatalf("missing ones: %v %v %v", mount, check, err)
	}
}

// Review round 26 (P1-1): a host bind outside the slot and kept paths
// that shows a shielded directory (the L1 gates' root, a sibling gate's
// slot, the home) is refused (ErrForbidden) before the gate runs, and
// nothing of it is read; one showing a kept path of a shield (put back
// there anyway), or nothing shielded, does not stop it.
func TestNamespaceRefusesShieldBindAlias(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	gate := filepath.Join(root, "l1", "spawn-node", "gate")
	slot, sibling := filepath.Join(gate, "g01"), filepath.Join(gate, "g02")
	home := filepath.Join(root, "home")
	tool, other, pub := filepath.Join(home, "tool"), filepath.Join(root, "other"), filepath.Join(root, "pub")
	for _, d := range []string{slot, sibling, tool, other, pub} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(sibling, "token"), []byte("LEAK-sibling"), 0o600)
	os.WriteFile(filepath.Join(gate, "token"), []byte("LEAK-gate"), 0o600)
	os.WriteFile(filepath.Join(home, "token"), []byte("LEAK-home"), 0o600)
	os.WriteFile(filepath.Join(tool, "token"), []byte("TOOL"), 0o600)
	os.WriteFile(filepath.Join(other, "token"), []byte("OTHER"), 0o600)
	for name, c := range map[string]struct {
		src, want string
		ok        bool
	}{
		"a sibling slot":          {sibling, "", false},
		"the L1 gates' root":      {gate, "", false},
		"the shielded home":       {home, "", false},
		"a kept path of a shield": {tool, "TOOL", true},
		"nothing shielded":        {other, "OTHER", true},
	} {
		plan := Plan{Slot: slot, TmpfsMB: 16, Shields: []string{gate, home}, Guarded: []string{gate, home}, Keep: []string{tool},
			Argv: []string{"sh", "-c", `cat "$P/token"; echo; echo RAN`}, Env: []string{"PATH=/usr/bin:/bin", "P=" + pub}, Verdict: "v"}
		s, err := bindRun(t, c.src, pub, &plan)
		if c.ok {
			if err != nil || !strings.Contains(s, `"started":true`) || !strings.Contains(s, c.want) || !strings.Contains(s, "RAN") {
				t.Fatalf("%s: %v %s", name, err, s)
			}
			continue
		}
		if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
			t.Fatalf("%s: %v %s", name, err, s)
		}
	}
}

// Review round 27 (P1-2): /dev/shm is hidden as a shield is (privateShm):
// a host bind showing it elsewhere is refused (ErrForbidden) before the
// gate runs, nothing of it read; with no such bind the gate runs with its
// private /dev/shm.
func TestNamespaceRefusesShmBindAlias(t *testing.T) {
	userNamespacesWork(t)
	shm := shmDir()
	if shm == "" {
		t.Skip("no /dev/shm")
	}
	token := filepath.Join(shm, "spawn-shm-alias-"+strconv.Itoa(os.Getpid()))
	if err := os.WriteFile(token, []byte("LEAK-shm"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(token) })
	root := t.TempDir()
	slot, pub, other := filepath.Join(root, "g31"), filepath.Join(root, "pub"), filepath.Join(root, "other")
	for _, d := range []string{slot, pub, other} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(other, filepath.Base(token)), []byte("OTHER"), 0o600)
	plan := func() *Plan {
		return &Plan{Slot: slot, TmpfsMB: 16, Verdict: "v",
			Argv: []string{"sh", "-c", `cat "$P/$N" "$S/$N" 2>/dev/null; echo; echo RAN`},
			Env:  []string{"PATH=/usr/bin:/bin", "P=" + pub, "S=" + shm, "N=" + filepath.Base(token)}}
	}
	s, err := bindRun(t, shm, pub, plan())
	if err != nil || !strings.Contains(s, `"wrapper_error":"`+ErrForbidden+`"`) || strings.Contains(s, "LEAK") || strings.Contains(s, "RAN") {
		t.Fatalf("/dev/shm shown at %s: %v %s", pub, err, s)
	}
	s, err = bindRun(t, other, pub, plan())
	if err != nil || !strings.Contains(s, `"started":true`) || !strings.Contains(s, "OTHER") || strings.Contains(s, "LEAK") || !strings.Contains(s, "RAN") {
		t.Fatalf("an unrelated bind: %v %s", err, s)
	}
}
