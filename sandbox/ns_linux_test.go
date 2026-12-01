//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary act as `spawn-node sandbox-init`.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "sandbox-init" {
		os.Exit(RunInit())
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
		`[ "$(readlink /proc/self/ns/ipc)" = "$HOSTIPC" ] && echo LEAK-ipc-namespace`,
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
	for _, want := range []string{"CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1"} {
		if !strings.Contains(s, want) {
			t.Errorf("job status lacks %q", want)
		}
	}
	// Nothing leaked to the host: the slot is an empty directory again.
	if ents, _ := os.ReadDir(slot); len(ents) != 0 {
		t.Errorf("slot not empty on the host: %v", ents)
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
	// read-only inside the gate.
	script := `setsid sleep 300 </dev/null >/dev/null 2>&1 &
echo "detached $!"
printf '{"v":1,"verdict":"accepted"}\n' > o/verdict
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
	select {
	case <-p.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("helper hung")
	}
	o := p.Outcome()
	if o.WrapperError != "" || o.ExitCode == nil || *o.ExitCode != 0 {
		t.Fatalf("unexpected outcome: %+v stderr=%s", o, errb.String())
	}
	raw, ok := strings.CutPrefix(strings.TrimSpace(out.String()), "detached ")
	if !ok {
		t.Fatalf("no detached pid on stdout: %q", out.String())
	}
	dpid, err := strconv.Atoi(raw)
	if err != nil || dpid <= 1 {
		t.Fatalf("invalid detached pid %q: %v", string(raw), err)
	}
	if syscall.Kill(dpid, 0) == nil {
		_ = syscall.Kill(dpid, syscall.SIGKILL)
		t.Fatalf("setsid descendant %d survived sandbox helper exit", dpid)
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
	script := strings.Join([]string{
		`echo kept > "$SLOT/kept" && echo SLOT-OK`,
		`echo x > "$SIBLING/leak" 2>/dev/null && echo LEAK-sibling`,
		`echo x > "$ROOTDIR/leak" 2>/dev/null && echo LEAK-parent`,
		`[ -w /dev/shm ] && echo x > /dev/shm/spawn-leak-$$ 2>/dev/null && echo LEAK-shm && rm -f /dev/shm/spawn-leak-$$`,
		`printf '{"v":1,"verdict":"accepted"}\n' > o/verdict`,
	}, "\n")
	plan := &Plan{
		Slot: slot, TmpfsMB: 0, Mkdirs: []string{"o"}, Argv: []string{"sh", "-c", script},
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
	if !strings.Contains(s, "SLOT-OK") || strings.Contains(s, "LEAK") {
		t.Fatalf("writes: %q", s)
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

// Review round 12 (P1-3): a credential file in MaskFiles reads empty and
// cannot be written inside the sandbox (a missing one passes), the empty
// file's source is gone from the slot, and the host file is untouched; a
// MaskFiles entry that is a directory fails the job closed.
func TestNamespaceMaskFiles(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	slot := filepath.Join(root, "g02")
	os.MkdirAll(slot, 0o700)
	netrc := filepath.Join(root, "home", ".netrc")
	os.MkdirAll(filepath.Dir(netrc), 0o700)
	os.WriteFile(netrc, []byte("machine x password LEAK"), 0o600)
	script := `cat "$NETRC"; echo "size=$(wc -c <"$NETRC")"; ( echo x >"$NETRC" ) 2>/dev/null && echo LEAK-writable; ls -A "$SLOT"; echo RAN`
	run := func(files []string) (Outcome, string) {
		plan := &Plan{Slot: slot, TmpfsMB: 16, MaskFiles: files, Argv: []string{"sh", "-c", script},
			Env: []string{"PATH=/usr/bin:/bin", "NETRC=" + netrc, "SLOT=" + slot}, Verdict: "v"}
		exe, _ := os.Executable()
		var out bytes.Buffer
		p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &out)
		if err != nil {
			t.Fatal(err)
		}
		<-p.Done()
		return p.Outcome(), out.String()
	}
	o, s := run([]string{netrc, filepath.Join(root, "home", ".git-credentials")})
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "size=0") || strings.Contains(s, ".spawn-node-mask-empty") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
	if b, _ := os.ReadFile(netrc); string(b) != "machine x password LEAK" {
		t.Fatalf("host file changed: %q", b)
	}
	if o, s := run([]string{filepath.Dir(netrc)}); o.WrapperError != ErrMount || o.Started || strings.Contains(s, "RAN") {
		t.Fatalf("a directory as a mask file: %+v %q", o, s)
	}
}
