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
// cannot be chmod-ed open, every capability dropped, no_new_privs, the gate
// as a child, and the verdict read before the namespace ends.
func TestNamespaceSandbox(t *testing.T) {
	userNamespacesWork(t)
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
		`printf '{"v":1,"verdict":"accepted"}\n' > o/verdict`,
		`exit 0`,
	}, "\n")
	plan := &Plan{
		Slot: slot, TmpfsMB: 64, Mask: []string{secret, state, filepath.Join(root, "missing")},
		Mkdirs: []string{"o", "t"}, Argv: []string{"sh", "-c", script},
		Env:     []string{"PATH=/usr/bin:/bin", "SLOT=" + slot, "SECRET=" + secret, "STATE=" + state},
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
	pidDir := filepath.Join(root, "pids")
	for _, d := range []string{slot, pidDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pidFile := filepath.Join(pidDir, "detached.pid")
	script := `setsid sleep 300 </dev/null >/dev/null 2>&1 &
echo $! > "` + pidFile + `"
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
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read detached pid: %v", err)
	}
	dpid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || dpid <= 1 {
		t.Fatalf("invalid detached pid %q: %v", string(raw), err)
	}
	if syscall.Kill(dpid, 0) == nil {
		_ = syscall.Kill(dpid, syscall.SIGKILL)
		t.Fatalf("setsid descendant %d survived sandbox helper exit", dpid)
	}
}
