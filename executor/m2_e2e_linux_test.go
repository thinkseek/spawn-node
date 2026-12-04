//go:build linux

package executor

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/sandbox"
	nodesync "github.com/thinkseek/spawn-node/sync"
	"github.com/thinkseek/spawn-node/watchdog"
)

// TestMain lets the executor test binary re-exec itself as `sandbox-init`.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == sandbox.MountProbeHelper {
		os.Exit(sandbox.RunMountProbe())
	}
	if len(os.Args) > 1 && os.Args[1] == "sandbox-init" {
		os.Exit(sandbox.RunInit())
	}
	os.Exit(m.Run())
}

func requireNamespaceAndBwrap(t *testing.T) string {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("must run as non-root user to test ro000 capability drop")
	}
	nsCmd := exec.Command("/bin/true")
	nsCmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
	}
	if err := nsCmd.Run(); err != nil {
		t.Skipf("user/mount namespaces unavailable: %v", err)
	}
	// clone alone can succeed where mount(2) inside the namespace is denied
	// (locked-down CI hosts); require the real mount capability the
	// bwrap/sandbox jobs need. Skip only on the environmental denial; an
	// unexpected probe error is a defect and fails the test.
	if err := sandbox.ProbeUnprivilegedMount(); err != nil {
		if errors.Is(err, sandbox.ErrUnprivilegedMountDenied) {
			t.Skipf("unprivileged mounts unavailable: %v", err)
		}
		t.Fatalf("sandbox mount probe failed unexpectedly: %v", err)
	}
	for _, cand := range []string{"/data00/spawn-toolchain/m2/bin/bwrap"} {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return cand
		}
	}
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap binary not found")
	}
	return bwrapPath
}

func newNamespaceExecutorHarness(t *testing.T, gatePath string, pgBin string, forbid []string) *harness {
	t.Helper()
	_, primary, _ := ed25519.GenerateKey(nil)
	_, node, _ := ed25519.GenerateKey(nil)
	gw := fakegw.New(primary)
	gw.AddNode(node.Public().(ed25519.PublicKey))
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(root) })
	store, err := cas.Open(filepath.Join(root, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	f := &artifacts.Fetcher{
		Store: store, Gateway: g, Signer: &fakegw.Signer{Key: node},
		Primary: primary.Public().(ed25519.PublicKey),
		Sleep:   func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil },
	}
	sy, err := nodesync.New(nodesync.Config{Root: root, Store: store, Fetcher: f, Static: map[string]string{"pg": "16"}})
	if err != nil {
		t.Fatal(err)
	}
	pr := &probe{shmem: 1 << 30}
	wd := watchdog.New(pr)
	_ = wd.Baseline()
	logs := &strings.Builder{}
	var lmu sync.Mutex
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Config{
		Root: root, WorkRoot: root, Store: store, Fetcher: f, Syncer: sy,
		Launcher: sandbox.Namespace{Exe: exe}, Budget: watchdog.NewBudget(65536), Watchdog: wd,
		StateDir: filepath.Join(root, "state"), ForbidReadable: forbid,
		Path: gatePath, Home: root, GatePGBin: pgBin, GateCapMB: 512,
		Env:   result.Env{Host: "n252", Toolchain: "1.95.0", Node: "n252", Tier: "tmpfs-bwrap"},
		Grace: 200 * time.Millisecond, Now: func() time.Time { return fixedNow },
		Logf: func(format string, a ...any) {
			lmu.Lock()
			fmt.Fprintf(logs, format+"\n", a...)
			lmu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := testrepo.Make(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	bb, err := r.Baseline(filepath.Join(tmp, "b.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := r.Delta(filepath.Join(tmp, "d.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, gw: gw, exec: e, repo: r, probe: pr, wd: wd, results: filepath.Join(root, "results"), syncer: sy, logs: logs}
	h.baseline = h.publish("baseline_bundle", bb)
	h.delta = h.publish("delta_bundle", db)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("executor log:\n%s", logs.String())
		}
	})
	return h
}

func makeTreeGrant(h *harness, epoch uint64, treeStr string, timeoutS int64) *proto.Grant {
	in, _ := json.Marshal(map[string]any{
		"repo":             "spawn",
		"base":             h.repo.Base,
		"candidate":        h.repo.Candidate,
		"controller":       controllerID,
		"controller_tree":  treeStr,
		"scenarios_sha256": goldenScenario,
		"scenario":         nil,
	})
	return &proto.Grant{
		V: 1, JobID: jobID, LeaseEpoch: epoch, Kind: "gate_shadow", Attempt: 1,
		Cost: map[string]int64{"gate_sandbox": 1, "tmpfs_mb": 512}, TimeoutS: timeoutS, Inputs: in,
		Env:          map[string]string{"SPAWN_GATE_JOBS": "4", "SPAWN_GATE_MIN_FREE_GB": "0", "LANG": "C.UTF-8"},
		Requires:     map[string]string{"pg": "16"},
		ArtifactURLs: []proto.ArtifactURL{h.delta, h.baseline},
	}
}

func TestM2RealBwrapControllerTreeEndToEnd(t *testing.T) {
	bwrapPath := requireNamespaceAndBwrap(t)
	secretDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(secretDir, "db.secret"), []byte("CANARY_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SPAWN_DATABASE_URL", "postgres://user:LEAK_CANARY@127.0.0.1/spawn")
	t.Setenv("PGPASSWORD", "LEAK_CANARY")

	gatePath := filepath.Dir(bwrapPath) + ":/data00/spawn-toolchain/bin:/usr/bin:/bin"
	h := newNamespaceExecutorHarness(t, gatePath, "/data00/spawn-toolchain/bin-m2-pg", []string{secretDir})

	files, err := testrepo.FixtureTree(fixtureDir, "rsi/scenarios")
	if err != nil {
		t.Fatal(err)
	}
	files["scripts/rsi/gate.sh"] = testrepo.File{
		Exec: true,
		Body: `#!/bin/sh
set -eu
cat "` + secretDir + `/db.secret" 2>/dev/null && exit 81
env | grep -E '^(.*DATABASE_URL|PGPASSWORD|PGPASSFILE)=' && exit 82
` + bwrapPath + ` --ro-bind / / --unshare-user --proc /proc --dev /dev --bind "$TMPDIR" /tmp -- sh -c '
  set -eu
  test -f c/web/pnpm-lock.yaml
  echo ok > /tmp/bwrap-ok
'
test "$(cat "$TMPDIR/bwrap-ok")" = "ok"
printf '{"v":1,"verdict":"accepted"}\n' > "$SPAWN_GATE_VERDICT"
`,
	}
	files["web/pnpm-lock.yaml"] = testrepo.File{Body: "lockfileVersion: '9.0'\n"}
	treeDigest := buildTestControllerTree(t, h.exec.cfg.Store.Root, files)

	g := makeTreeGrant(h, 1, treeDigest.String(), 30)
	jj, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	j := jj.(*Job)
	h.wait(j)
	meta, log := h.read(g)
	var decoded struct {
		ExitCode     *int    `json:"exit_code"`
		VerdictRaw   *string `json:"verdict_raw"`
		WrapperError string  `json:"wrapper_error"`
		TimedOut     bool    `json:"timed_out"`
		Inputs       struct {
			ScenariosSHA256 string `json:"scenarios_sha256"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal([]byte(meta), &decoded); err != nil {
		t.Fatalf("unmarshal meta: %v\nmeta=%s\nlog=%s", err, meta, log)
	}
	if decoded.ExitCode == nil || *decoded.ExitCode != 0 || decoded.WrapperError != "" || decoded.TimedOut {
		t.Fatalf("unexpected meta=%s\nlog=%s", meta, log)
	}
	if decoded.VerdictRaw == nil || !strings.Contains(*decoded.VerdictRaw, "accepted") || decoded.Inputs.ScenariosSHA256 != goldenScenario {
		t.Fatalf("unexpected verdict/scenarios in meta=%s", meta)
	}
	slot := filepath.Join(resolved(h.exec.cfg.WorkRoot), "w", "g00")
	if ents, _ := os.ReadDir(slot); len(ents) != 0 {
		t.Fatalf("host slot %s not empty after namespace exit: %v", slot, ents)
	}
}

func TestM2TimeoutAndCancelReapEphemeralPGAndBwrap(t *testing.T) {
	bwrapPath := requireNamespaceAndBwrap(t)
	gatePath := filepath.Dir(bwrapPath) + ":/data00/spawn-toolchain/bin:/usr/bin:/bin"

	t.Run("timeout_suppresses_decoy_verdict_and_reaps_bwrap", func(t *testing.T) {
		h := newNamespaceExecutorHarness(t, gatePath, "/data00/spawn-toolchain/bin-m2-pg", nil)
		files, err := testrepo.FixtureTree(fixtureDir, "rsi/scenarios")
		if err != nil {
			t.Fatal(err)
		}
		files["scripts/rsi/gate.sh"] = testrepo.File{
			Exec: true,
			Body: `#!/bin/sh
set -eu
setsid ` + bwrapPath + ` --ro-bind / / --unshare-user --proc /proc -- sleep 300 </dev/null >/dev/null 2>&1 &
echo "BWRAP_PID=$!"
printf '{"v":1,"verdict":"accepted"}\n' > "$SPAWN_GATE_VERDICT"
sleep 60
`,
		}
		treeDigest := buildTestControllerTree(t, h.exec.cfg.Store.Root, files)

		// The gate writes only its slot: the PID comes out on its stdout.
		// beforeRelease reads it itself when the poll below has not yet
		// (the log may have been built from stdout.head by then).
		var bwrapPID atomic.Int64
		var sawBeforeRelease bool
		var childAliveBeforeRelease bool
		var pidAtRelease int
		var jobDir string
		h.exec.beforeRelease = func(_ *Job) {
			sawBeforeRelease = true
			if bwrapPID.Load() <= 1 {
				if p, ok := gateLine(jobDir, "BWRAP_PID="); ok {
					n, _ := strconv.Atoi(p)
					bwrapPID.Store(int64(n))
				}
			}
			pidAtRelease = int(bwrapPID.Load())
			if pidAtRelease > 1 {
				childAliveBeforeRelease = syscall.Kill(pidAtRelease, 0) == nil
			}
		}

		g := makeTreeGrant(h, 2, treeDigest.String(), 2)
		jobDir = h.dir(g)
		jj, err := h.exec.Start(g, h.dir(g))
		if err != nil {
			t.Fatal(err)
		}
		j := jj.(*Job)
		if p, ok := awaitGateLine(h.dir(g), "BWRAP_PID=", j, 20*time.Second); ok {
			n, _ := strconv.Atoi(p)
			bwrapPID.Store(int64(n))
		}
		h.wait(j)
		meta, log := h.read(g)
		if pidAtRelease <= 1 {
			t.Fatalf("the bwrap PID was not known when the slot was released (%d): log=%s", pidAtRelease, log)
		}
		var decoded struct {
			VerdictRaw   *string `json:"verdict_raw"`
			TimedOut     bool    `json:"timed_out"`
			WrapperError string  `json:"wrapper_error"`
		}
		if err := json.Unmarshal([]byte(meta), &decoded); err != nil {
			t.Fatal(err)
		}
		if !decoded.TimedOut || decoded.VerdictRaw != nil || decoded.WrapperError != "" {
			t.Fatalf("expected timed_out with suppressed verdict, got meta=%s log=%s", meta, log)
		}
		if !sawBeforeRelease || childAliveBeforeRelease {
			t.Fatalf("detached bwrap child still alive before budget/slot release (saw=%v alive=%v)", sawBeforeRelease, childAliveBeforeRelease)
		}
	})

	t.Run("cancel_reaps_real_ephemeral_pg16", func(t *testing.T) {
		pgBin := "/data00/spawn-toolchain/bin-m2-pg"
		for _, bin := range []string{"initdb", "pg_ctl", "postgres"} {
			if fi, err := os.Stat(filepath.Join(pgBin, bin)); err != nil || fi.IsDir() {
				t.Skipf("PG16 binary %s missing", bin)
			}
		}
		h := newNamespaceExecutorHarness(t, gatePath, pgBin, nil)
		// ADR-012: keep the work root under short /tmp so nothing beneath
		// it (including UNIX sockets) inherits a long TMPDIR path.
		shortWork, serr := os.MkdirTemp("/tmp", "sn-m2-")
		if serr != nil {
			t.Fatal(serr)
		}
		t.Cleanup(func() { _ = cas.RemoveTree(shortWork) })
		h.exec.cfg.WorkRoot = shortWork

		files, err := testrepo.FixtureTree(fixtureDir, "rsi/scenarios")
		if err != nil {
			t.Fatal(err)
		}
		files["scripts/rsi/gate.sh"] = testrepo.File{
			Exec: true,
			Body: `#!/bin/sh
set -eu
mkdir -p "$TMPDIR/p" "$TMPDIR/s"
"$SPAWN_GATE_PG_BIN/initdb" -D "$TMPDIR/p" -U postgres --auth=trust -N -A trust >&2
if ! "$SPAWN_GATE_PG_BIN/pg_ctl" -D "$TMPDIR/p" -l "$TMPDIR/pg.log" -o "-k $TMPDIR/s -c listen_addresses=''" start >&2; then
  cat "$TMPDIR/pg.log" >&2 || true
  exit 1
fi
echo "PG_PID=$(head -n 1 "$TMPDIR/p/postmaster.pid")"
echo "PG_READY"
sleep 60
`,
		}
		treeDigest := buildTestControllerTree(t, h.exec.cfg.Store.Root, files)

		// The gate writes only its slot: the PID and readiness come out on
		// its stdout.
		var pgPIDSeen atomic.Int64
		var sawBeforeRelease bool
		var pgAliveBeforeRelease bool
		h.exec.beforeRelease = func(_ *Job) {
			sawBeforeRelease = true
			if p := int(pgPIDSeen.Load()); p > 1 {
				pgAliveBeforeRelease = syscall.Kill(p, 0) == nil
			}
		}

		g := makeTreeGrant(h, 3, treeDigest.String(), 30)
		jj, err := h.exec.Start(g, h.dir(g))
		if err != nil {
			t.Fatal(err)
		}
		j := jj.(*Job)
		if _, ok := awaitGateLine(h.dir(g), "PG_READY", j, 20*time.Second); !ok {
			select {
			case <-j.Done():
				meta, log := h.read(g)
				t.Fatalf("gate exited before PG16 became ready: meta=%s\nlog=%s", meta, log)
			default:
			}
			j.Cancel("timed_out")
			h.wait(j)
			t.Fatal("timed out waiting for ephemeral PG16 startup")
		}
		// PG_PID is printed before PG_READY.
		p, ok := awaitGateLine(h.dir(g), "PG_PID=", j, time.Second)
		pgPID, _ := strconv.Atoi(p)
		if !ok || pgPID <= 1 {
			j.Cancel("timed_out")
			h.wait(j)
			t.Fatalf("no postmaster PID on the gate's stdout (%q)", p)
		}
		pgPIDSeen.Store(int64(pgPID))

		j.Cancel(leases.KillFenced)
		h.wait(j)

		if !sawBeforeRelease || pgAliveBeforeRelease {
			t.Fatalf("ephemeral PG16 postmaster survived cancellation before slot release (saw=%v alive=%v)", sawBeforeRelease, pgAliveBeforeRelease)
		}
		if syscall.Kill(pgPID, 0) == nil {
			_ = syscall.Kill(pgPID, syscall.SIGKILL)
			t.Fatalf("ephemeral PG16 postmaster PID %d still alive after job finished", pgPID)
		}
	})
}

func TestM2SymlinkVerdictRejectedDeterministically(t *testing.T) {
	bwrapPath := requireNamespaceAndBwrap(t)
	gatePath := filepath.Dir(bwrapPath) + ":/data00/spawn-toolchain/bin:/usr/bin:/bin"
	h := newNamespaceExecutorHarness(t, gatePath, "/data00/spawn-toolchain/bin-m2-pg", nil)

	files, err := testrepo.FixtureTree(fixtureDir, "rsi/scenarios")
	if err != nil {
		t.Fatal(err)
	}
	files["scripts/rsi/gate.sh"] = testrepo.File{
		Exec: true,
		Body: `#!/bin/sh
set -eu
ln -s /etc/hostname "$SPAWN_GATE_VERDICT"
exit 0
`,
	}
	treeDigest := buildTestControllerTree(t, h.exec.cfg.Store.Root, files)
	g := makeTreeGrant(h, 4, treeDigest.String(), 30)
	jj, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(jj.(*Job))
	meta, _ := h.read(g)
	var decoded struct {
		ExitCode   *int    `json:"exit_code"`
		VerdictRaw *string `json:"verdict_raw"`
	}
	if err := json.Unmarshal([]byte(meta), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ExitCode == nil || *decoded.ExitCode != 0 || decoded.VerdictRaw != nil {
		t.Fatalf("symlink verdict should be suppressed deterministically, got meta=%s", meta)
	}
}

// gateLine finds a whole line starting with prefix in the gate's live
// stdout (<jobDir>/stdout.head) or, once the result's log is built from
// it, in <jobDir>/log, and returns the rest of it.
func gateLine(jobDir, prefix string) (string, bool) {
	for _, name := range []string{"stdout.head", "log"} {
		raw, err := os.ReadFile(filepath.Join(jobDir, name))
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for _, line := range lines[:len(lines)-1] { // whole lines only
			if rest, ok := strings.CutPrefix(line, prefix); ok {
				return strings.TrimSpace(rest), true
			}
		}
	}
	return "", false
}

// awaitGateLine waits (until the job ends or wait passes) for gateLine.
// The gate writes only its slot, so what a test needs of a running gate
// comes out on its stdout.
func awaitGateLine(jobDir, prefix string, j *Job, wait time.Duration) (string, bool) {
	deadline := time.Now().Add(wait)
	for {
		done := false // read once more after the job is seen ended
		select {
		case <-j.Done():
			done = true
		default:
		}
		if rest, ok := gateLine(jobDir, prefix); ok {
			return rest, true
		}
		if done || time.Now().After(deadline) {
			return "", false
		}
		time.Sleep(25 * time.Millisecond)
	}
}
