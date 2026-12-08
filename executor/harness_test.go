package executor

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/sandbox"
	nodesync "github.com/thinkseek/spawn-node/sync"
	"github.com/thinkseek/spawn-node/watchdog"
)

const (
	fixtureDir     = "../testdata/node-protocol-v1"
	goldenScenario = "191e8f57890fd35474a61e33b8876130b98c63388e00d05e7b4a36f4eb4e4707"
	controllerID   = "cccccccccccccccccccccccccccccccccccccccc"
	jobID          = "gate-0123456789ab-k3x9q2ma"
)

type probe struct {
	mu       sync.Mutex
	shmem    int64
	slotUsed int64
	slotSize int64
}

func (p *probe) Shmem() (int64, error) { p.mu.Lock(); defer p.mu.Unlock(); return p.shmem, nil }
func (p *probe) Slot(int, string) (int64, int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	size := p.slotSize
	if size <= 0 {
		size = 1
	}
	return p.slotUsed, size, nil
}
func (p *probe) set(v int64) { p.mu.Lock(); p.shmem = v; p.mu.Unlock() }
func (p *probe) setSlot(used, size int64) {
	p.mu.Lock()
	p.slotUsed, p.slotSize = used, size
	p.mu.Unlock()
}

type harness struct {
	t        *testing.T
	gw       *fakegw.Gateway
	exec     *Executor
	repo     *testrepo.Repo
	baseline proto.ArtifactURL
	delta    proto.ArtifactURL
	probe    *probe
	wd       *watchdog.Watchdog
	results  string
	syncer   *nodesync.Syncer
	logs     *strings.Builder
}

var fixedNow = time.Unix(1_795_600_000, 0)

func newHarness(t *testing.T) *harness {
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
	f := &artifacts.Fetcher{Store: store, Gateway: g, Signer: &fakegw.Signer{Key: node}, Primary: primary.Public().(ed25519.PublicKey),
		Sleep: func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil }}
	sy, err := nodesync.New(nodesync.Config{Root: root, Store: store, Fetcher: f, Static: map[string]string{"pg": "16"}})
	if err != nil {
		t.Fatal(err)
	}
	pr := &probe{shmem: 1 << 30}
	wd := watchdog.New(pr)
	wd.Baseline()
	logs := &strings.Builder{}
	var lmu sync.Mutex
	e, err := New(Config{
		Root: root, WorkRoot: root, Store: store, Fetcher: f, Syncer: sy, Launcher: sandbox.Direct{},
		Budget: watchdog.NewBudget(65536), Watchdog: wd, StateDir: filepath.Join(root, "state"),
		Path: os.Getenv("PATH"), Home: root, GatePGBin: "/data00/spawn-toolchain/bin",
		Env:   result.Env{Host: "n252", Toolchain: "1.95.0", Node: "n252", Tier: "tmpfs-bwrap"},
		Grace: 2 * time.Second, Now: func() time.Time { return fixedNow },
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
		if v := gw.Violations(); len(v) != 0 {
			t.Errorf("violations: %v", v)
		}
		if t.Failed() {
			t.Logf("executor log:\n%s", logs.String())
		}
	})
	return h
}

func (h *harness) publish(role string, b []byte) proto.ArtifactURL {
	d := cas.SHA256Of(b).String()
	h.gw.PutArtifact(d, b)
	return proto.ArtifactURL{Role: role, Digest: d, Size: int64(len(b)), URL: "/node/v1/artifacts/" + d}
}

// fakeGate is a controller pack whose scripts/rsi/gate.sh replays a row.
type fakeGate struct {
	Exit    int     `json:"exit"`
	Kill    *int    `json:"kill_self"` // the gate kills itself with this signal
	Stdout  string  `json:"stdout"`
	Stderr  string  `json:"stderr"`
	Verdict *string `json:"verdict"`
	SleepS  int     `json:"sleep_s"`
}

const gateScript = `#!/bin/sh
d=c/fake
cat "$d/stdout"
cat "$d/stderr" >&2
if [ -f "$d/verdict" ]; then cp "$d/verdict" "$SPAWN_GATE_VERDICT"; fi
if [ -f "$d/sleep" ]; then sleep "$(cat "$d/sleep")"; fi
if [ -f "$d/kill" ]; then kill -"$(cat "$d/kill")" $$; fi
exit "$(cat "$d/exit")"
`

func (h *harness) controller(fg fakeGate, extra map[string]testrepo.File) proto.ArtifactURL {
	files, err := testrepo.FixtureTree(fixtureDir, "rsi/scenarios")
	if err != nil {
		h.t.Fatal(err)
	}
	files["scripts/rsi/gate.sh"] = testrepo.File{Body: gateScript, Exec: true}
	files["fake/stdout"] = testrepo.File{Body: fg.Stdout}
	files["fake/stderr"] = testrepo.File{Body: fg.Stderr}
	files["fake/exit"] = testrepo.File{Body: fmt.Sprint(fg.Exit)}
	if fg.Verdict != nil {
		files["fake/verdict"] = testrepo.File{Body: *fg.Verdict}
	}
	if fg.SleepS > 0 {
		files["fake/sleep"] = testrepo.File{Body: fmt.Sprint(fg.SleepS)}
	}
	if fg.Kill != nil {
		files["fake/kill"] = testrepo.File{Body: fmt.Sprint(*fg.Kill)}
	}
	for k, v := range extra {
		files[k] = v
	}
	return h.publish("controller_pack", testrepo.Pack(files))
}

func (h *harness) grant(epoch uint64, ctl proto.ArtifactURL, timeoutS int64, mod func(*proto.Grant)) *proto.Grant {
	in, _ := json.Marshal(map[string]any{"repo": "spawn", "base": h.repo.Base, "candidate": h.repo.Candidate,
		"controller": controllerID, "scenarios_sha256": goldenScenario, "scenario": nil})
	g := &proto.Grant{V: 1, JobID: jobID, LeaseEpoch: epoch, Kind: "gate", Attempt: 1,
		Cost: map[string]int64{"gate_sandbox": 1, "tmpfs_mb": 20480}, TimeoutS: timeoutS, Inputs: in,
		Env:          map[string]string{"SPAWN_GATE_JOBS": "8", "LANG": "C.UTF-8"},
		Requires:     map[string]string{"pg": "16"},
		ArtifactURLs: []proto.ArtifactURL{h.delta, h.baseline, ctl}}
	if mod != nil {
		mod(g)
	}
	return g
}

func (h *harness) dir(g *proto.Grant) string {
	return filepath.Join(h.results, fmt.Sprintf("%s.%d", g.JobID, g.LeaseEpoch))
}

func (h *harness) wait(j *Job) {
	h.t.Helper()
	select {
	case <-j.Done():
	case <-time.After(60 * time.Second):
		h.t.Fatal("job did not finish")
	}
}

// waitRunning waits until the gate printed its first output.
func (h *harness) waitRunning(j *Job, dir string) {
	h.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		fi, err := os.Stat(filepath.Join(dir, "stdout.head"))
		if j.Pgid() > 0 && err == nil && fi.Size() > 0 {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatal("gate never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (h *harness) read(g *proto.Grant) (meta, log string) {
	h.t.Helper()
	m, err := os.ReadFile(filepath.Join(h.dir(g), result.MetaFile))
	if err != nil {
		h.t.Fatalf("no meta.json: %v\n%s", err, h.logs.String())
	}
	l, err := os.ReadFile(filepath.Join(h.dir(g), "log"))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(m), string(l)
}
