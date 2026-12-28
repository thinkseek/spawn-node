package heartbeat

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

type testProc struct {
	pid  int
	done chan struct{}
	mu   sync.Mutex
	code int
}

func startProc(cmd *exec.Cmd) (*testProc, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &testProc{pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			code = -1
		}
		p.mu.Lock()
		p.code = code
		p.mu.Unlock()
		close(p.done)
	}()
	return p, nil
}

func (p *testProc) Pgid() int             { return p.pid }
func (p *testProc) Done() <-chan struct{} { return p.done }
func (p *testProc) ExitCode() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.code
}

// shRunner runs every granted job as `sh -c script` in its own process
// group, with RESULT_DIR set to the job's result directory.
type shRunner struct {
	script string
	mu     sync.Mutex
	jobs   map[string]*testProc
}

func (r *shRunner) Start(g *proto.Grant, dir string) (leases.Job, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	cmd := exec.Command("sh", "-c", r.script)
	cmd.Env = append(os.Environ(), "RESULT_DIR="+dir)
	p, err := startProc(cmd)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.jobs == nil {
		r.jobs = map[string]*testProc{}
	}
	r.jobs[g.JobID] = p
	return p, nil
}

func (r *shRunner) job(id string) *testProc {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jobs[id]
}

type harness struct {
	t       *testing.T
	gw      *fakegw.Gateway
	gateway *transport.Gateway
	node    ed25519.PrivateKey
	nodeID  string
	state   string
	results string
	mgr     *leases.Manager
	loop    *Loop
	runner  *shRunner
}

type opts struct {
	script  string
	grace   time.Duration
	wallNow func() time.Time
	bootID  string
	dir     string // reuse a state root (a restart)
	node    ed25519.PrivateKey
	gw      *fakegw.Gateway
	cfg     func(*Config)
}

func newHarness(t *testing.T, o opts) *harness {
	t.Helper()
	if o.grace == 0 {
		o.grace = 300 * time.Millisecond
	}
	if o.bootID == "" {
		o.bootID = "0000000000000001" + "8796a5b4c3d2e1f0"
	}
	if o.dir == "" {
		o.dir = t.TempDir()
	}
	if o.node == nil {
		_, o.node, _ = ed25519.GenerateKey(nil)
	}
	if o.gw == nil {
		_, primary, _ := ed25519.GenerateKey(nil)
		o.gw = fakegw.New(primary)
	}
	o.gw.AddNode(o.node.Public().(ed25519.PublicKey))
	srv := httptest.NewServer(o.gw)
	t.Cleanup(srv.Close)
	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, gw: o.gw, gateway: g, node: o.node, nodeID: proto.KeyID(o.node.Public().(ed25519.PublicKey)),
		state: filepath.Join(o.dir, "state"), results: filepath.Join(o.dir, "results")}
	if err := os.MkdirAll(h.state, 0o700); err != nil {
		t.Fatal(err)
	}
	var loop *Loop
	notify := func(e string) {
		if loop != nil {
			loop.Notify(e)
		}
	}
	h.mgr, err = leases.Open(h.state, h.results, leases.Options{Grace: o.grace, Edge: notify, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.mgr.Close)
	if o.script != "" {
		h.runner = &shRunner{script: o.script}
	}
	cfg := Config{
		Gateway: g, Key: o.node, BootID: o.bootID, Primary: o.gw.Primary.Public().(ed25519.PublicKey),
		CellID: "c0", Spec: []byte(`{"v":1,"name":"t","cell_id":"c0"}`),
		Pools:        proto.Pools{{Name: "gate_sandbox", Free: 4, Total: 4}, {Name: "batch_cpu", Free: 16, Total: 16}},
		TmpfsTotalMB: 65536, Leases: h.mgr, WallNow: o.wallNow,
		Rand:        rand.New(rand.NewPCG(1, 2)),
		MinNextBeat: 10 * time.Millisecond, EdgeSpacing: 100 * time.Millisecond, Timeout: 2 * time.Second,
		Logf: t.Logf,
	}
	if h.runner != nil {
		cfg.Runner = h.runner
	}
	if o.cfg != nil {
		o.cfg(&cfg)
	}
	loop, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.loop = loop
	t.Cleanup(func() {
		if v := h.gw.Violations(); len(v) != 0 {
			t.Errorf("the node sent requests the gateway refuses: %v", v)
		}
	})
	return h
}

// grant is a signed grant for this node.
func (h *harness) grant(job string, epoch uint64, extra string) proto.SignedGrant {
	b := []byte(fmt.Sprintf(`{"v":1,"job_id":%q,"lease_epoch":%d,"node_id":%q,"kind":"gate","expires_ms":%d,"attempt":1,"cost":{"gate_sandbox":1,"tmpfs_mb":20480},"timeout_s":7200%s}`,
		job, epoch, h.nodeID, h.loop.tsMs()+60_000, extra))
	return h.gw.SignGrant(b)
}

func eventually(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for: %s", within, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
