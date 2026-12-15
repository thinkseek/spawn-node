package executor

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/internal/targetcache"
	"github.com/thinkseek/spawn-node/mirror"
	"github.com/thinkseek/spawn-node/sandbox"
)

const prewarmTimeout = 15 * time.Minute

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func (e *Executor) toolchainID() string {
	if e.cfg.Syncer == nil {
		return e.cfg.Env.Toolchain
	}
	if t := e.cfg.Syncer.Holds()["toolchain"]; t != "" {
		return t
	}
	return e.cfg.Env.Toolchain
}
func (e *Executor) gateTargetSeed(ctx context.Context, m *mirror.Mirror, base, cargoHome, rustup, slotDir string) (string, string) {
	if e.cfg.GateTargetCache == "" || m == nil || m.Dir == "" {
		return "", ""
	}
	parts := make([][]byte, 2)
	for i, name := range []string{"Cargo.lock", "Cargo.toml"} {
		var err error
		if parts[i], err = gitShowBounded(ctx, e.cfg.Git, m.Dir, base+":"+name); err != nil {
			return "", ""
		}
	}
	key, ok := targetcache.KeyFromBytes(parts[0], parts[1], e.toolchainID())
	if !ok {
		return "", ""
	}
	if targetcache.Has(e.cfg.GateTargetCache, key) {
		return targetcache.EntryDir(e.cfg.GateTargetCache, key), filepath.Join(slotDir, "target-seed")
	}
	e.prewarm.submit(prewarmReq{key: key, base: base, m: m, cargoHome: cargoHome, rustup: rustup, path: e.cfg.Path, git: e.cfg.Git})
	return "", ""
}
func (e *Executor) Close() {
	if e.prewarm != nil {
		e.prewarm.close()
	}
}

func gitCmd(ctx context.Context, git, path, dir string, args ...string) *exec.Cmd {
	if git == "" {
		git = "git"
	}
	cmd := exec.CommandContext(ctx, git, args...)
	cmd.Dir = dir
	cmd.Env = []string{"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C", "PATH=" + path, "HOME=" + dir}
	return cmd
}
func gitShowBounded(ctx context.Context, git, dir, spec string) ([]byte, error) {
	cmd := gitCmd(ctx, git, "", "", "-C", dir, "show", spec)
	r, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	b, _ := io.ReadAll(io.LimitReader(r, targetcache.MaxManifestBytes+1))
	_, _ = io.Copy(io.Discard, r)
	if err := cmd.Wait(); err != nil || len(b) > targetcache.MaxManifestBytes {
		return nil, errors.New("git show failed")
	}
	return b, nil
}

type prewarmReq struct {
	key, base, cargoHome, rustup, path, git string
	m                                       *mirror.Mirror
}
type gatePrewarm struct {
	e        *Executor
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	closed   bool
	inflight map[string]bool
	sem      chan struct{}
	wg       sync.WaitGroup
}

func newGatePrewarm(e *Executor) *gatePrewarm {
	ctx, cancel := context.WithCancel(context.Background())
	return &gatePrewarm{e: e, ctx: ctx, cancel: cancel, inflight: map[string]bool{}, sem: make(chan struct{}, 1)}
}
func (p *gatePrewarm) submit(r prewarmReq) {
	p.mu.Lock()
	if p.closed || p.ctx.Err() != nil || p.inflight[r.key] {
		p.mu.Unlock()
		return
	}
	p.inflight[r.key] = true
	p.wg.Add(1)
	p.mu.Unlock()
	go func() {
		defer p.wg.Done()
		defer func() {
			p.mu.Lock()
			delete(p.inflight, r.key)
			p.mu.Unlock()
		}()
		select {
		case p.sem <- struct{}{}:
		case <-p.ctx.Done():
			return
		}
		defer func() { <-p.sem }()
		if p.ctx.Err() == nil {
			p.exec(r)
		}
	}()
}
func (p *gatePrewarm) close() {
	p.mu.Lock()
	p.closed = true
	p.cancel()
	p.mu.Unlock()
	p.wg.Wait()
}
func (p *gatePrewarm) exec(r prewarmReq) {
	defer func() { _ = recover() }()
	root := p.e.cfg.GateTargetCache
	if root == "" || targetcache.Has(root, r.key) {
		return
	}
	bwrap, err := sandbox.LookPath("bwrap", []string{"PATH=" + r.path})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(p.ctx, prewarmTimeout)
	defer cancel()
	work, err := os.MkdirTemp("", "sn-tc-")
	must(err)
	defer targetcache.RemoveTreeForced(work)
	ws := filepath.Join(work, "ws")
	for _, d := range []string{"home", "tmp"} {
		must(os.Mkdir(filepath.Join(work, d), 0o700))
	}
	if cmd := gitCmd(ctx, r.git, r.path, work, "clone", "--quiet", "--shared", "--no-checkout", r.m.Dir, ws); cmd.Run() != nil {
		return
	}
	if cmd := gitCmd(ctx, r.git, r.path, ws, "checkout", "--quiet", "--detach", r.base); cmd.Run() != nil {
		return
	}
	must(os.MkdirAll(root, 0o755))
	stage, err := os.MkdirTemp(root, ".stage-")
	must(err)
	defer targetcache.RemoveTreeForced(stage)
	argv := []string{bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
		"--unshare-pid", "--unshare-net", "--die-with-parent", "--new-session", "--clearenv",
		"--bind", work, work, "--bind", filepath.Join(work, "tmp"), "/tmp", "--dir", "/tmp/cargo-home"}
	for _, name := range []string{"registry", "git"} {
		src := filepath.Join(r.cargoHome, name)
		if fi, err := os.Stat(src); err == nil && fi.IsDir() {
			argv = append(argv, "--ro-bind", src, "/tmp/cargo-home/"+name)
		}
	}
	env := [][2]string{{"HOME", filepath.Join(work, "home")}, {"PATH", r.path}, {"TMPDIR", filepath.Join(work, "tmp")},
		{"CARGO_HOME", "/tmp/cargo-home"}, {"CARGO_NET_OFFLINE", "true"}, {"RUSTUP_HOME", r.rustup}, {"LANG", "C.UTF-8"}}
	var envv []string
	for _, kv := range env {
		if kv[1] != "" {
			envv = append(envv, kv[0]+"="+kv[1])
			argv = append(argv, "--setenv", kv[0], kv[1])
		}
	}
	if sandbox.CheckZeroDatabaseEnv(envv) != nil {
		return
	}
	argv = append(argv, "--chdir", ws, "--", "cargo", "test", "--workspace", "--no-run", "--locked")
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{}
	must(cmd.Run())
	must(targetcache.Prepare3pRO(filepath.Join(ws, "target"), stage, ws))
	_ = os.WriteFile(filepath.Join(stage, ".manifest-key"), []byte(r.key+"\n"), 0o644)
	_, _ = targetcache.CommitStaged(root, r.key, stage)
}
