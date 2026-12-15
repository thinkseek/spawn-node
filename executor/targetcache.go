package executor

import (
	"context"
	"errors"
	"fmt"
	"github.com/thinkseek/spawn-node/internal/targetcache"
	"github.com/thinkseek/spawn-node/mirror"
	"github.com/thinkseek/spawn-node/sandbox"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const prewarmTimeout = 15 * time.Minute

func (e *Executor) gateTargetSeed(ctx context.Context, m *mirror.Mirror, base, cargoHome, rustup, slotDir string) (string, string) {
	if e.cfg.GateTargetCache == "" || m == nil || m.Dir == "" {
		return "", ""
	}
	parts := make([][]byte, 2)
	for i, name := range []string{"Cargo.lock", "Cargo.toml"} {
		b, err := gitShowBounded(ctx, e.cfg.Git, e.cfg.Path, m.Dir, base+":"+name)
		if err != nil {
			return "", ""
		}
		parts[i] = b
	}
	tc := e.cfg.Env.Toolchain
	if e.cfg.Syncer != nil {
		if t := e.cfg.Syncer.Holds()["toolchain"]; t != "" {
			tc = t
		}
	}
	key, ok := targetcache.KeyFromBytes(parts[0], parts[1], tc)
	if !ok {
		return "", ""
	}
	if targetcache.Has(e.cfg.GateTargetCache, key) {
		return targetcache.EntryDir(e.cfg.GateTargetCache, key), filepath.Join(slotDir, "target-seed")
	}
	if e.prewarm != nil {
		e.prewarm.submit(prewarmReq{key: key, base: base, m: m, cargoHome: cargoHome, rustup: rustup})
	}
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
func gitShowBounded(ctx context.Context, git, path, dir, spec string) ([]byte, error) {
	cmd := gitCmd(ctx, git, path, "", "-C", dir, "show", spec)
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
	key, base, cargoHome, rustup string
	m                            *mirror.Mirror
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
		if p.ctx.Err() != nil {
			return
		}
		if err := p.exec(r); err != nil && p.ctx.Err() == nil && p.e.cfg.Logf != nil {
			p.e.cfg.Logf("gate target prewarm %s: %v", r.key, err)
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
func (p *gatePrewarm) exec(r prewarmReq) error {
	root := p.e.cfg.GateTargetCache
	if root == "" || targetcache.Has(root, r.key) {
		return nil
	}
	path := p.e.cfg.Path
	bwrap, err := sandbox.LookPath("bwrap", []string{"PATH=" + path})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(p.ctx, prewarmTimeout)
	defer cancel()
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp(root, ".prewarm-")
	if err != nil {
		return err
	}
	defer targetcache.RemoveTreeForced(work)
	for _, d := range []string{"home", "tmp"} {
		if err := os.Mkdir(filepath.Join(work, d), 0o700); err != nil {
			return err
		}
	}
	empty, emptyDir := filepath.Join(work, "empty"), filepath.Join(work, "empty.d")
	if err := os.WriteFile(empty, nil, 0o444); err != nil {
		return err
	}
	if err := os.Mkdir(emptyDir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(emptyDir, 0o555); err != nil {
		return err
	}
	_ = os.Chmod(empty, 0o444)
	ws := filepath.Join(work, "ws")
	if err := gitCmd(ctx, p.e.cfg.Git, path, work, "clone", "--quiet", "--shared", "--no-checkout", r.m.Dir, ws).Run(); err != nil {
		return fmt.Errorf("git clone: %w", err)
	}
	if err := gitCmd(ctx, p.e.cfg.Git, path, ws, "checkout", "--quiet", "--detach", r.base).Run(); err != nil {
		return fmt.Errorf("git checkout: %w", err)
	}
	stage, err := os.MkdirTemp(root, ".stage-")
	if err != nil {
		return err
	}
	defer targetcache.RemoveTreeForced(stage)
	argv := []string{bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
		"--unshare-pid", "--unshare-net", "--die-with-parent", "--new-session", "--clearenv"}
	for _, m := range p.prewarmMasks(work, r.rustup, r.cargoHome) {
		fi, err := os.Lstat(m)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		mask := empty
		if fi.IsDir() {
			mask = emptyDir
		}
		argv = append(argv, "--ro-bind", mask, m)
	}
	argv = append(argv, "--bind", work, work, "--bind", filepath.Join(work, "tmp"), "/tmp", "--dir", "/tmp/cargo-home")
	for _, name := range []string{"registry", "git"} {
		src := filepath.Join(r.cargoHome, name)
		if fi, err := os.Stat(src); err == nil && fi.IsDir() {
			argv = append(argv, "--ro-bind", src, "/tmp/cargo-home/"+name)
		}
	}
	src := filepath.Join(r.cargoHome, "config.toml")
	if fi, err := os.Stat(src); err == nil && fi.Mode().IsRegular() {
		argv = append(argv, "--ro-bind", src, "/tmp/cargo-home/config.toml")
	}
	cores := p.e.cfg.Cores
	if cores <= 0 {
		cores = runtime.NumCPU()
	}
	env := []string{
		"HOME=" + filepath.Join(work, "home"), "PATH=" + path, "TMPDIR=" + filepath.Join(work, "tmp"),
		"CARGO_HOME=/tmp/cargo-home", "CARGO_NET_OFFLINE=true", "RUSTUP_HOME=" + r.rustup,
		"LANG=C.UTF-8", "CARGO_BUILD_JOBS=" + strconv.Itoa(min(max(cores/4, 2), 16)),
	}
	var envv []string
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if v != "" {
			envv = append(envv, kv)
			argv = append(argv, "--setenv", k, v)
		}
	}
	if sandbox.CheckZeroDatabaseEnv(envv) != nil {
		return errors.New("targetcache: forbidden database environment")
	}
	argv = append(argv, "--chdir", ws, "--", "cargo", "test", "--workspace", "--no-run", "--locked")
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cargo test: %w", err)
	}
	if err := targetcache.Prepare3pRO(filepath.Join(ws, "target"), stage, ws); err != nil {
		return err
	}
	_, err = targetcache.CommitStaged(root, r.key, stage)
	return err
}
func (p *gatePrewarm) prewarmMasks(work, rustup, cargoHome string) []string {
	cfg := p.e.cfg
	var extra []string
	if cfg.ExtraMasks != nil {
		extra = cfg.ExtraMasks()
	}
	cands := append([]string{cfg.StateDir, cfg.AgentWorkRoot}, cfg.ForbidReadable...)
	cands = append(cands, gateSensitiveMasks(cfg.Home, os.Environ(), cfg.HerdrSocket, extra)...)
	protects := maskForms([]string{work, rustup, cargoHome})
	var out []string
	for _, m := range maskForms(cands) {
		if m != "/" && !slices.ContainsFunc(protects, func(pr string) bool { return pr != "" && sandbox.WithinDir(m, pr) }) {
			out = append(out, m)
		}
	}
	return out
}
func narrowMasks(masks []string, keep string) []string {
	out := masks[:0]
	for _, m := range masks {
		if !sandbox.WithinDir(m, keep) {
			out = append(out, m)
		}
	}
	return out
}
