package executor

import (
	"context"
	"errors"
	"fmt"
	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/internal/targetcache"
	"github.com/thinkseek/spawn-node/mirror"
	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/tiers"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const prewarmTimeout = 15 * time.Minute

// cargoHomeKeepSubdirs are the only CARGO_HOME entries a gate or prewarm
// may read or bind; credentials and everything else stay masked even when
// CARGO_HOME is a custom directory outside the node's home.
var cargoHomeKeepSubdirs = []string{"bin", "registry", "git", "config.toml"}

func (e *Executor) gateTargetSeed(ctx context.Context, m *mirror.Mirror, base, cargoHome, rustup, slotDir string) (string, string) {
	if e.cfg.GateTargetCache == "" || m == nil || m.Dir == "" {
		return "", ""
	}
	path, _, _, git := e.GatePaths()
	parts := make([][]byte, 2)
	for i, name := range []string{"Cargo.lock", "Cargo.toml"} {
		b, err := gitShowBounded(ctx, git, path, m.Dir, base+":"+name)
		if err != nil {
			return "", ""
		}
		parts[i] = b
	}
	tc := e.toolchainVersion()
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
	path, _, _, git := p.e.GatePaths()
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
	if err := gitCmd(ctx, git, path, work, "clone", "--quiet", "--shared", "--no-checkout", r.m.Dir, ws).Run(); err != nil {
		return fmt.Errorf("git clone: %w", err)
	}
	if err := gitCmd(ctx, git, path, ws, "checkout", "--quiet", "--detach", r.base).Run(); err != nil {
		return fmt.Errorf("git checkout: %w", err)
	}
	stage, err := os.MkdirTemp(root, ".stage-")
	if err != nil {
		return err
	}
	defer targetcache.RemoveTreeForced(stage)
	argv, err := p.prewarmArgv(bwrap, work, empty, emptyDir, path, r.rustup, r.cargoHome)
	if err != nil {
		return err
	}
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
func (p *gatePrewarm) prewarmArgv(bwrap, work, empty, emptyDir, path, rustup, cargoHome string) ([]string, error) {
	argv := []string{bwrap, "--ro-bind", "/", "/", "--dev", "/dev",
		"--ro-bind", emptyDir, "/dev/shm", "--remount-ro", "/dev",
		"--proc", "/proc", "--unshare-pid", "--unshare-ipc", "--unshare-net",
		"--die-with-parent", "--new-session", "--clearenv"}
	for _, m := range p.prewarmMasks(work, rustup, cargoHome) {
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
		src := filepath.Join(cargoHome, name)
		if fi, err := os.Stat(src); err == nil && fi.IsDir() {
			argv = append(argv, "--ro-bind", src, "/tmp/cargo-home/"+name)
		}
	}
	src := filepath.Join(cargoHome, "config.toml")
	if fi, err := os.Stat(src); err == nil && fi.Mode().IsRegular() {
		argv = append(argv, "--ro-bind", src, "/tmp/cargo-home/config.toml")
	}
	cores := max(p.e.cfg.Cores, runtime.NumCPU())
	env := []string{"HOME=" + filepath.Join(work, "home"), "PATH=" + path, "TMPDIR=" + filepath.Join(work, "tmp"), "CARGO_HOME=/tmp/cargo-home", "CARGO_NET_OFFLINE=true", "RUSTUP_HOME=" + rustup, "LANG=C.UTF-8", "CARGO_BUILD_JOBS=" + strconv.Itoa(min(max(cores/4, 2), 16))}
	if sandbox.CheckZeroDatabaseEnv(env) != nil {
		return nil, errors.New("targetcache: forbidden database environment")
	}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if v != "" {
			argv = append(argv, "--setenv", k, v)
		}
	}
	return append(argv, "--chdir", filepath.Join(work, "ws"), "--", "cargo", "test", "--workspace", "--no-run", "--locked"), nil
}

func (p *gatePrewarm) prewarmMasks(work, rustup, cargoHome string) []string {
	cfg := p.e.cfg
	var extra []string
	if cfg.ExtraMasks != nil {
		extra = cfg.ExtraMasks()
	}
	env := os.Environ()
	sensitive := append([]string{cfg.StateDir, cfg.AgentWorkRoot}, cfg.ForbidReadable...)
	sensitive = append(sensitive, gateSensitiveMasks(cfg.Home, env, cfg.HerdrSocket, extra)...)
	sensitive = append(sensitive, nodeRootMaskPaths(cfg.Root)...)
	sensitive = append(sensitive, maskForms(customGuardianWorkdirs(cfg))...)
	if p.e != nil {
		sensitive = append(sensitive, p.e.guardianWorkdirMasks()...)
	}
	sensitive = append(sensitive, agentexec.KeepMaskDirs(cfg.KeepAgentSocket, cfg.Home, env)...)
	if cfg.WorkRoot != "" {
		sensitive = append(sensitive, filepath.Join(cfg.WorkRoot, "w"))
	}
	if cfg.Tiers != nil {
		if roots := cfg.Tiers.L1Roots(); len(roots) > 0 {
			gate, agent := tiers.JobDirPaths(roots)
			sensitive = append(sensitive, gate...)
			sensitive = append(sensitive, agent...)
		}
	}
	if former := p.e.FormerRoots(); len(former) > 0 {
		gate, agent := tiers.JobDirPaths(former)
		sensitive = append(sensitive, gate...)
		sensitive = append(sensitive, agent...)
	}
	if cargoHome != "" {
		if abs, err := filepath.Abs(cargoHome); err == nil {
			cargoHome = abs
		}
		// Custom CARGO_HOME / syncer registry homes live outside ~/.cargo:
		// mask their credentials too, while protectCands below only protects
		// the subpaths prewarm's bwrap actually binds.
		sensitive = append(sensitive,
			filepath.Join(cargoHome, "credentials"),
			filepath.Join(cargoHome, "credentials.toml"))
	}
	optional := gateOptionalMasks(env)
	// Protect only the cargoHome subpaths the prewarm bwrap actually needs
	// (PATH's bin, the registry/git caches and config.toml), never
	// cargoHome whole: otherwise ~/.cargo/credentials* masks are dropped
	// when cargoHome is $HOME/.cargo.
	protectCands := []string{work, rustup}
	for _, sub := range cargoHomeKeepSubdirs {
		if cargoHome != "" {
			protectCands = append(protectCands, filepath.Join(cargoHome, sub))
		}
	}
	protects := maskForms(protectCands)
	seen := map[string]bool{}
	var out []string
	add := func(m string) {
		if m != "" && m != "/" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	var addSiblings func(dir string, depth int)
	addSiblings = func(dir string, depth int) {
		if depth > 64 {
			return
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			child := filepath.Join(dir, e.Name())
			fi, err := os.Lstat(child)
			if err != nil {
				continue
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				// Mask what the link resolves to: a masked target left
				// the sibling reachable through its symlink.
				real, rerr := filepath.EvalSymlinks(child)
				if rerr != nil || real == "" {
					continue
				}
				rfi, rerr := os.Lstat(real)
				if rerr != nil || rfi.Mode()&os.ModeSymlink != 0 {
					continue
				}
				child, fi = real, rfi
			}
			if slices.ContainsFunc(protects, func(pr string) bool { return pr != "" && pr == child }) {
				continue
			}
			if slices.ContainsFunc(protects, func(pr string) bool { return pr != "" && sandbox.WithinDir(child, pr) }) {
				if fi.IsDir() {
					addSiblings(child, depth+1)
				}
				continue
			}
			add(child)
		}
	}
	process := func(cands []string, expandAncestor bool) {
		for _, m := range maskForms(cands) {
			if m == "" || m == "/" {
				continue
			}
			if slices.ContainsFunc(protects, func(pr string) bool { return pr != "" && sandbox.WithinDir(pr, m) }) {
				continue
			}
			if slices.ContainsFunc(protects, func(pr string) bool { return pr != "" && sandbox.WithinDir(m, pr) }) {
				if expandAncestor {
					addSiblings(m, 0)
				}
				continue
			}
			add(m)
		}
	}
	process(sensitive, true)
	process(optional, false)
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) < len(out[j])
		}
		return out[i] < out[j]
	})
	var pruned []string
	for _, m := range out {
		if !slices.ContainsFunc(pruned, func(q string) bool { return sandbox.WithinDir(q, m) }) {
			pruned = append(pruned, m)
		}
	}
	return pruned
}
