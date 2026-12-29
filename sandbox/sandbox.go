// Package sandbox launches one job (section 9.2, Tier 1 `tmpfs-bwrap`,
// addendum 16).
//
// On Linux the daemon re-executes itself as `spawn-node sandbox-init` in a
// new user and mount namespace (CLONE_NEWUSER|CLONE_NEWNS, uid and gid
// mapped to themselves so the job stays a normal user and PostgreSQL agrees
// to start: F2; setgroups "deny"; its own process group; Pdeathsig SIGKILL;
// CAP_SYS_ADMIN and CAP_SETPCAP ambient for the helper only). The helper:
//
//  1. makes every mount private (MS_REC|MS_PRIVATE);
//  2. mounts the job's sized tmpfs (size=<cap>m,mode=0700,nosuid,nodev) on
//     the short slot path <work_root>/w/<slot>;
//  3. mounts an empty read-only tmpfs (MS_RDONLY|MS_NOSUID|MS_NODEV|
//     MS_NOEXEC, size=4k,mode=0000: "ro000") over every forbid_readable_path
//     and over $HOME/.spawn-node/state, then asserts with open() that each
//     is unreadable or empty, failing closed with
//     wrapper_error: forbidden_path_readable before one byte of candidate
//     code exists in the namespace. Never `bwrap --perms 0000`, which mounts
//     read-write and can be chmod-ed back open (addendum 16.4);
//  4. clears the ambient set (its children get no capability), populates
//     the slot (c/ controller pack, r.git restricted clone, t/, o/) and binds
//     web-deps/<W>/node_modules read-only;
//  5. drops every capability (bounding set, ambient, capset to zero) and
//     sets PR_SET_NO_NEW_PRIVS, verifies both from /proc/self/status, and
//     asserts the masks again without capabilities;
//  6. runs the gate as its child (inheriting nothing), waits, and reads the
//     verdict file (and the plan's HarvestDir) before the namespace — and
//     with it the tmpfs — ends; it reports them on a status pipe.
//
// Everywhere else (and in tests) the Direct launcher runs the same plan on
// a plain directory with no isolation at all; the daemon refuses it unless
// configured for it explicitly.
package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/untar"
	"github.com/thinkseek/spawn-node/mirror"
)

// Wrapper error codes the sandbox reports.
const (
	ErrMount     = "mount_failed"
	ErrForbidden = "forbidden_path_readable"
	ErrCapDrop   = "cap_drop_failed"
	ErrPopulate  = "populate_failed"
	ErrSandbox   = "sandbox_failed"
)

// ErrUnsupportedText explains why the namespace launcher is missing.
const ErrUnsupportedText = "sandbox: user and mount namespaces need Linux; only the Direct launcher (no isolation) runs here"

// MaxVerdict is the most of the verdict file read (one byte more marks it
// as over the cap).
const MaxVerdict = 64 << 10

// Untar unpacks the tar file Src into Dst (relative to the slot).
type Untar struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// Materialize unpacks a verified d6-cas-v1 spawn-tree-v1 digest from
// CASRoot (opened strictly read-only) into Dst (relative to the slot).
type Materialize struct {
	CASRoot string `json:"cas_root"`
	Tree    string `json:"tree"`
	Dst     string `json:"dst"`
}

// Clone is the job's restricted clone of the mirror.
type Clone struct {
	Git    string            `json:"git"`
	Mirror string            `json:"mirror"`
	Dst    string            `json:"dst"`
	Heads  map[string]string `json:"heads"`
}

// Bind is a read-only bind of Src onto Dst (relative to the slot).
type Bind struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// Plan is everything the helper does, decided by the daemon.
type Plan struct {
	Slot    string   `json:"slot"`     // absolute mount point
	TmpfsMB int64    `json:"tmpfs_mb"` // the outer tmpfs cap; 0: the slot is an L1 directory, no tmpfs
	Mask    []string `json:"mask"`     // directories: ro000 + assertion
	// OptionalMasks are paths hidden if they exist when the sandbox is
	// made: each resolved then (a symlink's target as of that moment), a
	// directory behind an empty ro000 tmpfs, anything else (a file, a
	// socket) behind an empty read-only file. One that holds the slot or a
	// Keep path is not masked whole (a gate needs what is below it).
	OptionalMasks []string `json:"optional_masks,omitempty"`
	// SensitiveMasks are paths hidden as optional masks are, but without
	// exception (credentials, spawn-hc's sockets, engine homes): each is
	// resolved before any shield is mounted, masked and asserted however
	// it lies, and a slot or Keep path over or under one fails the
	// sandbox closed.
	SensitiveMasks []string `json:"sensitive_masks,omitempty"`
	// Guarded are paths no Keep path may be or hold (the node's home,
	// CARGO_HOME in it, the shield roots): checked again by the sandbox,
	// by path and by identity, when it starts.
	Guarded []string `json:"guarded,omitempty"`
	// Shields are directories (the node's home, the temporary and runtime
	// directories) each hidden whole behind an empty read-only tmpfs: of
	// it only the way to the slot and the Keep paths is put back, each
	// symlink met in it made again as it is and each one's real directory
	// or file bound back at its real path. Anything made in it later stays
	// hidden.
	Shields []string `json:"shields,omitempty"`
	// Keep are the paths the gate reads (its mirror, CAS root, toolchain,
	// PATH): never hidden by Shield or an optional mask.
	Keep        []string      `json:"keep,omitempty"`
	Mkdirs      []string      `json:"mkdirs"` // relative to the slot
	Untar       []Untar       `json:"untar"`
	Materialize []Materialize `json:"materialize,omitempty"`
	Clone       *Clone        `json:"clone,omitempty"`
	Binds       []Bind        `json:"binds"`
	Argv        []string      `json:"argv"`
	Env         []string      `json:"env"`
	Dir         string        `json:"dir"`     // relative to the slot; "" is the slot
	Verdict     string        `json:"verdict"` // relative to the slot
	// HarvestDir is a directory in the slot (relative to it; "" none) whose
	// files the helper reports in Outcome.Harvest as the gate ends, before
	// the slot's tmpfs ends with the namespace (ReadHarvestDir's limits).
	HarvestDir string `json:"harvest_dir,omitempty"`
}

// Validate checks the plan's shape (all relative paths stay in the slot).
func (p *Plan) Validate() error {
	if !filepath.IsAbs(p.Slot) || filepath.Clean(p.Slot) != p.Slot {
		return fmt.Errorf("plan: slot %q", p.Slot)
	}
	if p.TmpfsMB < 0 {
		return fmt.Errorf("plan: tmpfs_mb %d", p.TmpfsMB)
	}
	if err := CheckZeroDatabaseEnv(p.Env); err != nil {
		return err
	}
	rel := []string{p.Verdict}
	rel = append(rel, p.Mkdirs...)
	for _, u := range p.Untar {
		rel = append(rel, u.Dst)
	}
	for _, m := range p.Materialize {
		if !filepath.IsAbs(m.CASRoot) || filepath.Clean(m.CASRoot) != m.CASRoot || m.CASRoot == "/" {
			return fmt.Errorf("plan: cas_root %q", m.CASRoot)
		}
		if _, err := d6cas.ParseDigest(m.Tree); err != nil {
			return fmt.Errorf("plan: tree %q: %w", m.Tree, err)
		}
		rel = append(rel, m.Dst)
	}
	for _, b := range p.Binds {
		rel = append(rel, b.Dst)
	}
	if p.Clone != nil {
		rel = append(rel, p.Clone.Dst)
	}
	if p.Dir != "" {
		rel = append(rel, p.Dir)
	}
	if p.HarvestDir != "" {
		rel = append(rel, p.HarvestDir)
	}
	for _, r := range rel {
		if !mirror.ValidRelDir(r) {
			return fmt.Errorf("plan: path %q leaves the slot", r)
		}
	}
	for _, m := range p.Mask {
		if !filepath.IsAbs(m) || filepath.Clean(m) != m || m == "/" {
			return fmt.Errorf("plan: mask %q", m)
		}
	}
	for _, m := range append(slices.Clone(p.OptionalMasks), p.SensitiveMasks...) {
		if !filepath.IsAbs(m) || filepath.Clean(m) != m || m == "/" {
			return fmt.Errorf("plan: optional mask %q", m)
		}
	}
	for _, g := range p.Guarded {
		if !filepath.IsAbs(g) || filepath.Clean(g) != g {
			return fmt.Errorf("plan: guarded %q", g)
		}
	}
	for _, k := range p.Keep {
		if !filepath.IsAbs(k) || filepath.Clean(k) != k {
			return fmt.Errorf("plan: keep %q", k)
		}
	}
	for _, sh := range p.Shields {
		if !filepath.IsAbs(sh) || filepath.Clean(sh) != sh || sh == "/" {
			return fmt.Errorf("plan: shield %q", sh)
		}
		for _, k := range append([]string{p.Slot}, p.Keep...) {
			if WithinDir(k, sh) {
				return fmt.Errorf("plan: shield %q is %q or below it", sh, k)
			}
		}
	}
	if len(p.Argv) == 0 {
		return errors.New("plan: no argv")
	}
	return nil
}

func (p *Plan) at(rel string) string { return filepath.Join(p.Slot, filepath.FromSlash(rel)) }

// Outcome is what the job's run established.
type Outcome struct {
	Started      bool   `json:"started"`
	ExitCode     *int   `json:"exit_code,omitempty"`
	Signal       *int   `json:"signal,omitempty"`
	Verdict      []byte `json:"verdict,omitempty"`
	HasVerdict   bool   `json:"has_verdict"`
	WrapperError string `json:"wrapper_error,omitempty"`
	Detail       string `json:"detail,omitempty"`
	// Harvest is what the helper read of the plan's HarvestDir as the gate
	// ended (see ReadHarvestDir); nil when it held nothing to report.
	Harvest map[string][]byte `json:"harvest,omitempty"`
}

// Launcher starts plans.
type Launcher interface {
	Start(ctx context.Context, plan *Plan, stdout, stderr io.Writer) (*Process, error)
	// Isolated reports a real sandbox (namespace, tmpfs, masks).
	Isolated() bool
}

// Process is a launched plan. Its Pid is the leader of its process group.
type Process struct {
	mu   sync.Mutex
	pid  int
	done chan struct{}
	out  Outcome
}

func newProcess() *Process { return &Process{done: make(chan struct{})} }

// Pid is the group leader (0 before it exists).
func (p *Process) Pid() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pid
}

func (p *Process) setPid(pid int) {
	p.mu.Lock()
	p.pid = pid
	p.mu.Unlock()
}

// Done is closed when the whole group's leader has been reaped and the
// outcome is known.
func (p *Process) Done() <-chan struct{} { return p.done }

// Outcome is valid after Done.
func (p *Process) Outcome() Outcome {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out
}

func (p *Process) finish(o Outcome) {
	p.mu.Lock()
	p.out = o
	p.mu.Unlock()
	close(p.done)
}

// populate fills the slot: directories, unpacked tars, the clone. Binds are
// the caller's (they need mount on Linux).
func populate(ctx context.Context, p *Plan) error {
	for _, d := range p.Mkdirs {
		if err := os.MkdirAll(p.at(d), 0o700); err != nil {
			return err
		}
	}
	for _, u := range p.Untar {
		dst := p.at(u.Dst)
		if err := os.MkdirAll(dst, 0o700); err != nil {
			return err
		}
		f, err := os.Open(u.Src)
		if err != nil {
			return err
		}
		err = untar.Extract(f, dst, untar.Options{MaxBytes: 1 << 30})
		f.Close()
		if err != nil {
			return err
		}
	}
	for _, mat := range p.Materialize {
		if err := ctx.Err(); err != nil {
			return err
		}
		treeDigest, err := d6cas.ParseDigest(mat.Tree)
		if err != nil {
			return err
		}
		store, err := d6cas.OpenReadOnly(mat.CASRoot)
		if err != nil {
			return err
		}
		dst := p.at(mat.Dst)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if _, err := store.MaterializeTree(treeDigest, dst); err != nil {
			return err
		}
	}
	if c := p.Clone; c != nil {
		m := &mirror.Mirror{Dir: c.Mirror, Git: c.Git}
		if m.Git == "" {
			m.Git = "git"
		}
		if err := m.CloneTo(ctx, p.at(c.Dst), c.Heads); err != nil {
			return err
		}
	}
	return nil
}

// LookPath finds name in the PATH of env (not the daemon's own PATH).
func LookPath(name string, env []string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	path := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = v
		}
	}
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			continue
		}
		f := filepath.Join(dir, name)
		if fi, err := os.Stat(f); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return f, nil
		}
	}
	return "", fmt.Errorf("%s: not found in the job's PATH", name)
}

// CheckZeroDatabaseEnv rejects database credential variables (*DATABASE_URL*,
// PGPASSWORD, PGPASSFILE) in job environments without ever printing values.
func CheckZeroDatabaseEnv(env []string) error {
	for _, entry := range env {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		upper := strings.ToUpper(k)
		if strings.Contains(upper, "DATABASE_URL") || upper == "PGPASSWORD" || upper == "PGPASSFILE" {
			return fmt.Errorf("plan: forbidden database environment variable %q", k)
		}
	}
	return nil
}

// readVerdict reads at most MaxVerdict+1 bytes from a plain regular verdict file
// at rel below root without following symlinks at any component or blocking on
// special files; one byte over the cap marks the verdict as over the cap and is
// rejected.
func readVerdict(root, rel string) ([]byte, bool) {
	f, err := openVerdictRegular(root, rel)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxVerdict+1))
	if err != nil || len(b) > MaxVerdict {
		return nil, false
	}
	return b, true
}

// waitOutcome turns a child's wait status into exit code or signal.
func waitOutcome(cmd *exec.Cmd, err error) Outcome {
	o := Outcome{Started: true}
	if cmd.ProcessState == nil {
		o.WrapperError, o.Detail = ErrSandbox, fmt.Sprint(err)
		return o
	}
	if sig, ok := signalOf(cmd.ProcessState); ok {
		o.Signal = &sig
		return o
	}
	c := cmd.ProcessState.ExitCode()
	o.ExitCode = &c
	return o
}

// Direct runs plans with no isolation: no namespace, no tmpfs, no mask.
// For tests and development hosts only.
type Direct struct{}

// Isolated is false.
func (Direct) Isolated() bool { return false }

// Start populates the slot directory and starts argv as the leader of a
// new process group.
func (Direct) Start(ctx context.Context, plan *Plan, stdout, stderr io.Writer) (*Process, error) {
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	p := newProcess()
	if err := os.MkdirAll(plan.Slot, 0o700); err != nil {
		return nil, err
	}
	if err := populate(ctx, plan); err != nil {
		go p.finish(Outcome{WrapperError: ErrPopulate, Detail: err.Error()})
		return p, nil
	}
	for _, b := range plan.Binds {
		if err := os.MkdirAll(filepath.Dir(plan.at(b.Dst)), 0o700); err != nil {
			return nil, err
		}
		if err := os.Symlink(b.Src, plan.at(b.Dst)); err != nil {
			go p.finish(Outcome{WrapperError: ErrPopulate, Detail: err.Error()})
			return p, nil
		}
	}
	argv0, err := LookPath(plan.Argv[0], plan.Env)
	if err != nil {
		go p.finish(Outcome{WrapperError: ErrSandbox, Detail: err.Error()})
		return p, nil
	}
	cmd := exec.Command(argv0, plan.Argv[1:]...)
	cmd.Args[0] = plan.Argv[0]
	cmd.Env = plan.Env
	cmd.Dir = plan.Slot
	if plan.Dir != "" {
		cmd.Dir = plan.at(plan.Dir)
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.SysProcAttr = groupAttr()
	cmd.WaitDelay = waitDelay
	if err := cmd.Start(); err != nil {
		go p.finish(Outcome{WrapperError: ErrSandbox, Detail: err.Error()})
		return p, nil
	}
	p.setPid(cmd.Process.Pid)
	go func() {
		err := cmd.Wait()
		o := waitOutcome(cmd, err)
		o.Verdict, o.HasVerdict = readVerdict(plan.Slot, plan.Verdict)
		p.finish(o)
	}()
	return p, nil
}

// parseStatus reads the helper's status lines; the last one that parses
// wins (a helper killed mid-run leaves only "started").
func parseStatus(b []byte) (Outcome, bool) {
	var last Outcome
	ok := false
	for _, line := range bytes.Split(b, []byte("\n")) {
		var o Outcome
		if len(bytes.TrimSpace(line)) > 0 && json.Unmarshal(line, &o) == nil {
			last, ok = o, true
		}
	}
	return last, ok
}

// WithinDir reports p is dir or below it (both clean and absolute).
func WithinDir(dir, p string) bool {
	return p == dir || dir == "/" || strings.HasPrefix(p, dir+"/")
}
