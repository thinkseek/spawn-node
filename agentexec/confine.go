package agentexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/thinkseek/spawn-node/sandbox"
)

// Confinement is how this node starts an agent engine. It is exactly one of
// Bwrap (a Linux node with the namespace sandbox: it may run unattended
// sessions) or Unconfined (a node without it: attended sessions only, which
// the control plane's `agent::eligible` alone routes here). A Bwrap node
// that cannot confine an engine refuses the grant; it never falls back to
// Unconfined (spawn-node#25).
type Confinement interface {
	// command returns the argv spawn-hc starts for s, or an error when this
	// node cannot start it as confined as it promises.
	command(s launchSpec) ([]string, error)
}

// launchSpec is what a confinement needs to know about one engine launch.
type launchSpec struct {
	Engine  string   // engine name (`claude`)
	Argv    []string // the engine's own argv
	Env     []string // the engine's environment (KEY=VALUE)
	Home    string   // the engine's HOME
	WorkDir string   // the granted work directory (read-write)
}

// Unconfined starts the engine as the node's user with no isolation: it can
// read whatever that user can. Only for a node the control plane gives
// attended sessions alone (no namespace sandbox, or `direct-unsafe`).
type Unconfined struct{}

func (Unconfined) command(s launchSpec) ([]string, error) {
	return append([]string(nil), s.Argv...), nil
}

// Bwrap starts the engine inside bubblewrap: new user, pid, ipc, uts and
// cgroup namespaces; the host read-only; /tmp and $HOME empty tmpfs (no
// host credential, no node state); the engine's own state under $HOME and
// the work directory read-write; every Hide path an empty read-only tmpfs.
// The network stays shared: the engine calls its model API.
type Bwrap struct {
	// Bin is the bwrap binary: absolute, or a name looked up in the
	// engine's PATH ("" is "bwrap").
	Bin string
	// Hide lists absolute paths the engine must not see: the node state
	// directory (node.key), the CAS store, forbid_readable_paths, the
	// spawn-hc socket directory.
	Hide []string
}

// engineStatePaths are, per engine, the paths under $HOME the engine keeps
// its login, settings and session transcripts in: bound read-write so the
// engine stays logged in and the node can tail its transcript.
var engineStatePaths = map[string][]string{
	"claude": {".claude", ".claude.json"},
	"codex":  {".codex"},
}

// ErrNoBwrap: a Bwrap node without a usable bwrap binary.
var ErrNoBwrap = errors.New("agent sandbox: bwrap not found; refusing to run the engine unconfined")

func (b Bwrap) command(s launchSpec) ([]string, error) {
	bin := b.Bin
	if bin == "" {
		bin = "bwrap"
	}
	path, err := sandbox.LookPath(bin, s.Env)
	if err == nil {
		var fi os.FileInfo
		if fi, err = os.Stat(path); err == nil && (!fi.Mode().IsRegular() || fi.Mode()&0o111 == 0) {
			err = errors.New("not an executable file")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%w (%s: %v)", ErrNoBwrap, bin, err)
	}
	if !filepath.IsAbs(s.WorkDir) || len(s.Argv) == 0 {
		return nil, errors.New("agent sandbox: work directory must be absolute and argv non-empty")
	}
	// A mask is a mount on what the path resolves to: check and mount that.
	hide := make([]string, 0, len(b.Hide))
	for _, h := range b.Hide {
		if !filepath.IsAbs(h) || filepath.Clean(h) == "/" {
			return nil, fmt.Errorf("agent sandbox: hide path %q", h)
		}
		if real, err := filepath.EvalSymlinks(h); err == nil {
			h = real
		}
		if withinDir(h, s.WorkDir) {
			// Its mask would cover the work directory too.
			return nil, fmt.Errorf("agent sandbox: work directory %q is inside hidden %q", s.WorkDir, h)
		}
		hide = append(hide, h)
	}
	home := s.Home
	if real, err := filepath.EvalSymlinks(home); err == nil {
		home = real
	}
	return BwrapArgv(path, s.Engine, home, s.WorkDir, s.Env, hide, s.Argv), nil
}

// BwrapArgv is the bubblewrap command line that starts engineArgv confined
// (see Bwrap). Order matters: bwrap applies its mounts left to right, so
// the empty tmpfs over /tmp and $HOME come before the binds they contain,
// and the masks come last so no bind can uncover what they hide.
func BwrapArgv(bwrap, engine, home, workDir string, env, hide, engineArgv []string) []string {
	a := []string{bwrap,
		"--die-with-parent",
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try",
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
	}
	hidden := []string{"/tmp"}
	if home = filepath.Clean(home); filepath.IsAbs(home) && home != "/" && home != "/tmp" {
		hidden = append(hidden, home)
		a = append(a, "--tmpfs", home)
	}
	// What the engine runs from when it lives under an emptied root
	// (~/.local/bin/claude, an nvm node), read-only.
	for _, d := range readOnlyUnder(hidden, env, engineArgv) {
		a = append(a, "--ro-bind-try", d, d)
	}
	if len(hidden) > 1 {
		for _, rel := range engineStatePaths[engine] {
			p := filepath.Join(home, rel)
			a = append(a, "--bind-try", p, p)
		}
	}
	a = append(a, "--bind", workDir, workDir)
	for _, h := range hide {
		h = filepath.Clean(h)
		fi, err := os.Stat(h)
		switch {
		case err != nil:
			// Absent on the host: nothing to hide (and a read-only / has
			// no mount point for it).
		case fi.IsDir():
			a = append(a, "--tmpfs", h, "--remount-ro", h)
		default:
			a = append(a, "--ro-bind", os.DevNull, h)
		}
	}
	a = append(a, "--chdir", workDir, "--")
	return append(a, engineArgv...)
}

// readOnlyUnder lists the PATH directories under one of roots and the
// directory of the engine binary's resolved path when that is under one.
func readOnlyUnder(roots, env, engineArgv []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(d string) {
		d = filepath.Clean(d)
		if seen[d] {
			return
		}
		for _, r := range roots {
			if d != r && withinDir(r, d) {
				seen[d] = true
				out = append(out, d)
				return
			}
		}
	}
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			for _, d := range filepath.SplitList(v) {
				if filepath.IsAbs(d) {
					add(d)
				}
			}
		}
	}
	if len(engineArgv) > 0 {
		if p, err := sandbox.LookPath(engineArgv[0], env); err == nil {
			if real, err := filepath.EvalSymlinks(p); err == nil {
				add(filepath.Dir(real))
			}
		}
	}
	return out
}
