package agentexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/thinkseek/spawn-node/tiers"
)

// The agent jail (AR-5C §4.1; probe H5's rules, bwrap 0.9.0, herdr 0.9.5):
//
//	bwrap --ro-bind / / --dev /dev --proc /proc --die-with-parent --unshare-pid
//	      <masks> <writable binds> --setenv TMPDIR <scratch>/tmp --chdir <scratch>
//	      -- <spawn-node> agent-wrap --dir <scratch> --out <dir>/out
//	         --mirror <mirror> --base <base> -- <engine argv>
//
//   - Never --new-session: setsid takes the engine out of the pane's
//     foreground process group and herdr's agent.get stops finding it.
//   - Never --unshare-net: the engine calls its model API.
//   - --unshare-pid: the engine cannot signal any host process.
//   - Masks are re-resolved at every launch (filepath.EvalSymlinks, then
//     os.Lstat): a directory gets an empty --tmpfs, a regular file an
//     empty 0444 file read-only (never /dev/null, which reads EACCES), a
//     missing path is skipped and logged (bwrap cannot make a mount point
//     on the read-only /), anything else (a socket) is skipped and logged.
//     Known hole, documented by H5: a path missing at launch that appears
//     later is visible to the running engine.
//   - Writable paths come last, each at its own path, so a bind below a
//     masked directory re-exposes exactly this job's paths: the job's L0
//     tmpfs (--size) or its L1 directory, its out directory, its engine
//     home.

// Jail starts engines inside bwrap.
type Jail struct {
	// Bwrap is the bwrap binary (absolute).
	Bwrap string
	// Empty is a private empty regular file of mode 0444 (in the node's
	// state directory) bound over every masked regular file.
	Empty string
	// Masks are what no engine may see (see Masks); re-resolved at launch.
	Masks []string
	// Logf records each skipped mask.
	Logf func(format string, a ...any)
}

// Launch is one jailed engine start.
type Launch struct {
	Ask     tiers.Ask // L0 (its own tmpfs of Ask.MB MiB) or L1
	Dir     string    // the job directory <L1>/spawn-node/agent/<job>.<epoch>
	Home    string    // the engine's home (read-write)
	Self    string    // the spawn-node binary (agent-wrap)
	Mirror  string    // the bare mirror the workspace is cloned from
	Base    string    // the commit the workspace starts at
	Engine  []string  // the engine's argv
	Extra   []string  // paths bound read-write besides (absolute)
	Visible []string  // paths the launch needs to read: refused if a mask hides one
	Masks   []string  // masks of this launch besides the jail's (the spawn-hc socket directory)
}

// Scratch is the job's writable scratch: <dir>/l0 (a tmpfs) or <dir>/l1.
func (l Launch) Scratch() string { return ScratchDir(l.Dir, l.Ask.Tier) }

// ScratchDir is a job directory's scratch for tier.
func ScratchDir(dir string, tier tiers.Tier) string { return filepath.Join(dir, tier.String()) }

// OutDir is a job directory's out directory (on L1: it outlives the job's
// namespace).
func OutDir(dir string) string { return filepath.Join(dir, "out") }

// WrapArgv is agent-wrap's command line for l (without the jail).
func WrapArgv(l Launch) []string {
	scratch := l.Scratch()
	a := []string{l.Self, "agent-wrap", "--dir", scratch, "--out", OutDir(l.Dir), "--mirror", l.Mirror, "--base", l.Base, "--"}
	return append(a, l.Engine...)
}

// ErrMaskHides: a mask would hide a path the launch must read.
var ErrMaskHides = errors.New("agent jail: a mask hides what the launch needs")

// mask is one resolved mask: a directory (tmpfs) or a regular file.
type mask struct {
	path string
	dir  bool
}

// resolve resolves j.Masks now, skipping (and logging) a missing path or
// one that is neither a directory nor a regular file.
func (j Jail) resolve() []mask {
	return resolveMasks(j.Masks, j.Logf)
}

func resolveMasks(paths []string, logf func(string, ...any)) []mask {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	var out []mask
	seen := map[string]bool{}
	for _, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
			logf("jail: skip %q: not an absolute path below /", p)
			continue
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			logf("jail: skip %s: %v", p, err)
			continue
		}
		st, err := os.Lstat(real)
		switch {
		case err != nil:
			logf("jail: skip %s: %v", real, err)
		case seen[real]:
		case st.IsDir():
			seen[real] = true
			out = append(out, mask{real, true})
		case st.Mode().IsRegular():
			seen[real] = true
			out = append(out, mask{real, false})
		default:
			logf("jail: skip %s: %v", real, st.Mode().Type())
		}
	}
	return out
}

// Argv is the bwrap command line that runs l jailed.
func (j Jail) Argv(l Launch) ([]string, error) {
	if !filepath.IsAbs(j.Bwrap) || !filepath.IsAbs(j.Empty) {
		return nil, errors.New("agent jail: bwrap and the empty file must be absolute")
	}
	if fi, err := os.Lstat(j.Empty); err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
		return nil, fmt.Errorf("agent jail: %s is not an empty regular file", j.Empty)
	}
	for _, p := range append([]string{l.Dir, l.Home, l.Self, l.Mirror}, l.Extra...) {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("agent jail: %q is not absolute", p)
		}
	}
	if l.Ask.Tier == tiers.L0 && l.Ask.MB <= 0 {
		return nil, errors.New("agent jail: an L0 job needs its tmpfs size")
	}
	masks := Jail{Masks: append(append([]string(nil), j.Masks...), l.Masks...), Logf: j.Logf}.resolve()
	// The launch must still read these through the masks (the writable
	// binds re-expose only the job's own paths).
	writable := append([]string{l.Dir, l.Home}, l.Extra...)
	for _, need := range append([]string{l.Self, l.Mirror}, l.Visible...) {
		real, err := filepath.EvalSymlinks(need)
		if err != nil {
			real = need
		}
		for _, m := range masks {
			if withinDir(m.path, real) && !underAny(writable, real) {
				return nil, fmt.Errorf("%w: %s under %s", ErrMaskHides, real, m.path)
			}
		}
	}
	a := []string{j.Bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
		"--die-with-parent", "--unshare-pid"}
	for _, m := range masks {
		if m.dir {
			a = append(a, "--tmpfs", m.path)
		} else {
			a = append(a, "--ro-bind", j.Empty, m.path)
		}
	}
	scratch := l.Scratch()
	if l.Ask.Tier == tiers.L0 {
		a = append(a, "--size", strconv.FormatInt(l.Ask.MB<<20, 10), "--tmpfs", scratch)
	} else {
		a = append(a, "--bind", scratch, scratch)
	}
	out := OutDir(l.Dir)
	a = append(a, "--bind", out, out, "--bind", l.Home, l.Home)
	for _, p := range l.Extra {
		a = append(a, "--bind", p, p)
	}
	a = append(a, "--setenv", "TMPDIR", filepath.Join(scratch, "tmp"), "--chdir", scratch, "--")
	return append(a, WrapArgv(l)...), nil
}

func underAny(roots []string, p string) bool {
	for _, r := range roots {
		if withinDir(r, p) {
			return true
		}
	}
	return false
}

// MaskSet names what the jail hides (§4.1). Every path is a candidate:
// Argv skips what does not exist.
type MaskSet struct {
	StateDir        string   // node.key
	CAS             string   // <root>/cas
	Results         string   // the results spool
	AgentRoot       string   // every agent job directory (this job's is bound back)
	EngineHomeRoots []string // the parents of the engine homes (this engine's is bound back)
	GateJobs        string   // the gate executor's per-job slots (<work_root>/w), never its mirror
	ConfigFile      string   // the node configuration
	ForbidReadable  []string // forbid_readable_paths
	Home            string   // the node user's home
	XDGConfigHome   string   // "": <home>/.config
	XDGRuntimeDir   string   // herdr-core and the user's sockets
	HerdrSocket     string   // the configured spawn-hc socket ("": discovered)
	Environ         []string // the daemon's environment (where herdr-core sockets are discovered)
}

// Masks lists s's paths, plus /tmp, /dev/shm, $XDG_CONFIG_HOME/herdr and
// the node user's credentials and own engine logins.
func (s MaskSet) Masks() []string {
	var out []string
	add := func(ps ...string) {
		for _, p := range ps {
			if p != "" && filepath.IsAbs(p) {
				out = append(out, filepath.Clean(p))
			}
		}
	}
	add(s.StateDir, s.CAS, s.Results, s.AgentRoot, s.GateJobs, s.ConfigFile, s.XDGRuntimeDir)
	add(s.EngineHomeRoots...)
	add(s.ForbidReadable...)
	add("/tmp", "/dev/shm")
	add(HerdrMaskDirs(s.HerdrSocket, s.Environ)...)
	cfg := s.XDGConfigHome
	if cfg == "" && s.Home != "" {
		cfg = filepath.Join(s.Home, ".config")
	}
	if cfg != "" {
		add(filepath.Join(cfg, "herdr"))
	}
	if h := s.Home; h != "" && filepath.Clean(h) != "/" {
		for _, rel := range []string{
			".ssh", ".gnupg", ".netrc", ".git-credentials", ".pgpass",
			".config/gh", ".aws", ".docker", ".kube",
			// The node user's own engine logins (an engine home is a
			// separate directory, never these).
			".claude", ".claude.json", ".codex", ".gemini", ".config/anthropic",
			".config/antigravity", ".hermes", ".t3",
		} {
			add(filepath.Join(h, rel))
		}
	}
	return out
}

// HerdrMaskDirs are the directories a spawn-hc (herdr-core) socket may sit
// in: the configured socket's directory, those of SPAWN_HERDR_SOCKET and
// HERDR_SOCKET, and every directory DiscoverHerdrSockets searches
// ($XDG_RUNTIME_DIR/herdr-core, /run/user/<uid>/herdr-core,
// $TMPDIR/herdr-core, the temp dir's herdr-core), each also resolved
// through symlinks. Masking them all keeps the endpoint a job runs under
// unreachable from inside the jail.
func HerdrMaskDirs(sock string, environ []string) []string {
	env := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	var out []string
	add := func(d string) {
		d = filepath.Clean(d)
		if !filepath.IsAbs(d) || d == "/" {
			return
		}
		out = append(out, d)
		if real, err := filepath.EvalSymlinks(d); err == nil && real != d && real != "/" {
			out = append(out, real)
		}
	}
	for _, s := range []string{sock, env["SPAWN_HERDR_SOCKET"], env["HERDR_SOCKET"]} {
		if s = strings.TrimSpace(s); s != "" {
			add(filepath.Dir(s))
		}
	}
	if environ != nil {
		if x := env["XDG_RUNTIME_DIR"]; x != "" {
			add(filepath.Join(x, "herdr-core"))
		}
		add(filepath.Join("/run/user", strconv.Itoa(os.Getuid()), "herdr-core"))
		if t := env["TMPDIR"]; t != "" {
			add(filepath.Join(t, "herdr-core"))
		}
		add(filepath.Join(os.TempDir(), "herdr-core"))
	}
	return out
}
