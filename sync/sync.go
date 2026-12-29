// Package nodesync answers need_sync (section 3.4): it brings the node to
// hold what the oldest job it could take requires, in versioned
// directories that are never changed once made current.
//
//   - registry R: GET /node/v1/registry-manifest, fetch the pack (Range
//     resumable, digest-verified), unpack into cargo-homes/.staging-*,
//     check tree_sha256_v1 = R, make it read-only, and rename it to
//     cargo-homes/<R> under the directory's flock. A running gate keeps the
//     R it started with; nothing live is ever deleted or rewritten.
//   - web_lock W: the lockfile is the content-addressed object sha256:W
//     (from a controller pack already unpacked, or fetched from the
//     gateway). Its format is detected from the bytes: package-lock.json
//     (npm) is parsed by PackageJSONFromLock and `npm ci --ignore-scripts`
//     runs in web-deps/.staging-*; pnpm-lock.yaml v9 is parsed by
//     PackageJSONFromPnpmLock and the configured pnpm install runs with
//     the verified flags in DefaultPnpmWebInstall. Either way the result
//     is renamed to web-deps/<W>.
//   - toolchain: `rustup toolchain install <channel>` under the node's $HOME.
//   - pg: fixed at setup; a node that lacks it cannot sync it.
package nodesync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/untar"
	"github.com/thinkseek/spawn-node/proto"
)

// Config is one node's syncer.
type Config struct {
	Root    string // $HOME/.spawn-node
	Store   *cas.Store
	Fetcher *artifacts.Fetcher
	// WebInstall is the argv run in the npm staging directory, which holds
	// package.json and package-lock.json; it must create node_modules.
	WebInstall []string
	// PnpmWebInstall is the argv run in the pnpm staging directory, which
	// holds pnpm-lock.yaml (written verbatim), the package.json derived
	// from its root importer and an empty pnpm-workspace.yaml; it must
	// create node_modules and node_modules/.pnpm/lock.yaml. When nil,
	// DefaultPnpmWebInstall is used. WebInstall and the npm path are
	// unchanged for package-lock.json locks.
	PnpmWebInstall []string
	// ToolchainInstall is the argv to which the channel is appended.
	ToolchainInstall []string
	// Static holds fixed at setup (pg, and toolchain when not synced).
	Static map[string]string
	// Derived holds are platform facts computed from spec.Labels (for
	// example "os" -> "linux"/"macos" and "arch" -> "x86_64"/"aarch64").
	// They satisfy Has(key, value) for gate requirements when the key is
	// absent from the explicit Holds, but they are never included in
	// Holds(), so the wire spec.holds the node registers is unchanged. New
	// snapshots the map through cloneDerived (a fresh map with empty entries
	// dropped) and detaches Config from the caller's map; SetDerived
	// replaces the snapshot on a config reload.
	Derived map[string]string
	// Env is the environment handed to the install commands. When nil,
	// New inherits only a strict allowlist from the process environment:
	// PATH, HOME, LANG, TMPDIR, RUSTUP_HOME and CARGO_HOME. Database
	// URLs, credentials and other daemon-only variables are never passed
	// to a sync command. A non-nil slice is copied and used as supplied,
	// with the RUSTUP_HOME override from RustupHome applied on top.
	Env []string
	// RustupHome optionally overrides RUSTUP_HOME for the toolchain
	// install. It matches daemon.Config.RustupHome and
	// executor.Config.RustupHome, so the toolchain rustup installs is the
	// same rustup home the gate's build jobs use. When non-empty it
	// replaces any RUSTUP_HOME entry inherited or supplied in Env, leaving
	// exactly one RUSTUP_HOME key.
	RustupHome string
	Logf       func(format string, a ...any)
}

// Defaults of the install commands.
var (
	DefaultWebInstall       = []string{"npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"}
	DefaultToolchainInstall = []string{"rustup", "toolchain", "install", "--profile", "minimal"}
)

// Syncer is the node's need_sync handler; one sync runs at a time.
type Syncer struct {
	cfg Config
	mu  sync.Mutex

	// Lock order: mu (Sync only), kind/.lock, stagingMu. GC never takes mu.
	stagingMu     sync.Mutex
	activeStaging map[string]map[string]int

	// derivedMu guards derived, the snapshot of Config.Derived (platform
	// holds computed from spec.Labels). It is a separate lock from mu
	// because mu is held across slow Sync installs: Has and SetDerived
	// must never block on a running sync.
	derivedMu sync.RWMutex
	derived   map[string]string
}

// cloneDerived returns a fresh map containing only the non-empty entries of
// in (both key and value non-empty). It returns nil when in is nil/empty or
// every entry has an empty value, so a non-nil empty caller map is never
// retained or aliased by the Syncer.
func cloneDerived(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		if key != "" && value != "" {
			out[key] = value
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SetDerived replaces the label-derived platform holds with a fresh clone
// of derived; a nil or all-empty map clears them. It is safe to call from a
// config reload while gates are running. Has reads the snapshot under
// derivedMu and never takes the sync mutex.
func (s *Syncer) SetDerived(derived map[string]string) {
	s.derivedMu.Lock()
	defer s.derivedMu.Unlock()
	s.derived = cloneDerived(derived)
}

// New creates cargo-homes/, web-deps/ and toolchains/ under root.
func New(cfg Config) (*Syncer, error) {
	if cfg.Store == nil || cfg.Fetcher == nil {
		return nil, errors.New("nodesync: store and fetcher are required")
	}
	// Canonicalize the trusted root once: a symlinked data mount (or macOS
	// /var) would otherwise make every path below it carry a symlink
	// ancestor and fail the no-follow readers. Symlinks at or below the
	// syncer's own directories (toolchains/<v>, ...) are still rejected.
	canonRoot, err := canonicalSyncRoot(cfg.Root)
	if err != nil {
		return nil, err
	}
	cfg.Root = canonRoot
	if cfg.WebInstall == nil {
		cfg.WebInstall = DefaultWebInstall
	}
	if cfg.PnpmWebInstall == nil {
		cfg.PnpmWebInstall = DefaultPnpmWebInstall
	}
	if cfg.ToolchainInstall == nil {
		cfg.ToolchainInstall = DefaultToolchainInstall
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	// Snapshot Derived into the Syncer's own guarded map and detach the
	// Config from the caller's map entirely: even a non-nil empty
	// Derived map (map[string]string{}) must not be aliased or reachable
	// through cfg after New returns.
	derived := cloneDerived(cfg.Derived)
	cfg.Derived = nil
	if cfg.Env == nil {
		cfg.Env = defaultEnv()
	} else {
		// Copy into a freshly allocated slice of the same length. make+copy
		// (rather than append to a nil slice) keeps a non-nil empty caller
		// slice (Env: []string{}) non-nil and empty; os/exec treats a nil
		// Cmd.Env as "inherit the whole process environment".
		copied := make([]string, len(cfg.Env))
		copy(copied, cfg.Env)
		cfg.Env = copied
	}
	if cfg.RustupHome != "" {
		cfg.Env = setEnvEntry(cfg.Env, "RUSTUP_HOME", filepath.Clean(cfg.RustupHome))
	}
	for _, d := range []string{"cargo-homes", "web-deps", "toolchains"} {
		if err := os.MkdirAll(filepath.Join(cfg.Root, d), 0o700); err != nil {
			return nil, err
		}
	}
	return &Syncer{cfg: cfg, derived: derived, activeStaging: make(map[string]map[string]int)}, nil
}

// canonicalSyncRoot resolves root's existing symlink ancestors (and root
// itself when it exists or is a dangling symlink) once, keeping any missing
// trailing components.
func canonicalSyncRoot(root string) (string, error) {
	if root == "" || !filepath.IsAbs(root) {
		return "", fmt.Errorf("nodesync: root %q must be an absolute path", root)
	}
	root = filepath.Clean(root)
	if root == "/" {
		return "", errors.New("nodesync: root must not be /")
	}
	const maxSymlinkHops = 40
	hops := 0
	dir, tail := root, ""
	for {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			res := real
			if tail != "" {
				res = filepath.Join(real, tail)
			}
			res = filepath.Clean(res)
			if res == "/" {
				return "", errors.New("nodesync: root must not be /")
			}
			return res, nil
		} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return "", err
		}
		if fi, lerr := os.Lstat(dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkHops {
				return "", fmt.Errorf("nodesync: resolve %s: %w", root, syscall.ELOOP)
			}
			target, rerr := os.Readlink(dir)
			if rerr != nil {
				return "", rerr
			}
			var resolved string
			if filepath.IsAbs(target) {
				resolved = filepath.Clean(target)
			} else {
				resolved = filepath.Join(filepath.Dir(dir), target)
			}
			if tail != "" {
				dir = filepath.Join(resolved, tail)
				tail = ""
			} else {
				dir = resolved
			}
			continue
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("resolve %s: no existing ancestor", root)
		}
		tail = filepath.Join(filepath.Base(dir), tail)
		dir = parent
	}
}

// envAllowlist is the complete set of host variables inherited by sync
// commands when Config.Env is nil. It is a strict safe allowlist: database
// URLs, credentials and other daemon-only configuration must never reach
// the installers.
var envAllowlist = []string{"PATH", "HOME", "LANG", "TMPDIR", "RUSTUP_HOME", "CARGO_HOME"}

// defaultEnv returns the allowlisted "KEY=VALUE" entries present in the
// process environment, in allowlist order.
func defaultEnv() []string {
	env := make([]string, 0, len(envAllowlist))
	for _, key := range envAllowlist {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

// setEnvEntry returns env with key=value present exactly once. Every
// existing entry carrying key (duplicates included) is removed and a single
// key=value entry is appended; the input slice is never modified.
func setEnvEntry(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	set := false
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			if !set {
				out = append(out, prefix+value)
				set = true
			}
			continue
		}
		out = append(out, entry)
	}
	if !set {
		out = append(out, prefix+value)
	}
	return out
}

// RegistryDir is cargo-homes/<R> (the gate's CARGO_HOME).
func (s *Syncer) RegistryDir(r string) string { return filepath.Join(s.cfg.Root, "cargo-homes", r) }

// WebDir is web-deps/<W>; its node_modules is bound read-only into a job.
func (s *Syncer) WebDir(w string) string { return filepath.Join(s.cfg.Root, "web-deps", w) }

func (s *Syncer) current(kind string) string {
	kindDir := filepath.Join(s.cfg.Root, kind)
	if !isPlainDir(kindDir) {
		return ""
	}
	for _, v := range cas.ReadVersions(kindDir) {
		if versionComplete(kind, filepath.Join(kindDir, v)) {
			return v
		}
	}
	return ""
}

// Has reports whether the node holds key at value now (any version still
// on disk counts: a job may name the previous R).
func (s *Syncer) Has(key, value string) bool {
	switch key {
	case "registry":
		return proto.IsLowerHex(value, 64) &&
			isPlainDir(filepath.Join(s.cfg.Root, "cargo-homes")) &&
			versionComplete("cargo-homes", s.RegistryDir(value))
	case "web_lock":
		return proto.IsLowerHex(value, 64) &&
			isPlainDir(filepath.Join(s.cfg.Root, "web-deps")) &&
			versionComplete("web-deps", s.WebDir(value))
	case "toolchain":
		if value == "" {
			return false
		}
		if t := s.currentToolchain(); t != "" {
			return t == value
		}
		if v, ok := s.cfg.Static["toolchain"]; ok {
			return v == value
		}
		s.derivedMu.RLock()
		defer s.derivedMu.RUnlock()
		return s.derived["toolchain"] == value
	}
	if value == "" {
		return false
	}
	// An explicit Static hold wins by key presence: even an explicit empty
	// value suppresses label-derived fallback, matching the gateway's
	// effective_holds merge.
	if v, ok := s.cfg.Static[key]; ok {
		return v == value
	}
	s.derivedMu.RLock()
	defer s.derivedMu.RUnlock()
	return s.derived[key] == value
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// isPlainDir reports p as a real directory, never a symlink.
func isPlainDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir()
}

// versionComplete reports a promoted version directory of kind is a plain
// directory carrying what that kind must hold.
func versionComplete(kind, versionDir string) bool {
	if !isPlainDir(versionDir) {
		return false
	}
	if kind == "web-deps" {
		return isPlainDir(filepath.Join(versionDir, "node_modules"))
	}
	return true
}

// Holds is what the spec's `holds` says now.
func (s *Syncer) Holds() map[string]string {
	h := map[string]string{}
	for k, v := range s.cfg.Static {
		h[k] = v
	}
	if r := s.current("cargo-homes"); r != "" {
		h["registry"] = r
	}
	if w := s.current("web-deps"); w != "" {
		h["web_lock"] = w
	}
	if t := s.currentToolchain(); t != "" {
		h["toolchain"] = t
	}
	return h
}

// toolchainRustupHomeFile records the effective RUSTUP_HOME a toolchain
// directory was installed for. A toolchain hold is advertised only when
// that stamp matches the syncer's current effective home, so a channel
// installed for another rustup home (or a legacy directory with no stamp)
// is re-synced instead of being offered to a gate that cannot use it.
const toolchainRustupHomeFile = "rustup-home"

// effectiveRustupHome is the RUSTUP_HOME the toolchain install and the
// gate jobs share: the first non-empty RUSTUP_HOME entry in the configured
// environment, else $HOME/.rustup, else the empty string.
func (s *Syncer) effectiveRustupHome() string {
	for _, entry := range s.cfg.Env {
		if v, ok := strings.CutPrefix(entry, "RUSTUP_HOME="); ok && v != "" {
			return filepath.Clean(v)
		}
	}
	for _, entry := range s.cfg.Env {
		if v, ok := strings.CutPrefix(entry, "HOME="); ok && v != "" {
			return filepath.Clean(filepath.Join(v, ".rustup"))
		}
	}
	return ""
}

// currentToolchain returns the newest recorded toolchain version whose
// rustup-home stamp matches the effective RUSTUP_HOME. A version that is
// not a directory, has no stamp (a legacy pre-upgrade hold) or is stamped
// for another rustup home is skipped.
func (s *Syncer) currentToolchain() string {
	dir := filepath.Join(s.cfg.Root, "toolchains")
	if !isPlainDir(dir) {
		return ""
	}
	active := s.effectiveRustupHome()
	for _, v := range cas.ReadVersions(dir) {
		chDir := filepath.Join(dir, v)
		if !versionComplete("toolchains", chDir) {
			continue
		}
		b, err := readPlainRegular(filepath.Join(chDir, toolchainRustupHomeFile), 4096)
		if err != nil {
			continue // missing or unreadable stamp: not a trusted hold
		}
		got := strings.TrimSpace(string(b))
		if got != "" {
			got = filepath.Clean(got)
		}
		if got == active {
			return v
		}
	}
	return ""
}

// readPlainRegular reads a regular non-symlink file. On Linux it walks parent
// directories and opens the leaf via kernel-atomic syscall.Openat with
// O_NOFOLLOW so symlinks are never followed. On non-Linux Unix targets this
// implementation uses Go's zero-dependency *os.Root (O_DIRECTORY/O_NONBLOCK)
// plus pre/post Lstat and SameFile checks to confine traversal to the open
// parent FD, prevent FIFO hangs, and reject escaping or stable symlinks
// (Go 1.26 *os.Root can still retry an in-root symlink during doInRoot).
func readPlainRegular(path string, maxBytes int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("path %q must be a clean absolute path below /", path)
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return nil, fmt.Errorf("path %q must be a clean absolute path below /", path)
	}
	parents := parts[:len(parts)-1]
	for _, part := range parents {
		if part == "" {
			return nil, fmt.Errorf("path %q is not clean", path)
		}
	}
	base := parts[len(parts)-1]
	if base == "" || base == "." || base == ".." {
		return nil, fmt.Errorf("path %q must be a clean absolute path below /", path)
	}
	return readPlainRegularParts(path, parents, base, maxBytes)
}

// InUse names the versions GC must keep besides current and previous.
type InUse struct{ Registry, Web map[string]bool }

func (s *Syncer) trackStaging(kind, stagingPath string) func() {
	name := filepath.Base(stagingPath)
	s.stagingMu.Lock()
	active := s.activeStaging[kind]
	if active == nil {
		active = make(map[string]int)
		s.activeStaging[kind] = active
	}
	active[name]++
	s.stagingMu.Unlock()
	return func() {
		s.stagingMu.Lock()
		defer s.stagingMu.Unlock()
		active[name]--
		if active[name] == 0 {
			delete(active, name)
		}
		if len(active) == 0 {
			delete(s.activeStaging, kind)
		}
	}
}

func (s *Syncer) inUseWithStaging(kind string, inUse map[string]bool) map[string]bool {
	out := make(map[string]bool, len(inUse))
	maps.Copy(out, inUse)
	s.stagingMu.Lock()
	defer s.stagingMu.Unlock()
	for name := range s.activeStaging[kind] {
		out[name] = true
	}
	return out
}

// GCWithKeep retains the newest keep versions (plus those in use) in
// cargo-homes and web-deps, and prunes stale toolchains stamp directories
// when keep <= 0.
func (s *Syncer) GCWithKeep(inUse InUse, keep int) []string {
	var out []string
	t := s.cfg.Store.Now()
	sweep := func(kind string, held map[string]bool) {
		err := s.withKindLock(kind, false, func(dir string) error {
			out = append(out, cas.GCVersionsKeep(dir, s.inUseWithStaging(kind, held), t, keep)...)
			return nil
		})
		if err != nil {
			s.cfg.Logf("gc: skipping %s: %v", kind, err)
		}
	}
	sweep("cargo-homes", inUse.Registry)
	sweep("web-deps", inUse.Web)
	if keep <= 0 {
		sweep("toolchains", nil)
	}
	return out
}

// Sync brings the node to hold need. It reports whether holds changed.
// Every key is attempted; the errors are joined.
func (s *Syncer) Sync(ctx context.Context, need map[string]string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	var errs []error
	for _, k := range []string{"toolchain", "registry", "web_lock", "pg"} {
		v, ok := need[k]
		if !ok || v == "" || s.Has(k, v) && s.Holds()[k] == v {
			continue
		}
		var err error
		switch k {
		case "registry":
			err = s.syncRegistry(ctx, v)
		case "web_lock":
			err = s.syncWeb(ctx, v)
		case "toolchain":
			err = s.syncToolchain(ctx, v)
		case "pg":
			err = fmt.Errorf("pg %q is fixed at setup; this node holds %q", v, s.cfg.Static["pg"])
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("sync %s: %w", k, err))
			continue
		}
		changed = true
		s.cfg.Logf("sync: now holds %s = %s", k, v)
	}
	for k := range need {
		switch k {
		case "toolchain", "registry", "web_lock", "pg":
		default:
			errs = append(errs, fmt.Errorf("sync: unknown requirement %q", k))
		}
	}
	return changed, errors.Join(errs...)
}

// withKindLock serializes local publication and GC. Downloads, extraction
// and installer commands must run outside the lock.
func (s *Syncer) withKindLock(kind string, createDir bool, fn func(dir string) error) error {
	dir := filepath.Join(s.cfg.Root, kind)
	if createDir {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if !createDir && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return fn(dir)
}

// Check and promote under the same lock so GC cannot remove the version in between.
func (s *Syncer) promoteExisting(kind, v string) (bool, error) {
	found := false
	err := s.withKindLock(kind, true, func(dir string) error {
		vd := filepath.Join(dir, v)
		fi, err := os.Lstat(vd)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("sync %s: %s is not a plain directory", kind, vd)
		}
		if !versionComplete(kind, vd) {
			return nil
		}
		if err := cas.MakeReadOnly(vd); err != nil {
			// Existing complete version: leave it intact on a transient
			// freeze failure rather than deleting a live version.
			return err
		}
		found = true
		return cas.PushVersion(dir, v)
	})
	return found, err
}

// install renames staging to kind/<v> under kind/.lock and makes v current.
// Staging must be complete; an existing complete dst is kept and re-made
// read-only (a freeze failure returns the error leaving it intact); an
// incomplete dst is replaced and a fresh rename's freeze failure cleans up
// only the freshly staged directory.
func (s *Syncer) install(kind, staging, v string) error {
	return s.withKindLock(kind, true, func(dir string) error {
		if !versionComplete(kind, staging) {
			return fmt.Errorf("sync %s: staging %s is incomplete", kind, staging)
		}
		dst := filepath.Join(dir, v)
		if fi, err := os.Lstat(dst); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("sync %s: %s is not a plain directory", kind, dst)
			}
			if versionComplete(kind, dst) {
				if err := cas.MakeReadOnly(dst); err != nil {
					// Existing complete version: never delete a live version on
					// a transient MakeReadOnly failure.
					return err
				}
				cas.RemoveTree(staging) // already there (made by an earlier attempt): never replaced
				return cas.PushVersion(dir, v)
			}
			if err := cas.RemoveTree(dst); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// Rename, then make read-only (a read-only directory cannot be
		// moved). A crash in between leaves a complete, writable copy.
		if err := os.Rename(staging, dst); err != nil {
			return err
		}
		if err := cas.MakeReadOnly(dst); err != nil {
			_ = cas.RemoveTree(dst)
			return err
		}
		return cas.PushVersion(dir, v)
	})
}

func (s *Syncer) syncRegistry(ctx context.Context, r string) error {
	if !proto.IsLowerHex(r, 64) {
		return fmt.Errorf("registry %q is not 64 hex", r)
	}
	if found, err := s.promoteExisting("cargo-homes", r); found || err != nil {
		return err
	}
	m, err := s.cfg.Fetcher.RegistryManifest(ctx)
	if err != nil {
		return err
	}
	if m.Registry != r {
		return fmt.Errorf("the gateway serves registry %s, not %s (the primary moved; retry later)", m.Registry, r)
	}
	packURL := m.Pack.URL
	if packURL == "" {
		packURL = "/node/v1/artifacts/" + m.Pack.Digest
	}
	pack, err := s.cfg.Fetcher.Fetch(ctx, cas.NSArtifacts, proto.ArtifactURL{
		Role: "registry_pack", Digest: m.Pack.Digest, Size: m.Pack.Size, URL: packURL})
	if err != nil {
		return err
	}
	staging, err := os.MkdirTemp(filepath.Join(s.cfg.Root, "cargo-homes"), ".staging-")
	if err != nil {
		return err
	}
	defer s.trackStaging("cargo-homes", staging)()
	ok := false
	defer func() {
		if !ok {
			cas.RemoveTree(staging)
		}
	}()
	f, err := os.Open(pack)
	if err != nil {
		return err
	}
	err = untar.Extract(f, staging, untar.Options{MaxBytes: 16 << 30, MaxFiles: 4_000_000, AllowHardlinks: true})
	f.Close()
	if err != nil {
		return err
	}
	got, err := proto.TreeSHA256V1(staging, true)
	if err != nil {
		return err
	}
	if got != r {
		return fmt.Errorf("registry pack unpacks to tree_sha256_v1 %s, not %s", got, r)
	}
	if err := s.install("cargo-homes", staging, r); err != nil {
		return err
	}
	ok = true
	return nil
}

// PackageJSONFromLock writes the package.json npm ci needs from the
// lockfile's own root entry (packages[""]), so the node needs nothing but
// the content-addressed lockfile.
func PackageJSONFromLock(lock []byte) ([]byte, error) {
	var l struct {
		Name     string                     `json:"name"`
		Version  string                     `json:"version"`
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(lock, &l); err != nil {
		return nil, fmt.Errorf("package-lock.json: %w", err)
	}
	root := map[string]json.RawMessage{}
	if raw, ok := l.Packages[""]; ok {
		if err := json.Unmarshal(raw, &root); err != nil {
			return nil, fmt.Errorf("package-lock.json packages[\"\"]: %w", err)
		}
	}
	out := map[string]json.RawMessage{}
	for _, k := range []string{"name", "version", "dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "workspaces", "engines"} {
		if v, ok := root[k]; ok {
			out[k] = v
		}
	}
	if _, ok := out["name"]; !ok {
		name := l.Name
		if name == "" {
			name = "spawn-web"
		}
		out["name"], _ = json.Marshal(name)
	}
	if _, ok := out["version"]; !ok && l.Version != "" {
		out["version"], _ = json.Marshal(l.Version)
	}
	return json.MarshalIndent(out, "", "  ")
}

func (s *Syncer) syncWeb(ctx context.Context, w string) error {
	if !proto.IsLowerHex(w, 64) {
		return fmt.Errorf("web_lock %q is not 64 hex", w)
	}
	if found, err := s.promoteExisting("web-deps", w); found || err != nil {
		return err
	}
	d := cas.Digest{Algo: cas.SHA256, Hex: w}
	lockPath, err := s.cfg.Fetcher.Fetch(ctx, cas.NSArtifacts, proto.ArtifactURL{
		Role: "web_lock", Digest: d.String(), URL: "/node/v1/artifacts/" + d.String()})
	if err != nil {
		return err
	}
	lock, err := os.ReadFile(lockPath)
	if err != nil {
		return err
	}
	if proto.SHA256Hex(lock) != w {
		return errors.New("lockfile changed on disk")
	}
	format, err := detectLockFormat(lock)
	if err != nil {
		return err
	}
	staging, err := os.MkdirTemp(filepath.Join(s.cfg.Root, "web-deps"), ".staging-")
	if err != nil {
		return err
	}
	defer s.trackStaging("web-deps", staging)()
	ok := false
	defer func() {
		if !ok {
			cas.RemoveTree(staging)
		}
	}()
	switch format {
	case lockFormatNPM:
		if err := s.installWebNPM(ctx, staging, lock, w); err != nil {
			return err
		}
	case lockFormatPnpm:
		if err := s.installWebPnpm(ctx, staging, lock, w); err != nil {
			return err
		}
	default:
		return fmt.Errorf("web_lock %s: unsupported lock format %d", w, format)
	}
	if err := s.install("web-deps", staging, w); err != nil {
		return err
	}
	ok = true
	return nil
}

// installWebNPM is the existing package-lock.json path: derive package.json
// from the lock's packages[""] root, write both files, run the configured
// npm install, and verify node_modules exists and the lockfile was not
// rewritten. Its behavior is unchanged by the pnpm support.
func (s *Syncer) installWebNPM(ctx context.Context, staging string, lock []byte, w string) error {
	pkg, err := PackageJSONFromLock(lock)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staging, "package-lock.json"), lock, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staging, "package.json"), pkg, 0o644); err != nil {
		return err
	}
	if err := s.runCmd(ctx, staging, s.cfg.WebInstall); err != nil {
		return err
	}
	if !isDir(filepath.Join(staging, "node_modules")) {
		return errors.New("web install made no node_modules")
	}
	if b, err := os.ReadFile(filepath.Join(staging, "package-lock.json")); err != nil || proto.SHA256Hex(b) != w {
		return errors.New("web install rewrote package-lock.json")
	}
	return nil
}

// installWebPnpm is the pnpm-lock.yaml v9 path: derive a deterministic
// package.json from the lock's root importer, write the lock back
// verbatim, and write an empty pnpm-workspace.yaml. The empty workspace
// file is the marker at which pnpm stops walking upward for configuration,
// so a parent .npmrc or pnpm-workspace.yaml can never influence the install.
// It runs the configured pnpm argv and verifies node_modules, the virtual
// store's lock copy and the untouched content-addressed lockfile.
func (s *Syncer) installWebPnpm(ctx context.Context, staging string, lock []byte, w string) error {
	pkg, err := PackageJSONFromPnpmLock(lock)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staging, "pnpm-lock.yaml"), lock, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staging, "package.json"), pkg, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staging, "pnpm-workspace.yaml"), nil, 0o644); err != nil {
		return err
	}
	if err := s.runCmd(ctx, staging, s.cfg.PnpmWebInstall); err != nil {
		return err
	}
	if !isDir(filepath.Join(staging, "node_modules")) {
		return errors.New("pnpm web install made no node_modules")
	}
	lockCopy := filepath.Join(staging, "node_modules", ".pnpm", "lock.yaml")
	fi, err := os.Stat(lockCopy)
	if err != nil || !fi.Mode().IsRegular() {
		return errors.New("pnpm web install made no node_modules/.pnpm/lock.yaml")
	}
	if b, err := os.ReadFile(filepath.Join(staging, "pnpm-lock.yaml")); err != nil || proto.SHA256Hex(b) != w {
		return errors.New("web install rewrote pnpm-lock.yaml")
	}
	// Parity with scripts/web-install.sh --strict=web: the virtual store's
	// lock copy must be byte-identical to the installed pnpm-lock.yaml.
	if b, err := os.ReadFile(lockCopy); err != nil || !bytes.Equal(b, lock) {
		return errors.New("pnpm node_modules/.pnpm/lock.yaml is not the installed pnpm-lock.yaml")
	}
	// Never freeze a tree that shares inodes with the pnpm content store:
	// a customized argv without copy import could hardlink store files, and
	// cas.MakeReadOnly would then chmod shared store inodes. This runs
	// before syncWeb calls s.install, so a rejection removes staging only.
	if err := rejectHardlinks(filepath.Join(staging, "node_modules")); err != nil {
		return err
	}
	return nil
}

func (s *Syncer) syncToolchain(ctx context.Context, ch string) error {
	if strings.ContainsAny(ch, " /\\\x00") || ch == "" || strings.HasPrefix(ch, "-") || len(ch) > 64 {
		return fmt.Errorf("toolchain channel %q", ch)
	}
	argv := append(append([]string(nil), s.cfg.ToolchainInstall...), ch)
	if err := s.runCmd(ctx, s.cfg.Root, argv); err != nil {
		return err
	}
	return s.withKindLock("toolchains", true, func(dir string) error {
		chDir := filepath.Join(dir, ch)
		if err := os.MkdirAll(chDir, 0o700); err != nil {
			return err
		}
		if err := writeToolchainHomeStamp(chDir, s.effectiveRustupHome()); err != nil {
			return err
		}
		return cas.PushVersion(dir, ch)
	})
}

// writeToolchainHomeStamp atomically records the RUSTUP_HOME a toolchain
// directory was installed for as <chDir>/rustup-home: a temp file in the
// same directory is written, chmod'ed 0600, closed and renamed into place.
// The temp file is removed if any step fails.
func writeToolchainHomeStamp(chDir, rustupHome string) error {
	return writeToolchainHomeStampWith(chDir, rustupHome, syncParentDir)
}

// writeToolchainHomeStampWith is writeToolchainHomeStamp with the
// directory sync injectable for tests. A failed sync removes the renamed
// stamp so no un-synced stamp stays on disk.
func writeToolchainHomeStampWith(chDir, rustupHome string, syncDir func(string) error) error {
	f, err := os.CreateTemp(chDir, ".rustup-home-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.WriteString(rustupHome + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	stamp := filepath.Join(chDir, toolchainRustupHomeFile)
	if err := os.Rename(tmp, stamp); err != nil {
		return err
	}
	committed = true
	if err := syncDir(chDir); err != nil {
		return removeStampIfSame(stamp, fi, err)
	}
	return nil
}

// removeStampIfSame rolls back a just-renamed stamp only while path still
// names fi (never a file swapped into its place), joining any removal error
// with cause instead of discarding it.
func removeStampIfSame(path string, fi os.FileInfo, cause error) error {
	cur, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return cause
	}
	if err != nil {
		return errors.Join(cause, err)
	}
	if fi == nil || !os.SameFile(fi, cur) {
		return cause
	}
	return errors.Join(cause, os.Remove(path))
}

func syncParentDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func (s *Syncer) runCmd(ctx context.Context, dir string, argv []string) error {
	if len(argv) == 0 {
		return errors.New("no command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = s.cfg.Env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		tail := out.String()
		if len(tail) > 2000 {
			tail = tail[len(tail)-2000:]
		}
		return fmt.Errorf("%s: %v: %s", strings.Join(argv, " "), err, tail)
	}
	return nil
}
