package agentexec

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/tiers"
)

func TestJailVersion(t *testing.T) {
	for in, want := range map[string]string{
		"bubblewrap 0.9.0\n":                 "bwrap 0.9.0",
		"bubblewrap 0.11.0-rc1":              "bwrap 0.11.0",
		"bubblewrap built for Codex\n":       "bwrap built-for-codex",
		"bubblewrap built for Codex (x)\n":   "bwrap built-for-codex-x",
		"":                                   "bwrap unknown",
		"bwrap: weird \x1b[31m build\n2.0.0": "bwrap weird-31m-build",
	} {
		if got := JailVersion(in); got != want {
			t.Errorf("JailVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

// The argv follows H5: ro root, pid namespace, no --new-session, no
// --unshare-net; dirs masked with tmpfs, files with the empty file,
// missing paths skipped silently, symlinks masked at their target; the
// writable binds last; the wrapper after "--".
func TestJailArgv(t *testing.T) {
	root := t.TempDir()
	mk := func(rel string, dir bool) string {
		p := filepath.Join(root, rel)
		if dir {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		real, _ := filepath.EvalSymlinks(p)
		return real
	}
	state := mk("state", true)
	key := mk("state/node.key", false)
	link := filepath.Join(root, "link-to-state")
	if err := os.Symlink(state, link); err != nil {
		t.Fatal(err)
	}
	cred := mk("home/.git-credentials", false)
	cas := mk("cas", true) // a leaf mask: nothing mounted below it
	agentRoot := mk("data01/spawn-node/agent", true)
	homes := mk("data01/homes", true)
	home := mk("data01/homes/claude", true)
	dir := mk("data01/spawn-node/agent/job-12345678.3", true)
	mirror := mk("repos/spawn.git", true)
	self := mk("bin/spawn-node", false)
	empty := filepath.Join(root, "empty")
	if err := EnsureEmptyFile(empty); err != nil {
		t.Fatal(err)
	}
	emptyDir := filepath.Join(root, "empty.d")
	if err := EnsureEmptyDir(emptyDir); err != nil {
		t.Fatal(err)
	}
	var logs []string
	j := Jail{Bwrap: "/usr/bin/bwrap", Empty: empty, EmptyDir: emptyDir, Masks: []string{state, link, key, cred, cas, agentRoot, homes, filepath.Join(root, "missing")},
		Logf: func(f string, a ...any) { logs = append(logs, f) }}
	l := Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 32768}, Dir: dir, Home: home, Self: self, Mirror: mirror,
		Base: strings.Repeat("a", 40), Engine: []string{"claude", "-p", "hi"},
		Env: map[string]string{"PATH": "/usr/bin:/bin", "HOME": home, "EMPTY": "", "TMPDIR": "/elsewhere", "A_FIRST": "x y"}}
	argv, err := j.Argv(l)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(argv, " ")
	// Review round 13 (P1-6): nothing of spawn-hc's environment crosses
	// the jail: bwrap clears it and sets the launch's, sorted (an empty
	// value dropped), TMPDIR always the scratch's, all before the command.
	wantEnv := "--clearenv --setenv A_FIRST x y --setenv HOME " + home + " --setenv PATH /usr/bin:/bin --setenv TMPDIR " + dir + "/l0/tmp --chdir " + dir + "/l0 -- "
	if !strings.Contains(s, wantEnv) || strings.Count(s, "--clearenv") != 1 || strings.Contains(s, "EMPTY") {
		t.Fatalf("environment: %s", s)
	}
	if !strings.HasPrefix(s, "/usr/bin/bwrap --ro-bind / / --dev /dev --ro-bind "+emptyDir+" /dev/shm --remount-ro /dev --proc /proc --die-with-parent --unshare-pid --unshare-ipc ") {
		t.Fatalf("prefix: %s", s)
	}
	// M2: no writable tmpfs but the job's own sized L0 scratch. A leaf
	// mask is the empty directory read-only; a mask with mounts below is a
	// 1 MiB shell remounted read-only before the first writable bind.
	if !strings.Contains(s, "--size "+itoa64(32768<<20)+" --tmpfs "+dir+"/l0") {
		t.Fatalf("no charged L0 scratch: %s", s)
	}
	firstBind := slices.Index(argv, "--bind")
	for i, a := range argv {
		if a != "--tmpfs" || argv[i+1] == dir+"/l0" {
			continue
		}
		shell := argv[i+1]
		ro := -1
		for k := i; k+1 < len(argv); k++ {
			if argv[k] == "--remount-ro" && argv[k+1] == shell {
				ro = k
			}
		}
		if argv[i-2] != "--size" || argv[i-1] != "1048576" || ro < 0 || ro > firstBind {
			t.Fatalf("mask %s is a writable tmpfs: %s", shell, s)
		}
	}
	for _, never := range []string{"--new-session", "--unshare-net", "--unshare-all", "/dev/null"} {
		if slices.Contains(argv, never) {
			t.Fatalf("%s in %s", never, s)
		}
	}
	for _, want := range []string{
		"--tmpfs " + state, "--ro-bind " + empty + " " + key, "--ro-bind " + empty + " " + cred,
		"--ro-bind " + emptyDir + " " + cas, "--tmpfs " + agentRoot, "--tmpfs " + homes,
		"--dir " + dir + "/l0", "--dir " + dir + "/out", "--dir " + home,
		"--size " + itoa64(32768<<20) + " --tmpfs " + dir + "/l0",
		"--bind " + dir + "/out " + dir + "/out", "--bind " + home + " " + home,
		"--setenv TMPDIR " + dir + "/l0/tmp --chdir " + dir + "/l0 -- " + self + " agent-wrap --dir " + dir + "/l0 --out " + dir + "/out --mirror " + mirror + " --base " + l.Base + " -- claude -p hi",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Count(s, "--tmpfs "+state) != 1 {
		t.Errorf("the symlinked state dir masked twice: %s", s)
	}
	if strings.Index(s, "--bind "+home) < strings.Index(s, "--tmpfs "+homes) {
		t.Error("the engine home is bound before its root is masked")
	}
	if len(logs) != 0 {
		t.Errorf("skips logged: %q", logs)
	}
	l.Runtime = mk("data01/spawn-node/agent/job-12345678.3/runtime-test", true)
	argv, err = j.Argv(l)
	if err != nil || !strings.Contains(strings.Join(argv, " "), "--ro-bind "+l.Runtime+" "+l.Runtime) {
		t.Fatal(argv, err)
	}
	l.Runtime = ""
	// L1: a bind, no --size.
	l.Ask = tiers.Ask{Tier: tiers.L1, MB: 1024}
	argv, _ = j.Argv(l)
	s = strings.Join(argv, " ")
	if strings.Contains(s, "--size "+itoa64(1024<<20)) || strings.Contains(s, "--tmpfs "+dir) || !strings.Contains(s, "--bind "+dir+"/l1 "+dir+"/l1 --bind "+dir+"/l1/tmp /tmp") {
		t.Fatalf("L1: %s", s)
	}
	// The empty directory must be empty: a file in it would show under
	// every mask.
	if err := os.Chmod(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyDir, "leak"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Argv(l); err == nil {
		t.Fatal("a non-empty mask directory was accepted")
	}
	if err := os.Remove(filepath.Join(emptyDir, "leak")); err != nil {
		t.Fatal(err)
	}
	// A mask over the mirror's parent directory (the node's repos dir) is
	// allowed: the job's own mirror is bound back read-only below it, and
	// every sibling stays hidden.
	j.Masks = append(slices.Clone(j.Masks), filepath.Join(root, "repos"))
	argv, err = j.Argv(l)
	if err != nil {
		t.Fatalf("own mirror under masked repos refused: %v", err)
	}
	s = strings.Join(argv, " ")
	for _, want := range []string{"--tmpfs " + filepath.Join(root, "repos"), "--remount-ro " + filepath.Join(root, "repos"),
		"--dir " + mirror, "--ro-bind " + mirror + " " + mirror} {
		if !strings.Contains(s, want) {
			t.Errorf("masked repos argv missing %q in %s", want, s)
		}
	}
	if strings.Index(s, "--ro-bind "+mirror+" "+mirror) < strings.Index(s, "--remount-ro "+filepath.Join(root, "repos")) {
		t.Error("the own mirror is bound before its repos mask shell is read-only")
	}
	// A mask over the mirror itself or the wrapper's binary is refused.
	for _, m := range []string{mirror, self} {
		j.Masks = append(slices.Clone(j.Masks), m)
		if _, err := j.Argv(l); err == nil {
			t.Fatalf("a mask hiding %s was accepted", m)
		}
	}
}

func TestMaskSet(t *testing.T) {
	m := MaskSet{StateDir: "/d/state", CAS: "/d/cas", D6CAS: "/d/d6-cas", Results: "/d/results", AgentRoot: "/data01/spawn-node/agent",
		ReposDir:        "/data01/spawn-node/repos",
		EngineHomeRoots: []string{"/data01/engine-homes"}, GateJobs: "/data01/work/w", ConfigFile: "/etc/spawn-node/config.json",
		L1JobDirs:      []string{"/data02/spawn-node/gate", "/data02/spawn-node/agent"},
		ForbidReadable: []string{"/data00/spawn-postgres"}, Home: "/home/tiger", XDGRuntimeDir: "/run/user/1000",
		GatewayKeyFile: "/secrets/custom/node-gateway.pk8",
		Environ:        []string{"SPAWN_NODE_GATEWAY_KEY_FILE=/secrets/env/node-gateway.pk8"},
	}.Masks()
	for _, want := range []string{"/d/state", "/d/cas", "/d/d6-cas", "/d/results", "/data01/spawn-node/agent", "/data01/spawn-node/repos",
		"/data01/engine-homes", "/data01/work/w",
		"/data02/spawn-node/gate", "/data02/spawn-node/agent",
		"/etc/spawn-node/config.json", "/data00/spawn-postgres", "/tmp", "/dev/shm", "/run/user/1000", "/home/tiger/.config/herdr",
		"/home/tiger/.config/spawn", "/secrets/custom/node-gateway.pk8", "/secrets/env/node-gateway.pk8",
		"/home/tiger/.ssh", "/home/tiger/.gnupg", "/home/tiger/.netrc", "/home/tiger/.git-credentials", "/home/tiger/.config/gh",
		"/home/tiger/.aws", "/home/tiger/.docker", "/home/tiger/.kube", "/home/tiger/.claude", "/home/tiger/.claude.json"} {
		if !slices.Contains(m, want) {
			t.Errorf("mask set lacks %s", want)
		}
	}
	if slices.Contains(m, "/home/tiger") || slices.Contains(m, "/") {
		t.Errorf("mask set hides a whole home or /: %v", m)
	}
	// XDG_CONFIG_HOME differs from ~/.config: both spawn dirs are masked.
	xdg := MaskSet{Home: "/home/tiger", XDGConfigHome: "/xdg"}.Masks()
	for _, want := range []string{"/home/tiger/.config/spawn", "/xdg/spawn"} {
		if n := countString(xdg, want); n != 1 {
			t.Errorf("XDG_CONFIG_HOME spawn mask %q count=%d, want 1: %v", want, n, xdg)
		}
	}
	// t.Setenv fallback: both ~/.config/spawn and custom XDG_CONFIG_HOME/spawn.
	home := t.TempDir()
	customXdg := filepath.Join(t.TempDir(), "other-xdg")
	t.Setenv("XDG_CONFIG_HOME", customXdg)
	envMasks := MaskSet{Home: home}.Masks()
	for _, want := range []string{filepath.Join(home, ".config", "spawn"), filepath.Join(customXdg, "spawn")} {
		if n := countString(envMasks, want); n != 1 {
			t.Errorf("custom XDG spawn mask %q count=%d, want 1: %v", want, n, envMasks)
		}
	}
	same := MaskSet{Home: home, XDGConfigHome: filepath.Join(home, ".config")}.Masks()
	if n := countString(same, filepath.Join(home, ".config", "spawn")); n != 1 {
		t.Errorf("duplicate home spawn mask count=%d: %v", n, same)
	}
}

func countString(xs []string, want string) int {
	n := 0
	for _, x := range xs {
		if x == want {
			n++
		}
	}
	return n
}

// Review round 25 (P1-3): a jail mask not reachable (EACCES on the way:
// named directly or through a link into a mode-0000 directory) fails the
// launch closed; one not there, a dangling link or one below a file
// (ENOTDIR) is left.
func TestJailUnreachableMaskFailsClosed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("run as a normal user: as root nothing is unreachable")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	inner := filepath.Join(locked, "state")
	if err := os.MkdirAll(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "state-link")
	if err := os.Symlink(inner, link); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(root, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(root, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	for _, m := range []string{inner, link} {
		if _, err := (Jail{Masks: []string{m}}).resolve(); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("resolve %s: %v, want a permission error", m, err)
		}
	}
	got, err := Jail{Masks: []string{filepath.Join(root, "absent"), dangling, filepath.Join(plain, "below"), plain}}.resolve()
	if err != nil || len(got) != 1 {
		t.Fatalf("missing masks: %v %v", got, err)
	}
	dir := filepath.Join(root, "job")
	home := filepath.Join(root, "home")
	for _, d := range []string{dir, home, filepath.Join(root, "empty.d")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := EnsureEmptyFile(filepath.Join(root, "empty")); err != nil {
		t.Fatal(err)
	}
	j := Jail{Bwrap: "/usr/bin/bwrap", Empty: filepath.Join(root, "empty"), EmptyDir: filepath.Join(root, "empty.d"), Masks: []string{link}}
	l := Launch{Ask: tiers.Ask{Tier: tiers.L1}, Dir: dir, Home: home, Self: "/bin/sh", Mirror: dir}
	if _, err := j.Argv(l); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Argv over an unreachable mask: %v", err)
	}
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

// Review round 31 (P1-2): every former L1 root is hidden at each launch as
// it is then, never skipped: its spawn-node directory when there; else
// the root itself when it is a directory holding nothing the launch needs
// (an empty mount point: the empty directory bound over it, nothing made
// on it); else the launch is refused (ErrFormerRootUnmasked).
func TestJailFormerRoots(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mk := func(rel string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	dir := mk("data01/spawn-node/agent/job-12345678.3")
	home := mk("homes/claude")
	mirror := mk("repos/spawn.git")
	self := filepath.Join(root, "bin", "spawn-node")
	_ = os.MkdirAll(filepath.Dir(self), 0o700)
	if err := os.WriteFile(self, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	empty, emptyDir := filepath.Join(root, "empty"), filepath.Join(root, "empty.d")
	if err := EnsureEmptyFile(empty); err != nil {
		t.Fatal(err)
	}
	if err := EnsureEmptyDir(emptyDir); err != nil {
		t.Fatal(err)
	}
	mounted := mk("data07")
	mk("data07/spawn-node/agent/agent-0ld0000001.2")
	mountPoint := mk("data08") // the disk not mounted: an empty directory
	l := Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 64}, Dir: dir, Home: home, Self: self, Mirror: mirror,
		Base: strings.Repeat("a", 40), Engine: []string{"claude"}, Env: map[string]string{"PATH": "/usr/bin:/bin"}}
	j := Jail{Bwrap: "/usr/bin/bwrap", Empty: empty, EmptyDir: emptyDir, FormerRoots: []string{mounted, mountPoint}}
	argv, err := j.Argv(l)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{"--ro-bind " + emptyDir + " " + filepath.Join(mounted, "spawn-node"), "--ro-bind " + emptyDir + " " + mountPoint} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q in %s", want, joined)
		}
	}
	if ents, err := os.ReadDir(mountPoint); err != nil || len(ents) != 0 {
		t.Fatalf("made on the mount point: %v %v", ents, err)
	}
	file := filepath.Join(root, "data09")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]string{
		"absent":        filepath.Join(root, "data10"),
		"a file":        file,
		"holds mirror":  filepath.Join(root, "repos"),
		"holds the job": filepath.Join(root, "data01", "spawn-node", "agent"),
		"holds home":    filepath.Join(root, "homes"),
		"below home":    mk("homes/claude/mnt"),
		"relative":      ".",
	} {
		j := Jail{Bwrap: "/usr/bin/bwrap", Empty: empty, EmptyDir: emptyDir, FormerRoots: []string{mountPoint, r}}
		if _, err := j.Argv(l); !errors.Is(err, ErrFormerRootUnmasked) {
			t.Errorf("%s: %v, want ErrFormerRootUnmasked", name, err)
		}
	}
}

// Audit 51: the agent jail masks the remaining host credentials and node
// private state: ~/.spawn-node/agy-homes and <root>/agy-homes, <root>/guardian,
// cargo credential files (also under a custom CARGO_HOME), the runtime
// dir's spawn/credentials, the spawn-rsi data stores (also under a custom
// XDG_DATA_HOME), and the configured gateway key file, without over-masking
// toolchains or any whole home/state directory.
func TestMaskSetHostCredentialAndNodeStateMasks(t *testing.T) {
	const home, root = "/home/u", "/data/spawn-node"
	uid := strconv.Itoa(os.Getuid())
	env := []string{
		"HOME=" + home,
		"CARGO_HOME=/opt/cargo-custom",
		"XDG_RUNTIME_DIR=/run/custom-rt",
		"XDG_DATA_HOME=/srv/xdg-data",
	}
	m := MaskSet{NodeRoot: root, StateDir: root + "/state", Home: home,
		GatewayKeyFile: "/secrets/gw.pk8", Environ: env}.Masks()
	want := []string{
		filepath.Join(home, ".spawn-node", "agy-homes"),
		filepath.Join(root, "agy-homes"),
		filepath.Join(root, "guardian"),
		filepath.Join(home, ".cargo", "credentials"),
		filepath.Join(home, ".cargo", "credentials.toml"),
		"/opt/cargo-custom/credentials",
		"/opt/cargo-custom/credentials.toml",
		"/run/user/" + uid + "/spawn",
		"/run/user/" + uid + "/credentials",
		"/run/custom-rt/spawn",
		"/run/custom-rt/credentials",
		filepath.Join(home, ".local", "share", "spawn-rsi", "cas"),
		filepath.Join(home, ".local", "share", "spawn-rsi", "node-artifacts"),
		filepath.Join(home, ".local", "share", "spawn-rsi", "node-results"),
		"/srv/xdg-data/spawn-rsi/cas",
		"/srv/xdg-data/spawn-rsi/node-artifacts",
		"/srv/xdg-data/spawn-rsi/node-results",
		"/secrets/gw.pk8",
	}
	for _, w := range want {
		if n := countString(m, w); n != 1 {
			t.Errorf("Masks lacks %s once (count=%d): %v", w, n, m)
		}
	}
	for _, keep := range []string{
		home, root,
		filepath.Join(home, ".cargo"),
		filepath.Join(home, ".cargo", "bin"),
		filepath.Join(home, ".cargo", "registry"),
		filepath.Join(home, ".cargo", "git"),
		filepath.Join(home, ".cargo", "config.toml"),
		"/opt/cargo-custom",
		"/opt/cargo-custom/bin",
		filepath.Join(home, ".spawn-node"),
		filepath.Join(home, ".local", "share"),
		filepath.Join(home, ".local", "share", "spawn-rsi"),
	} {
		if slices.Contains(m, keep) {
			t.Errorf("Masks hides %s too broadly: %v", keep, m)
		}
	}
	// CARGO_HOME=~/.cargo, XDG_RUNTIME_DIR=/run/user/<uid>,
	// XDG_DATA_HOME=~/.local/share and the default node root add no duplicates.
	defRoot := filepath.Join(home, ".spawn-node")
	dup := MaskSet{NodeRoot: defRoot, Home: home, Environ: []string{
		"HOME=" + home,
		"CARGO_HOME=" + filepath.Join(home, ".cargo"),
		"XDG_RUNTIME_DIR=/run/user/" + uid,
		"XDG_DATA_HOME=" + filepath.Join(home, ".local", "share"),
	}}.Masks()
	for _, w := range []string{
		filepath.Join(home, ".spawn-node", "agy-homes"),
		filepath.Join(defRoot, "guardian"),
		filepath.Join(home, ".cargo", "credentials"),
		filepath.Join(home, ".cargo", "credentials.toml"),
		"/run/user/" + uid + "/spawn",
		"/run/user/" + uid + "/credentials",
		filepath.Join(home, ".local", "share", "spawn-rsi", "cas"),
	} {
		if n := countString(dup, w); n != 1 {
			t.Errorf("dedup %s count=%d, want 1: %v", w, n, dup)
		}
	}
	// The node root is inferred from the MaskSet paths when NodeRoot is empty.
	inf := MaskSet{StateDir: "/node/state", Home: "/h"}.Masks()
	for _, w := range []string{"/node/guardian", "/node/agy-homes"} {
		if !slices.Contains(inf, w) {
			t.Errorf("inferred root lacks %s: %v", w, inf)
		}
	}
}
