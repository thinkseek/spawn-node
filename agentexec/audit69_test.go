package agentexec

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

func TestCredentialMaskPathsCoversAltAndEnvStores(t *testing.T) {
	const home = "/home/u"
	env := []string{
		"HOME=" + home,
		"XDG_CONFIG_HOME=/xdg/config",
		"XDG_DATA_HOME=/xdg/data",
		"CLOUDSDK_CONFIG=/opt/cloudsdk",
		"GNUPGHOME=/opt/gnupg",
		"DOCKER_CONFIG=/opt/docker",
		"KUBECONFIG=/opt/k1:/opt/k2:relative-entry",
		"AWS_SHARED_CREDENTIALS_FILE=/opt/aws/credentials",
		"AWS_CONFIG_FILE=/opt/aws/config",
		"GIT_CONFIG_GLOBAL=/opt/gitconfig",
		"CARGO_HOME=/opt/cargo",
		"GIT_CONFIG_GLOBAL_EXTRA=/ignored",
	}
	got := CredentialMaskPaths(home, env)
	want := []string{
		"/home/u/.ssh", "/home/u/.gnupg", "/home/u/.netrc", "/home/u/.git-credentials", "/home/u/.pgpass",
		"/home/u/.npmrc", "/home/u/.pypirc", "/home/u/.gitconfig",
		"/home/u/.config/git/config", "/home/u/.config/gcloud", "/home/u/.azure",
		"/home/u/.config/pip", "/home/u/.config/uv", "/home/u/.config/1password",
		"/home/u/.local/share/keyrings", "/home/u/.local/share/gnupg",
		"/home/u/.config/gh", "/home/u/.aws", "/home/u/.docker", "/home/u/.kube",
		"/home/u/.claude", "/home/u/.claude.json", "/home/u/.codex", "/home/u/.gemini",
		"/home/u/.config/anthropic", "/home/u/.config/antigravity", "/home/u/.hermes", "/home/u/.t3",
		"/home/u/.spawn-node/agy-homes",
		"/home/u/.cargo/credentials", "/home/u/.cargo/credentials.toml",
		"/home/u/.config/spawn", "/xdg/config/spawn", "/xdg/config/gh",
		"/opt/cloudsdk", "/opt/gnupg", "/opt/docker", "/opt/k1", "/opt/k2",
		"/opt/aws/credentials", "/opt/aws/config", "/opt/gitconfig",
		"/opt/cargo/credentials", "/opt/cargo/credentials.toml",
		"/home/u/.local/share/spawn-rsi/cas", "/home/u/.local/share/spawn-rsi/node-artifacts",
		"/home/u/.local/share/spawn-rsi/node-results", "/home/u/.local/share/spawn-rsi/ws",
		"/home/u/.local/share/pa/archive",
		"/xdg/data/spawn-rsi/cas", "/xdg/data/spawn-rsi/node-artifacts",
		"/xdg/data/spawn-rsi/node-results", "/xdg/data/spawn-rsi/ws",
		"/xdg/data/pa/archive",
		"/data/spawn-rsi/ws", "/data01/pa-state/archive",
	}
	for _, w := range want {
		if n := countString(got, w); n != 1 {
			t.Errorf("CredentialMaskPaths lacks %s once (count=%d): %v", w, n, got)
		}
	}
	for _, keep := range []string{home, "/", "/home/u/.cargo", "/home/u/.local/share/spawn-rsi", "/xdg/config", "/xdg/data"} {
		if slices.Contains(got, keep) {
			t.Errorf("CredentialMaskPaths over-masks %s: %v", keep, got)
		}
	}
	if slices.Contains(got, "/ignored") || slices.Contains(got, "relative-entry") {
		t.Errorf("CredentialMaskPaths accepted unexpected path: %v", got)
	}
}

func TestMaskSetTranscriptAndArchiveRootsMasked(t *testing.T) {
	const home = "/home/u"
	m := MaskSet{Home: home, XDGConfigHome: "/xdg/config", Environ: []string{
		"HOME=" + home, "XDG_CONFIG_HOME=/xdg/config", "XDG_DATA_HOME=/xdg/data",
	}}.Masks()
	for _, want := range []string{
		"/home/u/.local/share/spawn-rsi/ws",
		"/home/u/.local/share/pa/archive",
		"/xdg/data/spawn-rsi/ws",
		"/xdg/data/pa/archive",
		"/data/spawn-rsi/ws",
		"/data01/pa-state/archive",
		"/home/u/.local/share/spawn-rsi/cas",
		"/xdg/data/spawn-rsi/node-results",
		"/home/u/.npmrc", "/home/u/.pypirc", "/home/u/.gitconfig",
		"/home/u/.config/git/config", "/home/u/.config/gcloud", "/home/u/.azure",
		"/home/u/.config/pip", "/home/u/.config/uv", "/home/u/.config/1password",
		"/home/u/.local/share/keyrings", "/home/u/.local/share/gnupg",
		"/xdg/config/gh",
	} {
		if n := countString(m, want); n != 1 {
			t.Errorf("MaskSet.Masks lacks %s once (count=%d): %v", want, n, m)
		}
	}
	for _, keep := range []string{home, "/home/u/.local/share/spawn-rsi", "/data/spawn-rsi", "/home/u/.cargo"} {
		if slices.Contains(m, keep) {
			t.Errorf("MaskSet.Masks over-masks %s: %v", keep, m)
		}
	}
}

func TestJailSnapshotDirInWritableAndFormerRootChecks(t *testing.T) {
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
	job, home := mk("job"), mk("home")
	snapshot := mk("former/snap")
	self := filepath.Join(root, "bin", "spawn-node")
	if err := os.MkdirAll(filepath.Dir(self), 0o700); err != nil {
		t.Fatal(err)
	}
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
	l := Launch{Ask: tiers.Ask{Tier: tiers.L1}, Dir: job, Home: home, SnapshotDir: snapshot, Self: self, Engine: []string{"sh"}, Env: map[string]string{"PATH": "/usr/bin:/bin"}}
	for name, former := range map[string]string{
		"former root holds snapshot": filepath.Join(root, "former"),
		"snapshot holds root":        root,
	} {
		j := Jail{Bwrap: "/usr/bin/bwrap", Empty: empty, EmptyDir: emptyDir, FormerRoots: []string{former}}
		if _, err := j.Argv(l); !errors.Is(err, ErrFormerRootUnmasked) {
			t.Errorf("%s: %v, want ErrFormerRootUnmasked", name, err)
		}
	}
	argv, err := (Jail{Bwrap: "/usr/bin/bwrap", Empty: empty, EmptyDir: emptyDir}).Argv(l)
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(argv, " "); !strings.Contains(joined, "--bind "+snapshot+" "+snapshot) {
		t.Errorf("snapshot dir not bound writable: %s", joined)
	}
}

func TestNewRejectsInsecureKeepSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "kp-") // ADR-012: short sun_path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "ka.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	ex, err := New(Config{KeepAgentSocket: sock})
	if err != nil {
		t.Fatalf("valid 0700 keep socket refused: %v", err)
	}
	ex.Close()

	if err := os.Chmod(sock, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{KeepAgentSocket: sock}); err == nil {
		t.Fatal("group-writable keep socket accepted")
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{KeepAgentSocket: sock}); err == nil {
		t.Fatal("keep socket in group-readable parent accepted")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link.sock")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{KeepAgentSocket: link}); err == nil {
		t.Fatal("symlinked keep socket accepted")
	}
	if _, err := New(Config{KeepAgentSocket: "relative.sock"}); err == nil {
		t.Fatal("relative keep socket accepted")
	}
}

func TestKeepLeaseHomeRejectsMaskedAndProtectedRoots(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	state := t.TempDir()
	ex := &Executor{cfg: Config{
		Home: home, WorkRoot: work, ForbiddenRoots: []string{state},
		ProtectedRoots: NodeRootPrivatePaths(root),
	}}
	allowed := filepath.Join(t.TempDir(), "lease-home")
	if err := os.MkdirAll(allowed, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		home string
		ok   bool
	}{
		"separate lease home":      {allowed, true},
		"masked ssh dir":           {filepath.Join(home, ".ssh"), false},
		"below masked gcloud":      {filepath.Join(home, ".config", "gcloud", "x"), false},
		"node home contains masks": {home, false},
		"below work root":          {filepath.Join(work, "home"), false},
		"inside forbidden":         {filepath.Join(state, "home"), false},
		"inside d6-cas":            {filepath.Join(root, "d6-cas", "objects"), false},
		"inside repos":             {filepath.Join(root, "repos", "r.git"), false},
		"inside cargo-homes":       {filepath.Join(root, "cargo-homes", "r"), false},
		"contains private root":    {root, false},
		"relative":                 {"relative/home", false},
		"slash":                    {"/", false},
	} {
		err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l-1", Home: tc.home})
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", name, err, tc.ok)
		}
	}
}

func TestKeepLeaseHomeRejectedReleasesLease(t *testing.T) {
	srv := startFakeKeepServer(t)
	home := t.TempDir()
	leaseID := "l-bad-home"
	if err := os.MkdirAll(filepath.Join(srv.dir, leaseID), 0o700); err != nil {
		t.Fatal(err)
	}
	srv.nextLease = KeepLease{LeaseID: leaseID, Kind: "claude_cli", Home: filepath.Join(home, ".ssh")}
	herdr := &scriptHerdr{}
	ex := newKeepExec(t, srv, herdr, "claude", "claude-main", func(c *Config) { c.Home = home })
	_, _, err := ex.acquireKeepForJobCtx(context.Background(), &proto.Grant{JobID: "j-bad"}, proto.AgentGrantInputs{Engine: "claude"}, "claude-main", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("acquire with masked lease home: err=%v", err)
	}
	if !slices.Equal(srv.releasedIDs, []string{leaseID}) {
		t.Fatalf("released = %v, want %s", srv.releasedIDs, leaseID)
	}
}

func TestKeepLeaseAPIKeyFileConfinement(t *testing.T) {
	srv := startFakeKeepServer(t)
	c, ctx := NewKeepClient(srv.sock), context.Background()
	srv.nextKey = "sk-confined"
	outside := filepath.Join(t.TempDir(), "outside.key")
	for name, keyFile := range map[string]string{
		"outside absolute": outside,
		"relative escape":  "../escape.key",
	} {
		srv.nextLease = KeepLease{LeaseID: "l-" + strings.ReplaceAll(name, " ", "-"), Kind: "claude_proxy", BaseURL: "https://r.test", APIKeyFile: keyFile}
		if _, err := c.Lease(ctx, "claude-main", "s", 60); err == nil {
			t.Errorf("%s: api_key_file %q accepted", name, keyFile)
		}
	}
	leaseID := "l-symlink-ancestor"
	leaseDir := filepath.Join(srv.dir, leaseID)
	if err := os.MkdirAll(leaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(leaseDir, "link")); err != nil {
		t.Fatal(err)
	}
	srv.nextLease = KeepLease{LeaseID: leaseID, Kind: "claude_proxy", BaseURL: "https://r.test", APIKeyFile: "link/api_key"}
	if _, err := c.Lease(ctx, "claude-main", "s", 60); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlink ancestor api_key_file: err=%v", err)
	}
	srv.nextLease = KeepLease{LeaseID: "l-ok-rel", Kind: "claude_proxy", BaseURL: "https://r.test", APIKeyFile: "api_key"}
	lease, err := c.Lease(ctx, "claude-main", "s", 60)
	if err != nil || !withinDir(filepath.Join(srv.dir, "l-ok-rel"), lease.APIKeyFile) {
		t.Fatalf("valid relative api_key_file: lease=%+v err=%v", lease, err)
	}
	absInside := filepath.Join(srv.dir, "l-ok-abs", "api_key")
	srv.nextLease = KeepLease{LeaseID: "l-ok-abs", Kind: "claude_proxy", BaseURL: "https://r.test", APIKeyFile: absInside}
	lease, err = c.Lease(ctx, "claude-main", "s", 60)
	if err != nil || lease.APIKeyFile != absInside {
		t.Fatalf("valid absolute api_key_file: lease=%+v err=%v", lease, err)
	}
}

func assertVictimUnchanged(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "KEEP-VICTIM" {
		t.Fatalf("victim %s changed: %q (%v)", path, b, err)
	}
}

func TestAtomicWritersIgnorePreplantedSymlinks(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("KEEP-VICTIM"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Guardian handoff.
	work := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(work, "HANDOFF.md.tmp")); err != nil {
		t.Fatal(err)
	}
	if _, err := writeGuardianHandoff(work, "node", "m1", "m2", "reason", "fd", "act", "screen", "tail", time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	assertVictimUnchanged(t, victim)

	// Native session cache atomic write.
	ndir := t.TempDir()
	npath := filepath.Join(ndir, "abc.jsonl")
	if err := os.Symlink(victim, npath+".part"); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic0600(npath, []byte("native-data")); err != nil {
		t.Fatal(err)
	}
	assertVictimUnchanged(t, victim)
	if b, err := os.ReadFile(npath); err != nil || string(b) != "native-data" {
		t.Fatalf("native write = %q (%v)", b, err)
	}

	// Runtime-2 bundle copy.
	jobDir := t.TempDir()
	if err := os.MkdirAll(OutDir(jobDir), 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("bundle-bytes")
	if err := os.WriteFile(filepath.Join(OutDir(jobDir), "bundle.bin"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "bundle.bin")
	if err := os.Symlink(victim, dst+".part"); err != nil {
		t.Fatal(err)
	}
	if err := copyChecked(jobDir, "bundle.bin", dst, int64(len(content)), proto.SHA256Hex(content)); err != nil {
		t.Fatal(err)
	}
	assertVictimUnchanged(t, victim)
	if b, err := os.ReadFile(dst); err != nil || string(b) != string(content) {
		t.Fatalf("copied bundle = %q (%v)", b, err)
	}

	// Durable usage acknowledgement.
	jd := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(jd, UsageAckedFile+".part")); err != nil {
		t.Fatal(err)
	}
	if err := markUsageAcked(jd); err != nil {
		t.Fatal(err)
	}
	assertVictimUnchanged(t, victim)
	if !usageAcked(jd) {
		t.Fatal("usage.acked not written")
	}
}

// Audit 76 P2-4: the agent jail masks the credentials inside every
// <root>/cargo-homes/<R> registry home while leaving its bin, registry,
// git and cargo-homes itself readable.
func TestMaskSetMasksCargoHomesCredentials(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := strings.Repeat("a", 64)
	reg := filepath.Join(root, "cargo-homes", r)
	for _, d := range []string{"bin", "registry", "git"} {
		if err := os.MkdirAll(filepath.Join(reg, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	creds := filepath.Join(reg, "credentials")
	credsToml := filepath.Join(reg, "credentials.toml")
	if err := os.WriteFile(creds, []byte("canary\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credsToml, []byte("token = \"canary\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const home = "/home/u"
	m := MaskSet{NodeRoot: root, StateDir: filepath.Join(root, "state"), Home: home}.Masks()
	for _, want := range []string{creds, credsToml} {
		if n := countString(m, want); n != 1 {
			t.Errorf("MaskSet.Masks lacks %s once (count=%d): %v", want, n, m)
		}
	}
	for _, keep := range []string{
		filepath.Join(root, "cargo-homes"),
		reg,
		filepath.Join(reg, "bin"),
		filepath.Join(reg, "registry"),
		filepath.Join(reg, "git"),
	} {
		if slices.Contains(m, keep) {
			t.Errorf("MaskSet.Masks over-masks %s: %v", keep, m)
		}
	}
	// The node root is inferred from the MaskSet paths when NodeRoot is empty.
	inf := MaskSet{StateDir: filepath.Join(root, "state"), Home: home}.Masks()
	for _, want := range []string{creds, credsToml} {
		if !slices.Contains(inf, want) {
			t.Errorf("inferred-root MaskSet.Masks lacks %s: %v", want, inf)
		}
	}
}

func TestValidateAdoptedSnapshotDir(t *testing.T) {
	job := "/tmp/jobs/agent-a.1"
	for _, tc := range []struct {
		jobDir, snap string
		ok           bool
	}{
		{job, "", true},
		{job, job + "/snap", true},
		{job, "/tmp/jobs/other/snap", false},
		{job, job, false},
		{job, "/tmp/jobs/agent-a.1/../other", false},
		{"", "/tmp/snap", false},
		{job, "relative/snap", false},
		{job, "/", false},
	} {
		if err := validateAdoptedSnapshotDir(tc.jobDir, tc.snap); (err == nil) != tc.ok {
			t.Errorf("validateAdoptedSnapshotDir(%q,%q) err=%v, want ok=%v", tc.jobDir, tc.snap, err, tc.ok)
		}
	}
}
