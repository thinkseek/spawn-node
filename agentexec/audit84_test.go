package agentexec

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// Audit 84 P1-1: lease dir, api_key_file and home are all checked against
// credentials and protected roots even when the lease has no home.
func TestKeepLeaseDirAndAPIKeyFileRejectedWhenHomeEmpty(t *testing.T) {
	home := t.TempDir()
	allowed := filepath.Join(t.TempDir(), "ok")
	if err := os.MkdirAll(allowed, 0o700); err != nil {
		t.Fatal(err)
	}
	nodeRoot := t.TempDir()
	ex := &Executor{cfg: Config{Home: home, ProtectedRoots: NodeRootPrivatePaths(nodeRoot)}}
	for name, lease := range map[string]*KeepLease{
		"dir in spawn config": {LeaseID: "l", Dir: filepath.Join(home, ".config", "spawn", "x")},
		"dir in ssh":          {LeaseID: "l", Dir: filepath.Join(home, ".ssh")},
		"key in ssh":          {LeaseID: "l", APIKeyFile: filepath.Join(home, ".ssh", "id_rsa")},
		"key in d6-cas":       {LeaseID: "l", Dir: allowed, APIKeyFile: filepath.Join(nodeRoot, "d6-cas", "k")},
		"in agy-homes":        {LeaseID: "l", Home: filepath.Join(nodeRoot, "agy-homes", "p")},
		"unclean dir":         {LeaseID: "l", Dir: allowed + "/../x"},
	} {
		if err := ex.validateKeepLeaseHome(lease); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Dir: allowed, APIKeyFile: filepath.Join(allowed, "key")}); err != nil {
		t.Errorf("valid lease paths rejected: %v", err)
	}

	srv := startFakeKeepServer(t)
	credDir := filepath.Join(home, ".config", "spawn")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srv.dir = credDir
	srv.nextLease, srv.nextKey = KeepLease{LeaseID: "l-cred-dir", Kind: "claude_proxy", BaseURL: "https://r.test", APIKeyFile: "api_key"}, "sk-x"
	herdr := &scriptHerdr{}
	ex2 := newKeepExec(t, srv, herdr, "claude", "claude-main", func(c *Config) { c.Home = home })
	_, _, err := ex2.acquireKeepForJobCtx(context.Background(), &proto.Grant{JobID: "j"}, proto.AgentGrantInputs{Engine: "claude"}, "claude-main", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("lease dir in credential tree: err=%v", err)
	}
	if !slices.Equal(srv.releasedIDs, []string{"l-cred-dir"}) {
		t.Fatalf("released = %v, want [l-cred-dir]", srv.releasedIDs)
	}
}

// Audit 84 P2-4: keep-protected roots include herdr/spawn-config masks and
// the live (reloaded) engine homes.
func TestKeepLeaseProtectedRootsIncludeReloadedAndEnvMasks(t *testing.T) {
	home := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	herdrDir := filepath.Join(t.TempDir(), "herdr-live")
	ex := &Executor{cfg: Config{Home: home, HerdrSocket: filepath.Join(herdrDir, "hc.sock")}}
	liveHome := filepath.Join(t.TempDir(), "live-home")
	ex.UpdateEngineHomes(map[string]string{"claude": liveHome}, nil)
	for name, h := range map[string]string{
		"xdg spawn config": filepath.Join(xdg, "spawn", "x"),
		"herdr socket dir": filepath.Join(herdrDir, "x"),
		"reloaded home":    filepath.Join(liveHome, "x"),
	} {
		if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Home: h}); err == nil {
			t.Errorf("%s accepted as lease home", name)
		}
	}
	allowed := filepath.Join(t.TempDir(), "allowed")
	if err := os.MkdirAll(allowed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Home: allowed}); err != nil {
		t.Errorf("separate home rejected: %v", err)
	}
}

// Audit 84 P2-3: a granted lease is released when post-response validation
// fails (bad JSON, lease_id mismatch, invalid dir, api_key_file escape or
// non-regular api_key_file).
func TestKeepLeaseReleasesOnPostResponseValidationError(t *testing.T) {
	srv := startFakeKeepServer(t)
	c, ctx := NewKeepClient(srv.sock), context.Background()
	cases := []struct {
		name  string
		setup func(id string)
	}{
		{"corrupt json", func(id string) {
			srv.leaseJSON = "{not json"
			srv.nextLease = KeepLease{LeaseID: id, Kind: "claude_proxy", BaseURL: "https://r.test"}
		}},
		{"lease_id mismatch", func(id string) {
			srv.leaseJSON = `{"lease_id":"other"}`
			srv.nextLease = KeepLease{LeaseID: id, Kind: "claude_proxy", BaseURL: "https://r.test"}
		}},
		{"invalid dir", func(id string) {
			srv.leaseJSON = ""
			srv.respDir = "relative/dir"
			srv.nextLease = KeepLease{LeaseID: id, Kind: "claude_proxy", BaseURL: "https://r.test"}
		}},
		{"api_key_file escape", func(id string) {
			srv.leaseJSON, srv.respDir = "", ""
			srv.nextLease = KeepLease{LeaseID: id, Kind: "claude_proxy", BaseURL: "https://r.test", APIKeyFile: "../escape.key"}
		}},
		{"api_key_file not regular", func(id string) {
			srv.leaseJSON, srv.respDir = "", ""
			if err := os.MkdirAll(filepath.Join(srv.dir, id, "api_key"), 0o700); err != nil {
				t.Fatal(err)
			}
			srv.nextLease = KeepLease{LeaseID: id, Kind: "claude_proxy", BaseURL: "https://r.test", APIKeyFile: "api_key"}
		}},
	}
	for _, tc := range cases {
		id := "l-" + strings.ReplaceAll(tc.name, " ", "-")
		srv.leaseJSON, srv.respDir = "", ""
		tc.setup(id)
		if _, err := c.Lease(ctx, "claude-main", "s", 60); err == nil {
			t.Errorf("%s: lease accepted", tc.name)
		}
		if !slices.Contains(srv.releasedIDs, id) {
			t.Errorf("%s: granted lease %s not released (released=%v)", tc.name, id, srv.releasedIDs)
		}
	}
}

// Audit 84 P2-5: readRegularNoFollow (and applyKeepEnv) reject an ancestor
// swapped for a symlink after the lease was validated.
func TestKeepReadRegularNoFollowRejectsSwappedAncestor(t *testing.T) {
	keyPath := func(t *testing.T) string {
		t.Helper()
		base := t.TempDir()
		realDir := filepath.Join(base, "real")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(realDir, "api_key")
		if err := os.WriteFile(p, []byte("sk-swap\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		moved := filepath.Join(base, "moved")
		if err := os.Rename(realDir, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, realDir); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := keyPath(t)
	if _, err := readRegularNoFollow(p, 1<<10); err == nil || !strings.Contains(err.Error(), "symlink ancestor") {
		t.Fatalf("swapped ancestor read: err=%v", err)
	}
	p2 := keyPath(t)
	j := &Job{r2: &r2{keep: &keepRunState{lease: &KeepLease{LeaseID: "l", Kind: "claude_proxy", BaseURL: "https://r.test", APIKeyFile: p2}}}}
	if err := j.applyKeepEnv(map[string]string{}); err == nil || !strings.Contains(err.Error(), "symlink ancestor") {
		t.Fatalf("applyKeepEnv after ancestor swap: err=%v", err)
	}
}

// Audit 84 P2-9: env values are used verbatim (never trimmed) and the new
// file-path credential variables are masked, rejecting unsafe values.
func TestCredentialMaskPathsVerbatimEnvAndFileVars(t *testing.T) {
	const home = "/home/u"
	got := CredentialMaskPaths(home, []string{
		"HOME=" + home,
		"XDG_CONFIG_HOME= /xdg",
		"GNUPGHOME= /opt/gnupg",
		"GOOGLE_APPLICATION_CREDENTIALS=/opt/gcp.json",
		"AWS_WEB_IDENTITY_TOKEN_FILE=/opt/aws-token",
		"NPM_CONFIG_USERCONFIG=/opt/npmrc",
		"PIP_CONFIG_FILE=/opt/pip.conf",
	})
	for _, want := range []string{"/opt/gcp.json", "/opt/aws-token", "/opt/npmrc", "/opt/pip.conf"} {
		if !slices.Contains(got, want) {
			t.Errorf("CredentialMaskPaths lacks %s: %v", want, got)
		}
	}
	for _, not := range []string{"/xdg/spawn", "/opt/gnupg"} {
		if slices.Contains(got, not) {
			t.Errorf("CredentialMaskPaths trimmed env value into %s: %v", not, got)
		}
	}
	for _, key := range []string{"GOOGLE_APPLICATION_CREDENTIALS", "AWS_WEB_IDENTITY_TOKEN_FILE", "NPM_CONFIG_USERCONFIG", "PIP_CONFIG_FILE"} {
		for _, bad := range []string{"/dev/null", "relative/path", "/home/u//x", "/", ""} {
			out := CredentialMaskPaths(home, []string{"HOME=" + home, key + "=" + bad})
			if slices.Contains(out, "/home/u/x") || slices.Contains(out, "/dev/null") || slices.Contains(out, "relative/path") {
				t.Errorf("%s=%q accepted: %v", key, bad, out)
			}
		}
	}
}

// Audit 84 P2-10/P2-11: MaskSet uses the effective spawn environment for
// Herdr/Keep masks and masks a custom guardian workdir.
func TestMaskSetSpawnEnvAndCustomGuardianWorkdir(t *testing.T) {
	root, home, runtime, xdg := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtime)
	t.Setenv("XDG_CONFIG_HOME", xdg)
	customGW := filepath.Join(t.TempDir(), "custom-guardian")
	m := MaskSet{NodeRoot: root, Home: home, GuardianWorkdir: customGW}.Masks()
	for _, want := range []string{
		filepath.Join(runtime, "herdr-core"),
		filepath.Join(runtime, "keep"),
		filepath.Join(runtime, "keep-agent"),
		customGW,
		filepath.Join(root, "guardian"),
	} {
		if !slices.Contains(m, want) {
			t.Errorf("MaskSet.Masks lacks %s: %v", want, m)
		}
	}
}
