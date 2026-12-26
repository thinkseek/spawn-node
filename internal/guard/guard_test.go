package guard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/coord"
	"github.com/thinkseek/spawn-node/front"
)

const module = "github.com/thinkseek/spawn-node"

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestDepsStandardLibraryOnly: `go list -deps ./...` (production code, no
// tests) names only the standard library and this module, and no
// database/sql or driver package; go.mod requires nothing.
func TestDepsStandardLibraryOnly(t *testing.T) {
	root := repoRoot(t)
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	cmd := exec.Command(goBin, "list", "-deps", "-f", "{{.ImportPath}} {{.Standard}}", "./...")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		path, std, _ := strings.Cut(line, " ")
		n++
		if std != "true" && path != module && !strings.HasPrefix(path, module+"/") {
			t.Errorf("third-party dependency: %s", path)
		}
		if strings.HasPrefix(path, "database/") || strings.Contains(path, "driver") && !strings.HasPrefix(path, "internal/") {
			t.Errorf("database package in the binary's dependencies: %s", path)
		}
		if path == "net/http/httptest" || path == "testing" {
			t.Errorf("test-only package in production dependencies: %s", path)
		}
	}
	t.Logf("%d packages, all standard library or %s", n, module)
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mod), "require") {
		t.Errorf("go.mod requires a module:\n%s", mod)
	}
	if _, err := os.Stat(filepath.Join(root, "go.sum")); err == nil {
		t.Error("go.sum exists: something was downloaded")
	}
}

// TestNoListenerOutsideTests: no non-test file outside cmd/gwstub, front, and
// coord calls a Listen* or Serve* function of net, net/http or crypto/tls, or
// imports httptest. Exceptions: per-job Unix sockets (mcp_bridge.go) and the
// opt-in offline doctor --live-probe loopback-only proxy (live_probe.go).
func TestNoListenerOutsideTests(t *testing.T) {
	root := repoRoot(t)
	gwstubDir := filepath.Join(root, "cmd", "gwstub")
	frontDir := filepath.Join(root, "front")
	coordDir := filepath.Join(root, "coord")
	liveProbePath := filepath.Join(root, "agentexec", "live_probe.go")
	files := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		// Only cmd/gwstub (Probe P3 test stub), front/ (edge/node-gw/outbound),
		// and coord/ (blind E2E relay) may instantiate listeners.
		if d.IsDir() && (p == gwstubDir || p == frontDir || p == coordDir) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if p == liveProbePath {
			src, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			if !strings.Contains(string(src), `net.Listen("tcp", "127.0.0.1:0")`) {
				t.Errorf("%s must bind strictly to 127.0.0.1:0", p)
			}
		}
		names := map[string]string{} // local name -> import path
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			name := path[strings.LastIndex(path, "/")+1:]
			if imp.Name != nil {
				name = imp.Name.Name
			}
			names[name] = path
			if path == "net/http/httptest" {
				t.Errorf("%s imports net/http/httptest", p)
			}
			if strings.HasPrefix(path, "database/") {
				t.Errorf("%s imports %s", p, path)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			x, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			switch names[x.Name] {
			case "net", "net/http", "crypto/tls":
				// Local job IPC only. ListenUnix cannot open an IP listener.
				if names[x.Name] == "net" && sel.Sel.Name == "ListenUnix" && p == filepath.Join(root, "agentexec", "mcp_bridge.go") {
					return true
				}
				// Opt-in offline doctor --live-probe capture proxy (verified 127.0.0.1:0 above).
				if p == liveProbePath && ((names[x.Name] == "net" && sel.Sel.Name == "Listen") || (names[x.Name] == "net/http" && sel.Sel.Name == "Server")) {
					return true
				}
				if strings.HasPrefix(sel.Sel.Name, "Listen") || strings.HasPrefix(sel.Sel.Name, "Serve") || sel.Sel.Name == "Server" {
					t.Errorf("%s uses %s.%s", p, x.Name, sel.Sel.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no files scanned")
	}
	t.Logf("%d non-test files scanned: no network listener", files)
}

// TestWorkerPackagesDoNotImportListeners enforces Issue #113 Safeguard #7:
// worker packages never import front/ or coord/ listener packages directly or
// transitively.
func TestWorkerPackagesDoNotImportListeners(t *testing.T) {
	TestWorkerPackagesDoNotImportFrontOrCoord(t)
}

// TestWorkerPackagesDoNotImportFrontOrCoord enforces Defense #7 via `go list -deps`
// across all 24 worker packages: zero direct or transitive dependency on front/,
// coord/, database/*, or test packages (`testing`, `net/http/httptest`).
func TestWorkerPackagesDoNotImportFrontOrCoord(t *testing.T) {
	root := repoRoot(t)
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	workerPkgs := []string{
		"./agentexec",
		"./agentobs",
		"./artifacts",
		"./cas",
		"./device",
		"./enroll",
		"./executor",
		"./heartbeat",
		"./identity",
		"./leases",
		"./mirror",
		"./power",
		"./proto",
		"./result",
		"./sandbox",
		"./spec",
		"./sync",
		"./watchdog",
		"./internal/daemon",
		"./internal/hostdisk",
		"./internal/hostmem",
		"./internal/nodegc",
		"./internal/readiness",
		"./internal/transport",
	}
	for _, pkg := range workerPkgs {
		cmd := exec.Command(goBin, "list", "-deps", pkg)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
		}
		deps := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(deps) == 0 || (len(deps) == 1 && deps[0] == "") {
			t.Fatalf("go list -deps %s returned empty output", pkg)
		}
		for _, dep := range deps {
			switch {
			case dep == module+"/front" || strings.HasPrefix(dep, module+"/front/"):
				t.Errorf("worker package %s transitively imports forbidden listener package %s", pkg, dep)
			case dep == module+"/coord" || strings.HasPrefix(dep, module+"/coord/"):
				t.Errorf("worker package %s transitively imports forbidden listener package %s", pkg, dep)
			case dep == "database" || strings.HasPrefix(dep, "database/"):
				t.Errorf("worker package %s transitively imports forbidden database package %s", pkg, dep)
			case dep == "testing" || strings.HasPrefix(dep, "testing/") || dep == "net/http/httptest":
				t.Errorf("worker package %s transitively imports test-only package %s", pkg, dep)
			case dep == module+"/internal/fakegw" || dep == module+"/internal/testrepo" || dep == module+"/internal/fakehost":
				t.Errorf("worker package %s transitively imports test helper package %s", pkg, dep)
			}
		}
	}
}

// TestFrontZeroDatabaseBoundary verifies that front (edge, node, outbound) and
// coord (blind relay) entrypoints carry zero database/driver imports and refuse
// any `*DATABASE_URL*` environment variables.
func TestFrontZeroDatabaseBoundary(t *testing.T) {
	if err := front.CheckZeroDatabaseEnv([]string{"HOME=/tmp", "XDG_RUNTIME_DIR=/run/user/1000"}); err != nil {
		t.Fatalf("clean env rejected: %v", err)
	}
	if err := coord.CheckZeroDatabaseEnv([]string{"HOME=/tmp"}); err != nil {
		t.Fatalf("clean coord env rejected: %v", err)
	}
	for _, bad := range []string{"SPAWN_DATABASE_URL", "DATABASE_URL", "CUSTOM_DATABASE_URL"} {
		t.Setenv(bad, "postgres://redacted")
		if err := front.CheckZeroDatabaseEnv(os.Environ()); err == nil {
			t.Fatalf("front allowed %s", bad)
		}
		if err := coord.CheckZeroDatabaseEnv(os.Environ()); err == nil {
			t.Fatalf("coord allowed %s", bad)
		}
		if _, err := front.NewEdgeHandler(front.Config{CoreSock: "/tmp/unused.sock", SkipStartPing: true}); err == nil {
			t.Fatalf("NewEdgeHandler allowed %s", bad)
		}
		if _, err := front.NewNodeGWHandler(front.NodeGWConfig{CoreSock: "/tmp/unused.sock", SkipStartPing: true}); err == nil {
			t.Fatalf("NewNodeGWHandler allowed %s", bad)
		}
		if _, err := front.NewOutboundHandler(front.OutboundConfig{}); err == nil {
			t.Fatalf("NewOutboundHandler allowed %s", bad)
		}
		if _, err := coord.NewHandler(coord.Config{}); err == nil {
			t.Fatalf("coord.NewHandler allowed %s", bad)
		}
	}
}

// TestSystemdUnitsNoSpawnEnv verifies reference systemd templates never reference
// spawn.env or DATABASE_URL.
func TestSystemdUnitsNoSpawnEnv(t *testing.T) {
	TestSystemdUnitsInvariants(t)
}

// TestSystemdUnitsInvariants audits all deploy/systemd/*.service units for Defense #11
// memory caps, GOMEMLIMIT, bind-retry configuration, credential delivery, and zero DATABASE_URL.
func TestSystemdUnitsInvariants(t *testing.T) {
	root := repoRoot(t)
	matches, err := filepath.Glob(filepath.Join(root, "deploy", "systemd", "*.service"))
	if err != nil {
		t.Fatalf("glob systemd units: %v", err)
	}
	if len(matches) < 3 {
		t.Fatalf("expected >= 3 systemd units, found %v", matches)
	}
	byName := make(map[string]string, len(matches))
	for _, p := range matches {
		name := filepath.Base(p)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read systemd unit %s: %v", name, err)
		}
		text := string(raw)
		byName[name] = text
		if strings.Contains(strings.ToLower(text), "spawn.env") {
			t.Errorf("%s must never reference spawn.env", name)
		}
		if strings.Contains(strings.ToUpper(text), "DATABASE_URL") {
			t.Errorf("%s must never reference DATABASE_URL", name)
		}
		if !hasNonEmptyDirective(text, "MemoryMax=") {
			t.Errorf("%s missing explicit non-empty MemoryMax=", name)
		}
		if !hasNonEmptyDirective(text, "Environment=GOMEMLIMIT=") {
			t.Errorf("%s missing explicit non-empty Environment=GOMEMLIMIT=", name)
		}
	}
	for _, required := range []string{"spawn-node-edge.service", "spawn-node-gw.service", "spawn-node-out.service"} {
		if _, ok := byName[required]; !ok {
			t.Fatalf("missing required systemd unit %s", required)
		}
	}
	if edge := byName["spawn-node-edge.service"]; !strings.Contains(edge, "--bind-retry-timeout") {
		t.Errorf("spawn-node-edge.service must enable --bind-retry-timeout")
	}
	if gw := byName["spawn-node-gw.service"]; !strings.Contains(gw, "--bind-retry-timeout") {
		t.Errorf("spawn-node-gw.service must enable --bind-retry-timeout")
	}
	out := byName["spawn-node-out.service"]
	if !strings.Contains(out, "LoadCredential=typesafe.api-key:/run/keep/typesafe.api-key") {
		t.Errorf("spawn-node-out.service missing LoadCredential=typesafe.api-key:/run/keep/typesafe.api-key")
	}
	if !strings.Contains(out, "RestartPreventExitStatus=243 78") {
		t.Errorf("spawn-node-out.service missing RestartPreventExitStatus=243 78")
	}
	checkNodeDaemonUnit(t, byName["spawn-node.service"])
}

// checkNodeDaemonUnit audits spawn-node.service (O55 C1): KillMode=mixed so
// a stop or upgrade signals only the daemon (never control-group, which
// would mass-kill worker cgroups), a stop timeout covering the default
// 5-minute drain plus 60 s, SIGHUP config reload and Restart=always.
func checkNodeDaemonUnit(t *testing.T, unit string) {
	t.Helper()
	if unit == "" {
		t.Fatal("missing required systemd unit spawn-node.service")
	}
	directives := map[string]string{}
	for _, line := range strings.Split(unit, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Errorf("spawn-node.service: malformed line %q", line)
			continue
		}
		if k == "Environment" {
			ek, ev, _ := strings.Cut(v, "=")
			directives["Environment:"+ek] = ev
			continue
		}
		directives[k] = v
	}
	for k, want := range map[string]string{
		"KillMode":                             "mixed",
		"TimeoutStopSec":                       "360",
		"ExecReload":                           "/bin/kill -HUP $MAINPID",
		"Restart":                              "always",
		"KillSignal":                           "SIGTERM",
		"RestartPreventExitStatus":             "78 76",
		"Environment:SPAWN_NODE_DRAIN_TIMEOUT": "5m",
	} {
		if got := directives[k]; got != want {
			t.Errorf("spawn-node.service %s=%q, want %q", k, got, want)
		}
	}
	if !strings.Contains(directives["ExecStart"], " run ") || !strings.Contains(directives["ExecStart"], "--config ") {
		t.Errorf("spawn-node.service ExecStart must run the daemon with --config: %q", directives["ExecStart"])
	}
	if strings.Contains(unit, "KillMode=control-group") || strings.Contains(unit, "KillMode=process") {
		t.Error("spawn-node.service must use KillMode=mixed only")
	}
}

func hasNonEmptyDirective(unitText, prefix string) bool {
	for _, line := range strings.Split(unitText, "\n") {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, prefix); ok && strings.TrimSpace(rest) != "" {
			return true
		}
	}
	return false
}
