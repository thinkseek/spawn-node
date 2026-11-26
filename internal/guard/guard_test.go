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
// imports httptest.
func TestNoListenerOutsideTests(t *testing.T) {
	root := repoRoot(t)
	gwstubDir := filepath.Join(root, "cmd", "gwstub")
	frontDir := filepath.Join(root, "front")
	coordDir := filepath.Join(root, "coord")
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
	t.Logf("%d non-test files scanned: no listener", files)
}

// TestWorkerPackagesDoNotImportListeners enforces Issue #113 Safeguard #7:
// worker packages never import front/ or coord/ listener packages directly or
// transitively.
func TestWorkerPackagesDoNotImportListeners(t *testing.T) {
	root := repoRoot(t)
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	workerPkgs := []string{
		"./enroll", "./heartbeat", "./executor", "./cas",
		"./internal/daemon", "./sandbox", "./result", "./mirror",
		"./leases", "./identity", "./artifacts", "./proto", "./e2e",
	}
	cmd := exec.Command(goBin, append([]string{"list", "-deps"}, workerPkgs...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list worker deps: %v\n%s", err, out)
	}
	for _, dep := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if dep == module+"/front" || dep == module+"/coord" {
			t.Errorf("worker dependency graph imports listener package %s", dep)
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
	root := repoRoot(t)
	units := []string{
		"spawn-node-edge.service",
		"spawn-node-gw.service",
		"spawn-node-out.service",
	}
	for _, name := range units {
		p := filepath.Join(root, "deploy", "systemd", name)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read systemd unit %s: %v", name, err)
		}
		text := string(raw)
		if strings.Contains(strings.ToLower(text), "spawn.env") {
			t.Errorf("%s must never reference spawn.env", name)
		}
		if strings.Contains(strings.ToUpper(text), "DATABASE_URL") {
			t.Errorf("%s must never reference DATABASE_URL", name)
		}
	}
}
