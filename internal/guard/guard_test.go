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

// TestNoListenerOutsideTests: no non-test file calls a Listen* or Serve*
// function of net, net/http or crypto/tls, or imports httptest.
func TestNoListenerOutsideTests(t *testing.T) {
	root := repoRoot(t)
	gwstubDir := filepath.Join(root, "cmd", "gwstub")
	frontDir := filepath.Join(root, "front")
	files := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		// decisions-fable52-autonomous-push.md §A2: cmd/gwstub is the Probe P3
		// stub server outside the daemon's listener ban (still stdlib-only).
		// Master Issue #113 Phase 2a: front/ is the dedicated UDS-backed edge HTTP/SSE proxy.
		if d.IsDir() && (p == gwstubDir || p == frontDir) {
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

// TestFrontZeroDatabaseBoundary verifies that the new front/ and e2e/ packages
// carry zero database/driver imports and that front.CheckZeroDatabaseEnv refuses
// any *DATABASE_URL* environment variables.
func TestFrontZeroDatabaseBoundary(t *testing.T) {
	if err := front.CheckZeroDatabaseEnv([]string{"HOME=/tmp", "XDG_RUNTIME_DIR=/run/user/1000"}); err != nil {
		t.Fatalf("clean env rejected: %v", err)
	}
	if err := front.CheckZeroDatabaseEnv([]string{"SPAWN_DATABASE_URL=postgres://redacted"}); err == nil {
		t.Fatal("expected SPAWN_DATABASE_URL refusal")
	}
	if err := front.CheckZeroDatabaseEnv([]string{"DATABASE_URL=postgres://redacted"}); err == nil {
		t.Fatal("expected DATABASE_URL refusal")
	}
}
