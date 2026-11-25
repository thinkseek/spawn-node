package guard

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// guardName is the identifier sandbox/nocgo_linux.go leaves undefined: the
// compiler's message for a Linux build with cgo.
const guardName = "spawn_node_needs_CGO_ENABLED_0_on_Linux_because_syscall_AllThreadsSyscall_returns_ENOTSUP_when_cgo_is_linked"

// TestLinuxBuildRefusesCgo: syscall.AllThreadsSyscall (the capability drop)
// returns ENOTSUP when runtime/cgo is linked, so a Linux build of the daemon
// with cgo must not compile, and one with CGO_ENABLED=0 must.
func TestLinuxBuildRefusesCgo(t *testing.T) {
	root := repoRoot(t)
	sandboxDir := filepath.Join(root, "sandbox")

	// 1. The guard file is in the linux/amd64 package exactly when cgo is.
	for _, cgo := range []bool{true, false} {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = "linux", "amd64", cgo
		pkg, err := ctx.ImportDir(sandboxDir, 0)
		if err != nil {
			t.Fatal(err)
		}
		if in := slices.Contains(pkg.GoFiles, "nocgo_linux.go"); in != cgo {
			t.Fatalf("CGO_ENABLED=%v: nocgo_linux.go in the package: %v (%v)", cgo, in, pkg.GoFiles)
		}
		if !slices.Contains(pkg.GoFiles, "ns_linux.go") {
			t.Fatalf("ns_linux.go (AllThreadsSyscall) missing from the linux package: %v", pkg.GoFiles)
		}
	}

	// 2. The whole linux/amd64 package with cgo fails to type-check with
	// the guard's error and no other (imports read from the export data
	// of a CGO_ENABLED=0 linux build: their API is the same).
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	list := exec.Command(goBin, "list", "-export", "-deps", "-f", "{{.ImportPath}} {{.Export}}", "./sandbox")
	list.Dir = root
	list.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
	b, err := list.Output()
	if err != nil {
		t.Fatalf("go list -export: %v", err)
	}
	exports := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if path, file, ok := strings.Cut(line, " "); ok && file != "" {
			exports[path] = file
		}
	}
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = "linux", "amd64", true
	pkg, err := ctx.ImportDir(sandboxDir, 0)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range pkg.GoFiles {
		f, err := parser.ParseFile(fset, filepath.Join(sandboxDir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		if f, ok := exports[path]; ok {
			return os.Open(f)
		}
		return nil, fmt.Errorf("no export data for %s", path)
	})
	var typeErrs []string
	conf := types.Config{Importer: imp, GoVersion: "go1.26", Error: func(err error) { typeErrs = append(typeErrs, err.Error()) }}
	conf.Sizes = types.SizesFor("gc", "amd64")
	_, _ = conf.Check(module+"/sandbox", fset, files, nil)
	if len(typeErrs) != 1 || !strings.Contains(typeErrs[0], "nocgo_linux.go") || !strings.Contains(typeErrs[0], "undefined: "+guardName) {
		t.Fatalf("linux+cgo sandbox package: want exactly the guard's error, got %d:\n%s", len(typeErrs), strings.Join(typeErrs, "\n"))
	}
	t.Logf("linux+cgo: %s", typeErrs[0])

	// 3. The daemon itself: CGO_ENABLED=0 builds, CGO_ENABLED=1 does not.
	out := filepath.Join(t.TempDir(), "spawn-node")
	buildLinux := func(cgo string) (string, error) {
		cmd := exec.Command(goBin, "build", "-o", out, "./cmd/spawn-node")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED="+cgo, "GOFLAGS=-mod=mod")
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	if msg, err := buildLinux("0"); err != nil {
		t.Fatalf("CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build: %v\n%s", err, msg)
	}
	msg, err := buildLinux("1")
	switch {
	case err == nil:
		t.Fatal("CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build succeeded")
	case strings.Contains(msg, guardName):
		t.Logf("CGO_ENABLED=1 refused by the guard")
	case strings.Contains(msg, "# runtime/cgo"):
		// No C toolchain for linux/amd64 here (a cross build): the C step
		// fails before the guard is reached; 1 and 2 above stand for it.
		if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
			t.Fatalf("native linux/amd64: runtime/cgo failed instead of the guard:\n%s", msg)
		}
		t.Logf("CGO_ENABLED=1 failed in runtime/cgo (no linux/amd64 C toolchain on %s/%s)", runtime.GOOS, runtime.GOARCH)
	default:
		t.Fatalf("CGO_ENABLED=1 failed, but not by the guard:\n%s", msg)
	}
}
