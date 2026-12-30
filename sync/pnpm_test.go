package nodesync

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
)

// pnpmV9Fixture is a realistic pnpm v9 lockfile: quoted and bare keys, a
// scoped package, all four root dependency maps, single-quoted specifiers
// (including a range with spaces) and strict integrity resolutions. The
// packages snapshot even contains a quoted '*' peer range, which the
// security scan must accept (it is a scalar, not a YAML alias).
const pnpmV9Fixture = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      '@scope/core':
        specifier: 4.4.0
        version: 4.4.0
      plain-pkg:
        specifier: '^1.2.3'
        version: 1.2.3
      range-pkg:
        specifier: ~2.0.0
        version: 2.0.1
    devDependencies:
      '@types/scope':
        specifier: ^19.3.0
        version: 19.3.0
      build-tool:
        specifier: '>=5.0.0 <6.0.0'
        version: 5.9.3
    optionalDependencies:
      native-opt:
        specifier: 2.3.3
        version: 2.3.3
    peerDependencies:
      react:
        specifier: '>=18.0.0'
        version: 19.3.1

packages:

  '@scope/core@4.4.0':
    resolution: {integrity: sha512-7Mz8bmGoY6tZ6l3C2TXwNMLVSr0I8HPwjjFIERAuJFj3rWwLxdF2ZLkDqdrVuEE1dx5b/VXyIsP4WoSU6Q40KQ==}

  plain-pkg@1.2.3:
    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}

  range-pkg@2.0.1:
    resolution: {integrity: sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==}

  '@types/scope@19.3.0':
    resolution: {integrity: sha512-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC==}

  build-tool@5.9.3:
    resolution: {integrity: sha512-DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD==}

  native-opt@2.3.3:
    resolution: {integrity: sha512-EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE==}

  react@19.3.1:
    resolution: {integrity: sha512-FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF==}
    peerDependencies:
      '@types/react': '*'
      react: ^18.0.0 || ^19.0.0
`

// pnpmMinimalValid is the smallest lock the parser accepts; adversarial
// cases mutate it so each rejection is attributable to one rule.
const pnpmMinimalValid = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      ok-pkg:
        specifier: 1.0.0
        version: 1.0.0

packages:

  ok-pkg@1.0.0:
    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}
`

func TestDetectLockFormat(t *testing.T) {
	cases := []struct {
		name string
		lock string
		want lockFormat
	}{
		{"npm json object", `{"name":"w","lockfileVersion":3}`, lockFormatNPM},
		{"npm json with leading whitespace", "  \n\t{\"a\":1}", lockFormatNPM},
		{"pnpm v9", pnpmV9Fixture, lockFormatPnpm},
		{"pnpm bare header", "lockfileVersion: 9\nimporters:\n", lockFormatPnpm},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := detectLockFormat([]byte(tc.lock))
			if err != nil {
				t.Fatalf("detectLockFormat: %v", err)
			}
			if got != tc.want {
				t.Fatalf("format = %d, want %d", got, tc.want)
			}
		})
	}
	if _, err := detectLockFormat(nil); err == nil {
		t.Fatal("empty lock accepted")
	}
	if _, err := detectLockFormat([]byte("this is not a lockfile\njust prose\n")); err == nil ||
		!strings.Contains(err.Error(), "unrecognized") {
		t.Fatalf("unknown format error = %v", err)
	}
}

func TestUnquotePnpmScalar(t *testing.T) {
	cases := map[string]string{
		`^1.2.3`:          `^1.2.3`,
		`'^1.2.3'`:        `^1.2.3`,
		`'4.4.0'`:         `4.4.0`,
		`'it''s-ok'`:      `it's-ok`,
		`''`:              ``,
		`  '  spaced  ' `: `  spaced  `,
	}
	for in, want := range cases {
		if got := unquotePnpmScalar(in); got != want {
			t.Errorf("unquotePnpmScalar(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPackageJSONFromPnpmLockRealistic(t *testing.T) {
	pkg, err := PackageJSONFromPnpmLock([]byte(pnpmV9Fixture))
	if err != nil {
		t.Fatalf("PackageJSONFromPnpmLock: %v", err)
	}
	var got pnpmPackageJSON
	if err := json.Unmarshal(pkg, &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, pkg)
	}
	if got.Name != "spawn-web" || !got.Private {
		t.Fatalf("header = %+v", got)
	}
	want := map[string]map[string]string{
		"dependencies": {
			"@scope/core": "4.4.0",  // bare scalar stays verbatim
			"plain-pkg":   "^1.2.3", // single-quoted scalar unquoted
			"range-pkg":   "~2.0.0",
		},
		"devDependencies": {
			"@types/scope": "^19.3.0",
			"build-tool":   ">=5.0.0 <6.0.0", // quoted range with spaces
		},
		"optionalDependencies": {
			"native-opt": "2.3.3",
		},
		"peerDependencies": {
			"react": ">=18.0.0",
		},
	}
	gotMaps := map[string]map[string]string{
		"dependencies":         got.Dependencies,
		"devDependencies":      got.DevDependencies,
		"optionalDependencies": got.OptionalDependencies,
		"peerDependencies":     got.PeerDependencies,
	}
	for section, wantDeps := range want {
		have := gotMaps[section]
		if len(have) != len(wantDeps) {
			t.Errorf("%s has %d entries %v, want %d", section, len(have), have, len(wantDeps))
		}
		for name, spec := range wantDeps {
			if have[name] != spec {
				t.Errorf("%s[%q] = %q, want %q\npackage.json:\n%s", section, name, have[name], spec, pkg)
			}
		}
	}
	// Deterministic: repeated extraction is byte-identical and map keys are
	// emitted sorted by encoding/json.
	pkg2, err := PackageJSONFromPnpmLock([]byte(pnpmV9Fixture))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pkg, pkg2) {
		t.Fatalf("non-deterministic output:\n%s\nvs\n%s", pkg, pkg2)
	}
	if idxScope := strings.Index(string(pkg), `"@scope/core"`); idxScope < 0 {
		t.Fatalf("scoped dependency missing from JSON:\n%s", pkg)
	}
}

// TestPackageJSONFromPnpmLockRealWorld parses the exact pnpm-lock.yaml v9
// shipped by thinkseek/spawn main (vendored as testdata), including its
// 97 integrity resolutions and the quoted '*' peer range.
func TestPackageJSONFromPnpmLockRealWorld(t *testing.T) {
	lock, err := os.ReadFile(filepath.Join("testdata", "pnpm-lock-v9.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := PackageJSONFromPnpmLock(lock)
	if err != nil {
		t.Fatalf("real-world pnpm v9 lock rejected: %v", err)
	}
	var got struct {
		Name            string            `json:"name"`
		Private         bool              `json:"private"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(pkg, &got); err != nil {
		t.Fatalf("generated package.json invalid: %v", err)
	}
	if got.Name != "spawn-web" || !got.Private {
		t.Fatalf("unexpected header: %s", pkg)
	}
	wantDeps := map[string]string{
		"@hugeicons/core-free-icons": "4.4.0",
		"@xterm/xterm":               "6.0.0",
		"d3-scale":                   "^4.0.3",
		"d3-shape":                   "^3.2.1",
		"d3-time-format":             "^4.1.1",
		"lucide-react":               "^1.67.0",
		"motion":                     "^14.9.1",
		"react":                      "^19.3.1",
		"react-dom":                  "^19.3.1",
	}
	if len(got.Dependencies) != len(wantDeps) {
		t.Errorf("dependencies count = %d (%v), want %d", len(got.Dependencies), got.Dependencies, len(wantDeps))
	}
	for name, spec := range wantDeps {
		if got.Dependencies[name] != spec {
			t.Errorf("dependency %s = %q, want %q", name, got.Dependencies[name], spec)
		}
	}
	wantDev := map[string]string{
		"@tailwindcss/vite":     "^4.3.4",
		"@types/d3-scale":       "^4.0.9",
		"@types/d3-shape":       "^3.2.0",
		"@types/d3-time-format": "^4.0.3",
		"@types/react":          "^19.3.0",
		"@types/react-dom":      "^19.3.0",
		"@vitejs/plugin-react":  "^6.2.1",
		"tailwindcss":           "^4.3.4",
		"typescript":            "^5.9.3",
		"vite":                  "^8.3.5",
	}
	if len(got.DevDependencies) != len(wantDev) {
		t.Errorf("devDependencies count = %d (%v), want %d", len(got.DevDependencies), got.DevDependencies, len(wantDev))
	}
	for name, spec := range wantDev {
		if got.DevDependencies[name] != spec {
			t.Errorf("devDependency %s = %q, want %q", name, got.DevDependencies[name], spec)
		}
	}
}

func TestPackageJSONFromPnpmLockSecurityRejections(t *testing.T) {
	specLine := "        specifier: 1.0.0"
	replaceSpec := func(repl string) string {
		return strings.Replace(pnpmMinimalValid, specLine, repl, 1)
	}
	cases := []struct {
		name    string
		lock    string
		wantErr string
	}{
		{"backslash anywhere", strings.Replace(pnpmMinimalValid, "lockfileVersion: '9.0'",
			"lockfileVersion: '9.0'\n# escaped \\ sequence", 1), "backslash"},
		{"double quote anywhere", replaceSpec(`        specifier: "^1.0.0"`), "double quote"},
		{"yaml anchor", replaceSpec("        specifier: &anchored 1.0.0"), "anchor/alias/tag"},
		{"yaml alias", replaceSpec("        specifier: *someAlias"), "anchor/alias/tag"},
		{"yaml tag", replaceSpec("        specifier: !!str 1.0.0"), "anchor/alias/tag"},
		{"merge key", strings.Replace(pnpmMinimalValid, "    dependencies:\n",
			"    dependencies:\n      <<: {}\n", 1), "merge key"},
		{"complex key", strings.Replace(pnpmMinimalValid, "      ok-pkg:\n",
			"      ? complex-key\n      ok-pkg:\n", 1), "complex key"},
		{"file scheme", replaceSpec("        specifier: file:../local-pkg"), "non-registry scheme"},
		{"link scheme", replaceSpec("        specifier: link:../linked-pkg"), "non-registry scheme"},
		{"portal scheme", replaceSpec("        specifier: portal:../portal"), "non-registry scheme"},
		{"workspace scheme", replaceSpec("        specifier: workspace:*"), "non-registry scheme"},
		{"git scheme", replaceSpec("        specifier: git://github.com/a/b.git"), "non-registry scheme"},
		{"git+ scheme", replaceSpec("        specifier: git+https://github.com/a/b.git"), "non-registry scheme"},
		{"github scheme", replaceSpec("        specifier: github:user/repo"), "non-registry scheme"},
		{"gitlab scheme", replaceSpec("        specifier: gitlab:user/repo"), "non-registry scheme"},
		{"bitbucket scheme", replaceSpec("        specifier: bitbucket:user/repo"), "non-registry scheme"},
		{"https scheme", replaceSpec("        specifier: https://example.com/pkg.tgz"), "non-registry scheme"},
		{"npm alias scheme", replaceSpec("        specifier: npm:real-pkg@1.0.0"), "non-registry scheme"},
		{"smuggled npm alias inside engines line", strings.Replace(pnpmMinimalValid,
			"    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}",
			"    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n    engines: {node: '>=18.0.0', npm: 'npm:evil@1.0.0'}", 1), "non-registry scheme"},
		{"smuggled url inside engines line", strings.Replace(pnpmMinimalValid,
			"    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}",
			"    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n    engines: {node: '>=18.0.0', npm: 'https://evil.example/x.tgz'}", 1), "non-registry scheme"},
		{"non-integrity resolution tarball", strings.Replace(pnpmMinimalValid,
			"    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}",
			"    resolution: {tarball: https://example.com/ok.tgz}", 1), "resolution"},
		{"resolution with extra source field", strings.Replace(pnpmMinimalValid,
			"    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}",
			"    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=, tarball: x}", 1), "resolution"},
		{"bad specifier characters", replaceSpec("        specifier: ^1.0.0#frag"), "invalid registry specifier"},
		{"missing root importer", "lockfileVersion: '9.0'\n\npackages:\n\n  ok-pkg@1.0.0:\n    resolution: {integrity: sha512-AA==}\n", "missing root importer"},
		{"unsupported major version", strings.Replace(pnpmMinimalValid, "lockfileVersion: '9.0'",
			"lockfileVersion: '6.0'", 1), "unsupported lockfileVersion major 6"},
		{"missing header", "importers:\n\n  .:\n    dependencies:\n      ok-pkg:\n        specifier: 1.0.0\n", "missing lockfileVersion header"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg, err := PackageJSONFromPnpmLock([]byte(tc.lock))
			if err == nil {
				t.Fatalf("expected rejection containing %q, got package.json:\n%s", tc.wantErr, pkg)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestPackageJSONFromPnpmLockAllowsCanonicalEnginesNpmKey(t *testing.T) {
	lock := strings.Replace(pnpmMinimalValid,
		"    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}",
		"    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n    engines: {node: '>=18.0.0', npm: '>=8.0.0'}", 1)
	if _, err := PackageJSONFromPnpmLock([]byte(lock)); err != nil {
		t.Fatalf("canonical engines line with npm key should be accepted, got: %v", err)
	}
}

func TestDefaultPnpmWebInstall(t *testing.T) {
	if len(DefaultPnpmWebInstall) < 2 || DefaultPnpmWebInstall[0] != "pnpm" || DefaultPnpmWebInstall[1] != "install" {
		t.Fatalf("bad default argv: %v", DefaultPnpmWebInstall)
	}
	joined := strings.Join(DefaultPnpmWebInstall, " ")
	for _, want := range []string{
		"--frozen-lockfile",
		"--prefer-offline",
		"--ignore-scripts",
		"--ignore-pnpmfile",
		"--config.modules-dir=node_modules",
		"--config.virtual-store-dir=node_modules/.pnpm",
		"--config.manage-package-manager-versions=false",
		"--pm-on-fail=ignore",
		"--config.package-import-method=copy",
		"--reporter=append-only",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("DefaultPnpmWebInstall missing %s", want)
		}
	}
	root := t.TempDir()
	store, err := cas.Open(filepath.Join(root, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Root: root, Store: store, Fetcher: &artifacts.Fetcher{}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.cfg.PnpmWebInstall, DefaultPnpmWebInstall) {
		t.Fatalf("nil PnpmWebInstall defaulted to %#v", s.cfg.PnpmWebInstall)
	}
	if !reflect.DeepEqual(s.cfg.WebInstall, DefaultWebInstall) {
		t.Fatalf("WebInstall default changed: %#v", s.cfg.WebInstall)
	}
}

// TestSyncWebPnpm drives syncWeb end-to-end with a stub pnpm argv. The stub
// behaves like the verified install: it requires the three materialized
// files, creates node_modules/.pnpm/lock.yaml as a copy of the lock, and
// leaves a marker proving the configured argv ran.
func TestSyncWebPnpm(t *testing.T) {
	s, gw, root := setup(t)
	lock := []byte(pnpmV9Fixture)
	w := cas.SHA256Of(lock).Hex
	gw.PutArtifact("sha256:"+w, lock)
	s.cfg.PnpmWebInstall = []string{"sh", "-c", `set -eu
test -f pnpm-lock.yaml
test -f package.json
test -f pnpm-workspace.yaml
test ! -s pnpm-workspace.yaml
grep -q '"name": "spawn-web"' package.json
grep -q '"@scope/core": "4.4.0"' package.json
grep -q '"react": ">=18.0.0"' package.json
mkdir -p node_modules/.pnpm
cp pnpm-lock.yaml node_modules/.pnpm/lock.yaml
echo pnpm-stub-ok > pnpm-stub-marker
`}

	if err := s.syncWeb(context.Background(), w); err != nil {
		t.Fatalf("syncWeb pnpm: %v", err)
	}
	if !s.Has("web_lock", w) {
		t.Fatal("Has(web_lock, w) is false after a successful pnpm sync")
	}
	if h := s.Holds()["web_lock"]; h != w {
		t.Fatalf("Holds()[web_lock] = %q, want %s", h, w)
	}
	dir := s.WebDir(w)
	for _, name := range []string{
		"pnpm-lock.yaml",
		"package.json",
		"pnpm-workspace.yaml",
		"pnpm-stub-marker",
		"node_modules",
		"node_modules/.pnpm/lock.yaml",
	} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("installed web-deps/%s missing %s: %v", w, name, err)
		}
	}
	installedLock, err := os.ReadFile(filepath.Join(dir, "pnpm-lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(installedLock, lock) || cas.SHA256Of(installedLock).Hex != w {
		t.Fatal("installed pnpm-lock.yaml is not the byte-identical content-addressed artifact")
	}
	lockCopy, err := os.ReadFile(filepath.Join(dir, "node_modules", ".pnpm", "lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(lockCopy, lock) {
		t.Fatal("node_modules/.pnpm/lock.yaml is not byte-identical to pnpm-lock.yaml")
	}
	pkgBytes, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pkg map[string]any
	if err := json.Unmarshal(pkgBytes, &pkg); err != nil {
		t.Fatalf("installed package.json invalid: %v", err)
	}
	if _, ok := pkg["dependencies"]; !ok {
		t.Fatalf("installed package.json lacks dependencies: %s", pkgBytes)
	}
	ents, err := os.ReadDir(filepath.Join(root, "web-deps"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".staging-") {
			t.Errorf("staging directory left behind: %s", e.Name())
		}
	}
}

// TestSyncWebPnpmLockRewriteRejected: an install that modifies
// pnpm-lock.yaml fails the post-install SHA check, installs nothing and
// does not advertise the hold.
func TestSyncWebPnpmLockRewriteRejected(t *testing.T) {
	s, gw, root := setup(t)
	lock := []byte(pnpmMinimalValid)
	w := cas.SHA256Of(lock).Hex
	gw.PutArtifact("sha256:"+w, lock)
	s.cfg.PnpmWebInstall = []string{"sh", "-c", `set -eu
printf '\n# rewritten by installer\n' >> pnpm-lock.yaml
mkdir -p node_modules/.pnpm
cp pnpm-lock.yaml node_modules/.pnpm/lock.yaml
`}

	err := s.syncWeb(context.Background(), w)
	if err == nil || !strings.Contains(err.Error(), "rewrote pnpm-lock.yaml") {
		t.Fatalf("expected pnpm-lock.yaml rewrite rejection, got: %v", err)
	}
	if s.Has("web_lock", w) {
		t.Fatal("web_lock hold advertised after a rewritten lockfile")
	}
	if _, err := os.Stat(s.WebDir(w)); !os.IsNotExist(err) {
		t.Fatalf("web-deps/%s was installed despite the rewrite (stat err=%v)", w, err)
	}
	ents, _ := os.ReadDir(filepath.Join(root, "web-deps"))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".staging-") {
			t.Errorf("staging directory left behind: %s", e.Name())
		}
	}
}

// TestSyncWebPnpmInstallFailurePropagates: a non-zero stub exit fails
// syncWeb and leaves no hold or installed version.
func TestSyncWebPnpmInstallFailurePropagates(t *testing.T) {
	s, gw, _ := setup(t)
	lock := []byte(pnpmMinimalValid)
	w := cas.SHA256Of(lock).Hex
	gw.PutArtifact("sha256:"+w, lock)
	s.cfg.PnpmWebInstall = []string{"sh", "-c", "echo pnpm boom >&2; exit 7"}

	if err := s.syncWeb(context.Background(), w); err == nil ||
		!strings.Contains(err.Error(), "exit status 7") {
		t.Fatalf("expected installer failure, got %v", err)
	}
	if s.Has("web_lock", w) {
		t.Fatal("web_lock held after installer failure")
	}
}

// pnpmPackagesBase is a valid lock whose packages: section has one
// integrity-only entry; the package-entry rule cases append or replace
// entries after it.
const pnpmPackagesBase = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      ok-pkg:
        specifier: 1.0.0
        version: 1.0.0

packages:

  ok-pkg@1.0.0:
    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}
`

// TestPackageJSONFromPnpmLockPackageEntryRules covers inline flow-mapping
// resolutions (which must not bypass the integrity-only rule), packages
// entries missing a resolution, inline entry values, and the distinct
// snapshots: section whose empty `{}` entries are normal pnpm output.
func TestPackageJSONFromPnpmLockPackageEntryRules(t *testing.T) {
	cases := []struct {
		name    string
		lock    string
		wantErr string // empty means the lock must be accepted
	}{
		{
			name:    "inline flow resolution with tarball and quoted entry key",
			lock:    pnpmPackagesBase + "\n  'evil@1.0.0': {resolution: {tarball: evil}}\n",
			wantErr: "resolution",
		},
		{
			name:    "inline flow resolution with integrity plus tarball field",
			lock:    pnpmPackagesBase + "\n  evil@1.0.0: { resolution: { integrity: sha512-abc, tarball: evil } }\n",
			wantErr: "resolution",
		},
		{
			name:    "quoted inline resolution key with directory source",
			lock:    pnpmPackagesBase + "\n  evil@1.0.0: {'resolution': {directory: /tmp}}\n",
			wantErr: "resolution",
		},
		{
			name: "packages entry without any resolution line",
			lock: `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      ok-pkg:
        specifier: 1.0.0
        version: 1.0.0

packages:

  evil@1.0.0:
    engines: {node: '>=18'}
`,
			wantErr: "no validated integrity resolution",
		},
		{
			name:    "packages entry with trailing inline flow metadata",
			lock:    pnpmPackagesBase + "\n  evil@1.0.0: {os: [linux]}\n",
			wantErr: "block mapping without an inline value",
		},
		{
			name: "snapshots empty flow entries are accepted",
			lock: pnpmPackagesBase + `
snapshots:

  ok-pkg@1.0.0: {}

  other@2.0.0:
    dependencies:
      ok-pkg: 1.0.0
`,
			wantErr: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg, err := PackageJSONFromPnpmLock([]byte(tc.lock))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected the lock to be accepted, got %v", err)
				}
				if !strings.Contains(string(pkg), `"ok-pkg": "1.0.0"`) {
					t.Fatalf("generated package.json missing the root dependency:\n%s", pkg)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got package.json:\n%s", tc.wantErr, pkg)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

// fileNlink returns the hard-link count of a path via the Unix stat shape.
func fileNlink(t *testing.T, p string) uint64 {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("syscall.Stat_t is unavailable on this platform")
	}
	return uint64(st.Nlink)
}

// TestRejectHardlinks checks the helper itself: ordinary copied files pass,
// a regular file with Nlink > 1 is reported, and the external inode is
// left writable.
func TestRejectHardlinks(t *testing.T) {
	root := t.TempDir()
	nm := filepath.Join(root, "node_modules")
	if err := os.MkdirAll(nm, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nm, "copy.txt"), []byte("copied\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := rejectHardlinks(nm); err != nil {
		t.Fatalf("a tree of copied files was rejected: %v", err)
	}

	storeDir := t.TempDir()
	storeFile := filepath.Join(storeDir, "store-file")
	if err := os.WriteFile(storeFile, []byte("store contents\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(storeFile, 0o644); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(nm, "linked.txt")
	if err := os.Link(storeFile, linked); err != nil {
		t.Fatal(err)
	}
	if n := fileNlink(t, linked); n != 2 {
		t.Fatalf("test setup: hardlink nlink = %d, want 2", n)
	}
	err := rejectHardlinks(nm)
	if err == nil || !strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("expected a hardlink error, got %v", err)
	}
	fi, err := os.Stat(storeFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("external store file mode = %v, want 0o644 (must not be frozen)", fi.Mode().Perm())
	}
}

// TestSyncWebPnpmRejectsHardlinkedNodeModules drives syncWeb with a stub
// installer that hardlinks a node_modules file to an external store file.
// The hardlink guard must fail syncWeb before s.install/MakeReadOnly, so
// the hold is not advertised and the external store inode stays writable.
func TestSyncWebPnpmRejectsHardlinkedNodeModules(t *testing.T) {
	s, gw, root := setup(t)
	lock := []byte(pnpmMinimalValid)
	w := cas.SHA256Of(lock).Hex
	gw.PutArtifact("sha256:"+w, lock)

	storeDir := t.TempDir()
	storeFile := filepath.Join(storeDir, "global-store-file")
	if err := os.WriteFile(storeFile, []byte("shared store contents\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(storeFile, 0o644); err != nil {
		t.Fatal(err)
	}

	// Pass the external store path through the syncer's command env; the
	// stub creates the required lock copy and one hardlinked file.
	s.cfg.Env = append(s.cfg.Env, "PNPM_TEST_STORE="+storeFile)
	s.cfg.PnpmWebInstall = []string{"sh", "-c", `set -eu
mkdir -p node_modules/.pnpm
cp pnpm-lock.yaml node_modules/.pnpm/lock.yaml
ln "$PNPM_TEST_STORE" node_modules/linked-from-store
`}

	err := s.syncWeb(context.Background(), w)
	if err == nil || !strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("expected syncWeb to reject hardlinked node_modules, got %v", err)
	}
	if s.Has("web_lock", w) {
		t.Fatal("web_lock hold advertised after a hardlink rejection")
	}
	if _, err := os.Stat(s.WebDir(w)); !os.IsNotExist(err) {
		t.Fatalf("web-deps/%s was installed despite hardlinks (stat err=%v)", w, err)
	}
	fi, err := os.Stat(storeFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("external store file mode changed to %v (want 0o644; MakeReadOnly must not run)", fi.Mode().Perm())
	}
	ents, err := os.ReadDir(filepath.Join(root, "web-deps"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".staging-") {
			t.Errorf("staging directory left behind: %s", e.Name())
		}
	}
}
