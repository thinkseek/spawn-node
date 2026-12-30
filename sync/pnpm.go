package nodesync

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Web lockfile dialects. mirror/controller.go detectWebLock already detects
// both filenames; the syncer must parse and install each with its own tool:
// package-lock.json is JSON consumed by `npm ci`, while pnpm-lock.yaml is a
// v9 YAML lock consumed by pnpm. Both arrive as the same content-addressed
// web_lock W and land in web-deps/<W>/node_modules.
type lockFormat int

const (
	lockFormatUnknown lockFormat = iota
	lockFormatNPM
	lockFormatPnpm
)

// detectLockFormat classifies a fetched lockfile from its bytes alone. A
// JSON object is the npm lock; every other accepted lock must carry the
// pnpm lockfileVersion header. Unknown content is rejected rather than
// guessed, so a swapped or corrupted artifact fails closed.
func detectLockFormat(lock []byte) (lockFormat, error) {
	trimmed := bytes.TrimSpace(lock)
	if len(trimmed) == 0 {
		return lockFormatUnknown, errors.New("web lockfile is empty")
	}
	if trimmed[0] == '{' {
		return lockFormatNPM, nil
	}
	for _, raw := range strings.Split(string(lock), "\n") {
		if pnpmHeaderKeyRE.MatchString(strings.TrimSuffix(raw, "\r")) {
			return lockFormatPnpm, nil
		}
	}
	return lockFormatUnknown, errors.New(
		"web lockfile format unrecognized: expected a package-lock.json JSON object or a pnpm-lock.yaml lockfileVersion header")
}

// DefaultPnpmWebInstall is the argv run in a pnpm staging directory. It is
// the Go-side counterpart of the pnpm invocation in
// thinkseek/spawn scripts/web-install.sh, verified against the pnpm 12 on
// the spawn nodes:
//
//   - --frozen-lockfile installs exactly the locked resolution and refuses
//     to update the lock;
//   - --prefer-offline reuses the local content store and fetches only what
//     is missing;
//   - --ignore-scripts runs no lifecycle code (parity with the npm path's
//     --ignore-scripts);
//   - --ignore-pnpmfile stops a .pnpmfile.cjs hook from rewriting resolution;
//   - modules-dir and virtual-store-dir are pinned inside the staging tree
//     so pnpm never materializes node_modules elsewhere;
//   - manage-package-manager-versions=false and --pm-on-fail=ignore keep the
//     host pnpm in charge instead of downloading a packageManager pin;
//   - package-import-method=copy copies every file out of the global pnpm
//     store, so no installed regular file shares an inode with the store
//     before cas.MakeReadOnly freezes web-deps/<W>;
//   - --reporter=append-only keeps captured output deterministic.
var DefaultPnpmWebInstall = []string{
	"pnpm", "install",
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
}

var (
	// pnpmHeaderKeyRE recognizes the lockfileVersion mapping key at column 0.
	pnpmHeaderKeyRE = regexp.MustCompile(`^lockfileVersion[ \t]*:`)

	// pnpmLockHeaderRE parses the header value, e.g. `lockfileVersion: '9.0'`
	// or `lockfileVersion: 9`. Only major version 9 is supported by this
	// parser and the pinned pnpm invocation.
	pnpmLockHeaderRE = regexp.MustCompile(`^lockfileVersion:[ \t]*'?([0-9]+)(?:\.[0-9]+)?'?[ \t]*$`)

	// pnpmSpecifierRE is the closed grammar for a root importer specifier:
	// a plain registry version/range (the same character class
	// scripts/web-install.sh applies to package.json dependency values).
	// It deliberately excludes ':', '/', quotes and every other character
	// that could spell a path, URL, alias or command.
	pnpmSpecifierRE = regexp.MustCompile(`^[0-9A-Za-z.^~<>=|* +-]+$`)

	// pnpmPackageNameRE accepts registry package names, scoped or bare.
	pnpmPackageNameRE = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$`)

	// pnpmResolutionAnywhereRE detects a `resolution` mapping key anywhere
	// on a line, using the same boundary rule as scripts/web-install.sh:
	// at line start or after a space, `{` or `,`, bare or single-quoted.
	// A resolution key nested inside an inline flow mapping is caught too.
	pnpmResolutionAnywhereRE = regexp.MustCompile(`(?:^|[ {,])'?resolution'?[ ]*:`)

	// pnpmCanonicalResolutionLineRE is the only accepted resolution line:
	// an indented block key whose value is a registry integrity alone,
	// `resolution: {integrity: <token>}` (token includes the sha512- prefix
	// and base64 padding). Any line carrying a resolution key that does not
	// match this whole-line form — inline flow maps, tarball/directory/git
	// sources, extra fields — is refused.
	pnpmCanonicalResolutionLineRE = regexp.MustCompile(`^ +resolution: \{integrity: [A-Za-z0-9+/=-]+\}$`)

	// pnpmYAMLTokenRE detects YAML anchor/alias/tag indicators in the
	// contextual form used by the web-install.sh check_lock awk:
	// an &/*/! indicator directly followed by a node-name character, with
	// the indicator at line start or after a YAML delimiter. A quoted
	// scalar such as `'*'` does not match because the character after `*`
	// is the closing quote.
	pnpmYAMLTokenRE = regexp.MustCompile(`(^|[ :,\[{-])[&*!][A-Za-z!]`)

	// pnpmCanonicalEnginesLineRE recognizes a standalone pnpm v9 `engines:`
	// metadata line inside `packages:`, e.g.
	// `    engines: {node: '>=18.0.0', npm: '>=8.0.0'}` (written by rollup 4.x
	// and other registry packages). Every value is restricted to plain semver
	// range characters (no ':', '/' or URLs), so skipping pnpmSchemeRE on this
	// exact line avoids false-positiving on the `npm:` engine key while staying
	// fail-closed against `npm:<pkg>` dependency aliases and injected schemes.
	pnpmCanonicalEnginesLineRE = regexp.MustCompile(`^ +engines: \{[a-z][a-z0-9_-]*: '?[0-9A-Za-z.^~<>=|* +-]+'?(?:, [a-z][a-z0-9_-]*: '?[0-9A-Za-z.^~<>=|* +-]+'?)*\}$`)

	// pnpmSchemeRE flags non-registry dependency schemes in mapping keys and
	// scalar values. The scheme must start the scalar or follow a
	// non-alphanumeric boundary, so the substring `file:` inside
	// `Lockfile:` is not a false positive. `git+` is matched anywhere.
	pnpmSchemeRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:file|link|portal|workspace|git|github|gitlab|bitbucket|http|https|npm):|git\+`)
)

// pnpmRootMaps are the root importer dependency maps extracted into the
// generated package.json, in emission order.
var pnpmRootMaps = []string{
	"dependencies",
	"devDependencies",
	"optionalDependencies",
	"peerDependencies",
}

// pnpmPackageJSON is the deterministic manifest emitted from a pnpm v9
// lockfile's root importer. The name is fixed (the lock does not record the
// root package name) and private is set so pnpm never publishes the staging
// tree. Maps are marshaled with sorted keys by encoding/json.
type pnpmPackageJSON struct {
	Name                 string            `json:"name"`
	Private              bool              `json:"private"`
	Dependencies         map[string]string `json:"dependencies,omitempty"`
	DevDependencies      map[string]string `json:"devDependencies,omitempty"`
	OptionalDependencies map[string]string `json:"optionalDependencies,omitempty"`
	PeerDependencies     map[string]string `json:"peerDependencies,omitempty"`
}

// PackageJSONFromPnpmLock builds the package.json a frozen pnpm install
// needs from a pnpm v9 lockfile's root importer (`.`). The lockfile is
// written back verbatim alongside it, so the node needs nothing but the
// content-addressed lock. Every byte is security-checked first with the
// same fail-closed rules as thinkseek/spawn scripts/web-install.sh
// check_lock: the lock is untrusted artifact content and pnpm's own YAML
// decoder would accept escape smuggling, anchors and non-registry sources.
func PackageJSONFromPnpmLock(lock []byte) ([]byte, error) {
	if err := validatePnpmLockSecurity(lock); err != nil {
		return nil, err
	}
	major, ok := pnpmLockMajorVersion(lock)
	if !ok {
		return nil, errors.New("pnpm-lock.yaml: missing lockfileVersion header")
	}
	if major != 9 {
		return nil, fmt.Errorf("pnpm-lock.yaml: unsupported lockfileVersion major %d; web sync supports v9", major)
	}
	deps, err := parsePnpmRootDeps(lock)
	if err != nil {
		return nil, err
	}
	out := pnpmPackageJSON{
		Name:                 "spawn-web",
		Private:              true,
		Dependencies:         deps["dependencies"],
		DevDependencies:      deps["devDependencies"],
		OptionalDependencies: deps["optionalDependencies"],
		PeerDependencies:     deps["peerDependencies"],
	}
	// Encode without HTML escaping so range characters such as '>' and '<'
	// stay verbatim (the specifier grammar permits them); JSON consumers
	// decode either form, but verbatim output matches the lockfile and the
	// npm path's preserved manifest text. Map keys are still sorted.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// validatePnpmLockSecurity runs the whole-file supply-chain checks. It is
// deliberately line-oriented and closed-grammar: anything outside the
// dialect pnpm itself writes for registry-only v9 locks is refused.
func validatePnpmLockSecurity(lock []byte) error {
	// A backslash or double quote anywhere enables YAML double-quoted
	// escape smuggling ("\x66ile:", "r\x65solution") that a line rule reading
	// raw text cannot see after decoding. pnpm writes neither character.
	if bytes.Contains(lock, []byte(`\`)) {
		return errors.New("pnpm-lock.yaml: contains a backslash (pnpm writes none; YAML escape smuggling refused)")
	}
	if bytes.Contains(lock, []byte(`"`)) {
		return errors.New("pnpm-lock.yaml: contains a double quote (pnpm writes none; YAML double-quoted escape smuggling refused)")
	}
	for i, raw := range strings.Split(string(lock), "\n") {
		lineno := i + 1
		line := strings.TrimRight(strings.TrimSuffix(raw, "\r"), " \t")
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		if strings.Contains(indent, "\t") {
			return fmt.Errorf("pnpm-lock.yaml:%d: tab indentation is not accepted", lineno)
		}
		trimmed := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmed, "?") {
			return fmt.Errorf("pnpm-lock.yaml:%d: YAML complex key ('?') refused", lineno)
		}
		if strings.Contains(line, "<<:") {
			return fmt.Errorf("pnpm-lock.yaml:%d: YAML merge key ('<<:') refused", lineno)
		}
		if pnpmYAMLTokenRE.MatchString(line) {
			return fmt.Errorf("pnpm-lock.yaml:%d: YAML anchor/alias/tag indicator (&/*/!) refused", lineno)
		}
		if pnpmResolutionAnywhereRE.MatchString(line) && !pnpmCanonicalResolutionLineRE.MatchString(line) {
			return fmt.Errorf("pnpm-lock.yaml:%d: resolution must be a standalone 'resolution: {integrity: <digest>}' line; inline or non-integrity resolutions refused: %.120q", lineno, line)
		}
		// Scan every line — mapping keys, scalar values and block sequence
		// items alike — for a non-registry scheme. The boundary before the
		// scheme name keeps a substring such as `file:` inside `Lockfile:`
		// from matching; `git+` is matched as a literal token. Canonical
		// `engines:` metadata lines (e.g. `engines: {node: '>=18', npm: '>=8'}`)
		// restrict values to plain semver ranges with no ':' or '/', so their
		// `npm:` key cannot smuggle an `npm:<pkg>` dependency alias.
		if !pnpmCanonicalEnginesLineRE.MatchString(line) && pnpmSchemeRE.MatchString(line) {
			return fmt.Errorf("pnpm-lock.yaml:%d: non-registry scheme in lockfile (file/link/portal/workspace/git/gitlab/bitbucket/url/npm) refused: %.120q", lineno, line)
		}
	}
	if err := validatePnpmPackageEntries(lock); err != nil {
		return err
	}
	return nil
}

// validatePnpmPackageEntries enforces the shape of the packages: snapshot
// section: every top-level package entry (a 2-space-indented key) is a
// block mapping with no inline flow value on its entry line, and each such
// entry has its own canonical integrity-only resolution child at indent 4.
// pnpm v9 writes exactly this shape for registry packages; an entry that
// omits resolution or embeds it inline is fail-closed.
func validatePnpmPackageEntries(lock []byte) error {
	lines := strings.Split(string(lock), "\n")
	inPackages := false
	entry := ""
	entryLine := 0
	hasResolution := false
	closeEntry := func() error {
		if entry != "" && !hasResolution {
			return fmt.Errorf("pnpm-lock.yaml:%d: packages entry %q has no validated integrity resolution", entryLine, entry)
		}
		return nil
	}
	for i, raw := range lines {
		lineno := i + 1
		line := strings.TrimRight(strings.TrimSuffix(raw, "\r"), " \t")
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(trimmed)
		key, value, ok := splitYAMLMapping(line)
		if indent == 0 {
			if err := closeEntry(); err != nil {
				return err
			}
			entry, entryLine, hasResolution = "", 0, false
			inPackages = ok && key == "packages" && value == ""
			continue
		}
		if !inPackages {
			continue
		}
		switch indent {
		case 2:
			if err := closeEntry(); err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("pnpm-lock.yaml:%d: malformed packages entry line: %.120q", lineno, line)
			}
			if strings.TrimSpace(value) != "" {
				return fmt.Errorf("pnpm-lock.yaml:%d: packages entry %q must be a block mapping without an inline value: %.120q", lineno, unquotePnpmScalar(key), line)
			}
			entry = unquotePnpmScalar(key)
			entryLine = lineno
			hasResolution = false
		case 4:
			if entry != "" && pnpmCanonicalResolutionLineRE.MatchString(line) {
				hasResolution = true
			}
		}
	}
	if err := closeEntry(); err != nil {
		return err
	}
	return nil
}

// pnpmLockMajorVersion returns the lockfileVersion major number.
func pnpmLockMajorVersion(lock []byte) (int, bool) {
	for _, raw := range strings.Split(string(lock), "\n") {
		m := pnpmLockHeaderRE.FindStringSubmatch(strings.TrimSuffix(raw, "\r"))
		if m == nil {
			continue
		}
		major, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, false
		}
		return major, true
	}
	return 0, false
}

// parsePnpmRootDeps extracts the root importer (`.`) dependency maps from a
// security-validated pnpm v9 lock. The line state machine follows the
// indentation shape pnpm writes:
//
//	importers:            (column 0 section)
//	  .:                  (indent 2 root importer)
//	    dependencies:     (indent 4 map)
//	      '@scope/pkg':   (indent 6 package entry)
//	        specifier: ^1  (indent 8 scalar)
//
// Other importers (workspace packages) and the packages: snapshot section
// are skipped by the parser; the whole-file security scan already covered
// them.
func parsePnpmRootDeps(lock []byte) (map[string]map[string]string, error) {
	deps := make(map[string]map[string]string, len(pnpmRootMaps))
	for _, name := range pnpmRootMaps {
		deps[name] = map[string]string{}
	}

	section := ""  // current column-0 top-level key
	importer := "" // current indent-2 importer key
	rootSeen := false
	mapName := "" // current indent-4 root dependency map
	pkg := ""     // current indent-6 root package entry

	for i, raw := range strings.Split(string(lock), "\n") {
		lineno := i + 1
		line := strings.TrimRight(strings.TrimSuffix(raw, "\r"), " \t")
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(trimmed)
		key, value, _ := splitYAMLMapping(line)

		switch {
		case indent == 0:
			section = key
			importer = ""
			mapName = ""
			pkg = ""
			if key == "importers" && value != "" {
				return nil, fmt.Errorf("pnpm-lock.yaml:%d: importers must be a block mapping", lineno)
			}

		case section == "importers" && indent == 2:
			importer = unquotePnpmScalar(key)
			mapName = ""
			pkg = ""
			if importer == "." {
				rootSeen = true
				if value != "" {
					return nil, fmt.Errorf("pnpm-lock.yaml:%d: root importer '.' must be a mapping", lineno)
				}
			}

		case section == "importers" && importer == "." && indent == 4:
			pkg = ""
			if value == "" {
				switch key {
				case "dependencies", "devDependencies", "optionalDependencies", "peerDependencies":
					mapName = key
				default:
					mapName = ""
				}
			} else {
				mapName = ""
			}

		case section == "importers" && importer == "." && mapName != "" && indent == 6:
			name := unquotePnpmScalar(key)
			if value != "" {
				// Inline `pkg: <range>` form; pnpm v9 writes the expanded
				// specifier/version map, but accepting the inline form is
				// harmless and keeps the parser closed-grammar.
				if err := recordPnpmDep(deps, mapName, name, unquotePnpmScalar(value)); err != nil {
					return nil, fmt.Errorf("pnpm-lock.yaml:%d: %w", lineno, err)
				}
				pkg = ""
			} else {
				if !pnpmPackageNameRE.MatchString(name) {
					return nil, fmt.Errorf("pnpm-lock.yaml:%d: invalid package name %q", lineno, name)
				}
				pkg = name
			}

		case section == "importers" && importer == "." && mapName != "" && indent == 8 && key == "specifier":
			if pkg == "" {
				return nil, fmt.Errorf("pnpm-lock.yaml:%d: specifier without a package entry", lineno)
			}
			if err := recordPnpmDep(deps, mapName, pkg, unquotePnpmScalar(value)); err != nil {
				return nil, fmt.Errorf("pnpm-lock.yaml:%d: %w", lineno, err)
			}
			pkg = ""
		}
	}

	if !rootSeen {
		return nil, errors.New("pnpm-lock.yaml: missing root importer '.' under importers")
	}
	return deps, nil
}

// recordPnpmDep validates and stores one root dependency.
func recordPnpmDep(deps map[string]map[string]string, mapName, name, spec string) error {
	if !pnpmPackageNameRE.MatchString(name) {
		return fmt.Errorf("invalid package name %q", name)
	}
	if !pnpmSpecifierRE.MatchString(spec) {
		return fmt.Errorf("invalid registry specifier for %s: %q", name, spec)
	}
	deps[mapName][name] = spec
	return nil
}

// splitYAMLMapping splits a `key: value` line at the first colon that
// introduces a mapping: a colon at end of line or followed by whitespace.
// Colons inside flow values (for example `{integrity: abc}`) are left for
// the value because the first mapping colon is the key separator.
func splitYAMLMapping(line string) (key, value string, ok bool) {
	for i := 0; i < len(line); i++ {
		if line[i] != ':' {
			continue
		}
		if i+1 == len(line) || line[i+1] == ' ' || line[i+1] == '\t' {
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
		}
	}
	return "", "", false
}

// unquotePnpmScalar decodes the single-quoted YAML scalars pnpm writes
// (`'...'`, with `”` as an escaped quote) and returns bare scalars
// unchanged. Double-quoted scalars are rejected before parsing.
func unquotePnpmScalar(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}
