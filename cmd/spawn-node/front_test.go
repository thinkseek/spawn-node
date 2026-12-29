package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/thinkseek/spawn-node/front"
)

func TestFrontCLIParsesRolesAndFlags(t *testing.T) {
	var errb bytes.Buffer
	roles, opts, err := parseFrontFlags([]string{
		"--serve", "edge,node,outbound",
		"--core-sock", "/tmp/c.sock",
		"--listen", "127.0.0.1:8788",
		"--node-listen", "127.0.0.1:18097",
		"--node-key-file", "/tmp/gw.pk8",
		"--cas", "/tmp/cas",
		"--artifacts", "/tmp/art",
		"--results", "/tmp/res",
		"--out-sock", "/tmp/o.sock",
		"--jev-base-url", "https://api.typesafe.ai",
	}, &errb)
	if err != nil {
		t.Fatalf("parseFrontFlags failed: %v (%s)", err, errb.String())
	}
	if !reflect.DeepEqual(roles, []string{"edge", "node", "outbound"}) {
		t.Fatalf("roles = %v", roles)
	}
	if opts.edgeListen != "127.0.0.1:8788" || opts.nodeListen != "127.0.0.1:18097" || opts.outSock != "/tmp/o.sock" {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	if opts.bindRetryTimeout != front.DefaultBindRetryTimeout {
		t.Fatalf("default bindRetryTimeout = %v, want %v", opts.bindRetryTimeout, front.DefaultBindRetryTimeout)
	}

	_, explicitOpts, err := parseFrontFlags([]string{
		"--serve", "edge",
		"--bind-retry-timeout", "250ms",
	}, &errb)
	if err != nil || explicitOpts.bindRetryTimeout != 250*time.Millisecond {
		t.Fatalf("explicit --bind-retry-timeout = (%v, %v), want 250ms", explicitOpts.bindRetryTimeout, err)
	}
	_, zeroOpts, err := parseFrontFlags([]string{
		"--serve", "edge",
		"--bind-retry-timeout", "0s",
	}, &errb)
	if err != nil || zeroOpts.bindRetryTimeout != 0 {
		t.Fatalf("zero --bind-retry-timeout = (%v, %v), want 0", zeroOpts.bindRetryTimeout, err)
	}
	if code := run([]string{"front", "--serve", "edge", "--bind-retry-timeout", "-1s"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("negative --bind-retry-timeout exit = %d, want exitUsage", code)
	}

	if code := run([]string{"front", "--serve", "bogus"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("bogus role exit = %d, want exitUsage", code)
	}
	if code := run([]string{"front", "--serve", "edge,edge"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("duplicate role exit = %d, want exitUsage", code)
	}
	if code := run([]string{"front", "--serve", "node", "--core-sock", "/tmp/missing.sock"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("node without --node-key-file exit = %d, want exitUsage", code)
	}
	if code := run([]string{"coord", "--max-envelope-bytes", "0"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("coord zero cap exit = %d, want exitUsage", code)
	}

	// Refuse zero-DB env cleanly across front and coord entrypoints.
	t.Setenv("SPAWN_DATABASE_URL", "postgres://forbidden")
	errb.Reset()
	tmpKey := filepath.Join(t.TempDir(), "k.pk8")
	if code := run([]string{"front", "--serve", "node", "--core-sock", "/tmp/c.sock", "--node-key-file", tmpKey}, nil, &errb, &errb); code != exitFailure || !strings.Contains(errb.String(), "DATABASE_URL") {
		t.Fatalf("front with DATABASE_URL exit=%d err=%q", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"coord"}, nil, &errb, &errb); code != exitFailure || !strings.Contains(errb.String(), "DATABASE_URL") {
		t.Fatalf("coord with DATABASE_URL exit=%d err=%q", code, errb.String())
	}
}

func TestFrontEdgeLoadCredentialExit78AndZeroSecretLeak(t *testing.T) {
	const envSecretCanary = "CANARY_EDGE_ENV_SERVE_TOKEN_DO_NOT_LEAK"

	cases := []struct {
		name      string
		extraArgs []string
		fileBody  *string
	}{
		{
			name:     "empty spawn-serve.token fails closed exit 78",
			fileBody: strPtr(""),
		},
		{
			name:     "newline-only spawn-serve.token fails closed exit 78",
			fileBody: strPtr("\n"),
		},
		{
			name:     "whitespace spawn-serve.token fails closed exit 78",
			fileBody: strPtr("CANARY_BAD SPACE_TOKEN\n"),
		},
		{
			name:     "non-ascii spawn-serve.token fails closed exit 78",
			fileBody: strPtr("CANARY_NONASCII_£_TOKEN\n"),
		},
		{
			name:      "require-serve-token-credential missing CREDENTIALS_DIRECTORY fails exit 78",
			extraArgs: []string{"--require-serve-token-credential"},
			fileBody:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SPAWN_SERVE_TOKEN", envSecretCanary)
			if tc.fileBody != nil {
				credDir := t.TempDir()
				if err := os.WriteFile(filepath.Join(credDir, front.EdgeCredentialName), []byte(*tc.fileBody), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("CREDENTIALS_DIRECTORY", credDir)
			} else {
				t.Setenv("CREDENTIALS_DIRECTORY", "")
			}

			sock := filepath.Join(t.TempDir(), "missing.sock")
			args := append([]string{"front", "--serve", "edge", "--core-sock", sock, "--listen", "127.0.0.1:0"}, tc.extraArgs...)
			var out, errb bytes.Buffer
			code := run(args, nil, &out, &errb)
			if code != front.EdgeCredentialExit {
				t.Fatalf("code = %d, want %d (stderr=%q)", code, front.EdgeCredentialExit, errb.String())
			}
			combined := out.String() + errb.String()
			if !strings.Contains(combined, front.EdgeCredentialName) {
				t.Fatalf("expected stderr to mention %s, got %q", front.EdgeCredentialName, combined)
			}
			for _, secret := range []string{envSecretCanary, "CANARY_"} {
				if strings.Contains(combined, secret) {
					t.Fatalf("leaked secret canary %q in output %q", secret, combined)
				}
			}
		})
	}

	// Ensure DATABASE_URL still triggers exitFailure (ZeroDatabaseBoundary) even when CREDENTIALS_DIRECTORY is set.
	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, front.EdgeCredentialName), []byte("valid-edge-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	t.Setenv("SPAWN_DATABASE_URL", "postgres://redacted")
	var out, errb bytes.Buffer
	if code := run([]string{"front", "--serve", "edge", "--core-sock", filepath.Join(t.TempDir(), "c.sock")}, nil, &out, &errb); code != exitFailure || !strings.Contains(errb.String(), "DATABASE_URL") {
		t.Fatalf("DATABASE_URL refusal = code %d stderr=%q", code, errb.String())
	}
}

func strPtr(s string) *string { return &s }

type parsedSystemdUnit struct {
	envLines   []string
	directives map[string][]string
}

func TestSystemdUnitsIsolationAndFrontCLIParity(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("missing go.mod at repo root %s: %v", root, err)
	}

	systemdDir := filepath.Join(root, "deploy", "systemd")
	matches, err := filepath.Glob(filepath.Join(systemdDir, "*.service"))
	if err != nil {
		t.Fatalf("glob systemd units: %v", err)
	}
	var gotUnits []string
	for _, p := range matches {
		gotUnits = append(gotUnits, filepath.Base(p))
	}
	// The fronts, audited here; spawn-node.service (the worker daemon,
	// `spawn-node run`) is audited by internal/guard.
	wantUnits := []string{
		"spawn-node-edge.service",
		"spawn-node-gw.service",
		"spawn-node-out.service",
	}
	if allUnits := append(append([]string(nil), wantUnits...), "spawn-node.service"); !reflect.DeepEqual(gotUnits, allUnits) {
		t.Fatalf("systemd unit set = %v, want %v", gotUnits, allUnits)
	}

	type unitExpectation struct {
		wantRoles      []string
		verifyParsed   func(t *testing.T, roles []string, opts frontCLIOpts)
		requireOutSpec bool
	}
	specs := map[string]unitExpectation{
		"spawn-node-edge.service": {
			wantRoles: []string{"edge"},
			verifyParsed: func(t *testing.T, _ []string, opts frontCLIOpts) {
				t.Helper()
				if opts.coreSock != "/run/user/1000/spawn/core.sock" {
					t.Errorf("coreSock = %q, want /run/user/1000/spawn/core.sock", opts.coreSock)
				}
				if opts.edgeListen != "127.0.0.1:8787" {
					t.Errorf("edgeListen = %q, want 127.0.0.1:8787", opts.edgeListen)
				}
				if opts.webDir != "/home/spawn/.local/share/spawn-rsi/web" {
					t.Errorf("webDir = %q, want /home/spawn/.local/share/spawn-rsi/web", opts.webDir)
				}
				if opts.bindRetryTimeout != 5*time.Second {
					t.Errorf("bindRetryTimeout = %v, want 5s", opts.bindRetryTimeout)
				}
			},
		},
		"spawn-node-gw.service": {
			wantRoles: []string{"node"},
			verifyParsed: func(t *testing.T, _ []string, opts frontCLIOpts) {
				t.Helper()
				if opts.coreSock != "/run/user/1000/spawn/core.sock" {
					t.Errorf("coreSock = %q, want /run/user/1000/spawn/core.sock", opts.coreSock)
				}
				if opts.nodeListen != "127.0.0.1:18096" {
					t.Errorf("nodeListen = %q, want 127.0.0.1:18096", opts.nodeListen)
				}
				if opts.nodeKey != "/home/spawn/.config/spawn/node-gateway.pk8" {
					t.Errorf("nodeKey = %q", opts.nodeKey)
				}
				if opts.casDir != "/home/spawn/.local/share/spawn-rsi/cas" {
					t.Errorf("casDir = %q", opts.casDir)
				}
				if opts.artDir != "/home/spawn/.local/share/spawn-rsi/node-artifacts" {
					t.Errorf("artDir = %q", opts.artDir)
				}
				if opts.resDir != "/home/spawn/.local/share/spawn-rsi/node-results" {
					t.Errorf("resDir = %q", opts.resDir)
				}
				if opts.cells != "c0" {
					t.Errorf("cells = %q, want c0", opts.cells)
				}
				if opts.bindRetryTimeout != 5*time.Second {
					t.Errorf("bindRetryTimeout = %v, want 5s", opts.bindRetryTimeout)
				}
			},
		},
		"spawn-node-out.service": {
			wantRoles:      []string{"outbound"},
			requireOutSpec: true,
			verifyParsed: func(t *testing.T, _ []string, opts frontCLIOpts) {
				t.Helper()
				if opts.outSock != "/run/user/1000/spawn/out.sock" {
					t.Errorf("outSock = %q, want /run/user/1000/spawn/out.sock", opts.outSock)
				}
				if opts.jevBaseURL != "https://api.typesafe.ai" {
					t.Errorf("jevBaseURL = %q, want https://api.typesafe.ai", opts.jevBaseURL)
				}
				if opts.allowlist != "https://api.typesafe.ai/v1/systemone" {
					t.Errorf("allowlist = %q, want https://api.typesafe.ai/v1/systemone", opts.allowlist)
				}
			},
		},
	}

	ambientKeys := []string{
		"SPAWN_SERVE_ADDRESS",
		"SPAWN_WEB_DIR",
		"SPAWN_NODE_GATEWAY_KEY_FILE",
		"SPAWN_CAS_DIR",
		"SPAWN_NODE_ARTIFACTS",
		"SPAWN_NODE_RESULTS",
		"SPAWN_NODE_GATEWAY_LISTEN",
		"SPAWN_NODE_GATEWAY_PUBLIC_PREFIX",
		"SPAWN_NODE_GATEWAY_CELLS",
		"SPAWN_OUT_SOCK",
		"SPAWN_OUT_ALLOWLIST",
		"SPAWN_SERVE_TOKEN",
		"TYPESAFE_BASE_URL",
		"SPAWN_DATABASE_URL",
		"DATABASE_URL",
	}

	for _, unitName := range wantUnits {
		spec := specs[unitName]
		t.Run(unitName, func(t *testing.T) {
			rawBytes, err := os.ReadFile(filepath.Join(systemdDir, unitName))
			if err != nil {
				t.Fatalf("read %s: %v", unitName, err)
			}
			rawText := string(rawBytes)

			// D3 hard isolation: zero spawn.env and zero DATABASE_URL anywhere in the unit.
			if strings.Contains(strings.ToLower(rawText), "spawn.env") {
				t.Fatalf("%s must never reference spawn.env", unitName)
			}
			if strings.Contains(strings.ToUpper(rawText), "DATABASE_URL") {
				t.Fatalf("%s must never reference DATABASE_URL", unitName)
			}

			parsed := parseSystemdService(t, rawText)
			unitEnv := parseSystemdEnvironment(t, parsed.envLines)

			if gomem := strings.TrimSpace(unitEnv["GOMEMLIMIT"]); gomem == "" {
				t.Fatalf("%s must declare a non-empty Environment=GOMEMLIMIT=", unitName)
			}
			if memMax := lastDirectiveValue(parsed.directives["MemoryMax"]); memMax == "" {
				t.Fatalf("%s must declare a non-empty MemoryMax=", unitName)
			}

			if spec.requireOutSpec {
				wantCred := front.OutboundCredentialName + ":/run/keep/" + front.OutboundCredentialName
				if !hasDirectiveExact(parsed.directives["LoadCredential"], wantCred) {
					t.Fatalf("%s LoadCredential = %v, want %q", unitName, parsed.directives["LoadCredential"], wantCred)
				}
				restartPrevent := lastDirectiveValue(parsed.directives["RestartPreventExitStatus"])
				if restartPrevent != "243 78" {
					t.Fatalf("%s RestartPreventExitStatus = %q, want %q", unitName, restartPrevent, "243 78")
				}
				exitFields := strings.Fields(restartPrevent)
				wantCredExit := strconv.Itoa(front.OutboundCredentialExit)
				if !sliceContains(exitFields, wantCredExit) {
					t.Fatalf("%s RestartPreventExitStatus %q missing credential exit %s", unitName, restartPrevent, wantCredExit)
				}
			}

			execStarts := parsed.directives["ExecStart"]
			if len(execStarts) != 1 || strings.TrimSpace(execStarts[0]) == "" {
				t.Fatalf("%s expected exactly one non-empty ExecStart, got %v", unitName, execStarts)
			}
			frontArgs := extractExecStartFrontArgs(t, execStarts[0], unitEnv)

			// Clear any ambient host env vars, then populate the unit's own Environment= map.
			for _, k := range ambientKeys {
				t.Setenv(k, "")
			}
			for k, v := range unitEnv {
				if k == "PATH" {
					continue
				}
				t.Setenv(k, v)
			}

			var errb bytes.Buffer
			roles, opts, err := parseFrontFlags(frontArgs, &errb)
			if err != nil {
				t.Fatalf("%s ExecStart front args %v failed parseFrontFlags: %v (%s)", unitName, frontArgs, err, errb.String())
			}
			if !reflect.DeepEqual(roles, spec.wantRoles) {
				t.Fatalf("%s roles = %v, want %v", unitName, roles, spec.wantRoles)
			}
			spec.verifyParsed(t, roles, opts)

			// Ensure unknown flag drift is caught immediately by the real parser.
			driftArgs := append(append([]string(nil), frontArgs...), "--unknown-systemd-drift")
			errb.Reset()
			if _, _, err := parseFrontFlags(driftArgs, &errb); err == nil {
				t.Fatalf("%s unexpectedly accepted drifted flag list %v", unitName, driftArgs)
			}
		})
	}
}

func parseSystemdService(t *testing.T, raw string) parsedSystemdUnit {
	t.Helper()
	out := parsedSystemdUnit{directives: make(map[string][]string)}

	// Join backslash line continuations just like systemd unit files.
	rawLines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var logical []string
	var buf strings.Builder
	continuing := false
	for _, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if !continuing && (trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";")) {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			buf.WriteString(strings.TrimSuffix(line, "\\"))
			buf.WriteByte(' ')
			continuing = true
			continue
		}
		if continuing {
			buf.WriteString(strings.TrimLeft(line, " \t"))
			logical = append(logical, buf.String())
			buf.Reset()
			continuing = false
		} else {
			logical = append(logical, trimmed)
		}
	}
	if continuing {
		t.Fatal("unterminated line continuation in systemd unit")
	}

	for _, line := range logical {
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		out.directives[key] = append(out.directives[key], val)
		if key == "Environment" {
			out.envLines = append(out.envLines, val)
		}
	}
	return out
}

func parseSystemdEnvironment(t *testing.T, envLines []string) map[string]string {
	t.Helper()
	env := make(map[string]string)
	for _, rawVal := range envLines {
		for _, tok := range splitSystemdTokens(t, rawVal) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok || strings.TrimSpace(k) == "" {
				t.Fatalf("invalid systemd Environment entry %q", tok)
			}
			env[k] = expandSystemdSpecifiers(v)
		}
	}
	return env
}

func expandSystemdSpecifiers(s string) string {
	r := strings.NewReplacer(
		"%h", "/home/spawn",
		"%t", "/run/user/1000",
	)
	return r.Replace(s)
}

func extractExecStartFrontArgs(t *testing.T, execLine string, unitEnv map[string]string) []string {
	t.Helper()
	tokens := splitSystemdTokens(t, execLine)
	if len(tokens) < 2 {
		t.Fatalf("ExecStart too short: %q", execLine)
	}
	exe := strings.TrimLeft(tokens[0], "@-+!:")
	exe = expandSystemdSpecifiers(exe)
	if !strings.HasSuffix(exe, "/spawn-node") && exe != "spawn-node" {
		t.Fatalf("ExecStart binary = %q, expected spawn-node", exe)
	}
	if tokens[1] != "front" {
		t.Fatalf("ExecStart subcommand = %q, want front", tokens[1])
	}

	args := make([]string, 0, len(tokens)-2)
	for _, rawTok := range tokens[2:] {
		expanded := expandSystemdVars(t, expandSystemdSpecifiers(rawTok), unitEnv)
		args = append(args, expanded)
	}
	return args
}

func expandSystemdVars(t *testing.T, s string, env map[string]string) string {
	t.Helper()
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				t.Fatalf("unterminated ${...} reference in %q", s)
			}
			name := s[i+2 : i+2+end]
			val, ok := env[name]
			if !ok {
				t.Fatalf("ExecStart references ${%s} which is not declared in unit Environment=", name)
			}
			out.WriteString(val)
			i += 2 + end + 1
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func splitSystemdTokens(t *testing.T, s string) []string {
	t.Helper()
	var tokens []string
	var cur strings.Builder
	inToken := false
	var quote rune
	escaped := false

	for _, r := range s {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
			inToken = true
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inToken = true
		case quote == '"':
			switch r {
			case '"':
				quote = 0
			case '\\':
				escaped = true
			default:
				cur.WriteRune(r)
			}
			inToken = true
		case r == '\\':
			escaped = true
			inToken = true
		case r == '\'' || r == '"':
			quote = r
			inToken = true
		case unicode.IsSpace(r):
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if escaped || quote != 0 {
		t.Fatalf("unterminated quote or escape in systemd line %q", s)
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func lastDirectiveValue(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	return strings.TrimSpace(vals[len(vals)-1])
}

func hasDirectiveExact(vals []string, want string) bool {
	for _, v := range vals {
		if strings.TrimSpace(v) == want {
			return true
		}
	}
	return false
}

func sliceContains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func TestFrontRejectsRelativeNodeKeyFile(t *testing.T) {
	var errb bytes.Buffer
	if _, _, err := parseFrontFlags([]string{"--serve", "node", "--node-key-file", "relative.pk8"}, &errb); err == nil {
		t.Fatal("parseFrontFlags accepted relative --node-key-file")
	}
	t.Setenv("SPAWN_NODE_GATEWAY_KEY_FILE", "relative-env.pk8")
	errb.Reset()
	if _, _, err := parseFrontFlags([]string{"--serve", "node"}, &errb); err == nil {
		t.Fatal("parseFrontFlags accepted relative SPAWN_NODE_GATEWAY_KEY_FILE")
	}
	errb.Reset()
	if code := run([]string{"front", "--serve", "node", "--core-sock", "/tmp/c.sock", "--node-key-file", "relative.pk8"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("relative node key exit=%d, want %d", code, exitUsage)
	}
}
