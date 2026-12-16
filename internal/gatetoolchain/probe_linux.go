//go:build linux

package gatetoolchain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const linuxProbeScript = `BUNDLE="$1"
for c in "rustc" "cargo" "rustdoc" "node" "pnpm" "git" "jq" "python3"; do "$c" --version; done
for p in psql postgres initdb; do "$BUNDLE/pg/bin/$p" --version; done
mkdir -p /tmp/pgdata /tmp/pgsock
"$BUNDLE/pg/bin/initdb" -D /tmp/pgdata -U postgres --auth=trust --no-locale --encoding=UTF8 >/dev/null 2>&1
"$BUNDLE/pg/bin/pg_ctl" -D /tmp/pgdata -l /tmp/pg.log -o "-c jit=off -c listen_addresses='' -k /tmp/pgsock" start >/dev/null
trap '"$BUNDLE/pg/bin/pg_ctl" -D /tmp/pgdata -m immediate stop >/dev/null 2>&1 || true' EXIT
ver=$("$BUNDLE/pg/bin/psql" -h /tmp/pgsock -U postgres -d postgres -XtAc "SHOW server_version_num;")
jit=$("$BUNDLE/pg/bin/psql" -h /tmp/pgsock -U postgres -d postgres -XtAc "SHOW jit;")
case "$ver" in 16*) ;; *) echo "unexpected pg version: $ver" >&2; exit 1 ;; esac
[ "$jit" = "off" ] || { echo "expected pg jit=off, got: $jit" >&2; exit 1; }
echo "pg_smoke: server_version_num=$ver jit=$jit"
"$BUNDLE/pg/bin/pg_ctl" -D /tmp/pgdata -m fast stop >/dev/null
trap - EXIT`

// Probe executes the bundle's tools and a PG16 smoke test inside the bundle's
// own bwrap tmpfs sandbox without mutating host files.
func Probe(ctx context.Context, bundleDir string) (ProbeResult, error) {
	abs, err := filepath.Abs(bundleDir)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("probe: abs %s: %w", bundleDir, err)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	bwrap := filepath.Join(abs, "bin", "bwrap")
	if !isExec(bwrap) {
		return ProbeResult{}, fmt.Errorf("probe: missing executable %s", bwrap)
	}
	for _, pgProg := range []string{"postgres", "initdb", "pg_ctl", "psql"} {
		p := filepath.Join(abs, "pg", "bin", pgProg)
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
			return ProbeResult{}, fmt.Errorf("probe: %s must be a regular non-symlink executable", p)
		}
	}
	if bad, err := findLLVMJIT(abs); err != nil {
		return ProbeResult{}, fmt.Errorf("probe: scan pg/lib: %w", err)
	} else if len(bad) > 0 {
		return ProbeResult{}, fmt.Errorf("probe: forbidden llvmjit.so present: %s", strings.Join(bad, ", "))
	}

	cmd := exec.CommandContext(ctx, bwrap,
		"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/home",
		"--unshare-all", "--die-with-parent", "--clearenv",
		"--setenv", "PATH", filepath.Join(abs, "bin")+":/usr/local/bin:/usr/bin:/bin",
		"--setenv", "RUSTUP_HOME", filepath.Join(abs, "rustup"),
		"--setenv", "HOME", "/home", "--setenv", "TMPDIR", "/tmp", "--setenv", "LANG", "C.UTF-8",
		"/bin/sh", "-eu", "-c", linuxProbeScript, "--", abs,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return ProbeResult{}, fmt.Errorf("probe: bwrap check failed: %w (%s)", err, msg)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			lines = append(lines, t)
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n") + "\n"))
	return ProbeResult{ProbeSHA256: hex.EncodeToString(sum[:]), Output: lines}, nil
}
