package agentexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// AgentJailVersion is the spec's versions key a node with a working jail
// advertises (spawn-core node_proto::agent::AGENT_JAIL); AgentRuntime is
// the runtime key, AgentRuntimeVersion its value.
const (
	AgentJailVersion    = "agent-jail"
	AgentRuntime        = "agent-runtime"
	AgentRuntimeVersion = "2"
)

var semverRE = regexp.MustCompile(`\b\d+\.\d+(?:\.\d+)?\b`)

// JailVersion is versions["agent-jail"] from `bwrap --version`'s output:
// "bwrap <semver>" when it names one ("bubblewrap 0.9.0"), otherwise
// "bwrap " and its words sanitized to [a-z0-9.-] ("bubblewrap built for
// Codex", N252's Codex-vendored build: "bwrap built-for-codex"). Empty
// output is no version.
func JailVersion(out string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	if v := semverRE.FindString(line); v != "" {
		return "bwrap " + v
	}
	var words []string
	for _, w := range strings.Fields(strings.ToLower(line)) {
		w = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
				return r
			}
			return -1
		}, w)
		if w != "" && w != "bubblewrap" && w != "bwrap" {
			words = append(words, w)
		}
	}
	v := strings.Join(words, "-")
	if v == "" {
		v = "unknown"
	}
	if len(v) > 48 {
		v = v[:48]
	}
	return "bwrap " + v
}

// JailProbe is the startup jail check (§4.8).
type JailProbe struct {
	Bwrap   string   // absolute
	Empty   string   // the jail's empty 0444 file
	Masks   []string // the jail's full mask set (the node key's directory among them)
	NodeKey string   // a file the jail must hide (node.key)
	// Unreachable are paths that must not exist inside the jail: the
	// spawn-hc socket the node's terminals run under.
	Unreachable []string
	Scratch     string // a host-writable directory (L1) the probe works in
	Timeout     time.Duration
}

// Run checks bwrap: `--version` answers, `--help` documents --size, and a
// smoke jail with the node's masks can write its own tmpfs, gets EROFS
// writing a directory the host can write (the read-only root bind), reads
// NodeKey as empty and reaches none of Unreachable. It returns
// versions["agent-jail"].
func (p JailProbe) Run(ctx context.Context) (string, error) {
	if runtime.GOOS != "linux" {
		return "", errors.New("agent jail: bwrap needs Linux")
	}
	if p.Timeout <= 0 {
		p.Timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	run := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, p.Bwrap, args...)
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LC_ALL=C"}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	vout, err := run("--version")
	if err != nil {
		return "", fmt.Errorf("agent jail: bwrap --version: %v", err)
	}
	version := JailVersion(vout)
	help, _ := run("--help")
	if !strings.Contains(help, "--size") {
		return "", errors.New("agent jail: bwrap has no --size (needs bubblewrap 0.8 or later)")
	}
	dir, err := os.MkdirTemp(p.Scratch, "spawn-jail-probe-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	l0 := filepath.Join(dir, "l0")
	if err := os.Mkdir(l0, 0o700); err != nil {
		return "", err
	}
	masks := append(append([]string(nil), p.Masks...), p.NodeKey, filepath.Dir(p.NodeKey))
	argv := []string{"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--die-with-parent", "--unshare-pid"}
	for _, m := range resolveMasks(masks, nil) {
		if withinDir(m.path, dir) {
			continue // never hide the probe's own directory
		}
		if m.dir {
			argv = append(argv, "--tmpfs", m.path)
		} else {
			argv = append(argv, "--ro-bind", p.Empty, m.path)
		}
	}
	script := `set -u
echo ok > "$1/w" || { echo tmpfs-write; exit 3; }
msg=$( ( : > "$2/root-write" ) 2>&1 ) && { echo root-writable; exit 4; }
case "$msg" in *"Read-only file system"*) ;; *) echo "root-write-not-erofs: $msg"; exit 4;; esac
[ -s "$3" ] && { echo key-readable; exit 5; }
shift 3
for p in "$@"; do [ -e "$p" ] && { echo "reachable: $p"; exit 6; }; done
echo jailed`
	argv = append(argv, "--size", "1048576", "--tmpfs", l0, "--", "/bin/sh", "-c", script, "sh", l0, dir, p.NodeKey)
	argv = append(argv, p.Unreachable...)
	out, err := run(argv...)
	if err != nil || !strings.Contains(out, "jailed") {
		return "", fmt.Errorf("agent jail: smoke jail failed: %v: %s", err, firstLineLimited(out, 160))
	}
	return version, nil
}

// EnsureEmptyFile makes (or checks) the jail's private empty 0444 file.
func EnsureEmptyFile(path string) error {
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() || fi.Size() != 0 {
			return fmt.Errorf("agent jail: %s exists and is not an empty file", path)
		}
		return os.Chmod(path, 0o444)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o444)
	if err != nil {
		return err
	}
	return f.Close()
}
