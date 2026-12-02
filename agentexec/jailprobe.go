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

	"github.com/thinkseek/spawn-node/tiers"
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
	Bwrap    string   // absolute
	Empty    string   // the jail's empty 0444 file
	EmptyDir string   // the jail's empty 0555 directory
	Masks    []string // the jail's full mask set (the node key's directory among them)
	// FormerRoots are the jail's former L1 roots (Jail.FormerRoots): one
	// it cannot hide fails the probe.
	FormerRoots []string
	NodeKey     string // a file the jail must hide (node.key)
	// Unreachable are paths that must not exist inside the jail: the
	// spawn-hc socket the node's terminals run under.
	Unreachable []string
	// Homes are the engine homes: the smoke jail runs once per home with
	// it bound read-write exactly as a launch binds it (none: a scratch
	// home in the probe directory).
	Homes   []string
	Scratch string // a host-writable directory (L1) the probe works in
	Timeout time.Duration
}

// probeScript runs inside the smoke jail: $1 the L0 tmpfs, $2 the probe
// directory (host-writable, read-only in the jail), $3 the node key, $4
// the engine home; the rest must not exist.
const probeScript = `set -u
echo ok > "$1/w" || { echo tmpfs-write; exit 3; }
msg=$( ( : > "$2/root-write" ) 2>&1 ) && { echo root-writable; exit 4; }
case "$msg" in *"Read-only file system"*) ;; *) echo "root-write-not-erofs: $msg"; exit 4;; esac
[ -s "$3" ] && { echo key-readable; exit 5; }
p="$4/.spawn-jail-probe"
{ echo ok > "$p" && rm -f "$p"; } || { echo home-unwritable; exit 7; }
( : > /dev/spawn-jail-probe ) 2>/dev/null && { echo dev-writable; exit 8; }
( : > /dev/shm/spawn-jail-probe ) 2>/dev/null && { echo shm-writable; exit 8; }
shift 4
for p in "$@"; do [ -e "$p" ] && { echo "reachable: $p"; exit 6; }; done
echo jailed`

// Run checks bwrap: `--version` answers, `--help` documents --size and
// --remount-ro, and for each engine home a smoke jail with the launch's
// own mounts (Jail.mounts: the node's masks, the home bound read-write)
// can write its tmpfs and its home, gets EROFS writing a directory the
// host can write (the read-only root bind), writes neither /dev nor
// /dev/shm, reads NodeKey as empty and reaches none of Unreachable. It
// returns versions["agent-jail"].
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
	if !strings.Contains(help, "--size") || !strings.Contains(help, "--remount-ro") {
		return "", errors.New("agent jail: bwrap has no --size or --remount-ro (needs bubblewrap 0.8 or later)")
	}
	dir, err := os.MkdirTemp(p.Scratch, "spawn-jail-probe-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	for _, d := range []string{"l0", "out", "home"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			return "", err
		}
	}
	homes := p.Homes
	if len(homes) == 0 {
		homes = []string{filepath.Join(dir, "home")}
	}
	var masks []string
	for _, m := range append(append([]string(nil), p.Masks...), p.NodeKey, filepath.Dir(p.NodeKey)) {
		if !withinDir(m, dir) {
			masks = append(masks, m) // never hide the probe's own directory
		}
	}
	j := Jail{Bwrap: p.Bwrap, Empty: p.Empty, EmptyDir: p.EmptyDir, Masks: masks, FormerRoots: p.FormerRoots}
	for _, home := range homes {
		l := Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 1}, Dir: dir, Home: home, Self: "/bin/sh", Mirror: dir,
			Env: map[string]string{"PATH": "/usr/bin:/bin", "HOME": home}}
		argv, err := j.mounts(l)
		if err != nil {
			return "", fmt.Errorf("agent jail: %v", err)
		}
		argv = append(argv, "--", "/bin/sh", "-c", probeScript, "sh", l.Scratch(), dir, p.NodeKey, home)
		argv = append(argv, p.Unreachable...)
		out, err := run(argv[1:]...)
		if err != nil || !strings.Contains(out, "jailed") {
			return "", fmt.Errorf("agent jail: smoke jail failed: %v: %s", err, firstLineLimited(out, 160))
		}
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
