package agentexec

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// NodeRootPrivateSubdirs is the single source of truth for the node root's
// private subtrees: directories under <root> that hold node state,
// credentials, transcripts, results, caches, worker home directories and
// toolchains that no engine home may overlap and no gate may read as a
// whole.
var NodeRootPrivateSubdirs = []string{
	"state", "cas", "d6-cas", "results", "raw-archive", "agent-work", "target-cache",
	"controllers", "repos", "guardian", "agy-homes", "gate-times", "gate-toolchains", "cargo-homes",
}

// NodeRootPrivatePaths returns every NodeRootPrivateSubdirs path below root
// (nil when root is not an absolute directory path other than /).
func NodeRootPrivatePaths(root string) []string {
	root = strings.TrimSpace(root)
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) == "/" {
		return nil
	}
	root = filepath.Clean(root)
	out := make([]string, 0, len(NodeRootPrivateSubdirs))
	for _, sub := range NodeRootPrivateSubdirs {
		out = append(out, filepath.Join(root, sub))
	}
	return out
}

// CredentialMaskPaths is the shared source of truth for the host
// credential, private-config and private-data paths that neither an agent
// jail nor a gate may read. It covers the node user's credential stores
// (including engine logins and the spawn config directory), the gateway
// front's spawn-rsi and pa archive stores under both ~/.local/share and
// $XDG_DATA_HOME, and the environment-named credential stores (CARGO_HOME,
// CLOUDSDK_CONFIG, GNUPGHOME, DOCKER_CONFIG, KUBECONFIG, AWS_*,
// GIT_CONFIG_GLOBAL). Paths are clean, absolute and below /; duplicates are
// removed; a path need not exist.
func CredentialMaskPaths(home string, environ []string) []string {
	env := envMapOf(environ)
	home = strings.TrimSpace(home)
	if home == "" {
		home = env["HOME"]
	}
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
			return
		}
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	addAll := func(base string, rels ...string) {
		for _, rel := range rels {
			add(filepath.Join(base, filepath.FromSlash(rel)))
		}
	}
	validDir := func(p string) bool {
		return p != "" && filepath.IsAbs(p) && filepath.Clean(p) != "/"
	}
	validFileEnv := func(p string) bool {
		return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" && p != os.DevNull
	}
	if validDir(home) {
		h := filepath.Clean(home)
		addAll(h,
			".ssh", ".gnupg", ".netrc", ".git-credentials", ".pgpass",
			".npmrc", ".pypirc", ".gitconfig",
			".config/git/config", ".config/gcloud", ".azure", ".config/pip", ".config/uv",
			".config/1password", ".config/gh", ".aws", ".docker", ".kube",
			// The node user's own engine logins (an engine home is a
			// separate directory, never these).
			".claude", ".claude.json", ".codex", ".gemini", ".config/anthropic",
			".config/antigravity", ".hermes", ".t3",
			".spawn-node/agy-homes",
			// Cargo credentials: only the files, so bin/registry/git and
			// config.toml stay readable.
			".cargo/credentials", ".cargo/credentials.toml",
		)
		add(filepath.Join(h, ".config", "spawn"))
	}
	if xdgConfig := env["XDG_CONFIG_HOME"]; validDir(xdgConfig) {
		xc := filepath.Clean(xdgConfig)
		addAll(xc, "gh", "spawn", "git/config", "gcloud", "pip", "uv", "1password")
	}
	// Environment-named credential stores. KUBECONFIG is colon-separated.
	for _, key := range []string{
		"CLOUDSDK_CONFIG", "GNUPGHOME", "DOCKER_CONFIG",
		"AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "GIT_CONFIG_GLOBAL",
	} {
		if p := env[key]; validDir(p) && filepath.Clean(p) != os.DevNull {
			add(p)
		}
	}
	for _, key := range []string{
		"GOOGLE_APPLICATION_CREDENTIALS", "AWS_WEB_IDENTITY_TOKEN_FILE",
		"NPM_CONFIG_USERCONFIG", "PIP_CONFIG_FILE",
	} {
		if p := env[key]; validFileEnv(p) {
			add(p)
		}
	}
	if kc := env["KUBECONFIG"]; kc != "" {
		for _, p := range filepath.SplitList(kc) {
			if validDir(p) {
				add(p)
			}
		}
	}
	if ch := env["CARGO_HOME"]; validDir(ch) {
		addAll(filepath.Clean(ch), "credentials", "credentials.toml")
	}
	var dataDirs []string
	if validDir(home) {
		dataDirs = append(dataDirs, filepath.Join(filepath.Clean(home), ".local", "share"))
	}
	if d := env["XDG_DATA_HOME"]; validDir(d) {
		dataDirs = append(dataDirs, filepath.Clean(d))
	}
	for _, d := range dataDirs {
		base := filepath.Join(d, "spawn-rsi")
		addAll(base, "cas", "node-artifacts", "node-results", "ws")
		addAll(d, "pa/archive", "keyrings", "gnupg")
	}
	add("/data/spawn-rsi/ws")
	add("/data01/pa-state/archive")
	// The runtime directory's node sockets and credential files (shared
	// SSOT for the jail, gates and Keep lease validation).
	runUser := filepath.Join("/run/user", strconv.Itoa(os.Getuid()))
	if validDir(runUser) {
		addAll(runUser, "spawn", "credentials")
	}
	if xdgRuntime := env["XDG_RUNTIME_DIR"]; validDir(xdgRuntime) {
		addAll(filepath.Clean(xdgRuntime), "spawn", "credentials")
	}
	return out
}
