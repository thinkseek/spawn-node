package agentexec

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const defaultHostProcTTL = 5 * time.Second

// strictHostEnvAllowlist defines the ONLY environment variables ever extracted
// from external host processes. Secrets, tokens, keys, and arbitrary env vars
// are never captured or retained.
var strictHostEnvAllowlist = map[string]struct{}{
	"TMUX":                   {},
	"TMUX_PANE":              {},
	"TERM_PROGRAM":           {},
	"CLAUDE_CODE_ENTRYPOINT": {},
	"CODEX_THREAD_ID":        {},
	"SPAWN_OWNER":            {},
	"SPAWN_TERMINAL":         {},
}

// HostProc describes one live UID-owned OS process observed on the host.
type HostProc struct {
	PID      int
	PPID     int
	UID      int
	StartID  string
	Comm     string
	Argv     []string
	Cwd      string
	TTY      string
	RSSKiB   uint64
	AllowEnv map[string]string
}

// HostProcSnapshot indexes one point-in-time host process table scan.
type HostProcSnapshot struct {
	CollectedAt time.Time
	Procs       []HostProc
	ByPID       map[int]*HostProc
	Children    map[int][]int
	SelfSubtree map[int]struct{}
}

// NewHostProcSnapshot builds indexed lookup tables from a process slice.
func NewHostProcSnapshot(procs []HostProc, now time.Time) *HostProcSnapshot {
	snap := &HostProcSnapshot{
		CollectedAt: now,
		Procs:       make([]HostProc, len(procs)),
		ByPID:       make(map[int]*HostProc, len(procs)),
		Children:    make(map[int][]int, len(procs)),
	}
	copy(snap.Procs, procs)
	for i := range snap.Procs {
		p := &snap.Procs[i]
		snap.ByPID[p.PID] = p
		if p.PPID > 0 && p.PPID != p.PID {
			snap.Children[p.PPID] = append(snap.Children[p.PPID], p.PID)
		}
	}
	snap.SelfSubtree = snap.DescendantPIDs(os.Getpid())
	return snap
}

// Get returns the indexed process for pid when present.
func (s *HostProcSnapshot) Get(pid int) (*HostProc, bool) {
	if s == nil || pid <= 0 {
		return nil, false
	}
	p, ok := s.ByPID[pid]
	return p, ok
}

// DescendantPIDs returns root and all reachable descendant PIDs (bounded).
func (s *HostProcSnapshot) DescendantPIDs(root int) map[int]struct{} {
	out := map[int]struct{}{}
	if s == nil || root <= 0 {
		return out
	}
	queue := []int{root}
	for len(queue) > 0 && len(out) < 4096 {
		cur := queue[0]
		queue = queue[1:]
		if _, seen := out[cur]; seen {
			continue
		}
		out[cur] = struct{}{}
		for _, ch := range s.Children[cur] {
			if _, seen := out[ch]; !seen {
				queue = append(queue, ch)
			}
		}
	}
	return out
}

// HostProcCache caches host process scans for a short TTL so multiple
// detectors share one OS process-table walk per discovery cycle.
type HostProcCache struct {
	mu     sync.Mutex
	ttl    time.Duration
	last   *HostProcSnapshot
	nowFn  func() time.Time
	scanFn func(context.Context) ([]HostProc, error)
}

// NewHostProcCache constructs a HostProcCache with ttl (default 5s if <= 0).
func NewHostProcCache(ttl time.Duration, scanFn func(context.Context) ([]HostProc, error)) *HostProcCache {
	if ttl <= 0 {
		ttl = defaultHostProcTTL
	}
	if scanFn == nil {
		scanFn = scanHostProcs
	}
	return &HostProcCache{
		ttl:    ttl,
		nowFn:  time.Now,
		scanFn: scanFn,
	}
}

// Snapshot returns a cached process snapshot or runs a bounded refresh.
func (c *HostProcCache) Snapshot(ctx context.Context) *HostProcSnapshot {
	if c == nil {
		return NewHostProcSnapshot(nil, time.Now())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.nowFn()
	if c.last != nil && now.Sub(c.last.CollectedAt) < c.ttl {
		return c.last
	}
	procs, err := c.scanFn(ctx)
	if err != nil {
		if c.last != nil {
			return c.last
		}
		return NewHostProcSnapshot(nil, now)
	}
	c.last = NewHostProcSnapshot(procs, c.nowFn())
	return c.last
}

// Invalidate drops the cached snapshot so the next call rescans the host.
func (c *HostProcCache) Invalidate() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.last = nil
	c.mu.Unlock()
}

// MatchAgentBinary maps a binary basename or npm/runtime package token to a
// canonical Spawn agent name.
func MatchAgentBinary(token string) string {
	trimmed := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(token, "\x00", "")))
	if trimmed == "" {
		return ""
	}
	switch {
	case strings.Contains(trimmed, "@anthropic-ai/claude-code"):
		return "claude"
	case strings.Contains(trimmed, "@openai/codex"):
		return "codex"
	case strings.Contains(trimmed, "@google/gemini-cli"):
		return "gemini"
	}
	clean := filepath.Base(trimmed)
	switch clean {
	case "claude", "claude.exe", "claude-code":
		return "claude"
	case "codex", "codex.exe":
		return "codex"
	case "agy", "antigravity":
		return "agy"
	case "opencode", "opencode.exe":
		return "opencode"
	case "gemini", "gemini.exe", "gemini-cli":
		return "gemini"
	}
	return ""
}

func isIgnoredLauncherOrShell(base string) bool {
	switch strings.ToLower(strings.TrimPrefix(strings.TrimSpace(base), "-")) {
	case "sh", "bash", "zsh", "fish", "dash", "csh", "tcsh", "ksh", "ash",
		"ttyd", "grep", "egrep", "fgrep", "rg", "ps", "lsof", "tmux",
		"spawn", "spawn-node", "herdr", "herdr-core", "docker", "podman",
		"tail", "cat", "less", "more", "vim", "nvim", "git", "ssh":
		return true
	}
	return false
}

func isScriptRuntime(base string) bool {
	b := strings.ToLower(strings.TrimSpace(base))
	switch {
	case b == "node" || b == "nodejs" || b == "bun" || b == "deno" || b == "env" || b == "npx" || b == "bunx" || b == "uv" || b == "uvx":
		return true
	case strings.HasPrefix(b, "python"):
		return true
	}
	return false
}

// ClassifyAgentProcess classifies p as an agent runtime and returns
// (agentName, entrypoint, ok), rejecting shell `-c` wrappers and utility processes.
func ClassifyAgentProcess(p HostProc) (string, string, bool) {
	if p.PID <= 1 {
		return "", "", false
	}
	if len(p.Argv) == 0 && p.Comm == "" {
		return "", "", false
	}
	exe := p.Comm
	if len(p.Argv) > 0 && strings.TrimSpace(p.Argv[0]) != "" {
		exe = p.Argv[0]
	}
	base0 := strings.ToLower(filepath.Base(strings.TrimSpace(exe)))
	if isIgnoredLauncherOrShell(base0) {
		return "", "", false
	}
	// Reject explicit inline shell wrapper invocations anywhere in argv[0].
	for _, a := range p.Argv {
		if base0 == "su" || base0 == "sudo" {
			return "", "", false
		}
		_ = a
	}

	var matched string
	if name := MatchAgentBinary(base0); name != "" {
		matched = name
	} else if isScriptRuntime(base0) && len(p.Argv) > 1 {
		// Inspect positional target script/package while skipping runtime flags
		// and refusing inline code execution (`-e`, `-c`).
		for i := 1; i < len(p.Argv) && i <= 6; i++ {
			arg := strings.TrimSpace(p.Argv[i])
			if arg == "" {
				continue
			}
			if arg == "-c" || arg == "-e" || arg == "--eval" || arg == "-lc" {
				return "", "", false
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
			if name := MatchAgentBinary(arg); name != "" {
				matched = name
			} else if strings.Contains(arg, "/node_modules/.bin/") || strings.Contains(arg, "/.claude/") || strings.Contains(arg, "/codex") {
				if name := MatchAgentBinary(filepath.Base(arg)); name != "" {
					matched = name
				}
			}
			break
		}
	}
	if matched == "" {
		return "", "", false
	}

	entrypoint := strings.TrimSpace(p.AllowEnv["CLAUDE_CODE_ENTRYPOINT"])
	if entrypoint == "" {
		for _, a := range p.Argv[minInt(1, len(p.Argv)):] {
			switch strings.TrimSpace(a) {
			case "app-server":
				entrypoint = "app-server"
			case "acp":
				entrypoint = "acp"
			}
			if entrypoint != "" {
				break
			}
		}
	}
	if entrypoint == "" {
		entrypoint = "cli"
	}
	return matched, entrypoint, true
}

func isHostProcCandidateArgv(argv []string, comm string) bool {
	_, _, ok := ClassifyAgentProcess(HostProc{PID: 2, Argv: argv, Comm: comm})
	if ok {
		return true
	}
	// Also match known binaries directly when classification needed AllowEnv or runtime hints.
	for _, a := range argv {
		if MatchAgentBinary(a) != "" {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func hostGOOSLabel() string {
	return runtime.GOOS
}
