package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/front"
)

func init() {
	commands["front"] = cmdFront
	extraUsage = append(extraUsage, `
  spawn-node front --serve <edge|node|outbound[,...]> [--shutdown-timeout <dur>] [flags]
      Run UDS-backed host frontends with zero DATABASE_URL credentials:
        edge:     HTTP/SSE /api/* proxy over core.sock (--listen 127.0.0.1:8787)
        node:     signed /node/v1/* + CAS artifact server (--node-listen 127.0.0.1:18096)
        outbound: private out.sock unary RPC relay (/out/v1/health, /out/v1/jev/call)
      SIGTERM/SIGINT shuts listeners down gracefully up to --shutdown-timeout
      (default 30s, or SPAWN_NODE_SHUTDOWN_TIMEOUT).
`)
}

type frontCLIOpts struct {
	serveSpec string
	coreSock  string

	edgeListen            string
	webDir                string
	requireServeTokenCred bool

	nodeListen string
	nodeKey    string
	casDir     string
	artDir     string
	resDir     string
	nodePrefix string
	cells      string

	outSock    string
	jevBaseURL string
	allowlist  string
	jevKeyFile string
	jevTimeout time.Duration

	bindRetryTimeout time.Duration
	shutdownTimeout  time.Duration
}

func parseFrontFlags(args []string, stderr io.Writer) ([]string, frontCLIOpts, error) {
	var opts frontCLIOpts
	fs := flag.NewFlagSet("front", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&opts.serveSpec, "serve", "", "comma-separated roles: edge, node, outbound")
	fs.StringVar(&opts.coreSock, "core-sock", "", "UNIX socket path (default $XDG_RUNTIME_DIR/spawn/core.sock)")
	fs.StringVar(&opts.edgeListen, "listen", "", "edge TCP listen address (default 127.0.0.1:8787)")
	fs.StringVar(&opts.webDir, "web", os.Getenv("SPAWN_WEB_DIR"), "optional static web dist directory")
	fs.BoolVar(&opts.requireServeTokenCred, "require-serve-token-credential", false, "require $CREDENTIALS_DIRECTORY/spawn-serve.token and disallow SPAWN_SERVE_TOKEN fallback")
	fs.DurationVar(&opts.bindRetryTimeout, "bind-retry-timeout", front.DefaultBindRetryTimeout, "retry TCP bind every 50ms on EADDRINUSE up to this timeout (0 disables)")
	var shutdownTimeoutFlag string
	fs.StringVar(&shutdownTimeoutFlag, "shutdown-timeout", "", "graceful HTTP/UDS connection drain timeout (default 30s, or SPAWN_NODE_SHUTDOWN_TIMEOUT)")

	fs.StringVar(&opts.nodeListen, "node-listen", "", "node gateway TCP listen address (default 127.0.0.1:18096)")
	fs.StringVar(&opts.nodeKey, "node-key-file", os.Getenv("SPAWN_NODE_GATEWAY_KEY_FILE"), "primary Ed25519 PKCS#8 key file")
	fs.StringVar(&opts.casDir, "cas", os.Getenv("SPAWN_CAS_DIR"), "shared spawn-cas directory")
	fs.StringVar(&opts.artDir, "artifacts", os.Getenv("SPAWN_NODE_ARTIFACTS"), "node artifacts / registry-manifest directory")
	fs.StringVar(&opts.resDir, "results", os.Getenv("SPAWN_NODE_RESULTS"), "node job results directory")
	fs.StringVar(&opts.nodePrefix, "public-prefix", os.Getenv("SPAWN_NODE_GATEWAY_PUBLIC_PREFIX"), "optional public URL prefix stripped by node gateway")
	fs.StringVar(&opts.cells, "cells", envOrDefault("SPAWN_NODE_GATEWAY_CELLS", "c0"), "comma-separated cell IDs served by node gateway")

	fs.StringVar(&opts.outSock, "out-sock", os.Getenv("SPAWN_OUT_SOCK"), "outbound UDS path (default $XDG_RUNTIME_DIR/spawn/out.sock)")
	fs.StringVar(&opts.jevBaseURL, "jev-base-url", envOrDefault("TYPESAFE_BASE_URL", front.DefaultJevBaseURL), "allowlisted hosted Jev base URL")
	fs.StringVar(&opts.allowlist, "jev-allowlist", os.Getenv("SPAWN_OUT_ALLOWLIST"), "comma-separated strict outbound URL allowlist")
	fs.StringVar(&opts.jevKeyFile, "jev-key-file", "", "optional mode-0600 file holding hosted Jev API key")
	fs.DurationVar(&opts.jevTimeout, "jev-timeout", front.DefaultJevTimeout, "outbound Jev RPC timeout (1s..300s)")

	if err := fs.Parse(args); err != nil {
		return nil, opts, err
	}
	if fs.NArg() != 0 {
		return nil, opts, errors.New("unexpected positional arguments")
	}
	if opts.bindRetryTimeout < 0 {
		return nil, opts, errors.New("--bind-retry-timeout must be >= 0")
	}
	if opts.nodeKey != "" && (!filepath.IsAbs(opts.nodeKey) || filepath.Clean(opts.nodeKey) != opts.nodeKey || opts.nodeKey == "/") {
		return nil, opts, fmt.Errorf("--node-key-file must be a clean absolute path below /, got %q", opts.nodeKey)
	}
	shutdownTimeout, err := resolvePositiveDuration("shutdown-timeout", shutdownTimeoutFlag, flagWasSet(fs, "shutdown-timeout"), "SPAWN_NODE_SHUTDOWN_TIMEOUT", front.DefaultShutdownTimeout)
	if err != nil {
		return nil, opts, err
	}
	opts.shutdownTimeout = shutdownTimeout
	roles, err := front.ParseServeRoles(opts.serveSpec)
	if err != nil {
		return nil, opts, err
	}
	return roles, opts, nil
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func defaultRuntimeSock(name string) (string, error) {
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		return "", fmt.Errorf("XDG_RUNTIME_DIR is required when socket flag is omitted")
	}
	return filepath.Join(runtimeDir, "spawn", name), nil
}

func cmdFront(args []string, _ io.Reader, _, stderr io.Writer) int {
	roles, opts, err := parseFrontFlags(args, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node front:", err)
		return exitUsage
	}

	hasRole := func(target string) bool {
		for _, r := range roles {
			if r == target {
				return true
			}
		}
		return false
	}

	var coreSock string
	if hasRole("edge") || hasRole("node") {
		coreSock = opts.coreSock
		if coreSock == "" {
			coreSock, err = defaultRuntimeSock("core.sock")
			if err != nil {
				fmt.Fprintln(stderr, "spawn-node front: --core-sock or", err)
				return exitUsage
			}
		}
	}

	edgeListen := opts.edgeListen
	if edgeListen == "" {
		edgeListen = envOrDefault("SPAWN_SERVE_ADDRESS", "127.0.0.1:8787")
	}
	nodeListen := opts.nodeListen
	if nodeListen == "" {
		// Allow `--serve node --listen ...` naturally when edge is not also selected.
		if !hasRole("edge") && opts.edgeListen != "" {
			nodeListen = opts.edgeListen
		} else {
			nodeListen = envOrDefault("SPAWN_NODE_GATEWAY_LISTEN", "127.0.0.1:18096")
		}
	}

	var outSock string
	if hasRole("outbound") {
		outSock = opts.outSock
		if outSock == "" {
			outSock, err = defaultRuntimeSock("out.sock")
			if err != nil {
				fmt.Fprintln(stderr, "spawn-node front: --out-sock or", err)
				return exitUsage
			}
		}
	}

	if hasRole("node") && opts.nodeKey == "" {
		fmt.Fprintln(stderr, "spawn-node front: --node-key-file (or SPAWN_NODE_GATEWAY_KEY_FILE) is required for --serve node")
		return exitUsage
	}

	var cells []string
	for _, c := range strings.Split(opts.cells, ",") {
		if c = strings.TrimSpace(c); c != "" {
			cells = append(cells, c)
		}
	}
	var allowlist []string
	for _, a := range strings.Split(opts.allowlist, ",") {
		if a = strings.TrimSpace(a); a != "" {
			allowlist = append(allowlist, a)
		}
	}

	svcCfg := front.FrontServicesConfig{
		Roles: roles,
		Edge: front.Config{
			CoreSock:                    coreSock,
			ListenAddr:                  edgeListen,
			WebDir:                      opts.webDir,
			RequireServeTokenCredential: opts.requireServeTokenCred,
			BindRetryTimeout:            opts.bindRetryTimeout,
			ShutdownTimeout:             opts.shutdownTimeout,
		},
		NodeGW: front.NodeGWConfig{
			CoreSock:         coreSock,
			ListenAddr:       nodeListen,
			KeyFile:          opts.nodeKey,
			CASDir:           opts.casDir,
			ArtifactsDir:     opts.artDir,
			ResultsDir:       opts.resDir,
			PublicPrefix:     opts.nodePrefix,
			Cells:            cells,
			BindRetryTimeout: opts.bindRetryTimeout,
			ShutdownTimeout:  opts.shutdownTimeout,
		},
		Outbound: front.OutboundConfig{
			OutSock:         outSock,
			JevBaseURL:      opts.jevBaseURL,
			Allowlist:       allowlist,
			JevKeyFile:      opts.jevKeyFile,
			Timeout:         opts.jevTimeout,
			ShutdownTimeout: opts.shutdownTimeout,
		},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := front.RunServices(ctx, svcCfg); err != nil {
		fmt.Fprintln(stderr, "spawn-node front:", err)
		if errors.Is(err, front.ErrCredentialConfig) {
			return front.OutboundCredentialExit
		}
		return exitFailure
	}
	return exitOK
}
