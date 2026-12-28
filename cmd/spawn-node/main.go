// Command spawn-node is the node daemon of spawn-node v1: outbound HTTPS
// to the gateway only, no listener, no database driver.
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

	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/buildinfo"
	"github.com/thinkseek/spawn-node/internal/transport"
)

// Exit codes.
const (
	exitOK             = 0
	exitFailure        = 1
	exitUsage          = 2
	exitIdentityLocked = 76 // another process owns this identity (stale_boot); RestartPreventExitStatus
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage:
  spawn-node enroll --gateway <url> --token-file <path|-> [--name <name>] [--cell <cell>] [--spec-file <path>] [--root <dir>] [--replace]
  spawn-node version

The enrollment token is read from a file or stdin ("-"), never from an argument.
State lives in $HOME/.spawn-node/state unless --root is given.
`)
	for _, u := range extraUsage {
		fmt.Fprint(w, u)
	}
}

// extraUsage and commands let later files add subcommands.
var (
	extraUsage []string
	commands   = map[string]func(args []string, stdin io.Reader, stdout, stderr io.Writer) int{}
)

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "enroll":
		return cmdEnroll(args[1:], stdin, stdout, stderr)
	case "version", "--version":
		if sha := buildinfo.SHA(); sha != "" {
			fmt.Fprintln(stdout, "spawn-node", enroll.Version, sha)
		} else {
			fmt.Fprintln(stdout, "spawn-node", enroll.Version)
		}
		return exitOK
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	}
	if c, ok := commands[args[0]]; ok {
		return c(args[1:], stdin, stdout, stderr)
	}
	fmt.Fprintf(stderr, "spawn-node: unknown command %q\n", args[0])
	usage(stderr)
	return exitUsage
}

func rootDir(flagValue string) (string, error) {
	if flagValue != "" {
		return filepath.Abs(flagValue)
	}
	return identity.DefaultRoot()
}

func cmdEnroll(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "--token" || a == "-token" || strings.HasPrefix(a, "--token=") || strings.HasPrefix(a, "-token=") {
			fmt.Fprintln(stderr, "spawn-node enroll: a token is never taken as an argument; use --token-file <path> or --token-file - (stdin)")
			return exitUsage
		}
	}
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	gateway := fs.String("gateway", "", "gateway base URL (https://host[/prefix])")
	tokenFile := fs.String("token-file", "", "file holding the enrollment token, or - for stdin")
	host, _ := os.Hostname()
	name := fs.String("name", strings.SplitN(host, ".", 2)[0], "node name (must match the token's)")
	cell := fs.String("cell", "c0", "cell id")
	specFile := fs.String("spec-file", "", "spec JSON to register (default: a minimal spec)")
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	replace := fs.Bool("replace", false, "re-enroll a node already enrolled: a new node key, spec and primary key replace the old ones only once the gateway accepts")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *gateway == "" || *tokenFile == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "spawn-node enroll: --gateway and --token-file are required")
		return exitUsage
	}
	tok, err := enroll.ReadToken(*tokenFile, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node enroll:", err)
		return exitFailure
	}
	var spec []byte
	if *specFile != "" {
		spec, err = os.ReadFile(*specFile)
	} else {
		spec, err = enroll.DefaultSpec(*name, *cell)
	}
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node enroll:", err)
		return exitFailure
	}
	g, err := transport.ParseGateway(*gateway, nil)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node enroll:", err)
		return exitUsage
	}
	dir, err := rootDir(*root)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node enroll:", err)
		return exitFailure
	}
	st, err := identity.Open(filepath.Join(dir, "state"))
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node enroll:", err)
		return exitFailure
	}
	defer st.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := enroll.Enroll(ctx, enroll.Config{Gateway: g, Token: tok, State: st, Spec: spec, Replace: *replace})
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node enroll:", err)
		if errors.Is(err, enroll.ErrAlreadyEnrolled) {
			fmt.Fprintln(stderr, "spawn-node enroll: pass --replace to re-enroll this node (the old identity is kept unless the gateway accepts)")
			return exitUsage
		}
		return exitFailure
	}
	if res.Recovered {
		fmt.Fprintf(stdout, "re-enrollment recovered: an earlier attempt was taken; node_id %s, primary key %s pinned\n", res.NodeID, res.PrimaryKeyID)
		return exitOK
	}
	fmt.Fprintf(stdout, "enrolled %s: node_id %s, primary key %s pinned\n", res.Name, res.NodeID, res.PrimaryKeyID)
	return exitOK
}
