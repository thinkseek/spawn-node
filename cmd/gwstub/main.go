// Command gwstub is a Probe P3 helper (decisions-fable52-autonomous-push.md
// §A2): by default it serves a signing fake gateway wrapping internal/fakegw
// with a file-backed deterministic artifact, Cache-Control: no-store,
// no-transform, optional --public-prefix stripping, and JSONL request logging.
// With --probe it runs the Probe P3 client acceptance suite (items 1–7).
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "--enroll-token" || a == "-enroll-token" ||
			strings.HasPrefix(a, "--enroll-token=") || strings.HasPrefix(a, "-enroll-token=") {
			fmt.Fprintln(stderr, "gwstub: enrollment token is never taken as a CLI argument; use --enroll-token-file <path|->")
			return exitUsage
		}
	}

	fs := flag.NewFlagSet("gwstub", flag.ContinueOnError)
	fs.SetOutput(stderr)

	// Mode selector.
	probeMode := fs.Bool("probe", false, "run Probe P3 client suite instead of serving")

	// Server flags.
	listen := fs.String("listen", "127.0.0.1:18096", "server listen address")
	publicPrefix := fs.String("public-prefix", "", "optional URL path prefix stripped before fakegw (e.g. /spawn-gw)")
	primarySeedHex := fs.String("primary-seed-hex", "", "optional 64-hex Ed25519 seed for primary key (default: random)")
	nodePubkeyB64U := fs.String("node-pubkey-b64u", "", "optional pre-enrolled node public key (unpadded base64url)")
	enrollTokenFile := fs.String("enroll-token-file", "", "file holding one-time enrollment token (or - for stdin)")
	p3ArtifactBytes := fs.Int64("p3-artifact-bytes", 268435456, "size in bytes of deterministic P3 artifact (default 256 MiB)")
	nextBeatMs := fs.Int64("next-beat-ms", 2000, "next_beat_ms returned in heartbeat ACKs")
	injectUnsignedEvery := fs.Int("inject-unsigned-every", 0, "emit unsigned 200 every Nth heartbeat (0 disables)")
	requestLog := fs.String("request-log", "", "optional JSONL request log path")

	// Probe flags.
	items := fs.String("items", "1,2,3,4,5,6,7", "comma-separated Probe P3 items to run (1..7)")
	gatewayURL := fs.String("gateway", "", "gateway base URL (https://host[/prefix] or loopback http://)")
	primaryPubkeyB64U := fs.String("primary-pubkey-b64u", "", "pinned primary Ed25519 public key (unpadded base64url)")
	artifactDigest := fs.String("artifact-digest", "", "P3 artifact digest (sha256:<64 hex>)")
	nodeSeedHex := fs.String("node-seed-hex", "", "optional 64-hex Ed25519 seed for probe node key")
	item1Uploads := fs.Int("item1-uploads", 10, "item 1: number of serial result uploads")
	item1Bytes := fs.Int64("item1-bytes", 33554432, "item 1: random log bytes per upload (default 32 MiB)")
	item2Runs := fs.Int("item2-runs", 5, "item 2: number of Range + cut/resume runs")
	item3Runs := fs.Int("item3-runs", 10, "item 3: number of literal-colon artifact requests")
	item4Cycles := fs.Int("item4-cycles", 10, "item 4: number of keep-alive idle cycles")
	item4IdleSecs := fs.Int("item4-idle-secs", 120, "item 4: idle sleep in seconds between paired beats")
	item6Beats := fs.Int("item6-beats", 1800, "item 6: number of serial soak heartbeats")
	item6IntervalMs := fs.Int("item6-interval-ms", 2000, "item 6: interval in ms between soak heartbeats")
	negativeURL := fs.String("negative-url", "https://spawn-relay.fclaude.work", "item 7: negative control URL")
	originRequestLog := fs.String("origin-request-log", "", "item 3: optional gwstub JSONL request log path to verify literal ':' at origin")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "gwstub: unexpected positional arguments: %v\n", fs.Args())
		return exitUsage
	}

	if *probeMode {
		cfg := probeConfig{
			itemsCSV:          *items,
			gatewayURL:        *gatewayURL,
			primaryPubkeyB64U: *primaryPubkeyB64U,
			artifactDigest:    *artifactDigest,
			nodeSeedHex:       *nodeSeedHex,
			enrollTokenFile:   *enrollTokenFile,
			item1Uploads:      *item1Uploads,
			item1Bytes:        *item1Bytes,
			item2Runs:         *item2Runs,
			item3Runs:         *item3Runs,
			item4Cycles:       *item4Cycles,
			item4IdleSecs:     *item4IdleSecs,
			item6Beats:        *item6Beats,
			item6IntervalMs:   *item6IntervalMs,
			negativeURL:       *negativeURL,
			originRequestLog:  *originRequestLog,
		}
		return runProbe(ctx, cfg, stdin, stdout, stderr)
	}

	cfg := serverConfig{
		listen:              *listen,
		publicPrefix:        *publicPrefix,
		primarySeedHex:      *primarySeedHex,
		nodePubkeyB64U:      *nodePubkeyB64U,
		enrollTokenFile:     *enrollTokenFile,
		p3ArtifactBytes:     *p3ArtifactBytes,
		nextBeatMs:          *nextBeatMs,
		injectUnsignedEvery: *injectUnsignedEvery,
		requestLog:          *requestLog,
	}
	return runServer(ctx, cfg, stdin, stdout, stderr)
}

func keyFromSeedHex(seedHex string) (ed25519.PrivateKey, error) {
	if len(seedHex) != ed25519.SeedSize*2 {
		return nil, fmt.Errorf("seed hex must be %d hex characters", ed25519.SeedSize*2)
	}
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		return nil, fmt.Errorf("seed hex: %w", err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
