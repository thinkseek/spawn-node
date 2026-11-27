package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/coord"
)

func init() {
	commands["coord"] = cmdCoord
	extraUsage = append(extraUsage, `
  spawn-node coord [--listen <addr>] [--max-envelope-bytes <n>] [--envelope-ttl <dur>]
      Run the pure-stdlib zero-trust spawn-e2e-v2 blind relay (reads optional
      SPAWN_COORD_TOKEN from env when non-loopback; zero DB access).
`)
}

func cmdCoord(args []string, _ io.Reader, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("coord", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8792", "TCP listen address")
	maxEnv := fs.Int64("max-envelope-bytes", coord.DefaultMaxEnvelopeBytes, "maximum ciphertext envelope bytes")
	envTTL := fs.Duration("envelope-ttl", coord.DefaultEnvelopeTTL, "queued envelope TTL")
	chanTTL := fs.Duration("channel-ttl", coord.DefaultChannelTTL, "idle paired channel TTL")
	ratePerSec := fs.Float64("rate-per-sec", coord.DefaultRatePerSec, "relay token refill rate per second")
	rateBurst := fs.Float64("rate-burst", coord.DefaultRateBurst, "relay burst capacity per peer/source")
	shutdownTimeoutFlag := fs.String("shutdown-timeout", "", "graceful HTTP connection drain timeout (default 30s, or SPAWN_NODE_SHUTDOWN_TIMEOUT)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if err != nil {
			return exitUsage
		}
		fmt.Fprintln(stderr, "spawn-node coord: unexpected positional arguments")
		return exitUsage
	}
	if *envTTL <= 0 || *chanTTL <= 0 || *maxEnv <= 0 || *ratePerSec <= 0 || *rateBurst <= 0 {
		fmt.Fprintln(stderr, "spawn-node coord: sizes, rates, and durations must be positive")
		return exitUsage
	}
	if *maxEnv > 4*1024*1024 {
		fmt.Fprintln(stderr, "spawn-node coord: --max-envelope-bytes capped at 4 MiB")
		return exitUsage
	}
	shutdownTimeout, err := resolvePositiveDuration("shutdown-timeout", *shutdownTimeoutFlag, flagWasSet(fs, "shutdown-timeout"), "SPAWN_NODE_SHUTDOWN_TIMEOUT", coord.DefaultShutdownTimeout)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node coord:", err)
		return exitUsage
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = coord.ListenAndServe(ctx, coord.Config{
		ListenAddr:       *listen,
		CoordToken:       os.Getenv("SPAWN_COORD_TOKEN"),
		MaxEnvelopeBytes: *maxEnv,
		EnvelopeTTL:      *envTTL,
		ChannelTTL:       *chanTTL,
		RatePerSec:       *ratePerSec,
		RateBurst:        *rateBurst,
		ShutdownTimeout:  shutdownTimeout,
		Clock:            time.Now,
	})
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node coord:", err)
		return exitFailure
	}
	return exitOK
}
