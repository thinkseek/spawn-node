package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func init() {
	commands["run"] = cmdRun
	extraUsage = append(extraUsage, `
  spawn-node run --gateway <url> [--root <dir>]
      Beat until stopped. Exit 78: revoked (do not restart). Exit 76: another
      process owns this identity (stale_boot). v0.1 has no executors yet, so
      grants are not accepted (the ledger refunds them as grant_lost).
`)
}

// capacitiesFromSpec reads capacities_total and tmpfs_budget_mb from the
// registered spec, so the beat reports the totals the spec names.
func capacitiesFromSpec(spec []byte) (proto.Pools, int64, string) {
	var s struct {
		CellID          string           `json:"cell_id"`
		CapacitiesTotal map[string]int64 `json:"capacities_total"`
		TmpfsBudgetMB   int64            `json:"tmpfs_budget_mb"`
	}
	_ = json.Unmarshal(spec, &s)
	names := make([]string, 0, len(s.CapacitiesTotal))
	for n := range s.CapacitiesTotal {
		names = append(names, n)
	}
	sort.Strings(names)
	var pools proto.Pools
	for _, n := range names {
		pools = append(pools, proto.Pool{Name: n, Free: s.CapacitiesTotal[n], Total: s.CapacitiesTotal[n]})
	}
	return pools, s.TmpfsBudgetMB, s.CellID
}

func cmdRun(args []string, _ io.Reader, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	gateway := fs.String("gateway", "", "gateway base URL (https://host[/prefix])")
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	if err := fs.Parse(args); err != nil || *gateway == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "spawn-node run: --gateway is required")
		return exitUsage
	}
	logger := log.New(stderr, "spawn-node: ", log.LstdFlags|log.Lmsgprefix)
	fail := func(err error) int { logger.Print(err); return exitFailure }

	g, err := transport.ParseGateway(*gateway, nil)
	if err != nil {
		return fail(err)
	}
	dir, err := rootDir(*root)
	if err != nil {
		return fail(err)
	}
	st, err := identity.Open(filepath.Join(dir, "state"))
	if err != nil {
		return fail(err)
	}
	defer st.Close()
	if !st.HasPrimary() || !st.HasKey() {
		return fail(errors.New("not enrolled: run spawn-node enroll first"))
	}
	key, err := st.LoadKey()
	if err != nil {
		return fail(err)
	}
	primary, err := st.PrimaryPub()
	if err != nil {
		return fail(err)
	}
	spec, err := os.ReadFile(filepath.Join(st.Dir, enroll.SpecFile))
	if err != nil {
		return fail(err)
	}
	bootID, counter, err := st.NextBoot()
	if err != nil {
		return fail(err)
	}
	pools, tmpfs, cell := capacitiesFromSpec(spec)

	var loop *heartbeat.Loop
	mgr, err := leases.Open(st.Dir, filepath.Join(dir, "results"), leases.Options{
		Edge: func(e string) {
			if loop != nil {
				loop.Notify(e)
			}
		},
		Logf: logger.Printf,
	})
	if err != nil {
		return fail(err)
	}
	defer mgr.Close()
	loop, err = heartbeat.New(heartbeat.Config{
		Gateway: g, Key: key, BootID: bootID, Primary: primary, CellID: cell, Spec: spec,
		Pools: pools, TmpfsTotalMB: tmpfs, Leases: mgr, Logf: logger.Printf,
	})
	if err != nil {
		return fail(err)
	}
	logger.Printf("node %s boot %d (%s), primary %s", identity.NodeID(key), counter, bootID, proto.KeyID(primary))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = loop.Run(ctx)
	var ee *heartbeat.ExitError
	if errors.As(err, &ee) {
		logger.Print(ee)
		return ee.Code
	}
	return exitOK
}
