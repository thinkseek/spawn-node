package heartbeat

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// Audit 94 P2-9: a deterministic localSkip during graceful drain is logged
// and ends the drain at once, never retried until DrainTimeout.
func TestDrainLocalSkipStopsImmediatelyAudit94(t *testing.T) {
	drainCh := make(chan struct{})
	var mu sync.Mutex
	var logs []string
	h := newHarness(t, opts{cfg: func(c *Config) {
		pools := make(proto.Pools, 0, 200)
		for i := 0; i < 200; i++ {
			pools = append(pools, proto.Pool{Name: fmt.Sprintf("capacity_probe_%03d", i), Free: 1, Total: 1})
		}
		c.Pools = pools
		c.Drain = drainCh
		c.DrainTimeout = 5 * time.Second
		c.MinNextBeat = 20 * time.Millisecond
		c.Logf = func(f string, a ...any) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(f, a...))
			mu.Unlock()
		}
	}})
	defer h.mgr.StopAll()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- h.loop.Run(ctx) }()
	eventually(t, 2*time.Second, "local skip recorded", func() bool {
		return h.loop.Snapshot().Refusals.LocalSkips >= 1
	})
	close(drainCh)
	start := time.Now()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("drain with localSkip returned %v, want nil", err)
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("drain with localSkip took %v, retried until timeout", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("drain retried deterministic localSkip until DrainTimeout")
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "4 KiB") {
		t.Errorf("localSkip error not logged: %q", joined)
	}
}
