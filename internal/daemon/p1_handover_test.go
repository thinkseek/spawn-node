package daemon

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/internal/hotreload"
)

func TestHandoverLoopStaysAliveWhenPrepareFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-dir", hotreload.ManifestFile)
	ex, err := agentexec.New(agentexec.Config{HandoverPath: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ex.Close() })
	logs := make(chan string, 8)
	n := &Node{AgentExecutor: ex, nodeID: "node-x", bootID: "boot-x", logf: func(f string, _ ...any) { logs <- f }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handover := make(chan struct{}, 2)
	fired := make(chan struct{}, 2)
	go n.handoverLoop(ctx, handover, func() { fired <- struct{}{} })
	for i := 0; i < 2; i++ {
		handover <- struct{}{}
		select {
		case msg := <-logs:
			if !strings.Contains(msg, "prepare handover") {
				t.Fatalf("unexpected log %q", msg)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing prepare error log")
		}
	}
	select {
	case <-fired:
		t.Fatal("onHandover fired despite prepare error")
	default:
	}
}
