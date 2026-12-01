package agentexec_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
)

// labelsServer answers terminal.list with list and terminal.get with
// gets[terminal] (nil: a JSON-RPC error).
func labelsServer(t *testing.T, list any, gets map[string]any) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "hc.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_ = os.Chmod(sock, 0o600)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				var req struct {
					ID     any            `json:"id"`
					Method string         `json:"method"`
					Params map[string]any `json:"params"`
				}
				_ = json.Unmarshal(sc.Bytes(), &req)
				msg := map[string]any{"jsonrpc": "2.0", "id": req.ID}
				switch req.Method {
				case "terminal.list":
					msg["result"] = list
				case "terminal.get":
					if r, ok := gets[req.Params["terminal"].(string)]; ok && r != nil {
						msg["result"] = r
					} else {
						msg["error"] = map[string]any{"code": -32000, "message": "no such terminal"}
					}
				}
				b, _ := json.Marshal(msg)
				_, _ = c.Write(append(b, '\n'))
			}
			_ = c.Close()
		}
	}()
	return sock
}

// P1-3: the client reads each pane's labels from terminal.list, falling
// back to terminal.get for a pane listed without them; a pane whose labels
// stay unknown is reported with nil labels, and a get that fails fails the
// listing (never a silently clean answer).
func TestListTerminalLabels(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sock := labelsServer(t, []any{
		map[string]any{"address": "a-1", "labels": map[string]string{"spawn_launch": "n1"}},
		"a-2",
		map[string]any{"terminal": "a-3"},
	}, map[string]any{
		"a-2": map[string]any{"address": "a-2", "alive": true, "pid": 9, "labels": map[string]string{"spawn_launch": "n2"}},
		"a-3": map[string]any{"address": "a-3", "alive": true, "pid": 10},
	})
	got, err := agentexec.NewHerdrClient(sock).ListTerminalLabels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Address != "a-1" || got[0].Labels["spawn_launch"] != "n1" ||
		got[1].Address != "a-2" || got[1].Labels["spawn_launch"] != "n2" ||
		got[2].Address != "a-3" || got[2].Labels != nil {
		t.Fatalf("listing = %+v", got)
	}
	bad := labelsServer(t, []any{"a-gone"}, nil)
	if _, err := agentexec.NewHerdrClient(bad).ListTerminalLabels(ctx); err == nil {
		t.Fatal("a pane whose terminal.get failed was listed clean")
	}
	var _ agentexec.LabeledLister = agentexec.NewHerdrClient(sock)
}
