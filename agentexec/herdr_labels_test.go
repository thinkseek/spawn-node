package agentexec_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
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
// stay unknown is reported with nil labels. Round 7: a get that fails
// keeps the pane, labels unknown (never a silently clean answer), and the
// scan goes on.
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
	if got, err := agentexec.NewHerdrClient(bad).ListTerminalLabels(ctx); err != nil || len(got) != 1 || got[0].Labels != nil {
		t.Fatalf("a pane whose terminal.get failed: %+v %v", got, err)
	}
	var _ agentexec.LabeledLister = agentexec.NewHerdrClient(sock)
}

// rpcServer answers each JSON-RPC request with handle(method, params):
// a result, or an error object; it records the methods called.
func rpcServer(t *testing.T, handle func(method string, params map[string]any) (any, map[string]any)) (string, func() []string) {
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
	var mu sync.Mutex
	var methods []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					var req struct {
						ID     any            `json:"id"`
						Method string         `json:"method"`
						Params map[string]any `json:"params"`
					}
					_ = json.Unmarshal(sc.Bytes(), &req)
					mu.Lock()
					methods = append(methods, req.Method)
					mu.Unlock()
					res, rpcErr := handle(req.Method, req.Params)
					msg := map[string]any{"jsonrpc": "2.0", "id": req.ID}
					if rpcErr != nil {
						msg["error"] = rpcErr
					} else {
						msg["result"] = res
					}
					b, _ := json.Marshal(msg)
					_, _ = c.Write(append(b, '\n'))
				}
			}()
		}
	}()
	return sock, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(methods) }
}

// P1-2: herdr-core's record of a finished pane (state "finished", no exit
// code, no pid, a signal) is an ended pane, not a live one without a pid;
// terminal.kill alone kills (terminal.rm, which erases that record, is a
// separate call); not_found is recognised.
func TestHerdrClientFinishedKillAndNotFound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sock, methods := rpcServer(t, func(m string, p map[string]any) (any, map[string]any) {
		if p["terminal"] == "a-gone" {
			return nil, map[string]any{"code": -32001, "message": "no such terminal", "data": map[string]any{"kind": "not_found"}}
		}
		switch m {
		case "terminal.get":
			return map[string]any{"address": "a-1", "state": "finished", "exit_code": nil, "signal": 9, "pid": nil, "reason": "killed"}, nil
		}
		return map[string]any{"ok": true}, nil
	})
	c := agentexec.NewHerdrClient(sock)
	info, err := c.GetTerminal(ctx, "a-1")
	if err != nil || info.Alive || info.Exit != nil || info.Signal == nil || *info.Signal != 9 || info.State != "finished" {
		t.Fatalf("finished record: %+v %v", info, err)
	}
	if err := c.KillTerminal(ctx, "a-1"); err != nil {
		t.Fatal(err)
	}
	if got := methods(); !slices.Equal(got, []string{"terminal.get", "terminal.kill"}) {
		t.Fatalf("calls %v: the kill must not remove the record", got)
	}
	if err := c.RemoveTerminal(ctx, "a-1"); err != nil {
		t.Fatal(err)
	}
	if got := methods(); got[len(got)-1] != "terminal.rm" {
		t.Fatalf("calls %v", got)
	}
	if _, err := c.GetTerminal(ctx, "a-gone"); !agentexec.IsNotFound(err) {
		t.Fatalf("not_found not recognised: %v", err)
	}
	if agentexec.IsNotFound(errors.New("not_found")) {
		t.Fatal("a plain error taken for not_found")
	}
}

// P1-1: labels listed empty are looked up with terminal.get too.
// Round 7 (P1-2): herdr-core lists a pane without labels as "labels": {}:
// known, none, no terminal.get. Absent or null labels fall back to
// terminal.get; one that says not_found is skipped, one that fails stays
// with unknown labels; a matching pane later in the listing is returned.
func TestListTerminalLabelsEmptyAndFailedFallBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sock, methods := rpcServer(t, func(m string, p map[string]any) (any, map[string]any) {
		if m == "terminal.list" {
			return []any{
				map[string]any{"address": "a-empty", "labels": map[string]string{}},
				map[string]any{"address": "a-vanished", "labels": nil},
				map[string]any{"address": "a-broken"},
				map[string]any{"address": "a-mine", "labels": map[string]string{"spawn_launch": "n"}},
			}, nil
		}
		switch p["terminal"] {
		case "a-vanished":
			return nil, map[string]any{"code": -32001, "message": "no such terminal", "data": map[string]any{"kind": "not_found"}}
		case "a-broken":
			return nil, map[string]any{"code": -32603, "message": "boom", "data": map[string]any{"kind": "internal"}}
		}
		return nil, map[string]any{"code": -32603, "message": "unexpected get"}
	})
	got, err := agentexec.NewHerdrClient(sock).ListTerminalLabels(ctx)
	if err != nil || len(got) != 3 {
		t.Fatalf("listing = %+v %v", got, err)
	}
	if got[0].Address != "a-empty" || got[0].Labels == nil || len(got[0].Labels) != 0 {
		t.Fatalf("{} labels: %+v", got[0])
	}
	if got[1].Address != "a-broken" || got[1].Labels != nil {
		t.Fatalf("a failed fallback: %+v", got[1])
	}
	if got[2].Address != "a-mine" || got[2].Labels["spawn_launch"] != "n" {
		t.Fatalf("the pane after them: %+v", got[2])
	}
	if gets := slices.DeleteFunc(methods(), func(m string) bool { return m != "terminal.get" }); len(gets) != 2 {
		t.Fatalf("terminal.get calls %v: {} must not fall back", gets)
	}
}

// P1-1: a terminal.run that never left is ErrRequestNotSent; one cut off
// after it was written is not. terminal.run waits as long as its context
// allows (spawn-hc's spawn timeout exceeds the client's default); other
// calls keep the client's own timeout.
func TestRunTerminalSendingAndDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := agentexec.NewHerdrClient(filepath.Join(t.TempDir(), "missing.sock")).RunTerminal(ctx, agentexec.RunTerminalReq{Argv: []string{"x"}})
	if !errors.Is(err, agentexec.ErrRequestNotSent) {
		t.Fatalf("missing socket: %v, want ErrRequestNotSent", err)
	}
	cut := herdrServer(t, "") // reads the request, closes without a word
	_, err = agentexec.NewHerdrClient(cut).RunTerminal(ctx, agentexec.RunTerminalReq{Argv: []string{"x"}})
	if err == nil || errors.Is(err, agentexec.ErrRequestNotSent) {
		t.Fatalf("cut after the write: %v, want an error that is not ErrRequestNotSent", err)
	}
	slow, _ := rpcServer(t, func(m string, _ map[string]any) (any, map[string]any) {
		time.Sleep(300 * time.Millisecond)
		if m == "terminal.run" {
			return map[string]any{"address": "a-slow"}, nil
		}
		return map[string]any{"address": "a-slow", "alive": true, "pid": 4}, nil
	})
	c := agentexec.NewHerdrClient(slow)
	c.Timeout = 100 * time.Millisecond
	runCtx, runCancel := context.WithTimeout(ctx, 2*time.Second)
	defer runCancel()
	if addr, err := c.RunTerminal(runCtx, agentexec.RunTerminalReq{Argv: []string{"x"}}); err != nil || addr != "a-slow" {
		t.Fatalf("terminal.run within its context's deadline: %q %v", addr, err)
	}
	if _, err := c.GetTerminal(runCtx, "a-slow"); err == nil {
		t.Fatal("terminal.get outlived the client's timeout")
	}
}

// P2-6: a pane its holder lost (finished, no exit code, no signal) decodes
// with its reason, ended and without an exit code.
func TestHerdrClientDecodesHolderLost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sock, _ := rpcServer(t, func(string, map[string]any) (any, map[string]any) {
		return map[string]any{"address": "a-1", "state": "finished", "exit_code": nil, "signal": nil, "reason": "holder_lost", "pid": nil}, nil
	})
	info, err := agentexec.NewHerdrClient(sock).GetTerminal(ctx, "a-1")
	if err != nil || info.Alive || info.Exit != nil || info.Signal != nil || info.Reason != "holder_lost" || info.State != "finished" {
		t.Fatalf("holder_lost record: %+v %v", info, err)
	}
}

// N252 (spawn-hc 0.1.22): server.status carries no generation; hello
// does. ProbeHerdr reads it there: generation 1 is ready (its version
// from hello, else from server.status), another one fails cleanly.
func TestProbeHerdrReadsGenerationFromHello(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hello      map[string]any
		ok         bool
		version    string
		generation int
	}{
		{"0.1.22", map[string]any{"generation": 1, "version": "0.1.22", "core": map[string]any{"id": "c1", "name": "herdr-core"}}, true, "0.1.22", 1},
		{"no hello version", map[string]any{"generation": 1}, true, "status-version", 1},
		{"another generation", map[string]any{"generation": 2, "version": "0.2.0"}, false, "0.2.0", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			sock, methods := rpcServer(t, func(m string, _ map[string]any) (any, map[string]any) {
				switch m {
				case "hello":
					return tc.hello, nil
				case "server.status":
					return map[string]any{"session": "spawn", "version": "status-version"}, nil // no generation
				case "terminal.list":
					return []any{}, nil
				}
				return nil, map[string]any{"code": -32601, "message": "method not found"}
			})
			got := agentexec.ProbeHerdr(ctx, sock)
			if got.OK != tc.ok || got.Generation != tc.generation || got.Version != tc.version {
				t.Fatalf("ProbeHerdr = %+v", got)
			}
			if !tc.ok && got.Error != "wire generation 2, want 1" {
				t.Fatalf("error %q", got.Error)
			}
			if tc.ok && !slices.Equal(methods(), []string{"hello", "server.status", "terminal.list"}) {
				t.Fatalf("calls %v", methods())
			}
		})
	}
	hc := agentexec.NewHerdrClient("/nonexistent.sock")
	if _, err := hc.Hello(context.Background()); err == nil {
		t.Fatal("hello on no socket")
	}
}
