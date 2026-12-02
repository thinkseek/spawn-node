package agentexec_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

// modeHerdr is a spawn-hc over a real Unix socket whose terminal.get
// answer follows mode: "ok" (alive, pid 4242), "null" (result null) or
// "gone" (the connection closes without a reply: a restarting core).
type modeHerdr struct {
	sock string
	mode atomic.Value
	gets atomic.Int64
}

func startModeHerdr(t *testing.T) *modeHerdr {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	h := &modeHerdr{sock: filepath.Join(dir, "hc.sock")}
	h.mode.Store("ok")
	ln, err := net.Listen("unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_ = os.Chmod(h.sock, 0o600)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(c)
		}
	}()
	return h
}

func (h *modeHerdr) serve(c net.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	for sc.Scan() {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			return
		}
		var res any = map[string]any{"ok": true}
		switch req.Method {
		case "hello":
			res = map[string]any{"generation": 1, "version": "0.1.22", "core": map[string]any{"id": "herdr-core", "name": "herdr-core"}}
		case "server.status":
			res = map[string]any{"session": "spawn", "version": "herdr-0.9.0"}
		case "terminal.run":
			res = map[string]any{"address": "a-agent01"}
		case "terminal.read":
			res = map[string]any{"text": "working"}
		case "terminal.get":
			h.gets.Add(1)
			switch h.mode.Load().(string) {
			case "gone":
				return
			case "null":
				res = nil
			default:
				res = map[string]any{"address": "a-agent01", "alive": true, "pid": 4242}
			}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		_, _ = c.Write(append(b, '\n'))
	}
}

// A real client and executor: an EACCES on the socket (owner read-only)
// and a `result: null` terminal.get, alone or arriving mid-outage, are
// definite: MaxHerdrErrors polls strike the job out, never Blind, even
// with the agent's process alive.
func TestDefiniteHerdrFailuresStrikeEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name      string
		midOutage bool
		breakIt   func(h *modeHerdr)
	}{
		{"result_null", false, func(h *modeHerdr) { h.mode.Store("null") }},
		{"result_null_mid_outage", true, func(h *modeHerdr) { h.mode.Store("null") }},
		{"eacces_read_only_socket", false, func(h *modeHerdr) {
			if err := os.Chmod(h.sock, 0o400); err != nil {
				panic(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.HasPrefix(tc.name, "eacces") && os.Geteuid() == 0 {
				t.Skip("root connects to a read-only socket")
			}
			h := startModeHerdr(t)
			var (
				killed atomic.Bool
				logMu  sync.Mutex
				logs   strings.Builder
			)
			logged := func(sub string) bool { logMu.Lock(); defer logMu.Unlock(); return strings.Contains(logs.String(), sub) }
			exec, err := agentexec.New(agentexec.Config{
				WorkRoot:       t.TempDir(),
				Capacities:     map[string]int64{"agent_claude": 1},
				Engines:        map[string]string{"claude": "claude"},
				Herdr:          agentexec.NewHerdrClient(h.sock),
				MaxHerdrErrors: 3,
				PollInterval:   10 * time.Millisecond,
				// Linux's process table, scanned: nothing of the launch runs.
				ReapJobProcesses: func(agentexec.ReapQuery) (int, error) { return 0, nil },
				ProcessAlive:     func(pid int) bool { return pid == 4242 && !killed.Load() },
				ProcessStartID:   func(pid int) (string, bool) { return "linux:4242", pid == 4242 },
				KillProcessGroup: func(_ int, _ string, sig syscall.Signal) error {
					if sig == syscall.SIGKILL {
						killed.Store(true)
					}
					return nil
				},
				Logf: func(f string, a ...any) {
					logMu.Lock()
					fmt.Fprintf(&logs, f+"\n", a...)
					logMu.Unlock()
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			resDir := t.TempDir()
			job, err := exec.Start(&proto.Grant{
				V: 1, JobID: "agent-classify1", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
				Cost:   map[string]int64{"agent_claude": 1},
				Inputs: json.RawMessage(`{"engine":"claude","terminal":"tc"}`),
			}, resDir)
			if err != nil {
				t.Fatal(err)
			}
			j := job.(*agentexec.Job)
			waitFor(t, 2*time.Second, "pid recorded", func() bool { return h.gets.Load() >= 2 })
			if tc.midOutage {
				h.mode.Store("gone")
				waitFor(t, 2*time.Second, "blind", j.Blind)
			}
			before := h.gets.Load()
			tc.breakIt(h)
			select {
			case <-job.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("definite failure tolerated: job still running")
			}
			b, _ := os.ReadFile(filepath.Join(resDir, result.MetaFile))
			if !strings.Contains(string(b), `"wrapper_error":"`+result.WrapSandboxFailed+`"`) {
				t.Fatalf("meta = %s", b)
			}
			if !logged("terminal.get failed (3/3)") || logged("terminal.get failed (4/3)") {
				logMu.Lock()
				defer logMu.Unlock()
				t.Fatalf("want exactly 3 strikes: %s", logs.String())
			}
			if tc.midOutage != logged("definite error; strikes resume") {
				t.Fatal("mid-outage end of tolerance not logged as definite (or logged without an outage)")
			}
			if !tc.midOutage && logged("no strike") {
				t.Fatal("definite failure entered Blind")
			}
			if n := h.gets.Load() - before; tc.name == "result_null" && n > 4 {
				t.Fatalf("%d terminal.get answers before the abort", n)
			}
		})
	}
}
