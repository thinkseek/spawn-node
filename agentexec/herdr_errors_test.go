package agentexec_test

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
)

// herdrServer answers each connection with reply (after reading the
// request line); reply "" closes without a word.
func herdrServer(t *testing.T, reply string) string {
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
			_, _ = bufio.NewReader(c).ReadBytes('\n')
			if reply != "" {
				_, _ = c.Write([]byte(reply))
			}
			_ = c.Close()
		}
	}()
	return sock
}

// Only a call spawn-hc never answered is ErrHerdrUnavailable (Blind may
// apply); a JSON-RPC refusal or a reply breaking the protocol is definite.
func TestHerdrClientErrorClasses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	get := func(sock string) error {
		c := agentexec.NewHerdrClient(sock)
		c.Timeout = time.Second
		_, err := c.GetTerminal(ctx, "a-1")
		return err
	}
	missing := filepath.Join(t.TempDir(), "gone.sock")
	for name, sock := range map[string]string{
		"socket missing":      missing,
		"closed without word": herdrServer(t, ""),
		"cut mid-reply":       herdrServer(t, `{"jsonrpc":"2.0","id":1,"res`),
	} {
		if err := get(sock); !errors.Is(err, agentexec.ErrHerdrUnavailable) {
			t.Errorf("%s: %v, want ErrHerdrUnavailable", name, err)
		}
	}
	for name, tc := range map[string]struct {
		reply, kind string
	}{
		"not found":  {`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"no such terminal","data":{"kind":"not_found"}}}` + "\n", "not_found"},
		"permission": {`{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"denied","data":{"kind":"permission_denied"}}}` + "\n", "permission_denied"},
		"protocol":   {`{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"invalid request"}}` + "\n", "internal"},
	} {
		err := get(herdrServer(t, tc.reply))
		var re *agentexec.HerdrRefusedError
		if !errors.As(err, &re) || re.Kind != tc.kind || errors.Is(err, agentexec.ErrHerdrUnavailable) {
			t.Errorf("%s: %v, want a definite HerdrRefusedError kind %s", name, err, tc.kind)
		}
	}
	for name, reply := range map[string]string{
		"garbled reply":       "not json at all\n",
		"result null":         `{"jsonrpc":"2.0","id":1,"result":null}` + "\n",
		"result missing":      `{"jsonrpc":"2.0","id":1}` + "\n",
		"result array":        `{"jsonrpc":"2.0","id":1,"result":[1]}` + "\n",
		"alive without a pid": `{"jsonrpc":"2.0","id":1,"result":{"address":"a-1","alive":true}}` + "\n",
		"alive with pid 0":    `{"jsonrpc":"2.0","id":1,"result":{"address":"a-1","alive":true,"pid":0}}` + "\n",
	} {
		if err := get(herdrServer(t, reply)); err == nil || errors.Is(err, agentexec.ErrHerdrUnavailable) {
			t.Errorf("%s: %v, want a definite protocol error", name, err)
		}
	}
	// null is refused as such, before any field is read.
	if err := get(herdrServer(t, `{"jsonrpc":"2.0","id":1,"result":null}`+"\n")); err == nil || !strings.Contains(err.Error(), "result is not an object") {
		t.Errorf("result null: %v, want refused as not an object", err)
	}
	// An exited terminal needs no pid.
	if err := get(herdrServer(t, `{"jsonrpc":"2.0","id":1,"result":{"address":"a-1","alive":false,"exit":0}}`+"\n")); err != nil {
		t.Errorf("exited terminal: %v", err)
	}
	// A socket only its owner may read: connect fails with EACCES, a local
	// permission fault waiting will not fix, so definite.
	if os.Geteuid() != 0 {
		sock := herdrServer(t, "")
		if err := os.Chmod(sock, 0o400); err != nil {
			t.Fatal(err)
		}
		err := get(sock)
		if !errors.Is(err, syscall.EACCES) || errors.Is(err, agentexec.ErrHerdrUnavailable) {
			t.Errorf("read-only socket: %v, want a definite EACCES", err)
		}
	}
}

// Review round 11 (P1-5): terminal.get answering only {"alive":false} or
// {"running":false} is a pane that ended with no outcome: not alive, no
// exit code, no signal (nothing is made up).
func TestHerdrGetTerminalBareEndHasNoOutcome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, body := range []string{`{"alive":false}`, `{"running":false}`} {
		c := agentexec.NewHerdrClient(herdrServer(t, `{"jsonrpc":"2.0","id":1,"result":`+body+`}`+"\n"))
		c.Timeout = time.Second
		info, err := c.GetTerminal(ctx, "a-1")
		if err != nil || info.Alive || info.Exit != nil || info.Signal != nil || info.State != "" {
			t.Fatalf("%s: %+v %v", body, info, err)
		}
	}
}
