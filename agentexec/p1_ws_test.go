package agentexec

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func t3Home(t *testing.T, port int) string {
	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, "userdata"), 0o700)
	rt, _ := json.Marshal(map[string]any{"version": 1, "pid": os.Getpid(), "port": port})
	if err := os.WriteFile(filepath.Join(home, "userdata", "server-runtime.json"), rt, 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

type fakeDialConn struct{ net.Conn }

func TestT3WSSingleFlightDialAndContextWaiter(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() { _, _ = io.Copy(io.Discard, c2) }()
	client := newT3WSClient(nil, t3Home(t, 1), "")
	client.token = "tok"
	var dials atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	client.dialT3 = func(ctx context.Context, hostPort, tok string) (*t3WSConn, error) {
		dials.Add(1)
		once.Do(func() { close(entered) })
		<-release
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		return &t3WSConn{conn: c1, br: bufio.NewReader(c1)}, nil
	}
	const n = 8
	out := make(chan *t3WSConn, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if conn, _, err := client.ensureConnected(ctx); err != nil {
				t.Errorf("ensureConnected: %v", err)
			} else {
				out <- conn
			}
		}()
	}
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	_, _, err := client.ensureConnected(ctx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter err = %v", err)
	}
	close(release)
	wg.Wait()
	close(out)
	var first *t3WSConn
	for conn := range out {
		if first != nil && conn != first {
			t.Fatal("different connections returned")
		}
		first = conn
	}
	if dials.Load() != 1 || first == nil {
		t.Fatalf("dials=%d first=%v", dials.Load(), first)
	}
}

func TestT3WSPendingRPCTaggedByGeneration(t *testing.T) {
	client := newT3WSClient(nil, "", "")
	oldCh, newCh := make(chan t3RPCFrame, 1), make(chan t3RPCFrame, 1)
	client.pending["old"] = t3PendingRPC{ch: oldCh, gen: 1}
	client.pending["new"] = t3PendingRPC{ch: newCh, gen: 2}
	client.failPendingForGen(1)
	if _, ok := <-oldCh; ok {
		t.Fatal("old pending not closed")
	}
	select {
	case <-newCh:
		t.Fatal("new pending closed by old failPending")
	default:
	}
	p1, p2 := net.Pipe()
	oldConn := &t3WSConn{conn: p1, br: bufio.NewReader(p1), gen: 1}
	oldLoopCh := make(chan t3RPCFrame, 1)
	client.pending["old2"] = t3PendingRPC{ch: oldLoopCh, gen: 1}
	client.pending["req-x"] = t3PendingRPC{ch: make(chan t3RPCFrame, 1), gen: 2}
	payload := []byte(`{"_tag":"Exit","requestId":"req-x","exit":{"_tag":"Success","value":{}}}`)
	go func() {
		_, _ = p2.Write(append([]byte{0x81, byte(len(payload))}, payload...))
		_ = p2.Close()
	}()
	loopDone := make(chan struct{})
	go func() {
		client.readLoop(oldConn, "shell-1", make(chan struct{}), 1)
		close(loopDone)
	}()
	select {
	case <-loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("old readLoop did not exit")
	}
	if _, ok := <-oldLoopCh; ok {
		t.Fatal("old gen pending not failed")
	}
	if p, ok := client.pending["req-x"]; !ok || p.gen != 2 {
		t.Fatalf("new gen pending damaged: %+v ok=%v", p, ok)
	}
}

func TestT3WSCloseUnblocksStuckWriterAndWriteDeadline(t *testing.T) {
	p1, p2 := net.Pipe()
	defer p2.Close()
	c := &t3WSConn{conn: p1, br: bufio.NewReader(p1)}
	writer := make(chan error, 1)
	go func() { writer <- c.WriteText(make([]byte, 1<<20)) }()
	time.Sleep(20 * time.Millisecond)
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close deadlocked on stuck writer")
	}
	select {
	case err := <-writer:
		if err == nil {
			t.Fatal("stuck writer succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock writer")
	}
	if err := c.WriteText([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteText after Close = %v", err)
	}
	p3, p4 := net.Pipe()
	defer p4.Close()
	dc := &t3WSConn{conn: p3, br: bufio.NewReader(p3), writeTimeout: 60 * time.Millisecond}
	if err := dc.WritePong([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write err = %v", err)
	}
}
