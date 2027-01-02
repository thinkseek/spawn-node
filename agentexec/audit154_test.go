package agentexec

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

// Audit 154 P2-7: applyThreadChunks re-verifies the subscription's request id
// and connection generation under c.mu before mutating state.
func TestT3ApplyThreadChunksRejectsStaleReqAndConnGenAudit154(t *testing.T) {
	c := newT3WSClient(nil, "", "")
	sub := &t3ThreadSub{
		threadID: "th", reqID: "new-req", connGen: 2,
		want: true, state: t3SubReady,
		resp: t3ThreadShowResponse{Thread: t3ThreadEntry{ThreadID: "th", Title: "Current"}},
	}
	c.threadSubs["th"] = sub
	c.threadReqIndex["new-req"] = "th"
	snapshot := func(title string) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"kind":             "snapshot",
			"snapshotSequence": 20,
			"projection": map[string]any{
				"thread":   map[string]any{"id": "th", "title": title, "status": "idle"},
				"messages": []any{},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, tc := range []struct {
		name string
		req  string
		gen  uint64
	}{
		{"stale request id", "old-req", 2},
		{"stale conn gen", "new-req", 1},
	} {
		if err := c.applyThreadChunks(sub, tc.req, tc.gen, []json.RawMessage{snapshot("Stale")}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if sub.resp.Thread.Title != "Current" || sub.hasSeq || sub.lastSeq != 0 {
			t.Fatalf("%s mutated subscription state: title=%q hasSeq=%v lastSeq=%d",
				tc.name, sub.resp.Thread.Title, sub.hasSeq, sub.lastSeq)
		}
		if sub.state != t3SubReady {
			t.Fatalf("%s changed subscription state to %d", tc.name, sub.state)
		}
	}
	if err := c.applyThreadChunks(sub, "new-req", 2, []json.RawMessage{snapshot("Fresh")}); err != nil {
		t.Fatal(err)
	}
	if sub.resp.Thread.Title != "Fresh" || !sub.hasSeq || sub.lastSeq != 20 {
		t.Fatalf("matching chunk not applied: title=%q hasSeq=%v lastSeq=%d",
			sub.resp.Thread.Title, sub.hasSeq, sub.lastSeq)
	}
}

type audit154ReceiptCodec struct {
	interrupts int
}

func (*audit154ReceiptCodec) needsInit() bool                           { return false }
func (*audit154ReceiptCodec) init(*streamDriver, callRPC, object) error { return nil }
func (*audit154ReceiptCodec) begin(*streamDriver, string) error         { return nil }
func (*audit154ReceiptCodec) steer(*streamDriver, submission) (bool, error) {
	return true, nil
}
func (c *audit154ReceiptCodec) interrupt(d *streamDriver, s submission) error {
	c.interrupts++
	d.ack(s, "interrupted", "")
	return nil
}
func (*audit154ReceiptCodec) handle(*streamDriver, object) (turnOutcome, error) {
	return turnOutcome{status: turnRunning}, nil
}

// Audit 154 P2-8: receipt cache keys include the command type so a cached
// steer receipt cannot short-circuit respond, interrupt, or park (and vice
// versa), while same-type retries still dedupe.
func TestStructuredDriverReceiptNamespaceAudit154(t *testing.T) {
	newDriver := func() *streamDriver {
		return &streamDriver{
			ctx:      context.Background(),
			turn:     "turn-1",
			events:   make(chan TurnItemEvent, 8),
			receipts: map[receiptKey]TurnAck{},
			pending:  map[string]submission{},
			codec:    &audit154ReceiptCodec{},
		}
	}
	run := func(d *streamDriver, c agentobs.TurnCommand) TurnAck {
		reply := make(chan TurnAck, 1)
		d.command(submission{TurnCommand: c, ctx: context.Background(), reply: reply})
		return <-reply
	}
	// Cached steer receipt must not answer turn.respond.
	d := newDriver()
	d.receipts[receiptKey{kind: "turn.steer", msgID: "shared"}] = TurnAck{MsgID: "shared", Disposition: "steered"}
	ack := run(d, agentobs.TurnCommand{Type: "turn.respond", MsgID: "shared", RequestID: "req-1", Decision: "accept"})
	if ack.Disposition != "rejected" || ack.Reason == nil || *ack.Reason != ApprovalRejectUnattended {
		t.Fatalf("respond collided with steer receipt: %+v", ack)
	}
	// Cached steer receipt must not answer turn.interrupt.
	d2 := newDriver()
	d2.receipts[receiptKey{kind: "turn.steer", msgID: "shared"}] = TurnAck{MsgID: "shared", Disposition: "steered"}
	ack2 := run(d2, agentobs.TurnCommand{Type: "turn.interrupt", MsgID: "shared", Reason: "stop"})
	if ack2.Disposition != "interrupted" {
		t.Fatalf("interrupt collided with steer receipt: %+v", ack2)
	}
	if ack2, ok := d2.receipts[receiptKey{kind: "turn.interrupt", msgID: "shared"}]; !ok || ack2.Disposition != "interrupted" {
		t.Fatalf("interrupt receipt not namespaced: ok=%v ack=%+v", ok, ack2)
	}
	// Cached respond receipt must not answer park.
	d3 := newDriver()
	d3.receipts[receiptKey{kind: "turn.respond", msgID: "shared"}] = TurnAck{MsgID: "shared", Disposition: "responded"}
	ack3 := run(d3, agentobs.TurnCommand{Type: "park", MsgID: "shared", Text: "waiting"})
	if ack3.Disposition == "responded" {
		t.Fatalf("park collided with respond receipt: %+v", ack3)
	}
	if ack3.Disposition != "interrupted" {
		t.Fatalf("park ack = %+v, want interrupted", ack3)
	}
	// Same-type retry still returns the cached receipt.
	d4 := newDriver()
	want := TurnAck{MsgID: "same", Disposition: "steered"}
	d4.receipts[receiptKey{kind: "turn.steer", msgID: "same"}] = want
	if got := run(d4, agentobs.TurnCommand{Type: "turn.steer", MsgID: "same", Text: "x"}); got.Disposition != want.Disposition {
		t.Fatalf("same-type receipt retry = %+v, want %+v", got, want)
	}
}

type audit154TrackConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *audit154TrackConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// Audit 154 P2-9: Close racing with an in-flight ensureConnected must prevent
// the newly dialed connection/writer/readLoop from being installed and close it.
func TestT3WSCloseRacesInFlightEnsureConnectedAudit154(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	go func() { _, _ = io.Copy(io.Discard, c2) }()
	client := newT3WSClient(nil, t3Home(t, 1), "")
	client.token = "tok"
	tracked := &audit154TrackConn{Conn: c1}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	client.dialT3 = func(ctx context.Context, hostPort, tok string) (*t3WSConn, error) {
		once.Do(func() { close(entered) })
		<-release
		return &t3WSConn{conn: tracked, br: bufio.NewReader(tracked)}, nil
	}
	type result struct{ err error }
	done := make(chan result, 1)
	go func() {
		_, _, err := client.ensureConnected(context.Background())
		done <- result{err: err}
	}()
	<-entered
	client.Close()
	close(release)
	select {
	case res := <-done:
		if !errors.Is(res.err, net.ErrClosed) {
			t.Fatalf("ensureConnected during Close = %v, want net.ErrClosed", res.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ensureConnected did not return after Close")
	}
	if !tracked.closed.Load() {
		t.Fatal("newly dialed connection was not closed after Close raced dial")
	}
	client.mu.Lock()
	conn, dialing, closed := client.conn, client.dialing, client.closed
	client.mu.Unlock()
	if conn != nil || dialing || !closed {
		t.Fatalf("after race close: conn=%v dialing=%v closed=%v", conn, dialing, closed)
	}
	if _, _, err := client.ensureConnected(context.Background()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ensureConnected after Close = %v, want net.ErrClosed", err)
	}
}
