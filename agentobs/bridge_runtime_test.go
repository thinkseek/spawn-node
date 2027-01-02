package agentobs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func TestDirectTurnSessionInventoryReadyAndSnapshotEmptyBackend(t *testing.T) {
	backend := &stubBackend{listFn: func() []proto.NodeTerminalSummary { return []proto.NodeTerminalSummary{} }}
	var bridge *TerminalBridge
	runBridgeSessionTest(t, backend, func(rw *bufio.ReadWriter) {
		if !expectTextFrame(t, rw.Reader, "initial empty", `"terminals":[]`) {
			return
		}
		s, err := bridge.OpenTurnSession("s-direct", "nonce-direct", "acp", proto.NodeTerminalSummary{
			Local: "direct-term", Origin: proto.TerminalOrigin{Kind: "spawn_managed", OwnerSession: "owner-1"},
			State: proto.TerminalLiveState{State: "live"}, Cwd: "/tmp/ws",
			Labels: map[string]string{"spawn_owner": "s-direct", "spawn_launch": "nonce-direct"},
		})
		if err != nil {
			t.Error(err)
			return
		}
		defer s.Close()
		if !expectTextFrame(t, rw.Reader, "direct inventory", `"local":"direct-term"`, `"structured_driver":true`, `"driver_kind":"acp"`, `"spawn_owner":"s-direct"`) {
			return
		}
		// WaitReady unblocks purely from the inventory push: Backend.List is empty.
		readyCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if err := s.WaitReady(readyCtx); err != nil {
			t.Errorf("WaitReady with empty Backend.List: %v", err)
			return
		}
		if err := s.Item(TurnItemEvent{TurnID: "t1", Seq: 1, TsMs: 7, Item: TurnItem{Kind: "assistant_message", Text: "hello direct"}}); err != nil {
			t.Error(err)
			return
		}
		if !expectTextFrame(t, rw.Reader, "item", `"type":"turn.item"`, `"hello direct"`) {
			return
		}
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"snapshot_req","id":"snap1","local":"direct-term","scope":"spawn_managed_only"}`))
		if !expectTextFrame(t, rw.Reader, "snapshot managed-only", `"kind":"snapshot_resp"`, `"id":"snap1"`, `"raw_text":"hello direct"`) {
			return
		}
		// A tool call line is retained too; delta/reasoning are not.
		s.Item(TurnItemEvent{TurnID: "t1", Seq: 2, Item: TurnItem{Kind: "tool_call", ToolName: "read", CallID: "c1"}})
		if !expectTextFrame(t, rw.Reader, "tool item", `"kind":"tool_call"`) {
			return
		}
		s.Item(TurnItemEvent{TurnID: "t1", Seq: 3, Item: TurnItem{Kind: "assistant_delta", Text: "stream-delta"}})
		if !expectTextFrame(t, rw.Reader, "delta item", `"kind":"assistant_delta"`) {
			return
		}
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"snapshot_req","id":"snap2","local":"direct-term","scope":"all"}`))
		if !expectTextFrame(t, rw.Reader, "snapshot all", `"id":"snap2"`, `tool_call: read`, `hello direct`) {
			return
		}
	}, func(b *TerminalBridge) { bridge = b })
}

func TestTurnSessionRingBufferBounded(t *testing.T) {
	s := &TurnSession{}
	for range 100 {
		s.appendRing(TurnItemEvent{Item: TurnItem{Kind: "assistant_message", Text: "line"}})
		s.appendRing(TurnItemEvent{Item: TurnItem{Kind: "assistant_delta", Text: "delta"}})
	}
	s.ringMu.Lock()
	n, bytes := len(s.ring), s.ringN
	s.ringMu.Unlock()
	if n > turnRingLines || n != turnRingLines {
		t.Fatalf("lines=%d want exactly %d", n, turnRingLines)
	}
	if bytes > turnRingBytes {
		t.Fatalf("bytes=%d over cap %d", bytes, turnRingBytes)
	}
	if got := s.ringText(); strings.Contains(got, "delta") {
		t.Fatalf("delta must not be ringed: %q", got)
	}
	// A single oversized line is evicted rather than growing the ring past cap.
	s2 := &TurnSession{}
	s2.appendRing(TurnItemEvent{Item: TurnItem{Kind: "failed", Text: strings.Repeat("x", turnRingBytes+100)}})
	if s2.ringN > turnRingBytes {
		t.Fatalf("ring exceeded byte cap: %d", s2.ringN)
	}
	// Duplicate tool_call updates & empty-text tool_result fold in place as single-line compact entries.
	s3 := &TurnSession{}
	s3.appendRing(TurnItemEvent{Item: TurnItem{Kind: "tool_call", CallID: "c1", ToolName: "python3 -c '\nimport os\nprint(1)\n'"}})
	s3.appendRing(TurnItemEvent{Item: TurnItem{Kind: "tool_call", CallID: "c1", ToolName: "python3 -c '\nimport os\nprint(1)\n'"}})
	s3.appendRing(TurnItemEvent{Item: TurnItem{Kind: "tool_result", CallID: "c1", ToolName: "python3 -c '\nimport os\nprint(1)\n'"}})
	if got := s3.ringText(); got != "tool_done: python3 -c '" {
		t.Fatalf("folded tool ring = %q, want %q", got, "tool_done: python3 -c '")
	}
}

func TestRuntimeMultiplex(t *testing.T) {
	backend := &stubBackend{listFn: func() []proto.NodeTerminalSummary {
		return []proto.NodeTerminalSummary{{Local: "t", State: proto.TerminalLiveState{State: "live"}, Labels: map[string]string{"spawn_launch": "nonce", "spawn_owner": "s"}}}
	}}
	var bridge *TerminalBridge
	runBridgeSessionTest(t, backend, func(rw *bufio.ReadWriter) {
		expectTextFrame(t, rw.Reader, "initial", `"kind":"inventory"`)
		s, err := bridge.OpenTurnSession("s", "nonce", "claude_stream", proto.NodeTerminalSummary{Local: "t", State: proto.TerminalLiveState{State: "live"}})
		if err != nil {
			t.Error(err)
			return
		}
		defer s.Close()
		if !expectTextFrame(t, rw.Reader, "ready", `"structured_driver":true`, `"driver_kind":"claude_stream"`) {
			return
		}
		s.Item(TurnItemEvent{TurnID: "t", Seq: 1, TsMs: 42, Item: TurnItem{Kind: "tool_call", CallID: "a", Payload: json.RawMessage(`{"password":"secret"}`)}})
		if !expectTextFrame(t, rw.Reader, "item", `"type":"turn.item"`, `"seq":1`, `"ts_ms":42`, `"password":"[REDACTED]"`) {
			return
		}
		send := func(raw string) { writeServerFrame(rw, wsOpText, []byte(raw)) }
		send(`{"type":"turn.interrupt","session_id":"s","turn_id":"t","reason":"stop"}`)
		select {
		case c := <-s.Commands():
			if c.MsgID != "t" {
				t.Error(c)
			}
			s.Ack(TurnAck{MsgID: c.MsgID, Disposition: "interrupted"})
		case <-time.After(time.Second):
			t.Error("missing interrupt")
			return
		}
		if !expectTextFrame(t, rw.Reader, "ack", `"type":"turn.ack"`, `"reason":null`, "interrupted") {
			return
		}
		done := make(chan error, 1)
		for i := range 2 {
			ctx, cancel := context.WithTimeout(t.Context(), []time.Duration{100 * time.Millisecond, time.Second}[i])
			go func() {
				res, err := s.Call(ctx, "spawn_wait", json.RawMessage(`{"task_id":1}`))
				if err == nil && string(res) != `{"status":"waiting"}` {
					err = fmt.Errorf("unexpected result: %s", res)
				}
				done <- err
			}()
			_, data, err := readMaskedClientFrame(rw.Reader)
			var req map[string]any
			if err != nil || json.Unmarshal(data, &req) != nil || req["type"] != "mcp.request" || req["session_id"] != "s" || req["tool"] != "spawn_wait" {
				cancel()
				t.Error(string(data), err)
				return
			}
			resp := fmt.Sprintf(`{"type":"mcp.response","session_id":"s","call_id":"%s","ok":true,"result":{"status":"waiting"},"error":null}`, req["call_id"])
			send(strings.Replace(resp, `"s"`, `"other"`, 1))
			if i == 1 {
				send(resp)
			}
			err = <-done
			cancel()
			if i == 0 && !errors.Is(err, context.DeadlineExceeded) || i == 1 && err != nil {
				t.Error(err)
			}
			send(resp)
		}
		send(`{"type":"turn.respond","session_id":"s","msg_id":"resp-1","request_id":"req-9","decision":"accept","feedback":"ok","option_id":"allow-once"}`)
		select {
		case c := <-s.Commands():
			if c.Type != "turn.respond" || c.MsgID != "resp-1" || c.RequestID != "req-9" || c.Decision != "accept" || c.Feedback != "ok" || c.OptionID != "allow-once" {
				t.Errorf("unexpected turn.respond: %+v", c)
			}
			s.Ack(TurnAck{MsgID: c.MsgID, Disposition: "responded"})
		case <-time.After(time.Second):
			t.Error("missing turn.respond")
			return
		}
		if !expectTextFrame(t, rw.Reader, "respond ack", `"type":"turn.ack"`, `"msg_id":"resp-1"`, `"disposition":"responded"`) {
			return
		}
		send(`{"type":"turn.respond","session_id":"s","request_id":"req-bad","decision":""}`)
		if !expectTextFrame(t, rw.Reader, "invalid respond ack", `"type":"turn.ack"`, `"msg_id":"req-bad"`, `"disposition":"rejected"`, `"invalid command"`) {
			return
		}
		send(`{"kind":"ping","ts_ms":1}`)
		expectTextFrame(t, rw.Reader, "legacy pong", `"kind":"pong"`)
	}, func(b *TerminalBridge) { bridge = b })
}

func TestStructuredSessionLivePhaseAndRPCRouting(t *testing.T) {
	var bridge *TerminalBridge
	runBridgeSessionTest(t, &stubBackend{}, func(rw *bufio.ReadWriter) {
		if !expectTextFrame(t, rw.Reader, "initial inventory", `"kind":"inventory"`) {
			return
		}
		agent := "claude"
		s, err := bridge.OpenTurnSession("sess-att", "launch-att", "claude_stream", proto.NodeTerminalSummary{
			Local: "term-att", Origin: proto.TerminalOrigin{Kind: "spawn_managed", OwnerSession: "s1", TerminalName: "term-att"},
			State: proto.TerminalLiveState{State: "live"}, Agent: &agent, AgentStatus: "working", AgentPhase: "working",
		})
		if err != nil {
			t.Error(err)
			return
		}
		defer s.Close()
		if !expectTextFrame(t, rw.Reader, "open inventory", `"local":"term-att"`, `"agent_phase":"working"`) {
			return
		}
		if err := s.WaitReady(context.Background()); err != nil {
			t.Error(err)
			return
		}

		// Transition live 7-state phase: working -> waiting_approval -> working.
		s.SetPhase("waiting_approval", "approve bash sk-ant-secret1234567890")
		if !expectTextFrame(t, rw.Reader, "waiting_approval inventory", `"local":"term-att"`, `"agent_phase":"waiting_approval"`, `"agent_status":"blocked"`) {
			return
		}
		if snap := s.Snapshot(); snap.AgentPhase != "waiting_approval" || snap.AgentStatus != "blocked" {
			t.Errorf("snapshot phase/status = (%q,%q), want waiting_approval/blocked", snap.AgentPhase, snap.AgentStatus)
			return
		}

		// Handle incoming terminal.respond rpc_req directly on live TurnSession.
		done := make(chan struct{})
		go func() {
			defer close(done)
			cmd := <-s.Commands()
			if cmd.Type != "turn.respond" || cmd.RequestID != "req-42" || cmd.Decision != "accept" || cmd.Feedback != "go ahead" {
				t.Errorf("unexpected routed command: %+v", cmd)
			}
			_ = s.Ack(TurnAck{MsgID: cmd.MsgID, Disposition: "responded"})
		}()
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"rpc_req","id":"r1","local":"term-att","scope":"all","command":{"method":"terminal.respond","request_id":"req-42","decision":"accept","feedback":"go ahead"}}`))
		if !expectTextFrame(t, rw.Reader, "rpc_resp responded", `"kind":"rpc_resp"`, `"id":"r1"`, `"outcome":"responded"`, `"request_id":"req-42"`) {
			return
		}
		<-done

		// Invalid terminal.respond returns 400 without stalling.
		writeServerFrame(rw, wsOpText, []byte(`{"kind":"rpc_req","id":"r2","local":"term-att","scope":"all","command":{"method":"terminal.respond","request_id":"req-42"}}`))
		expectTextFrame(t, rw.Reader, "rpc_resp invalid", `"kind":"rpc_resp"`, `"id":"r2"`, `"status":400`)
	}, func(b *TerminalBridge) { bridge = b })
}

func TestTurnSessionSetPhaseRedactsANSISplitSecrets(t *testing.T) {
	s := &TurnSession{}
	for _, tc := range []struct {
		name   string
		raw    string
		secret string
	}{
		{
			name:   "ansi inside prefixed api key",
			raw:    "auth error: sk-\x1b[31mant-secret1234567890\x1b[0m",
			secret: "secret1234567890",
		},
		{
			name:   "ansi before assignment secret",
			raw:    "failed token=\x1b[33msupersecretvalue1234\x1b[0m",
			secret: "supersecretvalue1234",
		},
	} {
		s.SetPhase("error", tc.raw)
		snap := s.SummarySnapshot()
		if snap.CurrentActivity == nil {
			t.Fatalf("%s: CurrentActivity is nil", tc.name)
		}
		got := *snap.CurrentActivity
		if strings.Contains(got, tc.secret) || strings.ContainsRune(got, '\x1b') || !strings.Contains(got, Redacted) {
			t.Fatalf("%s: CurrentActivity = %q, want redacted without secret or ANSI escapes", tc.name, got)
		}
	}
}
