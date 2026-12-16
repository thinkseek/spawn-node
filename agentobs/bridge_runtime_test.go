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

func TestRuntimeMultiplex(t *testing.T) {
	backend := &stubBackend{listFn: func() []proto.NodeTerminalSummary {
		return []proto.NodeTerminalSummary{{Local: "t", State: proto.TerminalLiveState{State: "live"}, Labels: map[string]string{"spawn_launch": "nonce", "spawn_owner": "s"}}}
	}}
	var bridge *TerminalBridge
	runBridgeSessionTest(t, backend, func(rw *bufio.ReadWriter) {
		expectTextFrame(t, rw.Reader, "initial", `"kind":"inventory"`)
		s, err := bridge.OpenTurnSession("s", "nonce", "claude_stream")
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
		send(`{"kind":"ping","ts_ms":1}`)
		expectTextFrame(t, rw.Reader, "legacy pong", `"kind":"pong"`)
	}, func(b *TerminalBridge) { bridge = b })
}
