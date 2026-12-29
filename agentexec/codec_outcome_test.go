package agentexec

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func codecDriver() *streamDriver {
	return &streamDriver{turn: "turn-1", promptID: "3", events: make(chan TurnItemEvent, 16), ctx: context.Background(),
		receipts: map[receiptKey]TurnAck{}, pending: map[string]submission{}}
}

func TestWireCodecOutcomes(t *testing.T) {
	cases := []struct {
		name    string
		codec   func() wireCodec
		msg     object
		status  turnStatus
		wantSub string
	}{
		{"claude/quota", func() wireCodec { return &claudeCodec{} },
			object{"type": "result", "is_error": true, "result": "You have reached your Antigravity quota for this period"},
			turnProviderRefused, "Antigravity quota"},
		{"claude/generic", func() wireCodec { return &claudeCodec{} },
			object{"type": "result", "subtype": "error", "result": "cargo test failed: assertion"},
			turnFailed, "cargo test failed: assertion"},
		{"claude/errors-array", func() wireCodec { return &claudeCodec{} },
			object{"type": "result", "is_error": true, "errors": []any{object{"message": "boom one"}, "boom two"}},
			turnFailed, "boom one; boom two"},
		{"claude/success", func() wireCodec { return &claudeCodec{} },
			object{"type": "result", "subtype": "success"}, turnCompleted, ""},
		{"codex/quota", func() wireCodec { return &codexCodec{} },
			object{"method": "turn/completed", "params": object{"turn": object{"id": "turn-1", "status": "failed",
				"error": object{"message": "Individual quota reached. Resets in 2m30s"}}}},
			turnProviderRefused, "Individual quota"},
		{"codex/interrupted", func() wireCodec { return &codexCodec{} },
			object{"method": "turn/completed", "params": object{"turn": object{"id": "turn-1", "status": "interrupted"}}},
			turnFailed, "interrupted"},
		{"codex/foreign-turn", func() wireCodec { return &codexCodec{} },
			object{"method": "turn/completed", "params": object{"turn": object{"id": "other", "status": "failed"}}},
			turnRunning, ""},
		{"codex/completed", func() wireCodec { return &codexCodec{} },
			object{"method": "turn/completed", "params": object{"turn": object{"id": "turn-1", "status": "completed"}}},
			turnCompleted, ""},
		{"acp/rpc-quota", func() wireCodec { return &acpCodec{} },
			object{"id": 3, "error": object{"code": -32000, "message": "Third-party quota reached"}},
			turnProviderRefused, "Third-party quota reached"},
		{"acp/non-end-turn", func() wireCodec { c := &acpCodec{}; c.appendText("partial answer"); return c },
			object{"id": 3, "result": object{"stopReason": "max_tokens"}},
			turnFailed, `stopReason "max_tokens"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := tc.codec().handle(codecDriver(), tc.msg)
			if err != nil {
				t.Fatal(err)
			}
			if out.status != tc.status || (tc.wantSub != "" && !strings.Contains(out.text, tc.wantSub)) {
				t.Fatalf("got %+v, want status=%d sub=%q", out, tc.status, tc.wantSub)
			}
		})
	}
}

func TestDriverFailedItemCarriesCodecText(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	send := func(p net.Conn, v any) {
		b, _ := json.Marshal(v)
		_, _ = p.Write(append(b, '\n'))
	}
	// Claude error result propagation.
	c1, p1 := net.Pipe()
	defer p1.Close()
	d1 := &streamDriver{}
	mustOK(t, d1.Start(ctx, Spec{Stream: c1, Kind: "claude_stream", Prompt: "go", OneShot: true}))
	defer d1.Close()
	s1 := jsonLines(p1)
	if !s1.Scan() || !strings.Contains(s1.Text(), `"type":"user"`) {
		t.Fatalf("want user begin, got %s", s1.Text())
	}
	_, _ = fmt.Fprintln(p1, `{"type":"result","is_error":true,"result":"You have reached your Antigravity quota for this period"}`)
	ev1 := <-d1.Events()
	if ev1.Item.Kind != "failed" || !strings.Contains(ev1.Item.Text, "Antigravity quota") {
		t.Fatalf("claude failed item=%+v", ev1.Item)
	}
	// Codex init + failed turn/completed propagation.
	c2, p2 := net.Pipe()
	defer p2.Close()
	d2 := &streamDriver{}
	mustOK(t, d2.Start(ctx, Spec{Stream: c2, Kind: "codex_appserver", Prompt: "go", OneShot: true}))
	defer d2.Close()
	s2 := jsonLines(p2)
	for _, step := range []struct {
		want string
		rep  any
	}{
		{"initialize", object{"id": 1, "result": object{}}},
		{"initialized", nil},
		{"agent-mcp", object{"id": 2, "result": object{"thread": object{"id": "th"}}}},
		{"turn/start", object{"id": 3, "result": object{"turn": object{"id": "turn1"}}}},
	} {
		if !s2.Scan() || !strings.Contains(s2.Text(), step.want) {
			t.Fatalf("want %s, got %s", step.want, s2.Text())
		}
		if step.rep != nil {
			send(p2, step.rep)
		}
	}
	send(p2, object{"method": "turn/completed", "params": object{"turn": object{
		"id": "turn1", "status": "failed", "error": object{"message": "codex quota exhausted"},
	}}})
	ev2 := <-d2.Events()
	if ev2.Item.Kind != "failed" || ev2.Item.Text != "codex quota exhausted" {
		t.Fatalf("codex failed item=%+v", ev2.Item)
	}
}
