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
	return &streamDriver{turn: "turn-1", events: make(chan TurnItemEvent, 16), ctx: context.Background(),
		receipts: map[string]TurnAck{}, pending: map[string]submission{}}
}

func TestClaudeCodecOutcomes(t *testing.T) {
	c := &claudeCodec{}
	d := codecDriver()

	// Quota refusal in result text -> providerRefused with exact text.
	out, err := c.handle(d, object{"type": "result", "is_error": true,
		"result": "You have reached your Antigravity quota for this period"})
	if err != nil {
		t.Fatal(err)
	}
	if out.status != turnProviderRefused || !strings.Contains(out.text, "Antigravity quota") {
		t.Fatalf("quota outcome=%+v", out)
	}

	// Generic error -> failed, exact detail from result.
	out, _ = c.handle(d, object{"type": "result", "subtype": "error", "result": "cargo test failed: assertion"})
	if out.status != turnFailed || out.text != "cargo test failed: assertion" {
		t.Fatalf("generic outcome=%+v", out)
	}

	// Structured errors array is joined when result is absent.
	out, _ = c.handle(d, object{"type": "result", "is_error": true,
		"errors": []any{object{"message": "boom one"}, "boom two"}})
	if out.status != turnFailed || out.text != "boom one; boom two" {
		t.Fatalf("errors-array outcome=%+v", out)
	}

	// Successful result with no outstanding steer completes.
	out, _ = c.handle(d, object{"type": "result", "subtype": "success"})
	if out.status != turnCompleted {
		t.Fatalf("success outcome=%+v", out)
	}
}

func TestCodexCodecOutcomes(t *testing.T) {
	c := &codexCodec{}
	d := codecDriver()

	// turn/completed failure carries turn.error.message and classifies quota.
	out, err := c.handle(d, object{"method": "turn/completed", "params": object{"turn": object{
		"id": "turn-1", "status": "failed",
		"error": object{"message": "Individual quota reached. Resets in 2m30s"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if out.status != turnProviderRefused || !strings.Contains(out.text, "Individual quota") {
		t.Fatalf("codex quota outcome=%+v", out)
	}

	// Non-completed status without an error falls back to the status text.
	out, _ = c.handle(d, object{"method": "turn/completed", "params": object{"turn": object{
		"id": "turn-1", "status": "interrupted",
	}}})
	if out.status != turnFailed || out.text != "interrupted" {
		t.Fatalf("interrupted outcome=%+v", out)
	}

	// A different turn id is ignored (still running).
	out, _ = c.handle(d, object{"method": "turn/completed", "params": object{"turn": object{
		"id": "other", "status": "failed",
	}}})
	if out.status != turnRunning {
		t.Fatalf("foreign turn outcome=%+v", out)
	}

	// Completed status.
	out, _ = c.handle(d, object{"method": "turn/completed", "params": object{"turn": object{
		"id": "turn-1", "status": "completed",
	}}})
	if out.status != turnCompleted {
		t.Fatalf("completed outcome=%+v", out)
	}
}

func TestACPCodecOutcomes(t *testing.T) {
	c := &acpCodec{}
	d := codecDriver()
	d.promptID = "3"

	// JSON-RPC error quota -> providerRefused exact message.
	out, _ := c.handle(d, object{"id": 3, "error": object{"code": -32000, "message": "Third-party quota reached"}})
	if out.status != turnProviderRefused || out.text != "Third-party quota reached" {
		t.Fatalf("acp error outcome=%+v", out)
	}

	// Non-end_turn stop with text -> failed carrying stopReason + text.
	c.appendText("partial answer")
	out, _ = c.handle(d, object{"id": 3, "result": object{"stopReason": "max_tokens"}})
	if out.status != turnFailed || !strings.Contains(out.text, `stopReason "max_tokens"`) || !strings.Contains(out.text, "partial answer") {
		t.Fatalf("stopReason outcome=%+v", out)
	}
}

// Driver-level propagation: a Claude error result surfaces the exact detail
// in the terminal TurnItem{Kind:"failed"}.
func TestClaudeDriverFailedItemCarriesText(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, p := net.Pipe()
	defer p.Close()
	d := &streamDriver{}
	if err := d.Start(ctx, Spec{Stream: c, Kind: "claude_stream", Prompt: "go", OneShot: true}); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	scan := jsonLines(p)
	if !scan.Scan() || !strings.Contains(scan.Text(), `"type":"user"`) {
		t.Fatalf("want user begin, got %s", scan.Text())
	}
	msg := `{"type":"result","is_error":true,"result":"You have reached your Antigravity quota for this period"}`
	if _, err := fmt.Fprintln(p, msg); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-d.Events():
		if ev.Item.Kind != "failed" || !strings.Contains(ev.Item.Text, "Antigravity quota") {
			t.Fatalf("failed item=%+v", ev.Item)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting failed item")
	}
}

// Driver-level propagation for Codex: full init handshake then a failed
// turn/completed with an error message.
func TestCodexDriverFailedItemCarriesText(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, p := net.Pipe()
	defer p.Close()
	d := &streamDriver{}
	if err := d.Start(ctx, Spec{Stream: c, Kind: "codex_appserver", Prompt: "go", OneShot: true}); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	scan := jsonLines(p)
	read := func(want string) string {
		t.Helper()
		if !scan.Scan() || !strings.Contains(scan.Text(), want) {
			t.Fatalf("want %s, got %s", want, scan.Text())
		}
		return scan.Text()
	}
	read("initialize")
	sendCodecLine(t, p, object{"id": 1, "result": object{}})
	read("initialized")
	read("agent-mcp")
	sendCodecLine(t, p, object{"id": 2, "result": object{"thread": object{"id": "th"}}})
	read("turn/start")
	sendCodecLine(t, p, object{"id": 3, "result": object{"turn": object{"id": "turn1"}}})
	sendCodecLine(t, p, object{"method": "turn/completed", "params": object{"turn": object{
		"id": "turn1", "status": "failed", "error": object{"message": "codex quota exhausted"},
	}}})
	select {
	case ev := <-d.Events():
		if ev.Item.Kind != "failed" || ev.Item.Text != "codex quota exhausted" {
			t.Fatalf("failed item=%+v", ev.Item)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting codex failed item")
	}
}

func sendCodecLine(t *testing.T, p net.Conn, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
}
