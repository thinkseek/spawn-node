package agentexec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestStructuredStreams(t *testing.T) {
	for _, kind := range []string{"claude_stream", "acp", "codex_appserver"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			c, p := net.Pipe()
			defer p.Close()
			p.SetDeadline(time.Now().Add(5 * time.Second))
			d := &streamDriver{}
			gotSession := make(chan string, 1)
			if err := d.Start(ctx, Spec{
				Stream: c, Kind: kind, Prompt: "start", OneShot: true,
				onSession: func(sid string) { gotSession <- sid },
			}); err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			scan := jsonLines(p)
			expect := func(part string) {
				t.Helper()
				if !scan.Scan() || !strings.Contains(scan.Text(), part) {
					t.Fatalf("want %s, got %s", part, scan.Text())
				}
			}
			send := func(line string) {
				t.Helper()
				if _, err := fmt.Fprintln(p, line); err != nil {
					t.Fatal(err)
				}
			}
			event := func(kind string, seq uint64) {
				t.Helper()
				if e := <-d.Events(); e.Item.Kind != kind || e.Seq != seq || e.TurnID == "" || e.TsMs <= 0 {
					t.Fatalf("want %s %d, got %+v", kind, seq, e)
				}
			}
			if kind != "claude_stream" {
				expect("initialize")
				send(`{"id":1,"result":{"protocolVersion":1}}`)
				if kind == "codex_appserver" {
					expect("initialized")
				}
				expect("agent-mcp")
				send(`{"id":2,"result":{"sessionId":"s","thread":{"id":"th"}}}`)
				wantSession := "s"
				if kind == "codex_appserver" {
					wantSession = "th"
				}
				if got := <-gotSession; got != wantSession {
					t.Fatalf("onSession = %q, want %q", got, wantSession)
				}
			}
			expect("start")
			if kind == "codex_appserver" {
				send(`{"id":3,"result":{"turn":{"id":"turn1"}}}`)
				send(`{"method":"item/agentMessage/delta","params":{"turnId":"turn1","delta":"hi"}}`)
				event("assistant_delta", 1)
			}
			result := make(chan TurnAck, 1)
			go func() { a, _ := d.Steer(ctx, "m", "change"); result <- a }()
			switch kind {
			case "claude_stream":
				expect("change")
				send(`{"type":"result","subtype":"success"}`)
				send(`{"type":"user","isReplay":true,"message":{"content":"change"}}`)
				send(`{"type":"assistant","message":{"content":[{"type":"tool_use","id":"c","name":"read","input":{}},{"type":"text","text":"ok"}]}}`)
				event("tool_call", 1)
				event("assistant_message", 2)
			case "acp":
				if a := <-result; a.Disposition != "queued" {
					t.Fatal(a)
				}
				send(`{"method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":{"text":"hi"}}}}`)
				event("assistant_delta", 1)
				go d.Interrupt(ctx, "stop")
				expect("session/cancel")
				send(`{"id":3,"result":{"stopReason":"cancelled"}}`)
				event("failed", 2)
				expect("change")
				send(`{"id":4,"result":{"stopReason":"end_turn"}}`)
				event("completed", 1)
				return
			case "codex_appserver":
				expect(`"expectedTurnId":"turn1"`)
				send(`{"id":4,"result":{"turnId":"turn1"}}`)
			}
			if a := <-result; a.Disposition != "steered" {
				t.Fatal(a)
			}
			if kind == "codex_appserver" {
				go d.Interrupt(ctx, "stop")
				expect("turn/interrupt")
				send(`{"id":5,"result":{}}`)
				send(`{"method":"turn/completed","params":{"turn":{"id":"turn1","status":"interrupted"}}}`)
				event("failed", 2)
				return
			}
			call := d.tools(func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
				return json.RawMessage(`{"released":true,"status":"blocked"}`), nil
			})
			go call(ctx, "spawn_report", json.RawMessage(`{"status":"blocked","question":"which?"}`))
			expect("interrupt")
			send(`{"type":"result","is_error":true}`)
			event("blocked", 3)
			if a, err := d.FollowUp(ctx, "wake", "answer"); err != nil || a.Disposition != "queued" {
				t.Fatal(a, err)
			}
			expect("answer")
			send(`{"type":"result","subtype":"success"}`)
			event("completed", 1)
		})
	}
}
func TestJobMCP(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux jail")
	}
	dir := t.TempDir()
	l, err := listenJob(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fi, err := os.Stat(filepath.Join(dir, "mcp")); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal(fi, err)
	}
	go serveMCP(t.Context(), l, func(ctx context.Context, tool string, args json.RawMessage) (json.RawMessage, error) {
		if tool != "spawn_report" || string(args) != `{"status":"progress"}` {
			t.Error(tool, string(args))
		}
		return json.RawMessage(`{"ok":true}`), nil
	})
	var out bytes.Buffer
	err = MCPStdio(dir, strings.NewReader(`{"jsonrpc":"2.0","method":"initialize","id":1}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","method":"tools/list","id":"two"}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"bad"},"id":3}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"spawn_report","arguments":{"status":"progress"}},"id":4}
`), &out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != 4 {
		t.Fatal(out.String())
	}
	for _, want := range []string{"protocolVersion", "spawn_report", "spawn_delegate_task", "spawn_wait", "spawn_read_thread", "-32602", `"id":"two"`, `"content"`} {
		if !strings.Contains(out.String(), want) {
			t.Fatal(want, out.String())
		}
	}
}
