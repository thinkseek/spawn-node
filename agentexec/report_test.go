package agentexec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

func TestSanitizeReportEdgeCases(t *testing.T) {
	if got := sanitizeReport(""); got != "" {
		t.Fatalf("empty = %q", got)
	}
	if got := sanitizeReport("   \n\t\r  "); got != "" {
		t.Fatalf("whitespace = %q", got)
	}
	// NUL bytes and invalid UTF-8 sequences are stripped cleanly.
	raw := "\x00\xff\xfeDone.\x80 Committed \x00fix.\n"
	got := sanitizeReport(raw)
	if got != "Done. Committed fix." || !utf8.ValidString(got) || strings.ContainsRune(got, 0) {
		t.Fatalf("invalid utf8/nul sanitized = %q", got)
	}
	// Secrets are scrubbed before report leaves the node.
	withSecret := "Done. Verified auth with token sk-ant-api03-1234567890abcdef1234567890abcdef and Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456.sig123456."
	redacted := sanitizeReport(withSecret)
	if strings.Contains(redacted, "sk-ant-") || strings.Contains(redacted, "eyJhbGci") {
		t.Fatalf("secret leaked into report: %q", redacted)
	}
	if !strings.Contains(redacted, agentobs.Redacted) {
		t.Fatalf("expected redaction marker in %q", redacted)
	}
	// Oversized multi-byte UTF-8 text is bounded to MaxAgentReport on a valid rune boundary.
	oversized := strings.Repeat("a", proto.MaxAgentReport-2) + "完成✅" + strings.Repeat("z", 1024)
	bounded := sanitizeReport(oversized)
	if len(bounded) > proto.MaxAgentReport || len(bounded) < proto.MaxAgentReport-4 {
		t.Fatalf("bounded len = %d, want near %d", len(bounded), proto.MaxAgentReport)
	}
	if !utf8.ValidString(bounded) {
		t.Fatal("bounded report split a UTF-8 rune")
	}
	ar := result.AgentReturn{
		Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40),
		BundleBytes: 1, BundleSHA256: proto.SHA256Hex([]byte("x")),
		Report: bounded,
	}
	if err := ar.Validate(); err != nil {
		t.Fatalf("AgentReturn.Validate failed on bounded report: %v", err)
	}
}

func startTestClaudeDriver(t *testing.T, oneShot bool) (*streamDriver, net.Conn, *bufio.Scanner) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	c, p := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = p.Close() })
	_ = p.SetDeadline(time.Now().Add(5 * time.Second))
	d := &streamDriver{}
	if err := d.Start(ctx, Spec{Stream: c, Kind: "claude_stream", Prompt: "implement task", OneShot: oneShot}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	scan := jsonLines(p)
	if !scan.Scan() || !strings.Contains(scan.Text(), "implement task") {
		t.Fatalf("expected initial prompt, got %q", scan.Text())
	}
	return d, p, scan
}

func drainDriverToTerminal(t *testing.T, d *streamDriver) {
	t.Helper()
	for ev := range d.Events() {
		if ev.Item.Kind == "completed" || ev.Item.Kind == "failed" {
			return
		}
	}
}

func TestStreamDriverReportExtractionClaude(t *testing.T) {
	t.Run("real_captured_deepseek_stream_json", func(t *testing.T) {
		d, p, _ := startTestClaudeDriver(t, true)
		lines := []string{
			`{"type":"system","subtype":"init","model":"passthrough/deepseek-v4-1-flash-261214"}`,
			`{"type":"stream_event","event":{"type":"message_start"}}`,
			`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"hidden reasoning"}}}`,
			`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Now I'll implement the v4 pipeline."}}}`,
			`{"type":"assistant","message":{"content":[{"type":"thinking","thinking":"internal"},{"type":"text","text":"Now I'll implement the v4 pipeline."},{"type":"tool_use","id":"tu1","name":"Edit","input":{"file_path":"pipeline.py"}}]}}`,
			`{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu1","content":"ok"}]}}`,
			`{"type":"assistant","message":{"content":[{"type":"text","text":"Now update the verifier."},{"type":"tool_use","id":"tu2","name":"Bash","input":{"command":"pytest"}}]}}`,
			`{"type":"assistant","message":{"content":[{"type":"text","text":"Done. Committed Wave 16A on HEAD.\n\n**What changed**\n- Updated pipeline\n- All 36/36 contracts pass."}]}}`,
			`{"type":"result","subtype":"success","is_error":false,"result":"Done. Committed Wave 16A on HEAD.\n\n**What changed**\n- Updated pipeline\n- All 36/36 contracts pass."}`,
		}
		for _, ln := range lines {
			_, _ = fmt.Fprintln(p, ln)
		}
		drainDriverToTerminal(t, d)
		_ = p.Close()
		_ = d.Wait()

		got := d.FinalReport()
		want := "Done. Committed Wave 16A on HEAD.\n\n**What changed**\n- Updated pipeline\n- All 36/36 contracts pass."
		if got != want {
			t.Fatalf("FinalReport() = %q, want %q", got, want)
		}
	})

	t.Run("assistant_fallback_when_result_string_empty_and_multi_text_blocks", func(t *testing.T) {
		d, p, _ := startTestClaudeDriver(t, true)
		_, _ = fmt.Fprintln(p, `{"type":"assistant","message":{"content":[{"type":"text","text":"Part one."},{"type":"text","text":"Part two."}]}}`)
		_, _ = fmt.Fprintln(p, `{"type":"result","subtype":"success","is_error":false}`)
		drainDriverToTerminal(t, d)
		_ = p.Close()
		_ = d.Wait()
		if got := d.FinalReport(); got != "Part one.\n\nPart two." {
			t.Fatalf("FinalReport() = %q", got)
		}
	})

	t.Run("error_result_does_not_fabricate_report_or_overwrite_prior_prose", func(t *testing.T) {
		// Error with zero prior assistant prose -> empty report.
		d1, p1, _ := startTestClaudeDriver(t, true)
		_, _ = fmt.Fprintln(p1, `{"type":"result","subtype":"error_during_execution","is_error":true,"result":"upstream 502 error"}`)
		drainDriverToTerminal(t, d1)
		_ = p1.Close()
		_ = d1.Wait()
		if got := d1.FinalReport(); got != "" {
			t.Fatalf("error-only FinalReport() = %q, want empty", got)
		}

		// Prior real assistant text followed by error -> preserves real text.
		d2, p2, _ := startTestClaudeDriver(t, true)
		_, _ = fmt.Fprintln(p2, `{"type":"assistant","message":{"content":"Committed fix 1234abcd."}}`)
		_, _ = fmt.Fprintln(p2, `{"type":"result","subtype":"error_max_turns","is_error":true,"result":"max turns reached"}`)
		drainDriverToTerminal(t, d2)
		_ = p2.Close()
		_ = d2.Wait()
		if got := d2.FinalReport(); got != "Committed fix 1234abcd." {
			t.Fatalf("prior-prose FinalReport() = %q", got)
		}
	})

	t.Run("multi_turn_updates_and_preserves", func(t *testing.T) {
		d, p, scan := startTestClaudeDriver(t, false)
		_, _ = fmt.Fprintln(p, `{"type":"result","subtype":"success","is_error":false,"result":"Turn 1 summary."}`)
		drainDriverToTerminal(t, d)
		if got := d.FinalReport(); got != "Turn 1 summary." {
			t.Fatalf("after turn 1 = %q", got)
		}
		ackCh := make(chan error, 1)
		go func() {
			_, err := d.FollowUp(t.Context(), "m2", "wrap up")
			ackCh <- err
		}()
		if !scan.Scan() || !strings.Contains(scan.Text(), "wrap up") {
			t.Fatalf("expected turn 2 prompt, got %q", scan.Text())
		}
		if err := <-ackCh; err != nil {
			t.Fatal(err)
		}
		// Turn 2 completes with empty text -> Turn 1 summary is preserved.
		_, _ = fmt.Fprintln(p, `{"type":"result","subtype":"success","is_error":false}`)
		drainDriverToTerminal(t, d)
		if got := d.FinalReport(); got != "Turn 1 summary." {
			t.Fatalf("after empty turn 2 = %q", got)
		}
		go func() {
			_, err := d.FollowUp(t.Context(), "m3", "final")
			ackCh <- err
		}()
		if !scan.Scan() || !strings.Contains(scan.Text(), "final") {
			t.Fatalf("expected turn 3 prompt, got %q", scan.Text())
		}
		if err := <-ackCh; err != nil {
			t.Fatal(err)
		}
		// Turn 3 emits a new summary -> replaces Turn 1.
		_, _ = fmt.Fprintln(p, `{"type":"result","subtype":"success","is_error":false,"result":"Turn 3 final summary."}`)
		drainDriverToTerminal(t, d)
		_ = d.Close()
		_ = p.Close()
		_ = d.Wait()
		if got := d.FinalReport(); got != "Turn 3 final summary." {
			t.Fatalf("after turn 3 = %q", got)
		}
	})

	t.Run("partial_stream_delta_recovered_on_abrupt_eof", func(t *testing.T) {
		d, p, _ := startTestClaudeDriver(t, true)
		_, _ = fmt.Fprintln(p, `{"type":"stream_event","event":{"type":"message_start"}}`)
		_, _ = fmt.Fprintln(p, `{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Old partial"}}}`)
		_, _ = fmt.Fprintln(p, `{"type":"stream_event","event":{"type":"message_start"}}`)
		_, _ = fmt.Fprintln(p, `{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Committed final "}}}`)
		_, _ = fmt.Fprintln(p, `{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"changes."}}}`)
		_ = p.Close()
		_ = d.Wait()
		if got := d.FinalReport(); got != "Committed final changes." {
			t.Fatalf("partial FinalReport() = %q", got)
		}
	})
}

func TestStreamDriverReportExtractionACP(t *testing.T) {
	t.Run("real_captured_agy_multi_segment_isolates_final_summary", func(t *testing.T) {
		d, p := newACPTestPair(t)
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "agent_thought_chunk", "content": object{"text": "private chain of thought"},
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "agent_message_chunk", "content": object{"text": "Waiting for background build to finish."},
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "tool_call", "toolCallId": "tc1", "title": "run_command",
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "tool_call_update", "toolCallId": "tc1", "status": "completed",
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "agent_message_chunk", "content": object{"text": "Completed Wave 13 Objective 022.\n\n"},
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "agent_message_chunk", "content": object{"text": "### Verification\n- 95 passed; 0 failed"},
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "id": 3, "result": object{"stopReason": "end_turn"}})
		collectACPItems(t, d)
		_ = p.Close()
		_ = d.Wait()

		want := "Completed Wave 13 Objective 022.\n\n### Verification\n- 95 passed; 0 failed"
		if got := d.FinalReport(); got != want {
			t.Fatalf("FinalReport() = %q, want %q", got, want)
		}
	})

	t.Run("summary_before_final_cleanup_tool_preserved", func(t *testing.T) {
		d, p := newACPTestPair(t)
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "agent_message_chunk", "content": object{"text": "Committed work and verified tests."},
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "tool_call", "toolCallId": "tc2", "title": "git status",
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "id": 3, "result": object{"stopReason": "end_turn"}})
		collectACPItems(t, d)
		_ = p.Close()
		_ = d.Wait()

		if got := d.FinalReport(); got != "Committed work and verified tests." {
			t.Fatalf("FinalReport() = %q", got)
		}
	})

	t.Run("huge_pre_tool_chatter_does_not_starve_final_summary", func(t *testing.T) {
		d, p := newACPTestPair(t)
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "agent_message_chunk", "content": object{"text": strings.Repeat("x", 100*1024)},
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "tool_call", "toolCallId": "tc1", "title": "run",
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "agent_message_chunk", "content": object{"text": "Final clean report after big tool run."},
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "id": 3, "result": object{"stopReason": "end_turn"}})
		collectACPItems(t, d)
		_ = p.Close()
		_ = d.Wait()

		if got := d.FinalReport(); got != "Final clean report after big tool run." {
			t.Fatalf("FinalReport() = %q", got)
		}
	})

	t.Run("disguised_quota_refusal_produces_empty_report", func(t *testing.T) {
		d, p := newACPTestPair(t)
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "agent_message_chunk", "content": object{"text": acpQuotaChunk},
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "id": 3, "result": object{"stopReason": "end_turn"}})
		collectACPItems(t, d)
		_ = p.Close()
		_ = d.Wait()
		if got := d.FinalReport(); got != "" {
			t.Fatalf("quota refusal FinalReport() = %q, want empty", got)
		}
	})

	t.Run("tool_only_run_produces_empty_report", func(t *testing.T) {
		d, p := newACPTestPair(t)
		sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
			"sessionUpdate": "tool_call", "toolCallId": "tc1", "title": "edit_file",
		}}})
		sendACP(t, p, object{"jsonrpc": "2.0", "id": 3, "result": object{"stopReason": "end_turn"}})
		collectACPItems(t, d)
		_ = p.Close()
		_ = d.Wait()
		if got := d.FinalReport(); got != "" {
			t.Fatalf("tool-only FinalReport() = %q, want empty", got)
		}
	})
}

func TestStreamDriverReportExtractionCodex(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, p := net.Pipe()
	defer c.Close()
	defer p.Close()
	_ = p.SetDeadline(time.Now().Add(5 * time.Second))
	d := &streamDriver{}
	if err := d.Start(ctx, Spec{Stream: c, Kind: "codex_appserver", Prompt: "fix bug", OneShot: true}); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	scan := jsonLines(p)
	for _, want := range []string{"initialize", "initialized", "thread/start", "turn/start"} {
		if !scan.Scan() || !strings.Contains(scan.Text(), want) {
			t.Fatalf("want %s, got %q", want, scan.Text())
		}
		switch want {
		case "initialize":
			_, _ = fmt.Fprintln(p, `{"id":1,"result":{}}`)
		case "thread/start":
			_, _ = fmt.Fprintln(p, `{"id":2,"result":{"thread":{"id":"th-1"}}}`)
		case "turn/start":
			_, _ = fmt.Fprintln(p, `{"id":3,"result":{"turn":{"id":"turn-1"}}}`)
		}
	}
	_, _ = fmt.Fprintln(p, `{"method":"item/completed","params":{"threadId":"th-1","turnId":"turn-1","item":{"type":"agentMessage","text":"Checking tests first."}}}`)
	_, _ = fmt.Fprintln(p, `{"method":"item/completed","params":{"threadId":"th-1","turnId":"turn-1","item":{"type":"agentMessage","text":"Fixed parser and verified go test ./..."}}}`)
	_, _ = fmt.Fprintln(p, `{"method":"turn/completed","params":{"threadId":"th-1","turn":{"id":"turn-1","status":"completed"}}}`)
	drainDriverToTerminal(t, d)
	_ = p.Close()
	_ = d.Wait()

	if got := d.FinalReport(); got != "Fixed parser and verified go test ./..." {
		t.Fatalf("codex FinalReport() = %q", got)
	}
}

func TestExtractReportFromRawWireFixtures(t *testing.T) {
	t.Run("claude_kimi_fixture_with_oversized_tool_line_and_secret", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString(`{"ts_ms":1,"dir":"in","frame":{"type":"user","message":{"role":"user","content":"Objective 18"}}}` + "\n")
		// Oversized line (> maxReportLineBytes) must be skipped without aborting.
		buf.WriteString(`{"ts_ms":2,"dir":"out","frame":{"type":"user","payload":"` + strings.Repeat("A", maxReportLineBytes+128) + `"}}` + "\n")
		buf.WriteString(`{"ts_ms":3,"dir":"out","frame":{"type":"assistant","message":{"content":[{"type":"text","text":"Working on Objective 18."}]}}}` + "\n")
		buf.WriteString(`{"ts_ms":4,"dir":"out","frame":{"type":"result","subtype":"success","is_error":false,"result":"Objective 18 complete; scrubbed key sk-proj-0123456789abcdef0123456789abcdef."}}` + "\n")

		got := extractReportFromRawWire(&buf)
		if !strings.HasPrefix(got, "Objective 18 complete; scrubbed key ") || strings.Contains(got, "sk-proj-") {
			t.Fatalf("claude raw-wire extract = %q", got)
		}
	})

	t.Run("agy_acp_fixture_with_multiple_segments", func(t *testing.T) {
		raw := strings.Join([]string{
			`{"ts_ms":1,"dir":"in","frame":{"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"s1"}}}`,
			`{"ts_ms":2,"dir":"out","frame":{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_thought_chunk","content":{"text":"thinking"}}}}}`,
			`{"ts_ms":3,"dir":"out","frame":{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","content":{"text":"Waiting on cargo test."}}}}}`,
			`{"ts_ms":4,"dir":"out","frame":{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"tool_call","toolCallId":"c1","title":"run"}}}}`,
			`{"ts_ms":5,"dir":"out","frame":{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","content":{"text":"Implemented webhook CLI "}}}}}`,
			`{"ts_ms":6,"dir":"out","frame":{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","content":{"text":"and committed handoff."}}}}}`,
			`{"ts_ms":7,"dir":"out","frame":{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}}`,
		}, "\n")
		got := extractReportFromRawWire(strings.NewReader(raw))
		if got != "Implemented webhook CLI and committed handoff." {
			t.Fatalf("acp raw-wire extract = %q", got)
		}
	})
}

func TestExtractReportFromNativeTranscripts(t *testing.T) {
	t.Run("claude_native_jsonl", func(t *testing.T) {
		root := t.TempDir()
		sess := "e279d4d3-909c-4c5c-af11-33062271a0ce"
		proj := filepath.Join(root, "projects", "ws")
		mustOK(t, os.MkdirAll(proj, 0o700))
		tr := filepath.Join(proj, sess+".jsonl")
		content := strings.Join([]string{
			`{"type":"user","message":{"role":"user","content":"do work"}}`,
			`{"type":"assistant","message":{"id":"m1","model":"kimi-k3-2-flash-261221","content":[{"type":"text","text":"Inspecting repo."}], "usage":{"input_tokens":10,"output_tokens":5}}}`,
			`{"type":"assistant","message":{"id":"m2","model":"kimi-k3-2-flash-261221","content":[{"type":"thinking","thinking":"hmm"},{"type":"text","text":"Objective 18 implemented and verified."}], "usage":{"input_tokens":20,"output_tokens":15}}}`,
		}, "\n") + "\n"
		mustOK(t, os.WriteFile(tr, []byte(content), 0o600))

		tl := agentobs.NewSessionTailer(root, sess, func(u agentobs.UsageLine) string { return u.MessageID })
		_, _, err := tl.Poll(true)
		mustOK(t, err)

		j, out := r2Job(t)
		j.in.Engine = "claude"
		j.r2.tailDir = root
		j.r2.tailer = tl
		writeHandoff(t, out, []byte("bundle"))
		mustOK(t, os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle"), 0o600))

		ret, _, err := j.agentReturn()
		mustOK(t, err)
		if ret.Report != "Objective 18 implemented and verified." {
			t.Fatalf("claude native transcript report = %q", ret.Report)
		}
	})

	t.Run("agy_native_transcript_jsonl", func(t *testing.T) {
		home := t.TempDir()
		convID := "b95e1a5c-6f8f-4fb5-8ccd-1bfe227a05b6"
		logsDir := filepath.Join(home, ".gemini", "antigravity-cli", "brain", convID, ".system_generated", "logs")
		mustOK(t, os.MkdirAll(logsDir, 0o700))
		tr := filepath.Join(logsDir, "transcript.jsonl")
		now := time.Now().UTC().Format(time.RFC3339)
		content := strings.Join([]string{
			fmt.Sprintf(`{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":%q,"model":"gemini-4-neon","input_tokens":100,"output_tokens":20,"content":"Starting work."}`, now),
			fmt.Sprintf(`{"step_index":2,"type":"GENERIC","status":"DONE","created_at":%q,"content":"raw tool stdout"}`, now),
			fmt.Sprintf(`{"step_index":3,"type":"PLANNER_RESPONSE","status":"IN_PROGRESS","created_at":%q,"model":"gemini-4-neon","content":"incomplete draft"}`, now),
			fmt.Sprintf(`{"step_index":4,"type":"PLANNER_RESPONSE","status":"DONE","created_at":%q,"model":"gemini-4-neon","input_tokens":200,"output_tokens":80,"content":"Ember Core Wave 16A complete and verified."}`, now),
		}, "\n") + "\n"
		mustOK(t, os.WriteFile(tr, []byte(content), 0o600))

		tl := agentobs.NewAgyTranscriptTailer(home, time.Now().Add(-time.Minute), convID)
		_, _, err := tl.Poll(true)
		mustOK(t, err)

		j, out := r2Job(t)
		j.in.Engine = "agy"
		j.r2.agyHome = home
		j.r2.agyTailer = tl
		writeHandoff(t, out, []byte("bundle"))
		mustOK(t, os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle"), 0o600))

		ret, _, err := j.agentReturn()
		mustOK(t, err)
		if ret.Report != "Ember Core Wave 16A complete and verified." {
			t.Fatalf("agy native transcript report = %q", ret.Report)
		}
	})
}

func TestHandBackFallbackPrecedenceAndSafety(t *testing.T) {
	t.Run("explicit_report_md_always_wins", func(t *testing.T) {
		j, out := r2Job(t)
		writeHandoff(t, out, []byte("bundle"))
		mustOK(t, os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle"), 0o600))
		mustOK(t, os.WriteFile(filepath.Join(out, ReportFile), []byte("# Explicit Report\n"), 0o600))
		mustOK(t, persistAssistantReport(j.r2.dir, "Fallback assistant message"))
		j.setAssistantReport("In-memory assistant message")

		ret, _, err := j.agentReturn()
		mustOK(t, err)
		if ret.Report != "# Explicit Report\n" {
			t.Fatalf("explicit report overwritten: %q", ret.Report)
		}
	})

	t.Run("whitespace_only_out_report_uses_fallback_when_head_moved", func(t *testing.T) {
		j, out := r2Job(t)
		writeHandoff(t, out, []byte("bundle"))
		mustOK(t, os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle"), 0o600))
		mustOK(t, os.WriteFile(filepath.Join(out, ReportFile), []byte("   \n\t "), 0o600))
		mustOK(t, persistAssistantReport(j.r2.dir, "Extracted final assistant summary."))

		ret, _, err := j.agentReturn()
		mustOK(t, err)
		if ret.Report != "Extracted final assistant summary." {
			t.Fatalf("fallback report = %q", ret.Report)
		}
	})

	t.Run("same_base_no_commit_stays_empty_without_report_md", func(t *testing.T) {
		j, out := r2Job(t)
		base := j.in.Workspace.Base
		zero := 0
		b, _ := json.Marshal(Handoff{Base: base, Head: base, BundleBytes: 0, BundleSHA256: proto.EmptySHA256Hex, EngineExit: &zero})
		mustOK(t, os.WriteFile(filepath.Join(out, HandoffFile), b, 0o600))
		mustOK(t, persistAssistantReport(j.r2.dir, "I need your confirmation before running."))
		j.setAssistantReport("I need your confirmation before running.")

		ret, _, err := j.agentReturn()
		mustOK(t, err)
		if ret.Report != "" {
			t.Fatalf("same-base fallback report = %q, want empty", ret.Report)
		}
	})

	t.Run("out_report_symlink_still_fails_closed", func(t *testing.T) {
		j, out := r2Job(t)
		writeHandoff(t, out, []byte("bundle"))
		mustOK(t, os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle"), 0o600))
		mustOK(t, persistAssistantReport(j.r2.dir, "Fallback"))
		secret := filepath.Join(t.TempDir(), "secret")
		mustOK(t, os.WriteFile(secret, []byte("TOPSECRET"), 0o600))
		mustOK(t, os.Symlink(secret, filepath.Join(out, ReportFile)))

		if _, _, err := j.agentReturn(); !errors.Is(err, ErrOutFile) {
			t.Fatalf("symlinked out/report err = %v, want ErrOutFile", err)
		}
	})

	t.Run("symlinked_assistant_report_ignored", func(t *testing.T) {
		j, out := r2Job(t)
		writeHandoff(t, out, []byte("bundle"))
		mustOK(t, os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle"), 0o600))
		secret := filepath.Join(t.TempDir(), "secret")
		mustOK(t, os.WriteFile(secret, []byte("TOPSECRET"), 0o600))
		mustOK(t, os.Symlink(secret, filepath.Join(j.r2.dir, assistantReportFile)))

		ret, _, err := j.agentReturn()
		mustOK(t, err)
		if ret.Report != "" {
			t.Fatalf("symlinked assistant-report leaked: %q", ret.Report)
		}
	})

	t.Run("recover_handback_uses_persisted_assistant_report_and_raw_wire", func(t *testing.T) {
		for _, mode := range []string{"assistant-report", "raw-wire"} {
			t.Run(mode, func(t *testing.T) {
				root := t.TempDir()
				jobDir := filepath.Join(root, "job.1")
				out := OutDir(jobDir)
				mustOK(t, os.MkdirAll(out, 0o700))
				bundle := []byte("bundle")
				exit := 0
				base, head := strings.Repeat("a", 40), strings.Repeat("b", 40)
				hb, _ := json.Marshal(Handoff{Base: base, Head: head, BundleBytes: int64(len(bundle)), BundleSHA256: proto.SHA256Hex(bundle), EngineExit: &exit})
				mustOK(t, os.WriteFile(filepath.Join(out, HandoffFile), hb, 0o600))
				mustOK(t, os.WriteFile(filepath.Join(out, BundleFile), bundle, 0o600))
				mustOK(t, os.WriteFile(filepath.Join(out, ReportFile), nil, 0o600))
				if mode == "assistant-report" {
					mustOK(t, persistAssistantReport(jobDir, "Recovered from persisted assistant report."))
				} else {
					wire := `{"ts_ms":1,"dir":"out","frame":{"type":"result","subtype":"success","is_error":false,"result":"Recovered from raw-wire.jsonl."}}` + "\n"
					mustOK(t, os.WriteFile(filepath.Join(jobDir, rawWireLogFile), []byte(wire), 0o600))
				}
				mustOK(t, markUsageAcked(jobDir))
				inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
				g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 1, Kind: proto.JobKindAgent, Inputs: inputs}
				resDir := filepath.Join(root, "results", "agent-0123456789.1")

				code, err := RecoverHandBack(jobDir, resDir, g, result.Env{Host: "n252", Node: "n252", Tier: "t"})
				mustOK(t, err)
				if code != 0 {
					t.Fatalf("code = %d", code)
				}
				line, err := os.ReadFile(filepath.Join(resDir, result.MetaFile))
				mustOK(t, err)
				var m result.Meta
				mustOK(t, json.Unmarshal(line, &m))
				if m.AgentReturn == nil || !strings.HasPrefix(m.AgentReturn.Report, "Recovered from ") {
					t.Fatalf("recovered AgentReturn = %+v", m.AgentReturn)
				}
			})
		}
	})

	t.Run("clear_assistant_report_resets_between_keep_failover_attempts", func(t *testing.T) {
		j, _ := r2Job(t)
		j.setAssistantReport("stale attempt 1")
		mustOK(t, persistAssistantReport(j.r2.dir, "stale attempt 1"))
		j.clearAssistantReport()
		if got := j.assistantReport(); got != "" {
			t.Fatalf("in-memory report not cleared: %q", got)
		}
		if got := readAssistantReportFile(j.r2.dir); got != "" {
			t.Fatalf("disk assistant-report not cleared: %q", got)
		}
	})
}

func TestDirectPipeACPE2EPopulatesFallbackReport(t *testing.T) {
	h := startE2EBridge(t)
	j, _, _, base := runDirectStructuredE2E(t, h, "", "", nil)
	tmpDir := filepath.Join(j.workDir, ".tmp")
	mustOK(t, os.MkdirAll(tmpDir, 0o700))

	code, wrapErr, _, done := j.runAttempt(tmpDir)
	if done || wrapErr != "" || code == nil || *code != 0 {
		t.Fatalf("runAttempt: done=%v wrap=%q code=%v", done, wrapErr, code)
	}
	// Confirm agent-wrap left out/report empty (fakeACPEngine never wrote .spawn/report.md).
	outReport, err := os.ReadFile(filepath.Join(j.r2.dir, "out", ReportFile))
	mustOK(t, err)
	if len(outReport) != 0 {
		t.Fatalf("expected empty out/report, got %q", outReport)
	}
	// Live agentReturn() populates Report from the structured ACP assistant output.
	ret, sig, err := j.agentReturn()
	mustOK(t, err)
	if sig != nil || ret == nil || ret.Head == base || ret.BundleBytes <= 0 {
		t.Fatalf("unexpected agentReturn: ret=%+v sig=%v", ret, sig)
	}
	if ret.Report != "fake acp completed" {
		t.Fatalf("ret.Report = %q, want %q", ret.Report, "fake acp completed")
	}
	// Persisted assistant-report also exists for post-restart RecoverHandBack.
	if got := readAssistantReportFile(j.r2.dir); got != "fake acp completed" {
		t.Fatalf("persisted assistant-report = %q", got)
	}
}

func TestSeekTailReaderSkipsLeadingSplitLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "wire.jsonl")
	var buf bytes.Buffer
	for i := range 20 {
		fmt.Fprintf(&buf, `{"ts_ms":%d,"dir":"out","frame":{"type":"assistant","message":{"content":[{"type":"text","text":"turn %d filler %s"}]}}}`+"\n", i, i, strings.Repeat("x", 100))
	}
	buf.WriteString(`{"ts_ms":99,"dir":"out","frame":{"type":"result","subtype":"success","is_error":false,"result":"Final tail summary."}}` + "\n")
	mustOK(t, os.WriteFile(p, buf.Bytes(), 0o600))

	f, err := os.Open(p)
	mustOK(t, err)
	defer f.Close()
	// Tail window smaller than file size forces seek into the middle of an earlier line.
	got := extractReportFromRawWire(seekTailReader(f, 512))
	if got != "Final tail summary." {
		t.Fatalf("seekTailReader extract = %q, want %q", got, "Final tail summary.")
	}
}
