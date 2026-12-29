package agentexec

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

const (
	canaryAnthropicKey = "sk-ant-api03-CanarySecretValue1234567890"
	canaryBearerToken  = "eyJhbGciOiJIUzI1NiJ9.canarysecretpayload.sig12345"
)

type approvalTestHarness struct {
	t          *testing.T
	kind       string
	driver     *streamDriver
	peer       net.Conn
	scan       *bufio.Scanner
	threadInit object // captured Codex thread/start params
}

func startApprovalHarness(t *testing.T, ctx context.Context, kind string, attended, oneShot bool) *approvalTestHarness {
	t.Helper()
	c, p := net.Pipe()
	t.Cleanup(func() { _ = p.Close() })
	_ = p.SetDeadline(time.Now().Add(5 * time.Second))
	d := &streamDriver{}
	if err := d.Start(ctx, Spec{
		Stream:   c,
		Kind:     kind,
		Prompt:   "run task",
		Cwd:      "/tmp/ws",
		OneShot:  oneShot,
		Attended: attended,
	}); err != nil {
		t.Fatalf("Start(%s): %v", kind, err)
	}
	t.Cleanup(func() {
		_ = d.Close()
		_ = p.Close()
		_ = d.Wait()
	})
	h := &approvalTestHarness{t: t, kind: kind, driver: d, peer: p, scan: jsonLines(p)}
	switch kind {
	case "claude_stream":
		h.readFrameContaining(`"type":"user"`)
	case "codex_appserver":
		h.readFrameContaining(`"method":"initialize"`)
		h.send(object{"id": 1, "result": object{}})
		h.readFrameContaining(`"method":"initialized"`)
		m := h.readFrameContaining(`"method":"thread/start"`)
		h.threadInit = child(m, "params")
		h.send(object{"id": 2, "result": object{"thread": object{"id": "th-1"}}})
		h.readFrameContaining(`"method":"turn/start"`)
		h.send(object{"id": 3, "result": object{"turn": object{"id": "turn-1"}}})
	case "acp":
		h.readFrameContaining(`"method":"initialize"`)
		h.send(object{"id": 1, "result": object{"protocolVersion": 1}})
		h.readFrameContaining(`"method":"session/new"`)
		h.send(object{"id": 2, "result": object{"sessionId": "sess-1"}})
		h.readFrameContaining(`"method":"session/prompt"`)
	default:
		t.Fatalf("unknown kind %q", kind)
	}
	return h
}

func (h *approvalTestHarness) send(v any) {
	h.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.peer.Write(append(b, '\n')); err != nil {
		h.t.Fatalf("peer write: %v", err)
	}
}

func (h *approvalTestHarness) readFrame() object {
	h.t.Helper()
	if !h.scan.Scan() {
		h.t.Fatalf("peer scan ended: %v", h.scan.Err())
	}
	var m object
	dec := json.NewDecoder(strings.NewReader(h.scan.Text()))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		h.t.Fatalf("decode %q: %v", h.scan.Text(), err)
	}
	return m
}

func (h *approvalTestHarness) readFrameContaining(want string) object {
	h.t.Helper()
	if !h.scan.Scan() {
		h.t.Fatalf("peer scan ended waiting for %s: %v", want, h.scan.Err())
	}
	line := h.scan.Text()
	if !strings.Contains(line, want) {
		h.t.Fatalf("want frame containing %s, got %s", want, line)
	}
	var m object
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		h.t.Fatalf("decode %q: %v", line, err)
	}
	return m
}

func (h *approvalTestHarness) nextEvent(ctx context.Context) TurnItemEvent {
	h.t.Helper()
	select {
	case ev, ok := <-h.driver.Events():
		if !ok {
			h.t.Fatal("events channel closed unexpectedly")
		}
		return ev
	case <-ctx.Done():
		h.t.Fatalf("timed out waiting for event: %v", ctx.Err())
		return TurnItemEvent{}
	}
}

func (h *approvalTestHarness) sendApprovalRequest(reqID, cmdText string) {
	h.t.Helper()
	switch h.kind {
	case "claude_stream":
		h.send(object{
			"type":       "control_request",
			"request_id": reqID,
			"request": object{
				"subtype":   "can_use_tool",
				"tool_name": "Bash",
				"input":     object{"command": cmdText},
				"permission_suggestions": []any{
					object{"type": "addRules", "behavior": "allow"},
				},
			},
		})
	case "codex_appserver":
		h.send(object{
			"jsonrpc": "2.0",
			"id":      reqID,
			"method":  "item/commandExecution/requestApproval",
			"params": object{
				"threadId": "th-1",
				"turnId":   "turn-1",
				"itemId":   "item-1",
				"command":  cmdText,
				"reason":   "needs approval",
			},
		})
	case "acp":
		h.send(object{
			"jsonrpc": "2.0",
			"id":      reqID,
			"method":  "session/request_permission",
			"params": object{
				"sessionId": "sess-1",
				"toolCall": object{
					"toolCallId": "tc-1",
					"title":      "Execute command",
					"kind":       "execute",
					"rawInput":   object{"command": cmdText},
				},
				"options": []any{
					object{"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"},
					object{"optionId": "allow-always", "name": "Allow always", "kind": "allow_always"},
					object{"optionId": "reject-once", "name": "Reject once", "kind": "reject_once"},
				},
			},
		})
	}
}

func (h *approvalTestHarness) sendTurnCompleted() {
	h.t.Helper()
	switch h.kind {
	case "claude_stream":
		h.send(object{"type": "result", "subtype": "success"})
	case "codex_appserver":
		h.send(object{"method": "turn/completed", "params": object{"turn": object{"id": "turn-1", "status": "completed"}}})
	case "acp":
		h.send(object{"id": 3, "result": object{"stopReason": "end_turn"}})
	}
}

func decodePendingPayload(t *testing.T, ev TurnItemEvent) ApprovalPendingPayload {
	t.Helper()
	if ev.Item.Kind != "blocked" {
		t.Fatalf("event kind = %q, want blocked (%+v)", ev.Item.Kind, ev)
	}
	var p ApprovalPendingPayload
	if err := json.Unmarshal(ev.Item.Payload, &p); err != nil {
		t.Fatalf("unmarshal approval payload %q: %v", string(ev.Item.Payload), err)
	}
	if p.Kind != "approval_pending" || p.RequestID == "" {
		t.Fatalf("invalid pending payload: %+v", p)
	}
	return p
}

func assertWireAllow(t *testing.T, kind string, frame object, reqID, wantCmd string, sessionScope bool) {
	t.Helper()
	switch kind {
	case "claude_stream":
		if str(frame, "type") != "control_response" {
			t.Fatalf("claude frame = %+v", frame)
		}
		resp := child(frame, "response")
		body := child(resp, "response")
		if str(resp, "subtype") != "success" || fmt.Sprint(resp["request_id"]) != reqID || str(body, "behavior") != "allow" {
			t.Fatalf("claude allow response = %+v", frame)
		}
		if gotCmd := str(child(body, "updatedInput"), "command"); gotCmd != wantCmd {
			t.Fatalf("claude updatedInput.command = %q, want %q", gotCmd, wantCmd)
		}
		if sessionScope {
			if perms, ok := body["updatedPermissions"].([]any); !ok || len(perms) == 0 {
				t.Fatalf("claude acceptForSession missing updatedPermissions: %+v", body)
			}
		}
	case "codex_appserver":
		wantDec := "accept"
		if sessionScope {
			wantDec = "acceptForSession"
		}
		if fmt.Sprint(frame["id"]) != reqID || str(child(frame, "result"), "decision") != wantDec {
			t.Fatalf("codex allow frame = %+v, want decision=%s", frame, wantDec)
		}
	case "acp":
		wantOpt := "allow-once"
		if sessionScope {
			wantOpt = "allow-always"
		}
		outcome := child(child(frame, "result"), "outcome")
		if fmt.Sprint(frame["id"]) != reqID || str(outcome, "outcome") != "selected" || str(outcome, "optionId") != wantOpt {
			t.Fatalf("acp allow frame = %+v, want optionId=%s", frame, wantOpt)
		}
	}
}

func assertWireDeny(t *testing.T, kind string, frame object, reqID, wantFeedback string, isCancel bool) {
	t.Helper()
	switch kind {
	case "claude_stream":
		resp := child(frame, "response")
		body := child(resp, "response")
		if str(resp, "subtype") != "success" || fmt.Sprint(resp["request_id"]) != reqID || str(body, "behavior") != "deny" {
			t.Fatalf("claude deny frame = %+v", frame)
		}
		if wantFeedback != "" && str(body, "message") != wantFeedback {
			t.Fatalf("claude deny message = %q, want %q", str(body, "message"), wantFeedback)
		}
		if isCancel && body["interrupt"] != true {
			t.Fatalf("claude cancel missing interrupt=true: %+v", body)
		}
	case "codex_appserver":
		wantDec := "decline"
		if isCancel {
			wantDec = "cancel"
		}
		if fmt.Sprint(frame["id"]) != reqID || str(child(frame, "result"), "decision") != wantDec {
			t.Fatalf("codex deny frame = %+v, want decision=%s", frame, wantDec)
		}
	case "acp":
		outcome := child(child(frame, "result"), "outcome")
		if fmt.Sprint(frame["id"]) != reqID {
			t.Fatalf("acp frame id = %v, want %s", frame["id"], reqID)
		}
		if isCancel {
			if str(outcome, "outcome") != "cancelled" {
				t.Fatalf("acp cancel frame = %+v", frame)
			}
		} else {
			if str(outcome, "outcome") != "selected" || str(outcome, "optionId") != "reject-once" {
				t.Fatalf("acp decline frame = %+v", frame)
			}
		}
	}
}

func assertWireUnattendedAutoReject(t *testing.T, kind string, frame object, reqID string) {
	t.Helper()
	switch kind {
	case "claude_stream":
		resp := child(frame, "response")
		if str(frame, "type") != "control_response" || str(resp, "subtype") != "error" || fmt.Sprint(resp["request_id"]) != reqID {
			t.Fatalf("claude unattended reject = %+v", frame)
		}
	case "codex_appserver":
		if fmt.Sprint(frame["id"]) != reqID || child(frame, "error") == nil {
			t.Fatalf("codex unattended reject = %+v", frame)
		}
	case "acp":
		outcome := child(child(frame, "result"), "outcome")
		if fmt.Sprint(frame["id"]) != reqID || str(outcome, "outcome") != "cancelled" {
			t.Fatalf("acp unattended cancel = %+v", frame)
		}
	}
}

func TestAttendedAndUnattendedApprovalMatrix(t *testing.T) {
	kinds := []string{"claude_stream", "codex_appserver", "acp"}

	for _, kind := range kinds {
		t.Run(kind+"/unattended_fail_closed", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			h := startApprovalHarness(t, ctx, kind, false, true)
			if kind == "codex_appserver" && str(h.threadInit, "approvalPolicy") != "never" {
				t.Fatalf("unattended oneshot codex approvalPolicy = %q, want never", str(h.threadInit, "approvalPolicy"))
			}

			// Respond in unattended mode must be explicitly rejected.
			ack, err := h.driver.Respond(ctx, ApprovalResponse{RequestID: "req-u1", Decision: ApprovalAccept})
			if err != nil || ack.Disposition != "rejected" || ack.Reason == nil || *ack.Reason != ApprovalRejectUnattended {
				t.Fatalf("unattended Respond = (%+v, %v), want rejected/%s", ack, err, ApprovalRejectUnattended)
			}

			// Engine sends permission request -> immediately auto-rejected without hanging.
			h.sendApprovalRequest("req-u1", "echo hi")
			ev := h.nextEvent(ctx)
			if ev.Item.Kind != "blocked" {
				t.Fatalf("want blocked event, got %+v", ev)
			}
			assertWireUnattendedAutoReject(t, kind, h.readFrame(), "req-u1")

			h.sendTurnCompleted()
			if doneEv := h.nextEvent(ctx); doneEv.Item.Kind != "completed" {
				t.Fatalf("want completed, got %+v", doneEv)
			}
		})

		t.Run(kind+"/attended_accept_and_session_and_resume", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			h := startApprovalHarness(t, ctx, kind, true, false)
			if kind == "codex_appserver" {
				if got := str(h.threadInit, "approvalPolicy"); got == "never" || got == "" {
					t.Fatalf("attended codex approvalPolicy = %q, must be interactive policy", got)
				}
			}

			// Request 1: Accept once + idempotent retry + duplicate rejection.
			h.sendApprovalRequest("req-a1", "ls -la")
			ev := h.nextEvent(ctx)
			p := decodePendingPayload(t, ev)
			if p.RequestID != "req-a1" || ev.Item.CallID != "req-a1" || len(p.Options) == 0 {
				t.Fatalf("unexpected pending approval: item=%+v payload=%+v", ev.Item, p)
			}

			// Invalid decision rejected without dropping pending approval.
			badAck, err := h.driver.Respond(ctx, ApprovalResponse{RequestID: "req-a1", Decision: "bogus"})
			if err != nil || badAck.Disposition != "rejected" || badAck.Reason == nil || *badAck.Reason != ApprovalRejectInvalidDecision {
				t.Fatalf("invalid decision ack = (%+v, %v)", badAck, err)
			}

			// Valid accept with MsgID.
			ackCh := make(chan TurnAck, 1)
			go func() {
				a, rerr := h.driver.Respond(ctx, ApprovalResponse{
					MsgID:     "msg-a1",
					RequestID: "req-a1",
					Decision:  ApprovalAccept,
				})
				if rerr != nil {
					t.Errorf("Respond accept err: %v", rerr)
				}
				ackCh <- a
			}()
			assertWireAllow(t, kind, h.readFrame(), "req-a1", "ls -la", false)
			if a := <-ackCh; a.Disposition != "responded" || a.MsgID != "msg-a1" {
				t.Fatalf("accept ack = %+v", a)
			}

			// Idempotent retry with identical MsgID succeeds without writing wire again.
			idemAck, err := h.driver.Respond(ctx, ApprovalResponse{
				MsgID:     "msg-a1",
				RequestID: "req-a1",
				Decision:  ApprovalAccept,
			})
			if err != nil || idemAck.Disposition != "responded" || idemAck.MsgID != "msg-a1" {
				t.Fatalf("idempotent retry = (%+v, %v)", idemAck, err)
			}

			// Duplicate RequestID with new/empty MsgID gets typed rejection.
			dupAck, err := h.driver.Respond(ctx, ApprovalResponse{
				MsgID:     "msg-a1-dup",
				RequestID: "req-a1",
				Decision:  ApprovalAccept,
			})
			if err != nil || dupAck.Disposition != "rejected" || dupAck.Reason == nil || *dupAck.Reason != ApprovalRejectAlreadyResolved {
				t.Fatalf("duplicate RequestID = (%+v, %v), want rejected/%s", dupAck, err, ApprovalRejectAlreadyResolved)
			}

			// Unknown RequestID gets typed rejection.
			unkAck, err := h.driver.Respond(ctx, ApprovalResponse{
				RequestID: "req-never-existed",
				Decision:  ApprovalAccept,
			})
			if err != nil || unkAck.Disposition != "rejected" || unkAck.Reason == nil || *unkAck.Reason != ApprovalRejectUnknown {
				t.Fatalf("unknown RequestID = (%+v, %v), want rejected/%s", unkAck, err, ApprovalRejectUnknown)
			}

			// Request 2: Accept for session -> resumes and completes turn.
			h.sendApprovalRequest("req-a2", "git status")
			ev2 := h.nextEvent(ctx)
			_ = decodePendingPayload(t, ev2)
			go func() {
				a, rerr := h.driver.Respond(ctx, ApprovalResponse{RequestID: "req-a2", Decision: ApprovalAcceptForSession})
				if rerr != nil {
					t.Errorf("Respond acceptForSession err: %v", rerr)
				}
				ackCh <- a
			}()
			assertWireAllow(t, kind, h.readFrame(), "req-a2", "git status", true)
			if a := <-ackCh; a.Disposition != "responded" {
				t.Fatalf("acceptForSession ack = %+v", a)
			}

			h.sendTurnCompleted()
			if doneEv := h.nextEvent(ctx); doneEv.Item.Kind != "completed" {
				t.Fatalf("want completed, got %+v", doneEv)
			}
		})

		t.Run(kind+"/attended_decline", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			h := startApprovalHarness(t, ctx, kind, true, false)

			h.sendApprovalRequest("req-d1", "rm -rf /tmp/foo")
			_ = decodePendingPayload(t, h.nextEvent(ctx))

			ackCh := make(chan TurnAck, 1)
			go func() {
				a, rerr := h.driver.Respond(ctx, ApprovalResponse{
					RequestID: "req-d1",
					Decision:  ApprovalDecline,
					Feedback:  "user declined destructive command",
				})
				if rerr != nil {
					t.Errorf("Respond decline err: %v", rerr)
				}
				ackCh <- a
			}()
			assertWireDeny(t, kind, h.readFrame(), "req-d1", "user declined destructive command", false)
			if a := <-ackCh; a.Disposition != "responded" {
				t.Fatalf("decline ack = %+v", a)
			}

			h.sendTurnCompleted()
			if doneEv := h.nextEvent(ctx); doneEv.Item.Kind != "completed" {
				t.Fatalf("want completed after decline, got %+v", doneEv)
			}
		})

		t.Run(kind+"/attended_interrupt_cancels_pending_and_expires", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			h := startApprovalHarness(t, ctx, kind, true, false)

			h.sendApprovalRequest("req-i1", "sleep 60")
			_ = decodePendingPayload(t, h.nextEvent(ctx))

			intErr := make(chan error, 1)
			go func() { intErr <- h.driver.Interrupt(ctx, "user cancelled") }()

			// Driver MUST write cancel/deny for pending approval FIRST, then turn interrupt.
			assertWireDeny(t, kind, h.readFrame(), "req-i1", "user cancelled", true)
			switch kind {
			case "claude_stream":
				h.readFrameContaining(`"subtype":"interrupt"`)
			case "codex_appserver":
				m := h.readFrameContaining(`"method":"turn/interrupt"`)
				h.send(object{"id": m["id"], "result": object{}})
			case "acp":
				h.readFrameContaining(`"method":"session/cancel"`)
			}
			if err := <-intErr; err != nil {
				t.Fatalf("Interrupt error: %v", err)
			}

			// Late Respond for interrupted/expired RequestID must return typed expired rejection.
			expAck, err := h.driver.Respond(ctx, ApprovalResponse{RequestID: "req-i1", Decision: ApprovalAccept})
			if err != nil || expAck.Disposition != "rejected" || expAck.Reason == nil || *expAck.Reason != ApprovalRejectExpired {
				t.Fatalf("expired RequestID = (%+v, %v), want rejected/%s", expAck, err, ApprovalRejectExpired)
			}
		})

		t.Run(kind+"/attended_close_cancels_pending_no_deadlock_or_leak", func(t *testing.T) {
			beforeG := runtime.NumGoroutine()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			h := startApprovalHarness(t, ctx, kind, true, false)

			h.sendApprovalRequest("req-c1", "sleep 60")
			_ = decodePendingPayload(t, h.nextEvent(ctx))

			// Close must write cancel response before closing stream and must not deadlock.
			_ = h.driver.Close()
			assertWireDeny(t, kind, h.readFrame(), "req-c1", "session closed", true)
			_ = h.peer.Close()

			waitDone := make(chan error, 1)
			go func() { waitDone <- h.driver.Wait() }()
			select {
			case <-waitDone:
			case <-time.After(2 * time.Second):
				t.Fatal("driver.Wait() deadlocked after Close")
			}

			// Respond after Close returns net.ErrClosed promptly without blocking.
			if _, err := h.driver.Respond(ctx, ApprovalResponse{RequestID: "req-c1", Decision: ApprovalAccept}); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Respond after Close err = %v, want net.ErrClosed", err)
			}

			// Wait briefly for scheduler to reap finished goroutines.
			deadline := time.Now().Add(500 * time.Millisecond)
			for runtime.NumGoroutine() > beforeG+1 && time.Now().Before(deadline) {
				runtime.Gosched()
				time.Sleep(10 * time.Millisecond)
			}
			if afterG := runtime.NumGoroutine(); afterG > beforeG+2 {
				t.Fatalf("goroutine leak detected: before=%d after=%d", beforeG, afterG)
			}
		})

		t.Run(kind+"/canary_secret_redacted_in_pending_event", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			h := startApprovalHarness(t, ctx, kind, true, false)

			secretCmd := fmt.Sprintf("curl -H 'Authorization: Bearer %s' -H 'x-api-key: %s' https://api.example.com", canaryBearerToken, canaryAnthropicKey)
			h.sendApprovalRequest("req-sec1", secretCmd)
			ev := h.nextEvent(ctx)
			p := decodePendingPayload(t, ev)

			wireJSON, err := json.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			blob := string(wireJSON)
			for _, secret := range []string{canaryAnthropicKey, canaryBearerToken, "CanarySecretValue", "canarysecretpayload"} {
				if strings.Contains(blob, secret) {
					t.Fatalf("canary secret %q leaked into emitted pending approval event: %s", secret, blob)
				}
			}
			if !strings.Contains(blob, agentobs.Redacted) {
				t.Fatalf("expected %s marker in redacted pending approval event: %s", agentobs.Redacted, blob)
			}
			if !strings.Contains(p.Summary, agentobs.Redacted) {
				t.Fatalf("expected redacted summary, got %q", p.Summary)
			}

			// For Claude, approving still forwards the real original input on updatedInput.
			ackCh := make(chan TurnAck, 1)
			go func() {
				a, _ := h.driver.Respond(ctx, ApprovalResponse{RequestID: "req-sec1", Decision: ApprovalAccept})
				ackCh <- a
			}()
			assertWireAllow(t, kind, h.readFrame(), "req-sec1", secretCmd, false)
			if a := <-ackCh; a.Disposition != "responded" {
				t.Fatalf("ack = %+v", a)
			}
		})
	}
}

func TestAttendedProtocolSpecificEdgeCases(t *testing.T) {
	t.Run("acp_explicit_option_id_and_unknown_option_rejected", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		h := startApprovalHarness(t, ctx, "acp", true, false)

		h.sendApprovalRequest("99", "echo ok")
		p := decodePendingPayload(t, h.nextEvent(ctx))
		if len(p.Options) != 3 || p.Options[1].OptionID != "allow-always" {
			t.Fatalf("unexpected ACP options: %+v", p.Options)
		}

		// Unknown OptionID rejected fail-closed while keeping approval pending.
		bad, err := h.driver.Respond(ctx, ApprovalResponse{RequestID: "99", Decision: ApprovalAccept, OptionID: "nonexistent"})
		if err != nil || bad.Disposition != "rejected" || bad.Reason == nil || *bad.Reason != ApprovalRejectUnknownOption {
			t.Fatalf("unknown OptionID = (%+v, %v), want rejected/%s", bad, err, ApprovalRejectUnknownOption)
		}

		// Valid explicit OptionID succeeds.
		ackCh := make(chan TurnAck, 1)
		go func() {
			a, _ := h.driver.Respond(ctx, ApprovalResponse{RequestID: "99", Decision: ApprovalAccept, OptionID: "allow-always"})
			ackCh <- a
		}()
		assertWireAllow(t, "acp", h.readFrame(), "99", "echo ok", true)
		if a := <-ackCh; a.Disposition != "responded" {
			t.Fatalf("ack = %+v", a)
		}
	})

	t.Run("codex_legacy_approval_and_unknown_request_fail_closed", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		h := startApprovalHarness(t, ctx, "codex_appserver", true, false)

		// Unknown non-approval server request remains fail-closed in attended mode.
		h.send(object{"jsonrpc": "2.0", "id": 50, "method": "item/tool/call", "params": object{"threadId": "th-1"}})
		_ = h.nextEvent(ctx)
		errFrame := h.readFrame()
		if fmt.Sprint(errFrame["id"]) != "50" || child(errFrame, "error") == nil {
			t.Fatalf("unknown server request not fail-closed: %+v", errFrame)
		}

		// Legacy execCommandApproval maps to ReviewDecision ("approved" / {"denied":{"rejection":...}}).
		h.send(object{
			"jsonrpc": "2.0",
			"id":      51,
			"method":  "execCommandApproval",
			"params":  object{"conversationId": "th-1", "command": []any{"ls", "-l"}},
		})
		p := decodePendingPayload(t, h.nextEvent(ctx))
		if p.RequestID != "51" || p.Summary != "ls -l" {
			t.Fatalf("legacy codex pending = %+v", p)
		}
		ackCh := make(chan TurnAck, 1)
		go func() {
			a, _ := h.driver.Respond(ctx, ApprovalResponse{RequestID: "51", Decision: ApprovalAccept})
			ackCh <- a
		}()
		frame := h.readFrame()
		if fmt.Sprint(frame["id"]) != "51" || str(child(frame, "result"), "decision") != "approved" {
			t.Fatalf("legacy codex allow frame = %+v", frame)
		}
		if a := <-ackCh; a.Disposition != "responded" {
			t.Fatalf("ack = %+v", a)
		}

		// Legacy applyPatchApproval decline carries structured DeniedReviewDecision.
		h.send(object{
			"jsonrpc": "2.0",
			"id":      52,
			"method":  "applyPatchApproval",
			"params":  object{"conversationId": "th-1", "reason": "modify config"},
		})
		_ = decodePendingPayload(t, h.nextEvent(ctx))
		go func() {
			a, _ := h.driver.Respond(ctx, ApprovalResponse{RequestID: "52", Decision: ApprovalDecline, Feedback: "keep config unchanged"})
			ackCh <- a
		}()
		denyFrame := h.readFrame()
		deniedObj := child(child(child(denyFrame, "result"), "decision"), "denied")
		if fmt.Sprint(denyFrame["id"]) != "52" || str(deniedObj, "rejection") != "keep config unchanged" {
			t.Fatalf("legacy codex deny frame = %+v", denyFrame)
		}
		if a := <-ackCh; a.Disposition != "responded" {
			t.Fatalf("legacy deny ack = %+v", a)
		}
	})

	t.Run("close_with_stalled_peer_does_not_deadlock", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		h := startApprovalHarness(t, ctx, "claude_stream", true, false)

		h.sendApprovalRequest("req-stall", "echo hi")
		_ = decodePendingPayload(t, h.nextEvent(ctx))

		// Peer deliberately stops reading; Close + Wait must still finish via cancelWriteTimeout.
		_ = h.driver.Close()
		waitDone := make(chan error, 1)
		go func() { waitDone <- h.driver.Wait() }()
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
			t.Fatal("driver.Wait() deadlocked with stalled peer")
		}
	})
}
