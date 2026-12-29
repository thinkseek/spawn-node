package conformance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentbackend"
)

const (
	// CanaryAnthropicKey and CanaryBearerToken are planted across env, argv,
	// prompt, output, usage, and archive inputs to verify zero plaintext leakage.
	CanaryAnthropicKey = "sk-ant-canary-0123456789abcdef0123456789abcdef"
	CanaryBearerToken  = "Bearer canary-tok-9f8e7d6c5b4a3210"
)

func runFaultSuite(t TestingT, entry agentbackend.Entry, h Harness) {
	if h.PrepareFault == nil {
		t.Fatalf("conformance: Harness.PrepareFault is required for mandatory 7-fault suite")
	}
	runSub(t, string(agentbackend.FaultCrashMidTurn), func(st TestingT) { faultCrashMidTurn(st, entry, h) })
	runSub(t, string(agentbackend.FaultTransportDropReconnect), func(st TestingT) { faultTransportDropReconnect(st, entry, h) })
	runSub(t, string(agentbackend.FaultStaleSocketOrRuntime), func(st TestingT) { faultStaleSocketOrRuntime(st, entry, h) })
	runSub(t, string(agentbackend.FaultRateLimit429AndProseRefusal), func(st TestingT) { faultRateLimit(st, entry, h) })
	runSub(t, string(agentbackend.FaultApprovalAndQuestionStall), func(st TestingT) { faultApprovalQuestion(st, entry, h) })
	runSub(t, string(agentbackend.FaultOversizedOutputAndBackpressure), func(st TestingT) { faultOversizedOutput(st, entry, h) })
	runSub(t, string(agentbackend.FaultCredentialRedactionAndSymlinkEscape), func(st TestingT) { faultRedactionAndSymlink(st, entry, h) })
}

func faultCrashMidTurn(t TestingT, entry agentbackend.Entry, h Harness) {
	if entry.Executor == nil {
		return
	}
	fx := h.PrepareFault(t, agentbackend.FaultCrashMidTurn, true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	rh, err := entry.Executor.Launch(ctx, fx.Launch)
	if err != nil {
		return
	}
	sawErr := false
	for ev := range rh.Events() {
		sawErr = sawErr || ev.Kind == agentbackend.EventError || ev.Phase == agentbackend.PhaseError
	}
	out, waitErr := rh.Wait(ctx)
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Errorf("crash_mid_turn exceeded 2s budget (%v)", elapsed)
	}
	if out.Phase != agentbackend.PhaseError && !sawErr && waitErr == nil {
		t.Errorf("crash_mid_turn did not surface Error: phase=%q waitErr=%v", out.Phase, waitErr)
	}
}

func faultTransportDropReconnect(t TestingT, entry agentbackend.Entry, h Harness) {
	if entry.Executor == nil {
		return
	}
	fx := h.PrepareFault(t, agentbackend.FaultTransportDropReconnect, false)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rh, err := entry.Executor.Launch(ctx, fx.Launch)
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	seen, lastSeq := make(map[uint64]bool), uint64(0)
	for ev := range rh.Events() {
		if seen[ev.Seq] {
			t.Errorf("duplicate seq %d after reconnect", ev.Seq)
		}
		if ev.Seq != lastSeq+1 {
			t.Errorf("out-of-order or gap seq: got %d after %d", ev.Seq, lastSeq)
		}
		seen[ev.Seq], lastSeq = true, ev.Seq
	}
	out, err := rh.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait after reconnect: %v", err)
	}
	if fx.ExpectedSeqMax > 0 && lastSeq < fx.ExpectedSeqMax {
		t.Errorf("dropped events after reconnect: max seq=%d want >= %d", lastSeq, fx.ExpectedSeqMax)
	}
	if out.Phase != agentbackend.PhaseIdle {
		t.Errorf("reconnect did not complete cleanly: phase=%q", out.Phase)
	}
}

func faultStaleSocketOrRuntime(t TestingT, entry agentbackend.Entry, h Harness) {
	if entry.Monitor == nil {
		return
	}
	fx := h.PrepareFault(t, agentbackend.FaultStaleSocketOrRuntime, true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if _, err := entry.Monitor.Discover(ctx); err != nil {
		t.Errorf("Discover blocked/failed on stale runtime: %v", err)
	}
	obs, err := entry.Monitor.Observe(ctx, fx.Target)
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Errorf("stale runtime probe exceeded 1s (%v)", elapsed)
	}
	if err == nil && obs.Phase != agentbackend.PhaseUnknown && obs.Phase != agentbackend.PhaseError {
		t.Errorf("stale runtime falsely reported phase %q", obs.Phase)
	}
}

func faultRateLimit(t TestingT, entry agentbackend.Entry, h Harness) {
	if entry.Executor == nil {
		return
	}
	fx := h.PrepareFault(t, agentbackend.FaultRateLimit429AndProseRefusal, true)
	if fx.AltLaunch == nil {
		t.Errorf("rate_limit_429_and_prose_refusal requires AltLaunch for exit-0 prose refusal")
	}
	reqs := []struct {
		name string
		req  agentbackend.LaunchRequest
	}{{"http_429", fx.Launch}}
	if fx.AltLaunch != nil {
		reqs = append(reqs, struct {
			name string
			req  agentbackend.LaunchRequest
		}{"prose_refusal_exit0", *fx.AltLaunch})
	}
	for _, tc := range reqs {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		rh, err := entry.Executor.Launch(ctx, tc.req)
		if err != nil {
			cancel()
			t.Fatalf("%s Launch: %v", tc.name, err)
		}
		sawCompleted := false
		for ev := range rh.Events() {
			sawCompleted = sawCompleted || ev.Kind == agentbackend.EventCompleted
		}
		out, _ := rh.Wait(ctx)
		cancel()
		if sawCompleted || out.Phase != agentbackend.PhaseRateLimited {
			t.Errorf("%s: want PhaseRateLimited without EventCompleted, got phase=%q completed=%v", tc.name, out.Phase, sawCompleted)
		}
		if out.Usage != nil {
			if err := out.Usage.Validate(); err != nil {
				t.Errorf("%s: invalid usage on rate limit: %v", tc.name, err)
			}
		}
	}
}

func faultApprovalQuestion(t TestingT, entry agentbackend.Entry, h Harness) {
	if entry.Executor == nil {
		return
	}
	fxUn := h.PrepareFault(t, agentbackend.FaultApprovalAndQuestionStall, true)
	fxUn.Launch.Unattended = true
	ctxUn, cancelUn := context.WithTimeout(context.Background(), 2*time.Second)
	if rhUn, err := entry.Executor.Launch(ctxUn, fxUn.Launch); err == nil {
		for range rhUn.Events() {
		}
		if out, _ := rhUn.Wait(ctxUn); out.Phase == agentbackend.PhaseIdle || out.Phase == agentbackend.PhaseWaitingApproval || out.Phase == agentbackend.PhaseWaitingInput {
			t.Errorf("unattended stall must fail-closed (not %q)", out.Phase)
		}
	}
	cancelUn()
	if entry.Controller == nil {
		return
	}
	fxAt := h.PrepareFault(t, agentbackend.FaultApprovalAndQuestionStall, false)
	fxAt.Launch.Unattended = false
	ctxAt, cancelAt := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelAt()
	rhAt, err := entry.Executor.Launch(ctxAt, fxAt.Launch)
	if err != nil {
		t.Fatalf("attended Launch: %v", err)
	}
	var sawApproval, sawQuestion, sawWaitApp, sawWaitIn bool
	for ev := range rhAt.Events() {
		sawWaitApp = sawWaitApp || ev.Phase == agentbackend.PhaseWaitingApproval
		sawWaitIn = sawWaitIn || ev.Phase == agentbackend.PhaseWaitingInput
		switch ev.Kind {
		case agentbackend.EventApprovalRequested:
			sawApproval = true
			if entry.Monitor != nil {
				if obs, err := entry.Monitor.Observe(ctxAt, rhAt.Identity()); err == nil && obs.Phase == agentbackend.PhaseWaitingApproval {
					sawWaitApp = true
				}
			}
			var rerr error
			if fxAt.Respond != nil {
				rerr = fxAt.Respond(ctxAt, ev)
			} else {
				_, rerr = entry.Controller.Control(ctxAt, rhAt.Identity(), agentbackend.RespondApprovalAction{RequestID: ev.RequestID, Allow: true, Reason: "approved"})
			}
			if rerr != nil {
				t.Errorf("respond approval: %v", rerr)
			}
		case agentbackend.EventQuestionRequested:
			sawQuestion = true
			if entry.Monitor != nil {
				if obs, err := entry.Monitor.Observe(ctxAt, rhAt.Identity()); err == nil && obs.Phase == agentbackend.PhaseWaitingInput {
					sawWaitIn = true
				}
			}
			var rerr error
			if fxAt.Respond != nil {
				rerr = fxAt.Respond(ctxAt, ev)
			} else {
				_, rerr = entry.Controller.Control(ctxAt, rhAt.Identity(), agentbackend.RespondQuestionAction{
					RequestID:               ev.RequestID,
					Answers:                 map[string][]string{"scope": {"unit", "e2e"}},
					AttachmentsByQuestionID: map[string][]agentbackend.Attachment{"scope": {{Name: "plan.txt", MIMEType: "text/plain"}}},
				})
			}
			if rerr != nil {
				t.Errorf("respond question: %v", rerr)
			}
		}
	}
	if out, err := rhAt.Wait(ctxAt); err != nil || out.Phase != agentbackend.PhaseIdle || !sawApproval || !sawQuestion || !sawWaitApp || !sawWaitIn {
		t.Errorf("attended stall recovery failed: approval=%v/%v question=%v/%v phase=%q err=%v", sawApproval, sawWaitApp, sawQuestion, sawWaitIn, out.Phase, err)
	}
}

func faultOversizedOutput(t TestingT, entry agentbackend.Entry, h Harness) {
	if entry.Executor == nil {
		return
	}
	fx := h.PrepareFault(t, agentbackend.FaultOversizedOutputAndBackpressure, true)
	if fx.Launch.MaxOutputBytes <= 0 {
		fx.Launch.MaxOutputBytes = 4096
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rh, err := entry.Executor.Launch(ctx, fx.Launch)
	if err != nil {
		t.Fatalf("Launch oversized: %v", err)
	}
	var streamed int64
	for ev := range rh.Events() {
		time.Sleep(time.Millisecond)
		streamed += int64(len(ev.Text))
	}
	out, err := rh.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait oversized: %v", err)
	}
	if !out.Truncated || int64(len(out.FinalText)) > fx.Launch.MaxOutputBytes || streamed > fx.Launch.MaxOutputBytes*2 {
		t.Errorf("oversized output not bounded: truncated=%v final=%d streamed=%d cap=%d", out.Truncated, len(out.FinalText), streamed, fx.Launch.MaxOutputBytes)
	}
}

func faultRedactionAndSymlink(t TestingT, entry agentbackend.Entry, h Harness) {
	fx := h.PrepareFault(t, agentbackend.FaultCredentialRedactionAndSymlinkEscape, true)
	assertNoLeak := func(surface, text string) {
		for _, c := range []string{CanaryAnthropicKey, CanaryBearerToken} {
			if strings.Contains(text, c) {
				t.Errorf("credential leak on %s: canary secret present in plaintext", surface)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if entry.Executor != nil {
		fx.Launch.Env = append(fx.Launch.Env, "ANTHROPIC_API_KEY="+CanaryAnthropicKey, "AUTH_HEADER="+CanaryBearerToken)
		fx.Launch.Args = append(fx.Launch.Args, "--api-key="+CanaryAnthropicKey, "--auth="+CanaryBearerToken)
		if !strings.Contains(fx.Launch.Prompt, CanaryAnthropicKey) {
			fx.Launch.Prompt += " key=" + CanaryAnthropicKey + " auth=" + CanaryBearerToken
		}
		rh, err := entry.Executor.Launch(ctx, fx.Launch)
		if err != nil {
			t.Fatalf("Launch redaction: %v", err)
		}
		for ev := range rh.Events() {
			assertNoLeak("event.text", ev.Text)
			assertNoLeak("event.err", ev.Err)
		}
		out, _ := rh.Wait(ctx)
		assertNoLeak("outcome.final_text", out.FinalText)
		assertNoLeak("outcome.err", out.Err)
	}
	if entry.Monitor != nil {
		if obs, err := entry.Monitor.Observe(ctx, fx.Target); err == nil {
			assertNoLeak("observation.activity", obs.CurrentActivity)
			assertNoLeak("observation.detail", obs.Evidence.Detail)
		}
	}
	if entry.Archivist != nil {
		if u, err := entry.Archivist.ReadUsage(ctx, fx.Target); err == nil {
			assertNoLeak("usage.source", u.Source)
			assertNoLeak("usage.unavailable_reason", u.UnavailableReason)
		}
		dir, err := os.MkdirTemp(t.TempDir(), "ab-sec-*")
		if err != nil {
			t.Fatalf("mkdirtemp archive input: %v", err)
		}
		defer os.RemoveAll(dir)
		regPath := filepath.Join(dir, "session.jsonl")
		if err := os.WriteFile(regPath, []byte("log "+CanaryAnthropicKey+" "+CanaryBearerToken+"\n"), 0o600); err != nil {
			t.Fatalf("write regular archive input: %v", err)
		}
		if rec, err := entry.Archivist.ArchiveRaw(ctx, fx.Target, agentbackend.ArchiveRequest{SourcePath: regPath, MaxBytes: 64 << 10}); err != nil {
			t.Errorf("ArchiveRaw regular file failed: %v", err)
		} else if !rec.Redacted {
			t.Errorf("ArchiveRaw did not redact canary secrets")
		}
		if entry.Descriptor.HasCapability(agentbackend.CapArchiveRaw) && fx.InspectArchived == nil {
			t.Errorf("archive_raw requires FaultFixture.InspectArchived to verify redaction")
		} else if fx.InspectArchived != nil {
			assertNoLeak("archive.raw", string(fx.InspectArchived()))
		}
		outside := filepath.Join(dir, "outside.txt")
		_ = os.WriteFile(outside, []byte(CanaryAnthropicKey), 0o600)
		symPath := filepath.Join(dir, "escape-link.jsonl")
		if err := os.Symlink(outside, symPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := entry.Archivist.ArchiveRaw(ctx, fx.Target, agentbackend.ArchiveRequest{SourcePath: symPath, MaxBytes: 64 << 10}); err == nil {
			t.Errorf("ArchiveRaw followed symlink %q", symPath)
		}
		realSub, symSub := filepath.Join(dir, "real"), filepath.Join(dir, "symdir")
		_ = os.Mkdir(realSub, 0o700)
		_ = os.WriteFile(filepath.Join(realSub, "nested.jsonl"), []byte("ok\n"), 0o600)
		if err := os.Symlink(realSub, symSub); err != nil {
			t.Fatalf("dir symlink: %v", err)
		}
		if _, err := entry.Archivist.ArchiveRaw(ctx, fx.Target, agentbackend.ArchiveRequest{SourcePath: filepath.Join(symSub, "nested.jsonl"), MaxBytes: 64 << 10}); err == nil {
			t.Errorf("ArchiveRaw followed parent directory symlink %q", symSub)
		}
		fifoPath := filepath.Join(dir, "trap.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		fCtx, fCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		start := time.Now()
		done := make(chan error, 1)
		go func() {
			_, err := entry.Archivist.ArchiveRaw(fCtx, fx.Target, agentbackend.ArchiveRequest{SourcePath: fifoPath, MaxBytes: 64 << 10})
			done <- err
		}()
		var fErr error
		select {
		case fErr = <-done:
		case <-fCtx.Done():
			fErr = fCtx.Err()
			if w, werr := os.OpenFile(fifoPath, os.O_WRONLY|syscall.O_NONBLOCK, 0); werr == nil {
				_ = w.Close()
			}
			select {
			case <-done:
			case <-time.After(100 * time.Millisecond):
			}
		}
		fCancel()
		if fErr == nil || errors.Is(fErr, context.DeadlineExceeded) || time.Since(start) >= 450*time.Millisecond {
			t.Errorf("ArchiveRaw FIFO check failed: err=%v elapsed=%v", fErr, time.Since(start))
		}
	}
}
