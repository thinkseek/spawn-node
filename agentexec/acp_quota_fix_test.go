package agentexec

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

// The Antigravity phrasing must classify as quota; the existing phrasings
// keep working, and the reset window is parsed (clamped to a day).
func TestClassifyKeepErrorAntigravityPhrases(t *testing.T) {
	for _, tc := range []struct {
		text         string
		want         string
		retryAfter   int64
		retryTrusted bool
	}{
		{"You have reached your Antigravity quota for this period", "quota_exhausted", 3600, false},
		{"\n⚠ Third-party quota reached. ... Resets in 48h56m0s.\n", "quota_exhausted", 86400, true},
		{"Individual quota reached. Resets in 2m30s", "quota_exhausted", 150, true},
	} {
		if !keepQuotaRE.MatchString(tc.text) {
			t.Errorf("keepQuotaRE does not match %q", tc.text)
		}
		out, n, trusted := classifyKeepError(tc.text, nil)
		if out != tc.want || n != tc.retryAfter || trusted != tc.retryTrusted {
			t.Errorf("classifyKeepError(%q) = %q,%d,%v; want %q,%d,%v", tc.text, out, n, trusted, tc.want, tc.retryAfter, tc.retryTrusted)
		}
	}
	if out, _, _ := classifyKeepError("everything is fine", nil); out != "" {
		t.Fatalf("benign text classified as %q", out)
	}
}

// newACPTestPair starts a OneShot ACP driver over net.Pipe and performs the
// initialize/session-new handshake, returning the driver and the test's end.
func newACPTestPair(t *testing.T) (*streamDriver, net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	c, p := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = p.Close() })
	_ = p.SetDeadline(time.Now().Add(10 * time.Second))
	d := &streamDriver{}
	if err := d.Start(ctx, Spec{Stream: c, Kind: "acp", Prompt: "do it", OneShot: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	scan := bufio.NewScanner(p)
	scan.Buffer(make([]byte, 4096), 1<<20)
	readLine := func() string {
		if !scan.Scan() {
			t.Fatalf("want a driver line: %v", scan.Err())
		}
		return scan.Text()
	}
	if ln := readLine(); !strings.Contains(ln, `"method":"initialize"`) {
		t.Fatalf("want initialize, got %s", ln)
	}
	sendACP(t, p, object{"jsonrpc": "2.0", "id": 1, "result": object{"protocolVersion": 1}})
	if ln := readLine(); !strings.Contains(ln, "session/new") {
		t.Fatalf("want session/new, got %s", ln)
	}
	sendACP(t, p, object{"jsonrpc": "2.0", "id": 2, "result": object{"sessionId": "s1"}})
	if ln := readLine(); !strings.Contains(ln, "session/prompt") {
		t.Fatalf("want session/prompt, got %s", ln)
	}
	return d, p
}

func sendACP(t *testing.T, p net.Conn, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	mustOK(t, err)
	if _, err := p.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
}

// collectACPItems reads driver events until the terminal failed/completed item.
func collectACPItems(t *testing.T, d *streamDriver) []TurnItem {
	t.Helper()
	var items []TurnItem
	for {
		select {
		case ev := <-d.Events():
			items = append(items, ev.Item)
			if ev.Item.Kind == "failed" || ev.Item.Kind == "completed" {
				return items
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout waiting for terminal ACP event; items %+v", items)
		}
	}
}

const acpQuotaChunk = "\n⚠ Third-party quota reached. ... Resets in 48h56m0s.\n"

// The buffered turn text is capped at 64 KiB and never ends on a split rune.
func TestACPTextCap(t *testing.T) {
	c := &acpCodec{}
	c.text.WriteString(strings.Repeat("a", acpTextMax-1))
	c.appendText(strings.Repeat("b", 100))
	if c.text.Len() != acpTextMax {
		t.Fatalf("len %d, want %d", c.text.Len(), acpTextMax)
	}
	c.text.Reset()
	// A multibyte rune crossing the cap is not split.
	c.text.WriteString(strings.Repeat("a", acpTextMax-1))
	c.appendText("é")
	if !utf8.ValidString(c.text.String()) || c.text.Len() > acpTextMax {
		t.Fatalf("invalid or oversized buffer len %d", c.text.Len())
	}
}

// (a) A quota refusal streamed as prose with zero tool calls and
// stopReason end_turn is a failed turn carrying the exact refusal text.
func TestACPDisguisedQuotaEndTurnFails(t *testing.T) {
	d, p := newACPTestPair(t)
	sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
		"sessionUpdate": "agent_message_chunk",
		"content":       object{"text": acpQuotaChunk},
	}}})
	sendACP(t, p, object{"jsonrpc": "2.0", "id": 3, "result": object{"stopReason": "end_turn"}})
	items := collectACPItems(t, d)
	last := items[len(items)-1]
	if last.Kind != "failed" {
		t.Fatalf("terminal item %q, want failed; all %+v", last.Kind, items)
	}
	if want := strings.TrimSpace(acpQuotaChunk); last.Text != want {
		t.Fatalf("failed text %q, want exact %q", last.Text, want)
	}
	for _, it := range items {
		if it.Kind == "assistant_message" {
			t.Fatal("a disguised quota refusal must not emit assistant_message")
		}
	}
	if err := d.Wait(); err != nil {
		t.Fatal(err)
	}
}

// (b) Ordinary prose (and prose after a tool call) completes and records the
// final assistant_message.
func TestACPCompletedEmitsAssistantMessage(t *testing.T) {
	for _, withTool := range []bool{false, true} {
		t.Run(fmt.Sprintf("tool=%v", withTool), func(t *testing.T) {
			d, p := newACPTestPair(t)
			if withTool {
				sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
					"sessionUpdate": "tool_call", "toolCallId": "c1", "title": "read_file",
				}}})
			}
			sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
				"sessionUpdate": "agent_message_chunk",
				"content":       object{"text": "All done."},
			}}})
			sendACP(t, p, object{"jsonrpc": "2.0", "id": 3, "result": object{"stopReason": "end_turn"}})
			items := collectACPItems(t, d)
			var msg *TurnItem
			for i := range items {
				if items[i].Kind == "assistant_message" {
					msg = &items[i]
				}
			}
			if msg == nil || msg.Text != "All done." {
				t.Fatalf("assistant_message missing/wrong: %+v", items)
			}
			if last := items[len(items)-1]; last.Kind != "completed" {
				t.Fatalf("terminal %q, want completed: %+v", last.Kind, items)
			}
		})
	}
}

// (c) A JSON-RPC error on the prompt response preserves error.message.
func TestACPErrorPreservesMessage(t *testing.T) {
	d, p := newACPTestPair(t)
	sendACP(t, p, object{"jsonrpc": "2.0", "id": 3, "error": object{"code": -32000, "message": "You have reached your Antigravity quota for this period"}})
	items := collectACPItems(t, d)
	last := items[len(items)-1]
	if last.Kind != "failed" || last.Text != "You have reached your Antigravity quota for this period" {
		t.Fatalf("error item %+v", last)
	}
}

// Full chain: attempt 1's ACP run exits 0 but its end_turn prose is a quota
// refusal; r.failed flips the exit to 1; keepFailover reports
// quota_exhausted with the exact retry window and leases backup entry 2.
func TestKeepACPDisguisedQuotaFailover(t *testing.T) {
	srv := startFakeKeepServer(t)
	base := strings.Repeat("a", 40)
	srv.leases = []KeepLease{
		{LeaseID: "l-e1", EntryID: "e1", Kind: "agy_cli", Home: filepath.Join(srv.dir, "l-e1", "home")},
		{LeaseID: "l-e2", EntryID: "e2", Kind: "agy_cli", Home: filepath.Join(srv.dir, "l-e2", "home")},
	}
	ex := newKeepExec(t, srv, &scriptHerdr{}, "agy", "agy-main", nil)

	jobDir := t.TempDir()
	outDir := OutDir(jobDir)
	mustOK(t, os.MkdirAll(outDir, 0o700))
	zero := 0
	hb, err := json.Marshal(Handoff{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: &zero})
	mustOK(t, err)
	mustOK(t, os.WriteFile(filepath.Join(outDir, HandoffFile), hb, 0o600))

	g := newKeepOneshotGrant("acp-quota", "agy")
	var in proto.AgentGrantInputs
	mustOK(t, json.Unmarshal(g.Inputs, &in))
	in.DriverKind, in.StructuredDriver = "acp", true

	j := &Job{
		e: ex, g: g, in: in, ctx: context.Background(), localTerm: "term-acp",
		r2:     &r2{dir: jobDir, unattended: true},
		logBuf: boundedTailBuffer{max: 16 << 10},
	}
	ks, _, err := ex.acquireKeepForJobCtx(context.Background(), g, in, "agy-main", jobDir)
	mustOK(t, err)
	j.r2.keep = ks
	t.Cleanup(func() {
		if j.r2 != nil && j.r2.keep != nil {
			j.finishKeepLease()
		}
	})

	// Drive the real ACP driver exactly as startStructuredSession consumes it.
	d, p := newACPTestPair(t)
	sendACP(t, p, object{"jsonrpc": "2.0", "method": "session/update", "params": object{"sessionId": "s1", "update": object{
		"sessionUpdate": "agent_message_chunk",
		"content":       object{"text": acpQuotaChunk},
	}}})
	sendACP(t, p, object{"jsonrpc": "2.0", "id": 3, "result": object{"stopReason": "end_turn"}})
	failed := false
	for _, it := range collectACPItems(t, d) {
		if it.Kind == "assistant_message" || it.Kind == "failed" {
			j.appendLog(it.Text) // structured_runtime.go:125
		}
		if it.Kind == "failed" {
			failed = true // structured_runtime.go:129
		}
	}
	mustOK(t, d.Wait())

	// runAttempt's deferred r.failed -> exit 1 flip (executor.go:1144).
	exitCode := 0
	if failed && exitCode == 0 {
		exitCode = 1
	}
	code := exitCode
	if !j.keepFailover(&code, "", time.Second) {
		t.Fatal("expected failover to backup entry e2")
	}
	if code != 1 {
		t.Fatalf("failover must not mutate the caller's exit pointer to 0: %d", code)
	}
	if len(srv.reports) != 1 || srv.reports[0] != (fakeKeepReport{LeaseID: "l-e1", Outcome: "quota_exhausted", RetryAfterSeconds: 86400}) {
		t.Fatalf("reports %+v", srv.reports)
	}
	if j.r2.keep == nil || j.r2.keep.lease.EntryID != "e2" {
		t.Fatalf("backup lease not active: %+v", j.r2.keep)
	}
	if len(srv.leaseRoutes) != 2 {
		t.Fatalf("leases routes %v, want two", srv.leaseRoutes)
	}
	j.mu.Lock()
	log := string(j.logBuf.buf)
	j.mu.Unlock()
	if !strings.Contains(log, "keep: entry refused (quota_exhausted); failed over") {
		t.Fatalf("failover not logged: %q", log)
	}
	if strings.Contains(log, "e1") || strings.Contains(log, "e2") {
		t.Fatalf("failover log leaked raw Keep entry id: %q", log)
	}
	// An unrelated failure on backup entry e2 must not inherit attempt 1's
	// quota text or the "refused (quota_exhausted)" failover banner.
	j.appendLog("cargo test failed: assertion mismatch")
	j.mu.Lock()
	log2 := string(j.logBuf.buf)
	j.mu.Unlock()
	j.noteKeepOutcome(&code, false, log2)
	if j.r2.keep.out != "" {
		t.Fatalf("backup entry e2 falsely classified as %q from prior attempt log", j.r2.keep.out)
	}
	// End the backup attempt: release e2.
	j.finishKeepLease()
	j.r2.keep = nil
	if !slices.Equal(srv.releasedIDs, []string{"l-e1", "l-e2"}) {
		t.Fatalf("released %v", srv.releasedIDs)
	}
}

// A failed ACP turn flipped to exit 1 must survive finishResult even though
// handoff.json records the engine's own exit 0.
func TestACPFailedExitPreservedDespiteHandoffZero(t *testing.T) {
	srv := startFakeKeepServer(t)
	ex := newKeepExec(t, srv, &scriptHerdr{}, "agy", "agy-main", nil)
	base := strings.Repeat("b", 40)
	jobDir, resultDir := t.TempDir(), t.TempDir()
	outDir := OutDir(jobDir)
	mustOK(t, os.MkdirAll(outDir, 0o700))
	zero := 0
	hb, err := json.Marshal(Handoff{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: &zero})
	mustOK(t, err)
	mustOK(t, os.WriteFile(filepath.Join(outDir, HandoffFile), hb, 0o600))

	g := newKeepOneshotGrant("acp-exit", "agy")
	j := &Job{
		e: ex, g: g, in: proto.AgentGrantInputs{Engine: "agy", Workspace: &proto.AgentWorkspace{Base: base}}, ctx: context.Background(),
		dir: resultDir, r2: &r2{dir: jobDir, unattended: true},
		logBuf: boundedTailBuffer{max: 16 << 10}, agentReturnReady: true,
	}
	j.appendLog(strings.TrimSpace(acpQuotaChunk))
	code := 1
	j.finishResult(&code, "", nil)
	raw, err := os.ReadFile(filepath.Join(resultDir, "meta.json"))
	mustOK(t, err)
	var m result.Meta
	mustOK(t, json.Unmarshal(raw, &m))
	if m.ExitCode == nil || *m.ExitCode != 1 {
		t.Fatalf("meta exit %v, want 1 (handoff engine_exit 0 must not overwrite)", m.ExitCode)
	}
	if m.WrapperError != result.WrapQuotaExhausted || m.Env.QuotaRetryAfterS != "86400" {
		t.Fatalf("direct quota log should classify as quota_exhausted/86400, got wrap=%q retry=%q", m.WrapperError, m.Env.QuotaRetryAfterS)
	}
}

// Direct non-Keep engines (e.g. local agy OAuth home) must emit typed wrapper
// errors when refusing with quota/rate-limit/auth errors and zero commits,
// while leaving committed work and normal build failures untouched.
func TestDirectEngineQuotaRateLimitAndAuthClassification(t *testing.T) {
	srv := startFakeKeepServer(t)
	ex := newKeepExec(t, srv, &scriptHerdr{}, "agy", "", nil)
	base := strings.Repeat("a", 40)
	head := strings.Repeat("b", 40)

	runCase := func(name, logLine string, committed bool) result.Meta {
		t.Helper()
		jobDir, resultDir := t.TempDir(), t.TempDir()
		outDir := OutDir(jobDir)
		mustOK(t, os.MkdirAll(outDir, 0o700))
		one := 1
		h := Handoff{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: &one}
		if committed {
			h.Head = head
			bundle := []byte("bundle-bytes")
			mustOK(t, os.WriteFile(filepath.Join(outDir, BundleFile), bundle, 0o600))
			h.BundleBytes = int64(len(bundle))
			h.BundleSHA256 = proto.SHA256Hex(bundle)
		}
		hb, err := json.Marshal(h)
		mustOK(t, err)
		mustOK(t, os.WriteFile(filepath.Join(outDir, HandoffFile), hb, 0o600))
		j := &Job{
			e: ex, g: newKeepOneshotGrant("direct-"+name, "agy"),
			in: proto.AgentGrantInputs{Engine: "agy", Workspace: &proto.AgentWorkspace{Base: base}}, ctx: context.Background(),
			dir: resultDir, r2: &r2{dir: jobDir, unattended: true},
			logBuf: boundedTailBuffer{max: 16 << 10}, agentReturnReady: true,
		}
		j.appendLog(logLine)
		code := 1
		j.finishResult(&code, "", nil)
		raw, err := os.ReadFile(filepath.Join(resultDir, "meta.json"))
		mustOK(t, err)
		var m result.Meta
		mustOK(t, json.Unmarshal(raw, &m))
		return m
	}

	mQuota := runCase("quota", "⚠ Individual quota reached. Resets in 104h25m16s.", false)
	if mQuota.WrapperError != result.WrapQuotaExhausted || mQuota.Env.QuotaRetryAfterS != "86400" || mQuota.AgentReturn != nil {
		t.Fatalf("quota case: wrap=%q retry=%q ret=%+v", mQuota.WrapperError, mQuota.Env.QuotaRetryAfterS, mQuota.AgentReturn)
	}
	mRate := runCase("rate", "HTTP 429 too many requests Retry-After: 90", false)
	if mRate.WrapperError != result.WrapRateLimited || mRate.Env.QuotaRetryAfterS != "90" {
		t.Fatalf("rate case: wrap=%q retry=%q", mRate.WrapperError, mRate.Env.QuotaRetryAfterS)
	}
	mAuth := runCase("auth", "HTTP 401 unauthorized: please sign in", false)
	if mAuth.WrapperError != result.WrapAuthFailure {
		t.Fatalf("auth case: wrap=%q", mAuth.WrapperError)
	}
	mCommitted := runCase("committed", "⚠ Individual quota reached. Resets in 2m30s.", true)
	if mCommitted.WrapperError != "" || mCommitted.AgentReturn == nil || mCommitted.AgentReturn.Head != head {
		t.Fatalf("committed work must not be discarded as quota_exhausted: wrap=%q ret=%+v", mCommitted.WrapperError, mCommitted.AgentReturn)
	}
	mBenign := runCase("benign", "cargo test failed: assertion error", false)
	if mBenign.WrapperError != "" || mBenign.ExitCode == nil || *mBenign.ExitCode != 1 {
		t.Fatalf("benign error must remain plain exit 1: wrap=%q exit=%v", mBenign.WrapperError, mBenign.ExitCode)
	}
}
