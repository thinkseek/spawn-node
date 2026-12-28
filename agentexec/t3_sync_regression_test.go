package agentexec

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestT3StatusNormalizationAndSubagentBackgroundTasks(t *testing.T) {
	// Live T3 shell entries where parent run finished but subagents / awaited bg tasks remain active.
	subagentWire := t3ShellThreadWire{
		ID:                   "th-parent",
		Title:                "Parent with subagents",
		Status:               "completed",
		RunningSubagentCount: 3,
	}
	ent := subagentWire.toEntry()
	if ent.Status != "running" || !isT3EntryActive(ent) {
		t.Fatalf("runningSubagentCount=3 should normalize to running & active, got %+v", ent)
	}
	st, act := t3EntryToAgentStatus(ent)
	if st != "working" || act != "3 个子代理运行中" {
		t.Fatalf("got status=%q act=%q, want working / 3 个子代理运行中", st, act)
	}

	bgWire := t3ShellThreadWire{
		ID:     "th-bg",
		Title:  "Watching PR",
		Status: "completed",
		PendingBackgroundTasks: []t3BackgroundTaskWire{
			{TaskID: "pr-1", Description: "Watching pull request #1135", Kind: "monitor", Awaited: true},
		},
	}
	bgEnt := bgWire.toEntry()
	if bgEnt.Status != "running" || bgEnt.AwaitedBackgroundTasks != 1 || !isT3EntryActive(bgEnt) {
		t.Fatalf("awaited bg task should normalize to running & active, got %+v", bgEnt)
	}
	st, act = t3EntryToAgentStatus(bgEnt)
	if st != "working" || act != "等待后台任务: Watching pull request #1135" {
		t.Fatalf("got status=%q act=%q", st, act)
	}

	// Non-awaited background tasks alone should remain idle when no run/subagent is active.
	nonAwaited := t3ShellThreadWire{
		ID:     "th-idle-bg",
		Title:  "Done",
		Status: "completed",
		PendingBackgroundTasks: []t3BackgroundTaskWire{
			{TaskID: "bg-1", Description: "informational", Awaited: false},
		},
		LatestVisibleMessage: &t3VisibleMessageWire{Role: "assistant", Text: "All checks green"},
	}.toEntry()
	if nonAwaited.Status != "idle" || nonAwaited.AwaitedBackgroundTasks != 0 {
		t.Fatalf("non-awaited bg task should stay idle, got %+v", nonAwaited)
	}
	st, act = t3EntryToAgentStatus(nonAwaited)
	if st != "idle" || act != "All checks green" {
		t.Fatalf("got status=%q act=%q, want idle / All checks green", st, act)
	}

	// t3StatusToAgentStatus must never invert working/starting/queued/waiting(no input) into idle/blocked.
	for _, raw := range []string{"preparing", "queued", "starting", "running", "working", "in_progress", "waiting"} {
		gotSt, _ := t3StatusToAgentStatus(raw, false)
		if gotSt != "working" {
			t.Fatalf("t3StatusToAgentStatus(%q, false) = %q, want working", raw, gotSt)
		}
	}
	if gotSt, _ := t3StatusToAgentStatus("completed", true); gotSt != "blocked" {
		t.Fatalf("waitingForInput=true must be blocked, got %q", gotSt)
	}
	if gotSt, _ := t3StatusToAgentStatus("failed", false); gotSt != "blocked" {
		t.Fatalf("failed must be blocked, got %q", gotSt)
	}
}

func TestT3ShellEventDoesNotClobberActiveRunOnSubItemCompletion(t *testing.T) {
	var invCalls atomic.Int32
	be := NewObserveBackendWithOptions(ObserveOptions{
		DisableHostScan:   true,
		OnInventoryChange: func() { invCalls.Add(1) },
	})
	c := newT3WSClient(be, t.TempDir(), "t3")
	c.threads["th-1"] = t3ThreadEntry{
		ThreadID:    "th-1",
		Title:       "Active thread",
		Status:      "running",
		ActiveRunID: "run:1",
	}
	c.activeRuns["th-1"] = "run:1"

	for _, ev := range []string{"tool.completed", "turn-item.completed", "message.completed", "subagent.completed", "background-task.completed"} {
		raw, _ := json.Marshal(map[string]any{"threadId": "th-1", "status": "completed"})
		if c.applyShellEvent(ev, raw) {
			t.Fatalf("sub-item event %q should not mutate thread status", ev)
		}
		th, _ := c.cachedThread("th-1")
		if th.Status != "running" || th.ActiveRunID != "run:1" {
			t.Fatalf("after %q thread became %+v, want running with run:1", ev, th)
		}
	}

	// Patch adds runningSubagentCount=2, then run.completed fires: thread stays running because subagents remain!
	patchRaw, _ := json.Marshal(map[string]any{
		"kind":     "thread.patched",
		"threadId": "th-1",
		"patch": map[string]any{
			"runningSubagentCount": 2,
		},
	})
	c.applyShellChunks([]json.RawMessage{patchRaw}, func() {})
	runDone, _ := json.Marshal(map[string]any{"threadId": "th-1", "runId": "run:1"})
	c.applyShellEvent("run.completed", runDone)
	th, _ := c.cachedThread("th-1")
	if th.ActiveRunID != "" || th.Status != "running" {
		t.Fatalf("run.completed with active subagents should keep status=running, got %+v", th)
	}

	// Clearing subagents transitions to idle.
	clearRaw, _ := json.Marshal(map[string]any{
		"kind":     "thread.patched",
		"threadId": "th-1",
		"patch": map[string]any{
			"runningSubagentCount": 0,
			"activityRunStatus":    nil,
			"blockedOnThreadWait":  true,
		},
	})
	c.applyShellChunks([]json.RawMessage{clearRaw}, func() {})
	th, _ = c.cachedThread("th-1")
	if th.Status != "running" || !th.BlockedOnThreadWait {
		t.Fatalf("blockedOnThreadWait=true should keep status=running, got %+v", th)
	}
	unblockRaw, _ := json.Marshal(map[string]any{
		"kind":     "thread.patched",
		"threadId": "th-1",
		"patch": map[string]any{
			"blockedOnThreadWait": nil,
		},
	})
	c.applyShellChunks([]json.RawMessage{unblockRaw}, func() {})
	th, _ = c.cachedThread("th-1")
	if th.BlockedOnThreadWait || th.Status != "idle" {
		t.Fatalf("clearing blockedOnThreadWait with null should reset to false/idle, got %+v", th)
	}

	time.Sleep(350 * time.Millisecond)
	if invCalls.Load() == 0 {
		t.Fatal("expected debounced OnInventoryChange callback after thread.patched")
	}
}

func TestT3ProjectionChronologicalOrderAndSyntheticClassification(t *testing.T) {
	srv := startMockT3WSServer(t)
	srv.projValue = map[string]any{
		"thread": map[string]any{
			"id":                     "th-order",
			"title":                  "Scrambled order",
			"providerInstanceId":     "antigravity",
			"runningSubagentCount":   0,
			"pendingBackgroundTasks": []any{},
		},
		"runs": []any{
			map[string]any{"id": "run:thread:th-order:ordinal:1", "status": "completed", "startedAt": "2026-12-28T06:53:14Z", "completedAt": "2026-12-28T06:57:43Z"},
			map[string]any{"id": "run:thread:th-order:ordinal:2", "status": "completed", "startedAt": "2026-12-28T06:57:53Z", "completedAt": "2026-12-28T06:58:07Z"},
			map[string]any{"id": "run:thread:th-order:ordinal:3", "status": "running", "startedAt": "2026-12-28T06:59:03Z"},
		},
		// Deliberately out of order: all assistant replies before user/notification messages!
		"messages": []any{
			map[string]any{"id": "a1", "role": "assistant", "runId": "run:thread:th-order:ordinal:1", "text": "Reply 1", "createdAt": "2026-12-28T06:57:31Z"},
			map[string]any{"id": "a2", "role": "assistant", "runId": "run:thread:th-order:ordinal:2", "text": "Reply 2", "createdAt": "2026-12-28T06:58:03Z"},
			map[string]any{"id": "a3", "role": "assistant", "runId": "run:thread:th-order:ordinal:3", "text": "Reply 3 interim", "createdAt": "2026-12-28T06:59:25Z"},
			map[string]any{"id": "u1", "role": "user", "runId": "run:thread:th-order:ordinal:1", "text": "User prompt 1", "createdAt": "2026-12-28T06:53:12Z", "createdBy": "user"},
			map[string]any{"id": "n2", "role": "user", "runId": "run:thread:th-order:ordinal:2", "text": "Background task completed.", "createdAt": "2026-12-28T06:57:53Z", "createdBy": "agent", "notification": map[string]any{"kind": "task"}},
			map[string]any{"id": "message:pr-watch:060abf2f-5644-4803-a112-d586e54a537b", "role": "user", "runId": "run:thread:th-order:ordinal:2", "text": "PR watch event", "createdAt": "2026-12-28T06:57:54Z", "createdBy": "agent", "notification": map[string]any{"kind": "pr"}},
			map[string]any{"id": "message:thread:mcp%3Alaunch%3Aabc:ordinal:9:f1d7", "role": "user", "runId": "run:thread:th-order:ordinal:3", "text": "Delegated task node:delegated-task:command%3Amcp%3A182e%3Adelegate-task%3Averify (Tier A Vote (Seed Dev) for PR #1828 (#1644 nested checkout)) in child thread thread:x [completed]:\nOK", "createdAt": "2026-12-28T06:59:02Z", "createdBy": "agent", "delegatedCompletion": map[string]any{"taskId": "t0"}},
			map[string]any{"id": "d3", "role": "user", "runId": "run:thread:th-order:ordinal:3", "text": "Delegated task output dump", "createdAt": "2026-12-28T06:59:03Z", "createdBy": "agent", "delegatedCompletion": map[string]any{"taskId": "t1"}},
			map[string]any{"id": "s3", "role": "user", "runId": "run:thread:th-order:ordinal:3", "text": "Run periodic patrol", "createdAt": "2026-12-28T06:59:04Z", "createdBy": "agent", "scheduledTaskId": "sched-1"},
		},
		"turnItems": []any{
			map[string]any{"id": "n2", "runId": "run:thread:th-order:ordinal:2", "type": "notification", "status": "completed", "summary": "Background activity updated", "startedAt": "2026-12-28T06:57:53Z"},
			map[string]any{"id": "turn-item:message:message%3Apr-watch%3A060abf2f-5644-4803-a112-d586e54a537b", "runId": "run:thread:th-order:ordinal:2", "type": "notification", "status": "completed", "summary": "PR watch notice", "startedAt": "2026-12-28T06:57:54Z"},
			map[string]any{"id": "turn-item:message:message%3Athread%3Amcp%253Alaunch%253Aabc%3Aordinal%3A9%3Af1d7", "runId": "run:thread:th-order:ordinal:3", "type": "notification", "status": "completed", "summary": "Delegated notice", "startedAt": "2026-12-28T06:59:02Z"},
			map[string]any{"id": "w2", "runId": "run:thread:th-order:ordinal:3", "type": "command_execution", "status": "running", "title": "Running e2e", "startedAt": "2026-12-28T06:59:55Z"},
			map[string]any{"id": "w1", "runId": "run:thread:th-order:ordinal:3", "type": "dynamic_tool", "status": "completed", "title": "Read file", "startedAt": "2026-12-28T06:59:07Z"},
		},
		"subagents": []any{
			map[string]any{"id": "sa-1", "status": "running", "title": "Helper"},
		},
	}

	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "userdata"), 0o700); err != nil {
		t.Fatal(err)
	}
	rtJSON := []byte(fmt.Sprintf(`{"version":1,"pid":%d,"port":%d,"origin":"http://127.0.0.1:%d"}`, os.Getpid(), srv.port(), srv.port()))
	if err := os.WriteFile(filepath.Join(home, "userdata", "server-runtime.json"), rtJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	be := NewObserveBackendWithOptions(ObserveOptions{
		DisableHostScan: true,
		RunT3Command: func(_ context.Context, _ string, _ []string, _ string) ([]byte, error) {
			return []byte("tok-test\n"), nil
		},
	})
	resp, err := be.t3WSClientFor(home, "t3").GetThreadProjection(context.Background(), "th-order")
	if err != nil {
		t.Fatalf("GetThreadProjection err = %v", err)
	}
	wantIDs := []string{"u1", "a1", "n2", "message:pr-watch:060abf2f-5644-4803-a112-d586e54a537b", "a2", "message:thread:mcp%3Alaunch%3Aabc:ordinal:9:f1d7", "d3", "s3", "a3"}
	if len(resp.Messages) != len(wantIDs) {
		t.Fatalf("messages len=%d (%+v), want %d", len(resp.Messages), resp.Messages, len(wantIDs))
	}
	for i, id := range wantIDs {
		if resp.Messages[i].ID != id {
			t.Fatalf("messages[%d].ID = %q, want %q", i, resp.Messages[i].ID, id)
		}
	}
	if resp.Messages[0].Role != "user" {
		t.Fatalf("u1 must remain user, got %+v", resp.Messages[0])
	}
	if resp.Messages[2].Role != "system" || resp.Messages[2].Kind != "notification" || resp.Messages[2].Title != "Background activity updated" {
		t.Fatalf("n2 misclassified: %+v", resp.Messages[2])
	}
	wantNestedTitle := "Tier A Vote (Seed Dev) for PR #1828 (#1644 nested checkout)"
	if resp.Messages[5].Role != "system" || resp.Messages[5].Kind != "delegated_completion" || resp.Messages[5].Title != wantNestedTitle {
		t.Fatalf("nested delegated title mismatch: got %+v, want %q", resp.Messages[5], wantNestedTitle)
	}
	if resp.Messages[6].Role != "system" || resp.Messages[6].Kind != "delegated_completion" {
		t.Fatalf("d3 misclassified: %+v", resp.Messages[6])
	}
	if resp.Messages[7].Role != "system" || resp.Messages[7].Kind != "scheduled" {
		t.Fatalf("s3 misclassified: %+v", resp.Messages[7])
	}
	// Duplicate notification turnItems (exact, percent-encoded, double-encoded) must be omitted.
	if len(resp.WorkItems) != 2 || resp.WorkItems[0].ID != "w1" || resp.WorkItems[1].ID != "w2" {
		t.Fatalf("workItems want [w1 w2], got %+v", resp.WorkItems)
	}
	if resp.Thread.RunningSubagentCount != 1 || resp.Thread.Status != "running" {
		t.Fatalf("thread subagent/status mismatch: %+v", resp.Thread)
	}

	rawJSON := buildT3SnapshotJSON(resp)
	if rawJSON == nil {
		t.Fatal("buildT3SnapshotJSON returned nil")
	}
	var wire map[string]any
	if err := json.Unmarshal([]byte(*rawJSON), &wire); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if wire["running_subagent_count"] != float64(1) || wire["active_run_id"] != "run:thread:th-order:ordinal:3" {
		t.Fatalf("missing additive metadata in wire payload: %v", wire)
	}
}
