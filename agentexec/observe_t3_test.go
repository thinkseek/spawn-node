package agentexec

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func TestObserveBackendT3CatalogFullSnapshotAttachAndWait(t *testing.T) {
	procRoot := t.TempDir()
	t3Home := filepath.Join(t.TempDir(), ".t3")
	t3Bin := filepath.Join(t3Home, "runtime", "versions", "0.1.16", "t3")
	if err := os.MkdirAll(filepath.Dir(t3Bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(t3Bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate running t3 serve daemon + child codex app-server (no T3CODE_THREAD_ID).
	pid3000 := filepath.Join(procRoot, "3000")
	if err := os.MkdirAll(pid3000, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(pid3000, "environ"), "HOME=/home/tester\x00T3CODE_HOME="+t3Home+"\x00")

	var showCount atomic.Int32
	var mu sync.Mutex
	var sentMsgs []string
	var listCalls atomic.Int32

	be := NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr:  func() []string { return nil },
		ListTmux:       func(context.Context) []TmuxPane { return nil },
		T3PollInterval: 30 * time.Millisecond,
		ListProcesses: func(context.Context) []HostProcess {
			return []HostProcess{
				{PID: 3000, PPID: 1, Comm: "t3", Cwd: "/home/tester", Argv: []string{"t3", "serve"}},
				{PID: 3001, PPID: 3000, Comm: "codex", Agent: "codex", Cwd: "/home/tester", Argv: []string{"codex", "app-server"}},
			}
		},
		RunT3Command: func(ctx context.Context, bin string, args []string, stdin string) ([]byte, error) {
			if len(args) >= 2 && args[0] == "thread" && args[1] == "list" {
				listCalls.Add(1)
				return json.Marshal([]t3ThreadEntry{
					{ThreadID: "th-run-1", Title: "推进待处理线程", Status: "running", ProviderInstanceID: "ano", Model: "gemini-4-neon", ItemCount: 12, UpdatedAt: "2026-12-25T06:00:00Z"},
					{ThreadID: "th-codex-2", Title: "Codex 后端重构", Status: "completed", ProviderInstanceID: "codex", Model: "gpt-6.3-astra", ItemCount: 8, UpdatedAt: "2026-12-25T05:50:00Z"},
					{ThreadID: "th-wait-3", Title: "等待确认任务", Status: "waiting", ProviderInstanceID: "claudeAgent", Model: "claude-opus-5-6", WaitingForInput: true},
					{ThreadID: "th-settled-4", Title: "已结案线程", Status: "completed", ProviderInstanceID: "ano", Model: "gemini-4-neon", Settled: true},
					{ThreadID: "th-archived-5", Title: "已归档线程", Status: "running", ProviderInstanceID: "ano", Model: "gemini-4-neon", Archived: true},
				})
			}
			if len(args) >= 2 && args[0] == "thread" && args[1] == "show" {
				n := showCount.Add(1)
				msgs := []t3ThreadMessage{
					{Role: "user", Text: "检查完整输出"},
					{Role: "assistant", Text: "第一段输出已就绪"},
				}
				status := "running"
				if n >= 2 {
					msgs = append(msgs, t3ThreadMessage{Role: "assistant", Text: "第二段增量输出已完成"})
					status = "completed"
				}
				return json.Marshal(t3ThreadShowResponse{
					Thread: t3ThreadEntry{
						ThreadID: "th-run-1", Title: "推进待处理线程", Status: status,
						ProviderInstanceID: "ano", Model: "gemini-4-neon", ItemCount: 14, UpdatedAt: "2026-12-25T06:01:00Z",
					},
					Messages: msgs,
				})
			}
			if len(args) >= 2 && args[0] == "thread" && args[1] == "send" {
				mu.Lock()
				sentMsgs = append(sentMsgs, stdin)
				mu.Unlock()
				return []byte("ok\n"), nil
			}
			return nil, nil
		},
	})
	be.procRoot = procRoot

	ctx := context.Background()
	rows, err := be.List(ctx)
	if err != nil {
		t.Fatalf("List err = %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("List returned %d rows (%+v), want 3 unsettled non-archived T3 threads", len(rows), rows)
	}
	// Second List call should hit the 15s cache.
	if _, err := be.List(ctx); err != nil {
		t.Fatal(err)
	}
	if got := listCalls.Load(); got != 1 {
		t.Fatalf("t3 thread list calls = %d, want 1 (cached)", got)
	}

	byThread := map[string]proto.NodeTerminalSummary{}
	for _, r := range rows {
		if r.Labels[carrierLabelKey] != "t3_code" || r.Labels[controlLabelKey] == "observe_only" {
			t.Fatalf("row %s not controllable t3_code: %+v", r.Title, r.Labels)
		}
		byThread[r.Labels[t3ThreadLabelKey]] = r
	}
	if r := byThread["th-run-1"]; r.Title != "T3 Code · 推进待处理线程" || r.AgentStatus != "working" || r.Labels[t3ModelLabelKey] != "ano/gemini-4-neon" {
		t.Fatalf("th-run-1 = %+v", r)
	}
	if r := byThread["th-codex-2"]; r.Title != "T3 Code · Codex 后端重构" || r.AgentStatus != "idle" || *r.Agent != "codex" {
		t.Fatalf("th-codex-2 = %+v", r)
	}
	if r := byThread["th-wait-3"]; r.AgentStatus != "blocked" || *r.Agent != "claude" {
		t.Fatalf("th-wait-3 = %+v", r)
	}

	// Snapshot returns full formatted JSON transcript with Complete=true & RawVT.
	runLocal := byThread["th-run-1"].Local
	snap, rpcE := be.Snapshot(ctx, runLocal, proto.BridgeScopeAll)
	if rpcE != nil || snap == nil || !snap.Complete || snap.RawText == nil || snap.RawVT == nil {
		t.Fatalf("Snapshot = (%+v, %+v)", snap, rpcE)
	}
	if !strings.Contains(*snap.RawText, "推进待处理线程") || !strings.Contains(*snap.RawText, "第一段输出已就绪") {
		t.Fatalf("Snapshot text missing expected content: %q", *snap.RawText)
	}

	// Live Attach emits initial transcript + incremental update + accepts interactive Write.
	var emitMu sync.Mutex
	var emitted strings.Builder
	stream, _, rpcE := be.Attach(ctx, runLocal, proto.BridgeScopeAll, true, 120, 40, func(kind byte, data []byte) bool {
		if kind == herdrWireData {
			emitMu.Lock()
			emitted.Write(data)
			emitMu.Unlock()
		}
		return true
	})
	if rpcE != nil || stream == nil {
		t.Fatalf("Attach = (%v, %+v)", stream, rpcE)
	}
	defer stream.Close()

	if err := stream.Write([]byte("继续推进\r")); err != nil {
		t.Fatalf("Attach Write err = %v", err)
	}
	mu.Lock()
	gotSent := append([]string(nil), sentMsgs...)
	mu.Unlock()
	if len(gotSent) != 1 || gotSent[0] != "继续推进" {
		t.Fatalf("sentMsgs = %v, want [继续推进]", gotSent)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		emitMu.Lock()
		s := emitted.String()
		emitMu.Unlock()
		if strings.Contains(s, "第二段增量输出已完成") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	emitMu.Lock()
	allOut := emitted.String()
	emitMu.Unlock()
	if !strings.Contains(allOut, "第二段增量输出已完成") {
		t.Fatalf("Attach did not stream updated T3 output; got %q", allOut)
	}

	// terminal.wait succeeds when output matches or thread finishes running.
	waitMs := uint64(2000)
	wantOut := "第二段增量输出已完成"
	wRes, rpcE := be.Rpc(ctx, runLocal, proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method: "terminal.wait", TimeoutMs: &waitMs, OutputContains: &wantOut,
	})
	if rpcE != nil || wRes == nil || wRes.Ended == nil || !*wRes.Ended || wRes.Reason != "output" {
		t.Fatalf("Rpc(terminal.wait) = (%+v, %+v)", wRes, rpcE)
	}
}

func TestSnapshotT3ThreadPreservesNewestTail(t *testing.T) {
	hugeOld := strings.Repeat("A", proto.MaxSnapshotVTBytes+4096)
	newestMarker := "NEWEST_TAIL_MARKER_2026"
	be := NewObserveBackendWithOptions(ObserveOptions{
		RunT3Command: func(ctx context.Context, bin string, args []string, stdin string) ([]byte, error) {
			return json.Marshal(t3ThreadShowResponse{
				Thread: t3ThreadEntry{ThreadID: "th-big", Title: "Big", Status: "completed"},
				Messages: []t3ThreadMessage{
					{Role: "assistant", Text: hugeOld},
					{Role: "assistant", Text: newestMarker},
				},
			})
		},
	})
	plain, vt, status, ok := be.renderT3Thread(context.Background(), t3ControlTarget{bin: "t3", home: "/tmp", threadID: "th-big"}, "Big", "idle")
	if !ok || status != "idle" || len(plain) > proto.MaxSnapshotVTBytes {
		t.Fatalf("renderT3Thread = (len=%d, status=%q, ok=%v)", len(plain), status, ok)
	}
	if !strings.Contains(plain, newestMarker) || !strings.Contains(vt, newestMarker) {
		t.Fatalf("tail truncated newest message! tail=%q", plain[max(0, len(plain)-80):])
	}
}
