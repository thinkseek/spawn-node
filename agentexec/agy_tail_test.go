package agentexec

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

func TestAgyEngineMatching(t *testing.T) {
	for _, yes := range []string{"agy", "agy-router", "antigravity", "/usr/local/bin/agy", "  AGY  "} {
		if !agyEngine(yes) {
			t.Fatalf("agyEngine(%q) = false, want true", yes)
		}
	}
	for _, no := range []string{"claude", "codex", "agycli", "agy1", ""} {
		if agyEngine(no) {
			t.Fatalf("agyEngine(%q) = true, want false", no)
		}
	}
}

func TestJobTailAgyEmitsEventsAndModelUsage(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(rand.Reader)
	_, node, _ := ed25519.GenerateKey(rand.Reader)
	gw := &reportGateway{}
	srv := gw.server(t, primary)
	defer srv.Close()
	p := reportPusher(t, srv, primary, node)

	home := t.TempDir()
	convID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	logsDir := filepath.Join(home, ".gemini", "antigravity-cli", "brain", convID, ".system_generated", "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	transcriptPath := filepath.Join(logsDir, "transcript.jsonl")

	st := &r2{}
	st.stageHome("agy", home)
	if st.agyHome == "" {
		t.Fatal("stageHome did not set agyHome")
	}
	j := &Job{
		e: &Executor{cfg: Config{
			Pusher:          p,
			BootID:          "boot12345678",
			Now:             time.Now,
			UsageAckTimeout: 5 * time.Second,
			Logf:            func(string, ...any) {},
		}},
		g:         &proto.Grant{Kind: proto.JobKindAgent, JobID: "job-agy-1", LeaseEpoch: 1, Attempt: 1},
		in:        proto.AgentGrantInputs{Engine: "agy", Model: "gemini-4-neon"},
		localTerm: "a-agy1",
		ctx:       context.Background(),
		started:   time.Now().Add(-time.Second),
		r2:        st,
	}

	stepRunning := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"RUNNING","created_at":"2026-12-13T10:10:00Z","model":"gemini-4-neon","tool_calls":[{"name":"read_file","args":{"Path":"/repo/main.go"}}]}` + "\n"
	if err := os.WriteFile(transcriptPath, []byte(stepRunning), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := j.tailUsage(false); err != nil {
		t.Fatalf("live tailUsage: %v", err)
	}
	if j.nativeSessID != convID {
		t.Fatalf("nativeSessID = %q, want %q", j.nativeSessID, convID)
	}

	stepDone := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-13T10:10:02Z","model":"gemini-4-neon","content":"All checks pass.","input_tokens":500,"cache_read_tokens":100,"output_tokens":42,"tool_calls":[{"name":"read_file","args":{"Path":"/repo/main.go"}}]}` + "\n"
	if err := os.WriteFile(transcriptPath, []byte(stepDone), 0o600); err != nil {
		t.Fatal(err)
	}
	if !j.drainUsage() {
		t.Fatal("drainUsage returned false")
	}
	if err := p.FlushTerminal(context.Background(), j.localTerm); err != nil {
		t.Fatalf("FlushTerminal: %v", err)
	}

	if st.usageLines != 1 || st.reportedModel != "gemini-4-neon" || !st.usageSent {
		t.Fatalf("unexpected usage state: lines=%d model=%q sent=%v", st.usageLines, st.reportedModel, st.usageSent)
	}
	if rep := j.usageReport(nil, ""); rep.Source != proto.UsageReportNativeSession || rep.ReportedModel != "gemini-4-neon" {
		t.Fatalf("unexpected usageReport: %+v", rep)
	}

	var kinds []string
	for _, body := range gw.sent() {
		var push proto.AgentEventsPush
		if err := json.Unmarshal(body, &push); err != nil {
			t.Fatal(err)
		}
		for _, ev := range push.Events {
			if ev.Kind.Detail.Fidelity != agentobs.UsageFidelity {
				t.Fatalf("fidelity = %q", ev.Kind.Detail.Fidelity)
			}
			if ev.Kind.Detail.Engine == nil || *ev.Kind.Detail.Engine != "agy" {
				t.Fatalf("engine = %v", ev.Kind.Detail.Engine)
			}
			if ev.Kind.Detail.NativeSessionID == nil || *ev.Kind.Detail.NativeSessionID != convID {
				t.Fatalf("native_session_id = %v", ev.Kind.Detail.NativeSessionID)
			}
			kinds = append(kinds, ev.Kind.Detail.EventKind)
		}
	}
	want := []string{"tool_started", "tool_completed", "assistant_message", "model_usage"}
	if len(kinds) != len(want) {
		t.Fatalf("delivered kinds = %v, want %v", kinds, want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("delivered kinds = %v, want %v", kinds, want)
		}
	}
}

func TestJobTailAgyACPUsesBoundSessionInSharedHome(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(rand.Reader)
	_, node, _ := ed25519.GenerateKey(rand.Reader)
	gw := &reportGateway{}
	srv := gw.server(t, primary)
	defer srv.Close()
	p := reportPusher(t, srv, primary, node)

	home := t.TempDir()
	siblingConv := "11111111-1111-1111-1111-111111111111"
	ownConv := "22222222-2222-2222-2222-222222222222"
	writeTranscript := func(conv, content string) {
		t.Helper()
		dir := filepath.Join(home, ".gemini", "antigravity-cli", "brain", conv, ".system_generated", "logs")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "transcript.jsonl"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Sibling job already wrote usage in the shared agyHome (and even has a newer mtime).
	siblingLine := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-22T01:00:00Z","model":"gemini-4-neon","content":"sibling","input_tokens":9999,"output_tokens":8888}` + "\n"
	ownLine := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-22T01:05:00Z","model":"gemini-4-neon","content":"own","input_tokens":120,"output_tokens":34}` + "\n"
	writeTranscript(ownConv, ownLine)
	writeTranscript(siblingConv, siblingLine+`{"step_index":2,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-22T01:06:00Z","model":"gemini-4-neon","content":"sibling2","input_tokens":7777,"output_tokens":6666}`+"\n")

	st := &r2{}
	st.stageHome("agy", home)
	j := &Job{
		e: &Executor{cfg: Config{
			Pusher:          p,
			BootID:          "boot12345678",
			Now:             time.Now,
			UsageAckTimeout: 5 * time.Second,
			Logf:            func(string, ...any) {},
		}},
		g:         &proto.Grant{Kind: proto.JobKindAgent, JobID: "job-acp-own", LeaseEpoch: 1, Attempt: 1},
		in:        proto.AgentGrantInputs{Engine: "agy", DriverKind: "acp", Model: "gemini-4-neon"},
		localTerm: "a-acp-own",
		ctx:       context.Background(),
		started:   time.Now().Add(-time.Second),
		r2:        st,
	}

	// Before session/new binds ownConv, ACP must wait instead of latching onto siblingConv.
	if _, err := j.tailUsage(false); err != nil {
		t.Fatalf("pre-bind tailUsage: %v", err)
	}
	if j.nativeSessionID() != "" || st.agyTailer != nil || st.usageLines != 0 {
		t.Fatalf("pre-bind latched prematurely: sid=%q tailer=%v lines=%d", j.nativeSessionID(), st.agyTailer != nil, st.usageLines)
	}

	// Once session/new binds ownConv, tailing reads strictly ownConv and never siblingConv.
	j.bindNativeSession(ownConv)
	if !j.drainUsage() {
		t.Fatal("drainUsage returned false")
	}
	if err := p.FlushTerminal(context.Background(), j.localTerm); err != nil {
		t.Fatalf("FlushTerminal: %v", err)
	}
	if j.nativeSessionID() != ownConv || st.usageLines != 1 {
		t.Fatalf("post-bind state: sid=%q lines=%d, want %q / 1", j.nativeSessionID(), st.usageLines, ownConv)
	}
	for _, body := range gw.sent() {
		var push proto.AgentEventsPush
		if err := json.Unmarshal(body, &push); err != nil {
			t.Fatal(err)
		}
		for _, ev := range push.Events {
			if ev.Kind.Detail.NativeSessionID == nil || *ev.Kind.Detail.NativeSessionID != ownConv {
				t.Fatalf("cross-task leak: native_session_id = %v, want %q", ev.Kind.Detail.NativeSessionID, ownConv)
			}
		}
	}
}

func TestJobTailCodexAppServerUsesBoundThreadInSharedHome(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(rand.Reader)
	_, node, _ := ed25519.GenerateKey(rand.Reader)
	gw := &reportGateway{}
	srv := gw.server(t, primary)
	defer srv.Close()
	p := reportPusher(t, srv, primary, node)

	home := t.TempDir()
	sessionsDir := filepath.Join(home, ".codex", "sessions", "2026", "12", "22")
	if err := os.MkdirAll(sessionsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	siblingID := "019b0000-0000-7000-8000-111111111111"
	ownID := "019b0000-0000-7000-8000-222222222222"
	mkRollout := func(id string, outTok int) {
		t.Helper()
		content := `{"timestamp":"2026-12-22T01:00:00Z","type":"turn_context","payload":{"model":"gpt-6.3-astra"}}` + "\n" +
			`{"timestamp":"2026-12-22T01:00:01Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":100,"cached_input_tokens":20,"output_tokens":` + string(rune('0'+outTok)) + `}}}}` + "\n"
		p := filepath.Join(sessionsDir, "rollout-2026-12-22T01-00-00-"+id+".jsonl")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mkRollout(ownID, 3)
	mkRollout(siblingID, 9)

	st := &r2{}
	st.stageHome("codex", home)
	j := &Job{
		e: &Executor{cfg: Config{
			Pusher:          p,
			BootID:          "boot12345678",
			Now:             time.Now,
			UsageAckTimeout: 5 * time.Second,
			Logf:            func(string, ...any) {},
		}},
		g:         &proto.Grant{Kind: proto.JobKindAgent, JobID: "job-codex-own", LeaseEpoch: 1, Attempt: 1},
		in:        proto.AgentGrantInputs{Engine: "codex", DriverKind: "codex_appserver", Model: "gpt-6.3-astra"},
		localTerm: "a-codex-own",
		ctx:       context.Background(),
		started:   time.Now().Add(-time.Second),
		r2:        st,
	}

	if _, err := j.tailUsage(false); err != nil {
		t.Fatalf("pre-bind tailUsage: %v", err)
	}
	if j.nativeSessionID() != "" || st.codexTailer != nil || st.usageLines != 0 {
		t.Fatalf("pre-bind latched prematurely: sid=%q tailer=%v lines=%d", j.nativeSessionID(), st.codexTailer != nil, st.usageLines)
	}
	j.bindNativeSession(ownID)
	if !j.drainUsage() {
		t.Fatal("drainUsage returned false")
	}
	if j.nativeSessionID() != ownID || st.usageLines != 1 {
		t.Fatalf("post-bind state: sid=%q lines=%d, want %q / 1", j.nativeSessionID(), st.usageLines, ownID)
	}
}

type labelCaptureHerdr struct {
	req RunTerminalReq
}

func (h *labelCaptureHerdr) ServerStatus(context.Context) (ServerStatus, error) {
	return ServerStatus{Generation: 1}, nil
}
func (h *labelCaptureHerdr) ListTerminals(context.Context) ([]string, error) { return nil, nil }
func (h *labelCaptureHerdr) RunTerminal(_ context.Context, req RunTerminalReq) (string, error) {
	h.req = req
	return "hc-1", nil
}
func (h *labelCaptureHerdr) GetTerminal(context.Context, string) (agentobs.HerdrTerminalInfo, error) {
	zero := 0
	return agentobs.HerdrTerminalInfo{Address: "hc-1", Alive: false, Exit: &zero}, nil
}
func (h *labelCaptureHerdr) ReadTerminal(context.Context, string, int) (string, error) {
	return "", nil
}
func (h *labelCaptureHerdr) SendText(context.Context, string, string) error { return nil }
func (h *labelCaptureHerdr) KillTerminal(context.Context, string) error     { return nil }

func TestExecutorRunTerminalSetsSpawnOwner(t *testing.T) {
	work := t.TempDir()
	resDir := t.TempDir()
	h := &labelCaptureHerdr{}
	exec, err := New(Config{
		WorkRoot:     work,
		Capacities:   map[string]int64{"agent_agy": 1},
		Engines:      map[string]string{"agy": "/bin/sh"},
		Herdr:        h,
		PollInterval: 5 * time.Millisecond,
		Logf:         func(string, ...any) {},
		OnFinished:   func(proto.JobEpoch) {},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := &proto.Grant{
		V: 1, JobID: "job-owner-1", LeaseEpoch: 1, Kind: proto.JobKindAgent,
		Cost:   map[string]int64{"agent_agy": 1},
		Inputs: json.RawMessage(`{"engine":"agy","terminal":"a-owner1","working_dir":"."}`),
	}
	job, err := exec.Start(g, resDir)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-job.Done()
	if h.req.Labels[herdrOwnerLabel] != "spawn" {
		t.Fatalf("RunTerminalReq.Labels[%q] = %q, want %q (all: %v)", herdrOwnerLabel, h.req.Labels[herdrOwnerLabel], "spawn", h.req.Labels)
	}
	origin := deriveOrigin(h.req.Labels)
	if origin.Kind != "spawn_managed" || origin.OwnerSession != "spawn" || origin.TerminalName != "a-owner1" {
		t.Fatalf("deriveOrigin(RunTerminalReq.Labels) = %+v", origin)
	}
}

func TestJobTailAgyMultiModelKeepsPerCallUsageAndFirstSessionModel(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(rand.Reader)
	_, node, _ := ed25519.GenerateKey(rand.Reader)
	gw := &reportGateway{}
	srv := gw.server(t, primary)
	defer srv.Close()
	p := reportPusher(t, srv, primary, node)

	home := t.TempDir()
	convID := "33333333-3333-3333-3333-333333333333"
	logsDir := filepath.Join(home, ".gemini", "antigravity-cli", "brain", convID, ".system_generated", "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lines := strings.Join([]string{
		`{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-23T10:00:00Z","model":"gemini-pro-orchestrator-neon","input_tokens":1000,"output_tokens":120}`,
		`{"step_index":2,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-23T10:00:05Z","model":"gemini-flash-worker-agy","input_tokens":400,"output_tokens":50}`,
		`{"step_index":3,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-23T10:00:10Z","model":"sk-ant-api03-secretvalue1234567890","input_tokens":10,"output_tokens":5}`,
		`{"step_index":4,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-23T10:00:15Z","model":"gemini-flash-worker-agy","input_tokens":300,"output_tokens":40}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(logsDir, "transcript.jsonl"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	st := &r2{}
	st.stageHome("agy", home)
	j := &Job{
		e: &Executor{cfg: Config{
			Pusher:          p,
			BootID:          "boot12345678",
			Now:             time.Now,
			UsageAckTimeout: 5 * time.Second,
			Logf:            func(string, ...any) {},
		}},
		g:         &proto.Grant{Kind: proto.JobKindAgent, JobID: "job-agy-multi", LeaseEpoch: 1, Attempt: 1},
		in:        proto.AgentGrantInputs{Engine: "agy", Model: "gemini-pro-orchestrator-neon"},
		localTerm: "a-agymulti",
		ctx:       context.Background(),
		started:   time.Now().Add(-time.Second),
		r2:        st,
	}
	if !j.drainUsage() {
		t.Fatal("drainUsage returned false")
	}
	if err := p.FlushTerminal(context.Background(), j.localTerm); err != nil {
		t.Fatalf("FlushTerminal: %v", err)
	}
	if st.usageLines != 4 {
		t.Fatalf("usageLines = %d, want 4", st.usageLines)
	}
	rep := j.usageReport(nil, "")
	if rep.Source != proto.UsageReportNativeSession || rep.RequestedModel != "gemini-pro-orchestrator-neon" || rep.ReportedModel != "gemini-pro-orchestrator-neon" {
		t.Fatalf("usageReport = %+v, want native_session with first orchestrator model", rep)
	}

	var gotModels []string
	var gotIn []uint64
	for _, body := range gw.sent() {
		var push proto.AgentEventsPush
		if err := json.Unmarshal(body, &push); err != nil {
			t.Fatal(err)
		}
		usages, err := proto.UsageOf(push)
		if err != nil {
			t.Fatalf("UsageOf: %v", err)
		}
		for _, u := range usages {
			gotModels = append(gotModels, u.Model)
			gotIn = append(gotIn, u.InputTokens)
		}
	}
	wantModels := []string{"gemini-pro-orchestrator-neon", "gemini-flash-worker-agy", "unknown", "gemini-flash-worker-agy"}
	wantIn := []uint64{1000, 400, 10, 300}
	if len(gotModels) != len(wantModels) {
		t.Fatalf("per-call models = %v, want %v", gotModels, wantModels)
	}
	for i := range wantModels {
		if gotModels[i] != wantModels[i] || gotIn[i] != wantIn[i] {
			t.Fatalf("call %d: got (%q, %d), want (%q, %d)", i, gotModels[i], gotIn[i], wantModels[i], wantIn[i])
		}
	}
}
