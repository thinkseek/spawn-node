package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

func TestUsageCollectorExcludesEngineHomesAndReadsT3AgyAndClaude(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "user")
	excluded := filepath.Join(tmp, "engine-home")
	claudeDir := filepath.Join(home, ".claude", "projects", "proj-a")
	exclClaudeDir := filepath.Join(excluded, "projects", "proj-b")
	t3AgyDir := filepath.Join(home, ".t3", "userdata", "providers", "antigravity", "abc", "antigravity-acp", "brain", "conv-1", ".system_generated", "logs")
	codexDir := filepath.Join(home, ".codex", "sessions", "2026", "12", "26")
	for _, d := range []string{claudeDir, exclClaudeDir, t3AgyDir, codexDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)

	// Claude streaming chunks with same message.id should dedupe keeping max output_tokens.
	claudeLines := `{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m1","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":100,"output_tokens":5}}}` + "\n" +
		`{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m1","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":100,"output_tokens":25}}}` + "\n"
	if err := os.WriteFile(filepath.Join(claudeDir, "s.jsonl"), []byte(claudeLines), 0o600); err != nil {
		t.Fatal(err)
	}
	// Excluded engine-home file must never be scanned.
	if err := os.WriteFile(filepath.Join(exclClaudeDir, "s.jsonl"), []byte(claudeLines), 0o600); err != nil {
		t.Fatal(err)
	}
	// T3 AGY transcript.
	agyLine := `{"type":"PLANNER_RESPONSE","status":"DONE","model":"gemini-4-neon","created_at":"` + ts + `","input_tokens":200,"output_tokens":40,"cache_read_tokens":50}` + "\n"
	if err := os.WriteFile(filepath.Join(t3AgyDir, "transcript.jsonl"), []byte(agyLine), 0o600); err != nil {
		t.Fatal(err)
	}
	// Codex transcript.
	codexLines := `{"type":"turn_context","timestamp":"` + ts + `","payload":{"model":"gpt-6.3-astra"}}` + "\n" +
		`{"type":"event_msg","timestamp":"` + ts + `","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":500,"cached_input_tokens":200,"output_tokens":30}}}}` + "\n"
	if err := os.WriteFile(filepath.Join(codexDir, "rollout.jsonl"), []byte(codexLines), 0o600); err != nil {
		t.Fatal(err)
	}

	uc := newUsageCollector(
		filepath.Join(tmp, "state"),
		nil,
		nil,
		func() string { return "c0" },
		func() []string { return []string{home, excluded} },
		func() []string { return []string{excluded} },
		nil,
	)
	uc.now = func() time.Time { return now.Add(10 * time.Minute) }
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("expected scanPass to discover usage")
	}
	hourMs := now.UnixMilli()
	ck := bucketMapKey("claude", "deepseek-v4-1-flash-261214", hourMs)
	if got := uc.state.Buckets[ck]; got.Messages != 1 || got.InputTokens != 100 || got.OutputTokens != 25 {
		t.Fatalf("unexpected claude bucket (want deduped & excluded): %+v", got)
	}
	ak := bucketMapKey("agy", "gemini-4-neon", hourMs)
	if got := uc.state.Buckets[ak]; got.InputTokens != 200 || got.OutputTokens != 40 || got.CacheReadTokens != 50 {
		t.Fatalf("unexpected agy bucket: %+v", got)
	}
	xk := bucketMapKey("codex", "gpt-6.3-astra", hourMs)
	if got := uc.state.Buckets[xk]; got.InputTokens != 300 || got.CacheReadTokens != 200 || got.OutputTokens != 30 {
		t.Fatalf("unexpected codex bucket: %+v", got)
	}
	if len(uc.state.Buckets) != 3 {
		t.Fatalf("want exactly 3 buckets, got %d: %+v", len(uc.state.Buckets), uc.state.Buckets)
	}

	// Truncating claude file and rewriting with smaller output must replace its contribution cleanly.
	smaller := `{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m2","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":10,"output_tokens":2}}}` + "\n"
	if err := os.WriteFile(filepath.Join(claudeDir, "s.jsonl"), []byte(smaller), 0o600); err != nil {
		t.Fatal(err)
	}
	uc.scanPass(context.Background(), uc.now())
	if got := uc.state.Buckets[ck]; got.InputTokens != 10 || got.OutputTokens != 2 || got.Messages != 1 {
		t.Fatalf("truncation should reset contribution, got %+v", got)
	}
	if hourMs%proto.HourMs != 0 {
		t.Fatal("hourMs misaligned")
	}
}

func TestUsageCollectorScansCodexArchivedSessionsWithoutRenameDoubleCount(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "user")
	sessionsDir := filepath.Join(home, ".codex", "sessions", "2026", "12", "27")
	archivedDir := filepath.Join(home, ".codex", "archived_sessions")
	agyAppDir := filepath.Join(home, ".gemini", "antigravity", "brain", "conv-app", ".system_generated", "logs")
	for _, d := range []string{sessionsDir, archivedDir, agyAppDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)

	// (a) File directly inside ~/.codex/archived_sessions.
	archOnly := filepath.Join(archivedDir, "rollout-archived.jsonl")
	archContent := `{"type":"turn_context","timestamp":"` + ts + `","payload":{"model":"gpt-6.3-astra"}}` + "\n" +
		`{"type":"event_msg","timestamp":"` + ts + `","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":400,"cached_input_tokens":100,"output_tokens":20}}}}` + "\n"
	if err := os.WriteFile(archOnly, []byte(archContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// (b) Live file in sessions/, later renamed into archived_sessions/ and appended.
	livePath := filepath.Join(sessionsDir, "rollout-live.jsonl")
	liveContent := `{"type":"turn_context","timestamp":"` + ts + `","payload":{"model":"gpt-6.3-astra"}}` + "\n" +
		`{"type":"event_msg","timestamp":"` + ts + `","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":200,"cached_input_tokens":50,"output_tokens":10}}}}` + "\n"
	if err := os.WriteFile(livePath, []byte(liveContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// (c) Antigravity App brain transcript under ~/.gemini/antigravity/brain.
	agyLine := `{"type":"PLANNER_RESPONSE","status":"DONE","model":"gemini-4-neon","created_at":"` + ts + `","input_tokens":300,"output_tokens":30,"cache_read_tokens":40}` + "\n"
	if err := os.WriteFile(filepath.Join(agyAppDir, "transcript.jsonl"), []byte(agyLine), 0o600); err != nil {
		t.Fatal(err)
	}

	uc := newUsageCollector(
		filepath.Join(tmp, "state"),
		nil,
		nil,
		func() string { return "c0" },
		func() []string { return []string{home} },
		nil,
		nil,
	)
	uc.now = func() time.Time { return now.Add(10 * time.Minute) }
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("expected initial scanPass to discover usage")
	}

	hourMs := now.UnixMilli()
	xk := bucketMapKey("codex", "gpt-6.3-astra", hourMs)
	if got := uc.state.Buckets[xk]; got.Messages != 2 || got.InputTokens != 450 || got.CacheReadTokens != 150 || got.OutputTokens != 30 {
		t.Fatalf("initial codex bucket mismatch: %+v", got)
	}
	ak := bucketMapKey("agy", "gemini-4-neon", hourMs)
	if got := uc.state.Buckets[ak]; got.Messages != 1 || got.InputTokens != 300 || got.OutputTokens != 30 || got.CacheReadTokens != 40 {
		t.Fatalf("agy app brain bucket mismatch: %+v", got)
	}

	// Rename livePath into archived_sessions/ (same filesystem/inode), expect zero double-count.
	movedPath := filepath.Join(archivedDir, "rollout-live.jsonl")
	if err := os.Rename(livePath, movedPath); err != nil {
		t.Fatal(err)
	}
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("expected scanPass to report state migration on rename")
	}
	if _, stillOld := uc.state.Files[livePath]; stillOld {
		t.Fatalf("old path should be removed from state.Files after rename")
	}
	if _, hasNew := uc.state.Files[movedPath]; !hasNew {
		t.Fatalf("new path missing from state.Files after rename")
	}
	if got := uc.state.Buckets[xk]; got.Messages != 2 || got.InputTokens != 450 || got.CacheReadTokens != 150 || got.OutputTokens != 30 {
		t.Fatalf("rename double-counted prior codex turn: %+v", got)
	}

	// Append a new turn to the renamed file; only the new turn should be added.
	f, err := os.OpenFile(movedPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	extra := `{"type":"event_msg","timestamp":"` + ts + `","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":100,"cached_input_tokens":20,"output_tokens":5}}}}` + "\n"
	if _, err := f.WriteString(extra); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("expected scanPass to read appended line after rename")
	}
	if got := uc.state.Buckets[xk]; got.Messages != 3 || got.InputTokens != 530 || got.CacheReadTokens != 170 || got.OutputTokens != 35 {
		t.Fatalf("post-rename append mismatch: %+v", got)
	}
}

func TestUsageCollectorResetEarlyReturnNeverDoubleSubtractsSibling(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	line := `{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m1","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":100,"output_tokens":10}}}` + "\n"
	hourMs := now.UnixMilli()
	ck := bucketMapKey("claude", "deepseek-v4-1-flash-261214", hourMs)
	for name, rewrite := range map[string]string{
		"truncated-to-zero": "",
		"no-newline":        "partial line without newline",
	} {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			home := filepath.Join(tmp, "user")
			dir := filepath.Join(home, ".claude", "projects", "proj-a")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			aPath, bPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "b.jsonl")
			for _, p := range []string{aPath, bPath} {
				if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			uc := newUsageCollector(filepath.Join(tmp, "state"), nil, nil, func() string { return "c0" },
				func() []string { return []string{home} }, nil, nil)
			uc.now = func() time.Time { return now.Add(10 * time.Minute) }
			if !uc.scanPass(context.Background(), uc.now()) {
				t.Fatal("initial scan did not find usage")
			}
			if got := uc.state.Buckets[ck]; got.Messages != 2 || got.InputTokens != 200 {
				t.Fatalf("initial bucket = %+v", got)
			}
			if err := os.WriteFile(aPath, []byte(rewrite), 0o600); err != nil {
				t.Fatal(err)
			}
			// The reset pass returns early; a second pass must not subtract
			// a's old contribution again from the shared bucket.
			uc.scanPass(context.Background(), uc.now())
			uc.scanPass(context.Background(), uc.now())
			if got := uc.state.Buckets[ck]; got.Messages != 1 || got.InputTokens != 100 || got.OutputTokens != 10 {
				t.Fatalf("sibling contribution wiped after repeated scan: %+v", got)
			}
		})
	}
}

func TestUsageCollectorClampsCountsAndSanitizesModel(t *testing.T) {
	uc := newUsageCollector(filepath.Join(t.TempDir(), "state"), nil, nil, nil, nil, nil, nil)
	mark := usageFileMark{Contrib: map[string]usageBucketVal{}}
	at := int64(1_793_771_172_345)
	ul := agentobs.UsageLine{
		ModelUsage: proto.ModelUsage{
			Model:            "bad\nmodel",
			InputTokens:      math.MaxUint64,
			OutputTokens:     1 << 63,
			CacheWriteTokens: math.MaxUint64,
			CacheReadTokens:  5,
		},
		AtMs: at,
	}
	uc.addBucket(&mark, "claude", ul)
	uc.addBucket(&mark, "claude", ul)
	bucketMs := at - at%proto.HourMs
	k := bucketMapKey("claude", "unknown", bucketMs)
	v, ok := uc.state.Buckets[k]
	if !ok || len(uc.state.Buckets) != 1 {
		t.Fatalf("bucket key not sanitized to unknown: %+v", uc.state.Buckets)
	}
	if v.Messages != 2 || v.InputTokens != maxUsageCount || v.OutputTokens != maxUsageCount || v.CacheWriteTokens != maxUsageCount || v.CacheReadTokens != 10 {
		t.Fatalf("counts not clamped: %+v", v)
	}
	push := proto.NodeUsagePush{V: 1, CellID: "c0", Buckets: []proto.NodeUsageBucket{{
		Source: "claude", Model: "unknown", BucketMs: bucketMs,
		Messages: v.Messages, InputTokens: v.InputTokens, OutputTokens: v.OutputTokens,
		CacheWriteTokens: v.CacheWriteTokens, CacheReadTokens: v.CacheReadTokens, ObservedAtMs: v.ObservedAtMs,
	}}}
	if err := push.Validate(); err != nil {
		t.Fatalf("sanitized bucket invalid: %v", err)
	}
	uc.addBucket(&mark, "claude", agentobs.UsageLine{ModelUsage: proto.ModelUsage{Model: "gpt-6.3-astra", InputTokens: 1}, AtMs: at})
	if _, ok := uc.state.Buckets[bucketMapKey("claude", "gpt-6.3-astra", bucketMs)]; !ok {
		t.Fatal("valid model not preserved")
	}
}

type usageTestSigner struct {
	priv   ed25519.PrivateKey
	nodeID string
	bootID string
	seq    atomic.Uint64
}

func (s *usageTestSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	return proto.NewSignedRequest(s.priv, method, target, s.nodeID, s.bootID, s.seq.Add(1), 1_795_600_000_000, body)
}

func TestUsageCollectorUploadValidatesAndVerifiesSignedAnswer(t *testing.T) {
	primaryPub, primaryPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	signer := &usageTestSigner{priv: nodePriv, nodeID: proto.KeyID(nodePub), bootID: strings.Repeat("a", 32)}
	const serverMs = 1_795_600_000_000
	var mu sync.Mutex
	var gotBody []byte
	status, signed := http.StatusOK, true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = append([]byte(nil), body...)
		st, sg := status, signed
		mu.Unlock()
		respBody := []byte(`{"v":1,"server_time_ms":1795600000000,"accepted":1,"skipped":0}`)
		if st != http.StatusOK {
			respBody = []byte(`{"error":"busy","server_time_ms":1795600000000}`)
		}
		if sg {
			env := proto.Envelope{NodeID: r.Header.Get(proto.HeaderNodeID), BootID: r.Header.Get(proto.HeaderNodeBoot)}
			env.Seq, _ = proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
			hdr, _ := proto.SignResponse(primaryPriv, env, st, serverMs, respBody)
			for k, v := range hdr {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(st)
		_, _ = w.Write(respBody)
	}))
	defer srv.Close()
	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	uc := newUsageCollector(filepath.Join(t.TempDir(), "state"), gw, signer, func() string { return "c0" }, nil, nil, nil)
	uc.primary = primaryPub
	hourMs := int64(serverMs - serverMs%proto.HourMs)
	uc.state.Buckets[bucketMapKey("claude", "m", hourMs)] = usageBucketVal{Messages: 1, InputTokens: 2, ObservedAtMs: hourMs + 1}

	setMode := func(st int, sg bool) {
		mu.Lock()
		status, signed = st, sg
		mu.Unlock()
	}
	if err := uc.upload(context.Background(), hourMs+2); err != nil {
		t.Fatalf("signed 200 failed: %v", err)
	}
	mu.Lock()
	body := append([]byte(nil), gotBody...)
	mu.Unlock()
	push, err := proto.ParseNodeUsagePush(body)
	if err != nil || push.CellID != "c0" || len(push.Buckets) != 1 {
		t.Fatalf("uploaded body invalid: %v %+v", err, push)
	}

	setMode(http.StatusOK, false)
	if err := uc.upload(context.Background(), hourMs+2); err == nil {
		t.Fatal("unsigned 200 accepted")
	}
	setMode(http.StatusInternalServerError, true)
	if err := uc.upload(context.Background(), hourMs+2); err == nil {
		t.Fatal("signed 500 treated as success")
	}
	setMode(http.StatusNotFound, false)
	if err := uc.upload(context.Background(), hourMs+2); err != nil {
		t.Fatalf("404 should back off cleanly: %v", err)
	}
	if !uc.backoffTill.After(time.UnixMilli(hourMs + 2)) {
		t.Fatal("404 did not set backoff")
	}

	mu.Lock()
	gotBody = nil
	mu.Unlock()
	uc.state.Buckets = map[string]usageBucketVal{
		bucketMapKey("claude", "bad\x01model", hourMs): {Messages: 1, InputTokens: 2, ObservedAtMs: hourMs + 1},
	}
	if err := uc.upload(context.Background(), hourMs+2); err == nil {
		t.Fatal("invalid NodeUsagePush was uploaded")
	}
	mu.Lock()
	requested := gotBody != nil
	mu.Unlock()
	if requested {
		t.Fatal("invalid NodeUsagePush reached the network")
	}
}

func TestUsageCollectorPrunesVanishedAndExpiredFilesAndNestedExcludes(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "user")
	projDir := filepath.Join(home, ".claude", "projects", "proj-a")
	exclSub := filepath.Join(projDir, "excluded-sub")
	for _, d := range []string{projDir, exclSub} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	line := `{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m1","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":50,"output_tokens":10}}}` + "\n"

	liveFile := filepath.Join(projDir, "live.jsonl")
	vanishFile := filepath.Join(projDir, "vanish.jsonl")
	exclFile := filepath.Join(exclSub, "skip.jsonl")
	for _, p := range []string{liveFile, vanishFile, exclFile} {
		if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	uc := newUsageCollector(
		filepath.Join(tmp, "state"),
		nil,
		nil,
		func() string { return "c0" },
		func() []string { return []string{home} },
		func() []string { return []string{exclSub} },
		nil,
	)
	curNow := now.Add(10 * time.Minute)
	uc.now = func() time.Time { return curNow }
	if !uc.scanPass(context.Background(), curNow) {
		t.Fatal("expected initial scanPass change")
	}
	if _, ok := uc.state.Files[exclFile]; ok {
		t.Fatalf("nested excluded file %s was scanned", exclFile)
	}
	if _, ok := uc.state.Files[liveFile]; !ok {
		t.Fatalf("liveFile missing from state.Files")
	}
	if _, ok := uc.state.Files[vanishFile]; !ok {
		t.Fatalf("vanishFile missing from state.Files")
	}

	// Delete vanishFile: next completed sweep prunes it from state.Files
	// while keeping liveFile and historical buckets intact.
	if err := os.Remove(vanishFile); err != nil {
		t.Fatal(err)
	}
	if !uc.scanPass(context.Background(), curNow) {
		t.Fatal("expected scanPass to report pruning vanished file")
	}
	if _, still := uc.state.Files[vanishFile]; still {
		t.Fatalf("vanished file %s was not pruned from state.Files", vanishFile)
	}
	if _, ok := uc.state.Files[liveFile]; !ok {
		t.Fatalf("liveFile unexpectedly pruned")
	}

	// Advance clock past usageKeepWindowMs: pruneBuckets expires buckets and
	// prunes the expired liveFile entry from state.Files.
	future := curNow.Add(time.Duration(usageKeepWindowMs)*time.Millisecond + time.Hour)
	if !uc.pruneBuckets(future.UnixMilli()) {
		t.Fatal("expected pruneBuckets to report expired entries")
	}
	if len(uc.state.Buckets) != 0 {
		t.Fatalf("expired buckets remained: %+v", uc.state.Buckets)
	}
	if len(uc.state.Files) != 0 {
		t.Fatalf("expired file marks remained: %+v", uc.state.Files)
	}
}
