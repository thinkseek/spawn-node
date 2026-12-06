package agentexec_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/hotreload"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// adoptLiveSigner is the node-side request signer for the fake gateway
// (the external test package cannot reuse the internal r2Signer).
type adoptLiveSigner struct {
	priv   ed25519.PrivateKey
	nodeID string
	bootID string
	mu     sync.Mutex
	seq    uint64
}

func (s *adoptLiveSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	return proto.NewSignedRequest(s.priv, method, target, s.nodeID, s.bootID, seq, uint64(time.Now().UnixMilli()), body)
}

// adoptLiveCP is a CheckpointPusher fake recording the real turn sequence.
type adoptLiveCP struct {
	mu    sync.Mutex
	calls []adoptCPCall
}

type adoptCPCall struct {
	job         string
	epoch       uint64
	workDir     string
	turnSeq     uint64
	sourceEvent string
}

func (c *adoptLiveCP) PushCheckpoint(_ context.Context, job string, epoch uint64, workDir string, turnSeq uint64, sourceEventID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, adoptCPCall{job, epoch, workDir, turnSeq, sourceEventID})
	return "sha256:" + strings.Repeat("c", 64), nil
}

func (c *adoptLiveCP) snapshot() []adoptCPCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]adoptCPCall(nil), c.calls...)
}

// endPane marks a detachedHerdr pane finished (spawn-hc keeps the record).
func (d *detachedHerdr) endPane(addr string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ended[addr] = true
}

func (d *detachedHerdr) killedList() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.killed...)
}

// adoptTranscriptLine is one Claude assistant usage JSONL line (the shape
// runtime2_test.go's usage rig writes and ClaudeUsage parses).
func adoptTranscriptLine(i int) string {
	return `{"type":"assistant","timestamp":"2026-11-04T05:46:12.345Z","message":{"id":"msg-` +
		itoaTest(i) + `","model":"m","usage":{"input_tokens":1}}}` + "\n"
}

func itoaTest(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := i
	pos := len(b)
	for n > 0 {
		pos--
		b[pos] = byte('0' + n%10)
		n /= 10
	}
	return string(b[pos:])
}

func adoptOffsetAfter(lines []string, k int) int64 {
	var off int64
	for i := 0; i < k && i < len(lines); i++ {
		off += int64(len(lines[i]))
	}
	return off
}

func waitAdoptUntil(t *testing.T, within time.Duration, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestAdoptLiveResumesTranscriptAtCursorOffset is the genuine end-to-end
// PR-C2 adoption test (Grok finding #2 + #4): a handover manifest names a
// surviving detached pane whose transcript already holds six usage turns
// and whose persisted CursorOffset points after the first two. Executor.Adopt
// must attach a real Job in e.live, seek a fresh SessionTailer to that
// offset, feed only the later lines through the REAL Pusher to a signed
// fake gateway, persist the tail offset, continue the manifest's TurnSeq
// (first checkpoint TurnSeq = seeded+1 with the real event id), follow
// appended turns, persist the checkpoint state into a fresh handover
// manifest, and complete the adopted Job when the pane ends — without
// killing the pane.
func TestAdoptLiveResumesTranscriptAtCursorOffset(t *testing.T) {
	root := t.TempDir()
	session := "0b4c3e5a-6f1d-4a3b-9c7e-2d5f8a1b0c9d"
	cfgDir := filepath.Join(root, "claude-home")
	projDir := filepath.Join(cfgDir, "projects", "p")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	transcript := filepath.Join(projDir, session+".jsonl")
	lines := make([]string, 6)
	var initial strings.Builder
	for i := range lines {
		lines[i] = adoptTranscriptLine(i)
		initial.WriteString(lines[i])
	}
	initialBytes := []byte(initial.String())
	if err := os.WriteFile(transcript, initialBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	seekOffset := adoptOffsetAfter(lines, 2) // after msg-0, msg-1

	jobDir := filepath.Join(root, "agent", "agent-adoptlive.3")
	wsDir := filepath.Join(jobDir, "l1", "ws")
	resultDir := filepath.Join(root, "results", "agent-adoptlive.3")
	for _, d := range []string{wsDir, resultDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(wsDir, "work.txt"), []byte("live workspace"), 0o600); err != nil {
		t.Fatal(err)
	}

	cs, err := agentobs.OpenCursorStore(filepath.Join(root, agentobs.CursorsFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Advance("a-adopt", agentobs.TerminalCursor{TranscriptOffset: seekOffset}); err != nil {
		t.Fatal(err)
	}

	// Signed fake gateway recording every delivered source event id.
	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	signer := &adoptLiveSigner{priv: nodePriv, nodeID: proto.KeyID(nodePriv.Public().(ed25519.PublicKey)), bootID: strings.Repeat("a", 32)}
	var gwMu sync.Mutex
	var gotIDs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var push proto.AgentEventsPush
		_ = json.Unmarshal(body, &push)
		gwMu.Lock()
		for _, ev := range push.Events {
			gotIDs = append(gotIDs, ev.SourceEventID)
		}
		gwMu.Unlock()
		seq, _ := proto.ParseDecimal(req.Header.Get(proto.HeaderNodeSeq))
		env := proto.Envelope{NodeID: signer.nodeID, BootID: signer.bootID, Seq: seq}
		now := uint64(time.Now().UnixMilli())
		ans, _ := json.Marshal(proto.AgentEventsAnswer{V: 1, ServerTimeMs: now, TerminalAddress: "n1/" + push.Terminal,
			Received: uint64(len(push.Events)), Inserted: uint64(len(push.Events))})
		hdr, _ := proto.SignResponse(primPriv, env, 200, now, ans)
		for k, v := range hdr {
			w.Header()[k] = v
		}
		w.WriteHeader(200)
		_, _ = w.Write(ans)
	}))
	t.Cleanup(srv.Close)
	tgw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	pusher, err := agentobs.NewPusher(agentobs.PusherConfig{
		Gateway: tgw, Signer: signer, Primary: primPriv.Public().(ed25519.PublicKey), Cursors: cs,
		FlushInterval: 50 * time.Millisecond, MaxQueuePerTerminal: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	pctx, pcancel := context.WithCancel(context.Background())
	t.Cleanup(pcancel)
	go pusher.Run(pctx)

	cp := &adoptLiveCP{}
	sessionRef := hotreload.Session{
		JobID: "agent-adoptlive", LeaseEpoch: 3, Launch: "nonce-live",
		HerdrAddr: "a-adopt", CgroupScope: hotreload.ScopeHC,
		NativeSessionID: session, CursorTerminal: "a-adopt", CursorOffset: seekOffset,
		ConfigDir: cfgDir, JobDir: jobDir, ResultDir: resultDir,
		Tier: "l1", Engine: "claude",
		GrantInputs:           `{"engine":"claude","prompt_mode":"oneshot"}`,
		CheckpointTurnSeq:     2,
		LastCheckpointEventID: "n:aaaaaaaa:a-adopt:usage:msg-1:000000000000",
		SnapshotDigest:        "sha256:" + strings.Repeat("d", 64),
	}
	manifestPath := writeHandoverManifest(t, root, sessionRef)

	labels := launchLabels("agent-adoptlive", "3", "nonce-live")
	labels["spawn_terminal"] = "a-adopt"
	api := newDetachedHerdr(false, map[string]map[string]string{"a-adopt": labels})
	exec := newSettleExec(t, api, func(c *agentexec.Config) {
		c.HandoverPath = manifestPath
		c.Cursors = cs
		c.Pusher = pusher
		c.CheckpointPusher = cp
		c.BootID = strings.Repeat("a", 32)
		c.Node = "node-live"
	})

	je := proto.JobEpoch{JobID: "agent-adoptlive", LeaseEpoch: 3}
	rep, err := exec.Adopt(context.Background(), map[proto.JobEpoch]bool{je: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.AdoptedCount() != 1 || len(rep.Adopted) != 1 {
		t.Fatalf("adopt report = %+v", rep)
	}
	job := exec.AdoptedJob(je)
	if job == nil {
		t.Fatal("Adopt did not register a live Job in e.live")
	}
	if job.Phase() != proto.PhaseRunning {
		t.Fatalf("adopted job phase = %q, want running", job.Phase())
	}
	if exec.InFlight() < 1 {
		t.Fatal("adopted job not counted in InFlight/e.live")
	}

	// The seeked tailer must deliver exactly the four lines after the
	// persisted offset (msg-2..msg-5), never the two before it.
	waitAdoptUntil(t, 8*time.Second, "seek-resumed usage events", func() bool {
		gwMu.Lock()
		defer gwMu.Unlock()
		return len(gotIDs) >= 4
	})
	gwMu.Lock()
	seen := append([]string(nil), gotIDs...)
	gwMu.Unlock()
	for _, id := range seen {
		if strings.Contains(id, "msg-0") || strings.Contains(id, "msg-1") {
			t.Fatalf("seek from offset %d replayed a pre-cursor line: %s (all=%v)", seekOffset, id, seen)
		}
	}
	for i := 2; i <= 5; i++ {
		want := "msg-" + itoaTest(i)
		ok := false
		for _, id := range seen {
			if strings.Contains(id, want) {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("expected resumed event for %s in %v", want, seen)
		}
	}

	// The tail offset is persisted to the cursor store at the transcript end.
	waitAdoptUntil(t, 5*time.Second, "cursor offset persistence", func() bool {
		c, ok := cs.Get("a-adopt")
		return ok && c.TranscriptOffset == int64(len(initialBytes))
	})

	// Turn checkpoints continue the manifest TurnSeq: seeded 2 -> first
	// real boundary is TurnSeq 3 carrying the msg-2 event and the real ws.
	waitAdoptUntil(t, 8*time.Second, "turn checkpoints seq 3..6", func() bool {
		return len(cp.snapshot()) >= 4
	})
	calls := cp.snapshot()
	if calls[0].turnSeq != 3 || !strings.Contains(calls[0].sourceEvent, "msg-2") {
		t.Fatalf("first resumed checkpoint = %+v, want TurnSeq 3 / msg-2", calls[0])
	}
	if calls[0].workDir != wsDir {
		t.Fatalf("checkpoint workDir = %q, want %q", calls[0].workDir, wsDir)
	}
	for i, c := range calls {
		if c.turnSeq != uint64(3+i) {
			t.Fatalf("checkpoint seq order broken at %d: %+v (all=%+v)", i, c, calls)
		}
	}

	// Append two more turns while the adopted session is live: the loop
	// keeps following the transcript and checkpoints with seq 7,8.
	extra := adoptTranscriptLine(6) + adoptTranscriptLine(7)
	if f, err := os.OpenFile(transcript, os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
		t.Fatal(err)
	} else {
		if _, err := f.WriteString(extra); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	fullBytes := append(append([]byte(nil), initialBytes...), []byte(extra)...)
	waitAdoptUntil(t, 8*time.Second, "appended turns delivered", func() bool {
		gwMu.Lock()
		defer gwMu.Unlock()
		for _, id := range gotIDs {
			if strings.Contains(id, "msg-7") {
				return true
			}
		}
		return false
	})
	waitAdoptUntil(t, 8*time.Second, "checkpoints seq through 8", func() bool {
		cs2 := cp.snapshot()
		return len(cs2) >= 6 && cs2[len(cs2)-1].turnSeq == 8
	})
	waitAdoptUntil(t, 5*time.Second, "cursor offset at full size", func() bool {
		c, ok := cs.Get("a-adopt")
		return ok && c.TranscriptOffset == int64(len(fullBytes))
	})

	// A fresh handover manifest must persist the live checkpoint state and
	// the updated cursor (retry while the worker's last state update lands).
	var gotManifest *hotreload.Manifest
	waitAdoptUntil(t, 5*time.Second, "handover manifest checkpoint persistence", func() bool {
		m, err := exec.PrepareHandover(hotreload.ReasonSIGUSR2, "node-x", "boot-x")
		if err != nil {
			t.Fatal(err)
		}
		gotManifest = m
		return len(m.Sessions) == 1 && m.Sessions[0].CheckpointTurnSeq >= 8 &&
			m.Sessions[0].SnapshotDigest == "sha256:"+strings.Repeat("c", 64)
	})
	ms := gotManifest.Sessions[0]
	if ms.CursorOffset != int64(len(fullBytes)) {
		t.Fatalf("manifest CursorOffset = %d, want %d", ms.CursorOffset, len(fullBytes))
	}
	if ms.LastCheckpointEventID == "" || !strings.Contains(ms.LastCheckpointEventID, "msg-7") {
		t.Fatalf("manifest last checkpoint event = %q", ms.LastCheckpointEventID)
	}
	if ms.ConfigDir != cfgDir || ms.NativeSessionID != session || ms.JobDir != jobDir ||
		ms.ResultDir != resultDir || ms.Engine != "claude" || ms.GrantInputs == "" {
		t.Fatalf("manifest resume fields incomplete: %+v", ms)
	}
	if _, err := hotreload.ReadManifest(manifestPath); err != nil {
		t.Fatalf("persisted manifest unreadable: %v", err)
	}

	// The surviving pane ends on its own: the adopted Job drains, commits
	// its result and closes Done; Adopt never killed the pane.
	api.endPane("a-adopt")
	select {
	case <-job.Done():
	case <-time.After(15 * time.Second):
		t.Fatal("adopted job did not finish after the pane ended")
	}
	if killed := api.killedList(); len(killed) != 0 {
		t.Fatalf("adoption/supervision must not kill the pane, killed=%v", killed)
	}
	if exec.AdoptedJob(je) != nil {
		t.Fatal("completed adopted job was not forgotten from e.live")
	}
	// The result metadata was written into the lease result directory.
	if _, err := os.Stat(filepath.Join(resultDir, "meta.json")); err != nil {
		t.Fatalf("adopted job did not write result meta: %v", err)
	}
}
