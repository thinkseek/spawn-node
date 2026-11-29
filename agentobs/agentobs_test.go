package agentobs_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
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

type testSigner struct {
	priv   ed25519.PrivateKey
	nodeID string
	bootID string
	seq    atomic.Uint64
}

func newTestSigner(t *testing.T) *testSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &testSigner{
		priv:   priv,
		nodeID: proto.KeyID(pub),
		bootID: strings.Repeat("0", 15) + "1" + strings.Repeat("b", 16),
	}
}

func (s *testSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	seq := s.seq.Add(1)
	return proto.NewSignedRequest(s.priv, method, target, s.nodeID, s.bootID, seq, uint64(time.Now().UnixMilli()), body)
}

func TestEgressRedactionAndFederatedTerminalRejection(t *testing.T) {
	ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
		BootID:          strings.Repeat("a", 32),
		Terminal:        "t7",
		Engine:          "claude",
		NativeSessionID: "nat-1",
		Fidelity:        "session_enriched",
		Origins:         []string{"herdr_pty", "native_session"},
		EventKind:       "tool_started",
		Summary:         "export GH_TOKEN=ghp_0123456789abcdefghij012345 Authorization: Bearer sk-ant-secretkey1234567890",
		ObservedAtMs:    1700000000000,
		Metadata: json.RawMessage(`{
			"cmd": "psql postgres://user:pass@127.0.0.1/db",
			"nested": {"api_key": "should-hide", "note": "safe"}
		}`),
		Seq: 1,
	})
	if err != nil {
		t.Fatalf("BuildObservedEvent: %v", err)
	}
	if ev.Kind.Detail.ManagedSessionID != nil {
		t.Fatal("managed_session_id must be nil on node egress")
	}
	sum := *ev.Kind.Detail.Summary
	if strings.Contains(sum, "ghp_012345") || strings.Contains(sum, "sk-ant-") || !strings.Contains(sum, agentobs.Redacted) {
		t.Fatalf("secret leaked in summary: %q", sum)
	}
	meta := string(ev.Kind.Detail.Metadata)
	if strings.Contains(meta, "postgres://") || strings.Contains(meta, "should-hide") || !strings.Contains(meta, "safe") {
		t.Fatalf("metadata redaction mismatch: %s", meta)
	}

	if _, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
		BootID:    strings.Repeat("a", 32),
		Terminal:  "n252/t7",
		Fidelity:  "screen_only",
		EventKind: "output",
		Seq:       2,
	}); err == nil {
		t.Fatal("expected federated terminal n252/t7 to be rejected")
	}
}

func TestCursorStoreAtomicPersistenceAndTailTranscript(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, agentobs.CursorsFile)
	cs, err := agentobs.OpenCursorStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Advance("t7", agentobs.TerminalCursor{
		LatestKey:        "k-10",
		Seq:              10,
		TranscriptOffset: 256,
		UpdatedMs:        1700000000000,
	}); err != nil {
		t.Fatal(err)
	}
	cs2, err := agentobs.OpenCursorStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := cs2.Get("t7")
	if !ok || got.LatestKey != "k-10" || got.Seq != 10 || got.TranscriptOffset != 256 {
		t.Fatalf("reopened cursor mismatch: ok=%v got=%+v", ok, got)
	}

	// Incremental JSONL tail only returns complete newline-terminated lines.
	logPath := filepath.Join(dir, "session.jsonl")
	if err := os.WriteFile(logPath, []byte("{\"type\":\"turn\"}\n{\"partial\":"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, off, err := agentobs.TailTranscriptFile(logPath, 0, 0)
	if err != nil || len(lines) != 1 || off != int64(len("{\"type\":\"turn\"}\n")) {
		t.Fatalf("first tail = (%v, %d, %v)", lines, off, err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("true}\n")
	f.Close()
	lines2, off2, err := agentobs.TailTranscriptFile(logPath, off, 0)
	if err != nil || len(lines2) != 1 || lines2[0] != "{\"partial\":true}" || off2 <= off {
		t.Fatalf("second tail = (%v, %d, %v)", lines2, off2, err)
	}
}

func TestPusherBatchSplitBytesCapAndSignedCursorAdvance(t *testing.T) {
	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	primPub := primPriv.Public().(ed25519.PublicKey)
	signer := newTestSigner(t)

	var (
		mu       sync.Mutex
		batches  []proto.AgentEventsPush
		rawSizes []int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != proto.AgentEventsPath {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		push, err := proto.ParseAgentEventsPush(body)
		if err != nil {
			t.Fatalf("invalid push body (%d bytes): %v", len(body), err)
		}
		mu.Lock()
		batches = append(batches, push)
		rawSizes = append(rawSizes, len(body))
		mu.Unlock()

		env := proto.Envelope{
			NodeID: r.Header.Get(proto.HeaderNodeID),
			BootID: r.Header.Get(proto.HeaderNodeBoot),
		}
		seq, _ := proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		env.Seq = seq
		nowMs := uint64(time.Now().UnixMilli())
		ansBytes, _ := json.Marshal(proto.AgentEventsAnswer{
			V:               1,
			ServerTimeMs:    nowMs,
			TerminalAddress: "n252/" + push.Terminal,
			Received:        uint64(len(push.Events)),
			Inserted:        uint64(len(push.Events)),
		})
		hdr, _ := proto.SignResponse(primPriv, env, http.StatusOK, nowMs, ansBytes)
		for k, vals := range hdr {
			w.Header()[k] = vals
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ansBytes)
	}))
	defer srv.Close()

	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	cs, err := agentobs.OpenCursorStore(filepath.Join(t.TempDir(), agentobs.CursorsFile))
	if err != nil {
		t.Fatal(err)
	}
	pusher, err := agentobs.NewPusher(agentobs.PusherConfig{
		Gateway: gw,
		Signer:  signer,
		Primary: primPub,
		CellID:  "c0",
		Cursors: cs,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enqueue 255 entries so Pusher must split (> 200 events and > 220 KiB bytes).
	largeSummary := strings.Repeat("x", 1000)
	entries := make([]proto.AgentEventEntry, 255)
	for i := range entries {
		ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
			BootID:       signer.bootID,
			Terminal:     "t7",
			Fidelity:     "session_enriched",
			Origins:      []string{"native_session"},
			EventKind:    "assistant_delta",
			Summary:      fmt.Sprintf("item-%03d-%s", i, largeSummary),
			ObservedAtMs: 1700000000000 + int64(i),
			Seq:          uint64(i + 1),
		})
		if err != nil {
			t.Fatal(err)
		}
		entries[i] = ev
	}
	if err := pusher.Enqueue("t7", "session_enriched", "k-final", entries...); err != nil {
		t.Fatal(err)
	}
	if err := pusher.Enqueue("n252/t7", "screen_only", "k-bad", entries[0]); err == nil {
		t.Fatal("expected Enqueue to reject federated terminal n252/t7")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := pusher.FlushTerminal(ctx, "t7"); err != nil {
		t.Fatalf("FlushTerminal: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(batches) < 2 {
		t.Fatalf("expected >= 2 split batches, got %d", len(batches))
	}
	totalSeen := 0
	for i, b := range batches {
		if len(b.Events) > agentobs.MaxBatchEvents {
			t.Fatalf("batch %d exceeded MaxBatchEvents: %d", i, len(b.Events))
		}
		if rawSizes[i] > agentobs.MaxBatchBytes {
			t.Fatalf("batch %d exceeded MaxBatchBytes: %d", i, rawSizes[i])
		}
		totalSeen += len(b.Events)
	}
	if totalSeen != 255 {
		t.Fatalf("total pushed = %d, want 255", totalSeen)
	}
	cur, ok := cs.Get("t7")
	if !ok || cur.LatestKey != "k-final" {
		t.Fatalf("cursor not advanced after signed 200: ok=%v cur=%+v", ok, cur)
	}
}
