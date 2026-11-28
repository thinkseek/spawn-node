package result

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func TestTelemetryWriteReadAndOptionalMeta(t *testing.T) {
	dir := t.TempDir()
	want := Telemetry{
		WallMs: 421,
		Counters: transport.Counters{
			CASHits:           3,
			CASMisses:         1,
			BytesFetched:      8192,
			BytesDeduped:      24576,
			TransientRefusals: 2,
			Gateway502:        1,
			Gateway503:        1,
			BackoffEvents:     2,
			TotalBackoffMs:    1500,
		},
	}
	if err := WriteTelemetry(dir, want); err != nil {
		t.Fatalf("WriteTelemetry: %v", err)
	}
	got, err := ReadTelemetry(dir)
	if err != nil {
		t.Fatalf("ReadTelemetry: %v", err)
	}
	if got != want {
		t.Fatalf("ReadTelemetry = %+v, want %+v", got, want)
	}

	// Meta without Telemetry keeps omission guarantees; Meta with Telemetry stays ValidateJSON compliant.
	zero := 0
	logBytes := []byte("ok\n")
	plainLine, err := (Meta{
		JobID: "job-1", LeaseEpoch: 1, ExitCode: &zero, Seconds: 1,
		LogBytes: int64(len(logBytes)), LogSHA256: proto.SHA256Hex(logBytes),
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plainLine), `"telemetry"`) {
		t.Fatalf("unexpected telemetry field when nil: %s", plainLine)
	}

	withTelLine, err := (Meta{
		JobID: "job-1", LeaseEpoch: 1, ExitCode: &zero, Seconds: 1,
		LogBytes: int64(len(logBytes)), LogSHA256: proto.SHA256Hex(logBytes),
		Telemetry: &want,
	}).Marshal()
	if err != nil {
		t.Fatalf("Marshal with telemetry: %v", err)
	}
	var decoded Meta
	if err := json.Unmarshal(withTelLine, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Telemetry == nil || *decoded.Telemetry != want {
		t.Fatalf("round-tripped Telemetry = %+v, want %+v", decoded.Telemetry, want)
	}
}

func TestSubmitterUnsigned502503AndEqualJitter(t *testing.T) {
	_, nodeKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, primaryKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gw := fakegw.New(primaryKey)
	gw.AddNode(nodeKey.Public().(ed25519.PublicKey))

	var attempts atomic.Int64
	gw.OnResult = func(env proto.Envelope, meta, log []byte) fakegw.Reply {
		switch attempts.Add(1) {
		case 1:
			return fakegw.Reply{Status: http.StatusBadGateway, Body: []byte(`{"error":"bad_gw"}`), Unsigned: true}
		case 2:
			return fakegw.Reply{Status: http.StatusServiceUnavailable, Body: []byte(`{"error":"busy"}`), Unsigned: true}
		default:
			return gw.Ack(proto.Ack{NextBeatMs: 30_000, LeaseTTLS: 90})
		}
	}

	srv := httptest.NewServer(gw)
	defer srv.Close()
	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mgr, err := leases.Open(dir, filepath.Join(dir, "results"), leases.Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	je := proto.JobEpoch{JobID: "gate-submit-502-503", LeaseEpoch: 1}
	grant := &proto.Grant{JobID: je.JobID, LeaseEpoch: je.LeaseEpoch, Kind: "gate"}
	if err := mgr.Add(grant, gw.SignGrant([]byte(`{}`)), "00000000000000018796a5b4c3d2e1f0", nil, time.Now(), 90*time.Second); err != nil {
		t.Fatal(err)
	}
	mgr.MarkFinished(je, 0)

	logBytes := []byte("done\n")
	zero := 0
	metaBytes, err := (Meta{
		JobID: je.JobID, LeaseEpoch: je.LeaseEpoch, ExitCode: &zero, Seconds: 1,
		LogBytes: int64(len(logBytes)), LogSHA256: proto.SHA256Hex(logBytes),
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	resDir := mgr.ResultDir(je.JobID, je.LeaseEpoch)
	if err := os.MkdirAll(resDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resDir, MetaFile), metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resDir, "log"), logBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		telCalls atomic.Int64
		edges    []string
	)
	sub := &Submitter{
		Gateway:     g,
		Signer:      &fakegw.Signer{Key: nodeKey},
		Primary:     primaryKey.Public().(ed25519.PublicKey),
		Leases:      mgr,
		Logf:        t.Logf,
		Edge:        func(edge string) { edges = append(edges, edge) },
		OnTelemetry: func() { telCalls.Add(1) },
	}

	// Pass 1: hits unsigned 502 -> Retry with bounded Equal-Jitter [500ms, 1s].
	sub.Pass(context.Background())
	if _, pending := mgr.Snapshot(); len(pending) != 1 {
		t.Fatalf("expected lease still pending after unsigned 502, got %v", pending)
	}

	// Force next pass past the recorded backoff timestamp to avoid sleeping 1s in unit tests.
	sub.mu.Lock()
	st := sub.state[je]
	nextAfter1 := st.next
	st.next = time.Now().Add(-time.Millisecond)
	sub.mu.Unlock()
	if rem := time.Until(nextAfter1); rem <= 0 {
		t.Fatalf("expected positive backoff schedule after attempt 1, got %v", rem)
	}

	// Pass 2: hits unsigned 503 -> Retry with bounded Equal-Jitter [1s, 2s].
	sub.Pass(context.Background())
	sub.mu.Lock()
	st.next = time.Now().Add(-time.Millisecond)
	sub.mu.Unlock()

	// Pass 3: signed 200 Accepted.
	sub.Pass(context.Background())
	sub.mu.Lock()
	doneAfterAccept := st.done
	sub.mu.Unlock()
	if !doneAfterAccept {
		t.Fatal("expected subState.done == true after signed 200 Accepted")
	}
	if len(edges) != 1 || edges[0] != proto.EdgeCompleted {
		t.Fatalf("edges = %v, want [%s]", edges, proto.EdgeCompleted)
	}

	snap := sub.TelemetrySnapshot()
	if snap.Gateway502 != 1 || snap.Gateway503 != 1 || snap.TransientRefusals != 2 || snap.UnsignedAnswers != 2 {
		t.Fatalf("SubmitTelemetry = %+v", snap)
	}
	if snap.BackoffEvents != 2 || snap.TotalBackoffMs < 1500 || snap.TotalBackoffMs > 3000 {
		t.Fatalf("SubmitTelemetry backoff = %+v, want 2 events in [1500, 3000]ms", snap)
	}
	if telCalls.Load() < 4 {
		t.Fatalf("OnTelemetry callbacks = %d, want >= 4", telCalls.Load())
	}
}
