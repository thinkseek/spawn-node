package agentexec

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// reportSigner signs agent-events batches as the node does.
type reportSigner struct {
	priv ed25519.PrivateKey
	seq  uint64
}

func (s *reportSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	s.seq++
	pub := s.priv.Public().(ed25519.PublicKey)
	return proto.NewSignedRequest(s.priv, method, target, proto.KeyID(pub),
		strings.Repeat("a", 32), s.seq, uint64(time.Now().UnixMilli()), body)
}

// reportGateway is a signed 200 gateway recording each agent-events body.
type reportGateway struct {
	mu     sync.Mutex
	bodies [][]byte
}

func (g *reportGateway) server(t *testing.T, primary ed25519.PrivateKey) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, _ := io.ReadAll(r.Body)
		g.mu.Lock()
		g.bodies = append(g.bodies, buf)
		g.mu.Unlock()
		now := uint64(time.Now().UnixMilli())
		env := proto.Envelope{
			NodeID: r.Header.Get(proto.HeaderNodeID),
			BootID: r.Header.Get(proto.HeaderNodeBoot),
		}
		env.Seq, _ = proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		body := []byte(`{"v":1,"server_time_ms":` + strconv.FormatUint(now, 10) +
			`,"terminal_address":"n1/t1","received":1,"inserted":1}`)
		hdr, _ := proto.SignResponse(primary, env, http.StatusOK, now, body)
		for k, v := range hdr {
			w.Header()[k] = v
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
}

func (g *reportGateway) sent() [][]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([][]byte(nil), g.bodies...)
}

func reportPusher(t *testing.T, srv *httptest.Server, primary ed25519.PrivateKey, node ed25519.PrivateKey) *agentobs.Pusher {
	t.Helper()
	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	p, err := agentobs.NewPusher(agentobs.PusherConfig{
		Gateway: gw, Signer: &reportSigner{priv: node}, Primary: primary.Public().(ed25519.PublicKey),
		FlushInterval: time.Hour, Logf: func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestUsageReportWireFollowsTheNegotiation: a new node sends the report only
// once the gateway's signed answer advertises it; a rollback (the next
// answer without the feature) stops it; and the report never changes the
// six-member model_usage shape or its key.
func TestUsageReportWireFollowsTheNegotiation(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(rand.Reader)
	_, node, _ := ed25519.GenerateKey(rand.Reader)
	g := &reportGateway{}
	srv := g.server(t, primary)
	defer srv.Close()
	p := reportPusher(t, srv, primary, node)

	j := reportJob("agy", &r2{})
	j.localTerm = "t1"
	j.e.cfg.Pusher, j.e.cfg.BootID = p, "b00tb00t1234"
	j.ctx = context.Background()

	// Old gateway (no features): nothing is sent.
	j.emitUsageReport(j.usageReport(nil, ""))
	if got := g.sent(); len(got) != 0 {
		t.Fatalf("sent %d batches to a gateway that advertised nothing", len(got))
	}

	// New gateway: one report, for agy explicitly unavailable.
	p.SetUsageReportEnabled(true)
	j.emitUsageReport(j.usageReport(nil, ""))
	got := g.sent()
	if len(got) != 1 {
		t.Fatalf("sent %d batches, want 1", len(got))
	}
	var push proto.AgentEventsPush
	if err := json.Unmarshal(got[0], &push); err != nil {
		t.Fatal(err)
	}
	if len(push.Events) != 1 {
		t.Fatalf("events %d", len(push.Events))
	}
	ev := push.Events[0]
	if ev.Kind.Detail.EventKind != proto.UsageReportEventKind {
		t.Fatalf("event kind %q", ev.Kind.Detail.EventKind)
	}
	if !strings.Contains(string(ev.Kind.Detail.Metadata), `"no_native_usage"`) {
		t.Fatalf("metadata %s", ev.Kind.Detail.Metadata)
	}
	if strings.Contains(string(ev.Kind.Detail.Metadata), `"message_id"`) ||
		strings.Contains(string(ev.Kind.Detail.Metadata), `"input_tokens"`) {
		t.Fatalf("the report changed the six-member usage shape: %s", ev.Kind.Detail.Metadata)
	}
	firstKey := ev.SourceEventID

	// A re-send (duplicate delivery, a retry after a lost answer) keeps the
	// same key, so the gateway deduplicates it.
	j.emitUsageReport(j.usageReport(nil, ""))
	got = g.sent()
	if len(got) != 2 {
		t.Fatalf("sent %d batches, want 2", len(got))
	}
	var again proto.AgentEventsPush
	if err := json.Unmarshal(got[1], &again); err != nil {
		t.Fatal(err)
	}
	if again.Events[0].SourceEventID != firstKey {
		t.Fatalf("duplicate key %q, want %q", again.Events[0].SourceEventID, firstKey)
	}

	// Rollback: the gateway stops advertising; the node stops sending.
	p.SetUsageReportEnabled(false)
	j.emitUsageReport(j.usageReport(nil, ""))
	if got := g.sent(); len(got) != 2 {
		t.Fatalf("sent after rollback: %d batches", len(got))
	}
}
