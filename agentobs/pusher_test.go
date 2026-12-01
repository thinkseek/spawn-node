package agentobs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

type inflightSigner struct {
	priv ed25519.PrivateKey
	seq  uint64
}

func (s *inflightSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	s.seq++
	pub := s.priv.Public().(ed25519.PublicKey)
	return proto.NewSignedRequest(s.priv, method, target, proto.KeyID(pub), strings.Repeat("a", 32), s.seq, uint64(time.Now().UnixMilli()), body)
}

// Review round 12 (P2-5): usage evicted at the queue cap while the batch
// holding it is out is the batch's: a signed 200 for that batch delivered
// it (nothing lost); any other answer (a signed 503, no answer) loses it.
func TestPusherInFlightEvictedUsage(t *testing.T) {
	for _, answer := range []string{"200", "503", "no answer"} {
		t.Run(answer, func(t *testing.T) {
			_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
			_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
			signer := &inflightSigner{priv: nodePriv}
			arrived, release := make(chan struct{}), make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(arrived)
				<-release
				if answer == "no answer" {
					panic(http.ErrAbortHandler)
				}
				now := uint64(time.Now().UnixMilli())
				status, body := http.StatusOK, []byte(`{"v":1,"server_time_ms":`+strconv.FormatUint(now, 10)+`,"terminal_address":"n1/t1","received":2,"inserted":2}`)
				if answer == "503" {
					status, body = http.StatusServiceUnavailable, []byte(`{"error":"busy","server_time_ms":`+strconv.FormatUint(now, 10)+`}`)
				}
				env := proto.Envelope{NodeID: r.Header.Get(proto.HeaderNodeID), BootID: r.Header.Get(proto.HeaderNodeBoot)}
				env.Seq, _ = proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
				hdr, _ := proto.SignResponse(primPriv, env, status, now, body)
				for k, v := range hdr {
					w.Header()[k] = v
				}
				w.WriteHeader(status)
				_, _ = w.Write(body)
			}))
			defer srv.Close()
			gw, _ := transport.ParseGateway(srv.URL, srv.Client())
			p, err := NewPusher(PusherConfig{Gateway: gw, Signer: signer, Primary: primPriv.Public().(ed25519.PublicKey),
				MaxQueuePerTerminal: 2, FlushInterval: time.Hour, Logf: func(string, ...any) {}})
			if err != nil {
				t.Fatal(err)
			}
			usage := func(id string) {
				ev, err := BuildUsageEvent("b00tb00t", "t1", "claude", "s", UsageLine{proto.ModelUsage{MessageID: id, Model: "m", InputTokens: 1}, 1_793_771_172_345})
				if err != nil {
					t.Fatal(err)
				}
				if err := p.Enqueue("t1", UsageFidelity, ev.SourceEventID, ev); err != nil {
					t.Fatal(err)
				}
			}
			usage("msg_1")
			usage("msg_2")
			done := make(chan error, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			go func() { _, err := p.flushOneTerminal(ctx, "t1", true); done <- err }()
			<-arrived
			usage("msg_3")
			usage("msg_4") // evicts msg_1 and msg_2, both in the batch now out
			if lost := p.UsageLost("t1"); lost != 0 {
				t.Fatalf("in-flight usage counted lost before the answer: %d", lost)
			}
			close(release)
			err = <-done
			want := uint64(2)
			if answer == "200" {
				want = 0
				if err != nil {
					t.Fatal(err)
				}
			}
			if answer == "503" && (err == nil || !strings.Contains(err.Error(), "signed refusal 503")) {
				t.Fatalf("not a signed 503: %v", err)
			}
			if lost := p.UsageLost("t1"); lost != want {
				t.Fatalf("lost %d, want %d (flush %v)", lost, want, err)
			}
			if p.Pending("t1") != 2 {
				t.Fatalf("pending %d", p.Pending("t1"))
			}
		})
	}
}
