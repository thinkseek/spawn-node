package agentobs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// stubGateway answers each push as answer says for the n-th (1-based):
// a status, and a channel it waits on first (nil: none).
type stubGateway struct {
	mu     sync.Mutex
	posts  int
	answer func(n int) (int, <-chan struct{})
	arrive chan int // each push's n, as it arrives
}

func (g *stubGateway) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.posts
}

func newStubPusher(t *testing.T, maxQ int, g *stubGateway) *Pusher {
	t.Helper()
	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	g.arrive = make(chan int, 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.posts++
		n := g.posts
		g.mu.Unlock()
		g.arrive <- n
		status, wait := g.answer(n)
		if wait != nil {
			<-wait
		}
		now := uint64(time.Now().UnixMilli())
		body := []byte(`{"v":1,"server_time_ms":` + strconv.FormatUint(now, 10) + `,"terminal_address":"n1/t1","received":1,"inserted":1}`)
		if status != http.StatusOK {
			body = []byte(`{"error":"bad","server_time_ms":` + strconv.FormatUint(now, 10) + `}`)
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
	t.Cleanup(srv.Close)
	gw, _ := transport.ParseGateway(srv.URL, srv.Client())
	p, err := NewPusher(PusherConfig{Gateway: gw, Signer: &inflightSigner{priv: nodePriv}, Primary: primPriv.Public().(ed25519.PublicKey),
		MaxQueuePerTerminal: maxQ, FlushInterval: time.Hour, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func usageEv(t *testing.T, id string) proto.AgentEventEntry {
	t.Helper()
	ev, err := BuildUsageEvent("b00tb00t", "t1", "claude", "s", UsageLine{proto.ModelUsage{MessageID: id, Model: "m", InputTokens: 1}, 1_793_771_172_345})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func screenEv(t *testing.T, seq uint64) proto.AgentEventEntry {
	t.Helper()
	ev, err := BuildObservedEvent(ObservationInput{BootID: "b00tb00t", Terminal: "t1", Fidelity: "screen_only", Origins: []string{"herdr_pty"},
		EventKind: "output_delta", Summary: "s", ObservedAtMs: 1_700_000_000_000 + int64(seq), Seq: seq})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// Review round 33 (P2-2): a flush waiting for the batch out that settles
// its target sends no batch after it: FlushThrough (all up to its id
// acknowledged) and FlushForUsageRoom (a protected slot free) return once
// that batch's 200 is in, another job's later event left queued, one push
// in all.
func TestFlushStopsOnceDoneWithoutAnotherPost(t *testing.T) {
	for _, which := range []string{"FlushThrough", "FlushForUsageRoom"} {
		t.Run(which, func(t *testing.T) {
			release := make(chan struct{})
			g := &stubGateway{answer: func(int) (int, <-chan struct{}) { return http.StatusOK, release }}
			p := newStubPusher(t, 2, g)
			a, ok, err := p.TryEnqueueUsage("t1", "", usageEv(t, "msg_a"))
			if !ok || err != nil {
				t.Fatal(ok, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			go func() { _, _ = p.flushOneTerminal(ctx, "t1", true, nil) }() // the batch out: msg_a
			<-g.arrive
			if _, ok, _ := p.TryEnqueueUsage("t1", "", usageEv(t, "msg_b")); !ok { // another job's, after the snapshot
				t.Fatal("msg_b not queued")
			}
			done := make(chan error, 1)
			go func() {
				if which == "FlushThrough" {
					done <- p.FlushThrough(ctx, "t1", a)
				} else {
					done <- p.FlushForUsageRoom(ctx, "t1", 2)
				}
			}()
			time.Sleep(50 * time.Millisecond)
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if n := g.count(); n != 1 || p.Pending("t1") != 1 || p.AckedID("t1") < a {
				t.Fatalf("%d pushes, %d pending, acked %d (want %d)", n, p.Pending("t1"), p.AckedID("t1"), a)
			}
		})
	}
}

// Review round 33 (P2-2): usage a plain Enqueue evicts from the batch out
// is settled only by that batch's answer: FlushThrough up to it waits for
// the answer, then UsageLost (no 200) or AckedID (a signed 200) says
// which.
func TestFlushThroughWaitsForEvictedInFlight(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			release := make(chan struct{})
			g := &stubGateway{answer: func(n int) (int, <-chan struct{}) {
				if n == 1 {
					return status, release
				}
				return http.StatusOK, nil
			}}
			p := newStubPusher(t, 2, g)
			for _, id := range []string{"msg_1", "msg_2"} {
				if err := p.Enqueue("t1", UsageFidelity, "", usageEv(t, id)); err != nil {
					t.Fatal(err)
				}
			}
			target := p.LastQueuedID("t1")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			go func() { _, _ = p.flushOneTerminal(ctx, "t1", true, nil) }()
			<-g.arrive
			for _, id := range []string{"msg_3", "msg_4"} { // evicts msg_1 and msg_2, both out
				if err := p.Enqueue("t1", UsageFidelity, "", usageEv(t, id)); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- p.FlushThrough(ctx, "t1", target) }()
			select {
			case err := <-done:
				t.Fatalf("settled before the batch's answer: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			lost, acked := p.UsageLost("t1"), p.AckedID("t1")
			if status == http.StatusOK && (lost != 0 || acked < target) || status != http.StatusOK && lost != 2 {
				t.Fatalf("lost %d, acked %d (target %d)", lost, acked, target)
			}
		})
	}
}

// Review round 33 (P2-4 of R32): a tracked, protected event is never
// evicted (a queue full of screen events gives way), its ack says its
// fate: true on the signed 200 of its batch, false when refused as
// poison (400); EnqueueKept reports an event evicted at once.
func TestTrackedEventAck(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusBadRequest} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			g := &stubGateway{answer: func(int) (int, <-chan struct{}) { return status, nil }}
			p := newStubPusher(t, 2, g)
			id, ack, ok, err := p.TryEnqueueProtected("t1", "control_only", "", screenEv(t, 1))
			if !ok || err != nil || id == 0 {
				t.Fatal(ok, err)
			}
			for i := range 3 {
				if err := p.Enqueue("t1", "screen_only", "", screenEv(t, uint64(i+2))); err != nil {
					t.Fatal(err)
				}
			}
			if p.PendingUsage("t1") != 1 || p.Pending("t1") != 2 {
				t.Fatalf("protected %d of %d", p.PendingUsage("t1"), p.Pending("t1"))
			}
			if _, _, ok, _ := p.TryEnqueueProtected("t1", "control_only", "", screenEv(t, 9)); !ok {
				t.Fatal("a second protected slot refused")
			}
			if kept, err := p.EnqueueKept("t1", "screen_only", "", screenEv(t, 10)); kept || err != nil {
				t.Fatalf("kept %v %v: the queue is all protected", kept, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = p.FlushThrough(ctx, "t1", id)
			select {
			case got := <-ack:
				if got != (status == http.StatusOK) {
					t.Fatalf("ack %v on %d", got, status)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no ack")
			}
		})
	}
}
