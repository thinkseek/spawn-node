package front

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestStreamConsumeOnceHealthClassification(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"immediate 200 EOF", "", false},
		{"delivered event", `{"type":"hb","latest_id":7}` + "\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			hub := NewStreamHub(nil, nil)
			hub.client = srv.Client()
			healthy, err := hub.consumeOnce(context.Background(), srv.URL)
			if healthy != tc.want || (!tc.want && err == nil) {
				t.Fatalf("healthy=%v err=%v want=%v", healthy, err, tc.want)
			}
		})
	}
}

type emptyRT struct{ calls atomic.Int32 }

func (r *emptyRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r.calls.Add(1)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(nil)), Request: req}, nil
}

func TestStreamHubBackoffNotResetOn200ThenEOF(t *testing.T) {
	rt := &emptyRT{}
	hub := NewStreamHub(nil, nil)
	hub.client = &http.Client{Transport: rt}
	ctx, cancel := context.WithTimeout(context.Background(), 650*time.Millisecond)
	defer cancel()
	hub.Run(ctx)
	if got := rt.calls.Load(); got < 1 || got > 2 {
		t.Fatalf("attempts in 650ms = %d, want 1..2", got)
	}
}

// A timestamp regression resets the ring once and lowers lastRecorded to
// the regressed timestamp; the events after it must not trigger a second
// reset storm or leave only one ring event.
func TestStreamHubTimestampRegressionResetsOnce(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	sub := &sseSubscriber{ch: make(chan []byte, 8)}
	hub.mu.Lock()
	hub.subscribers[sub] = struct{}{}
	hub.mu.Unlock()
	take := func() [][]byte {
		var out [][]byte
		for {
			select {
			case b := <-sub.ch:
				out = append(out, b)
			default:
				return out
			}
		}
	}
	event := func(id uint64, rec int64) {
		hub.IngestMessage(upstreamMsg{Type: "event", ID: id, EventName: "e", RecordedAtMs: rec})
	}
	event(1, 1000)
	if got := take(); len(got) != 1 || bytes.Contains(got[0], []byte("event: resync")) {
		t.Fatalf("event 1 frames = %d, want one event", len(got))
	}
	event(2, 900)
	got := take()
	resyncs := 0
	for _, f := range got {
		if bytes.Contains(f, []byte("event: resync")) {
			resyncs++
		}
	}
	if resyncs != 1 {
		t.Fatalf("event 2 resyncs = %d, want 1", resyncs)
	}
	event(3, 950)
	got = take()
	if len(got) != 1 || bytes.Contains(got[0], []byte("event: resync")) {
		t.Fatalf("event 3 triggered another resync or wrong fanout: %d frames", len(got))
	}
	if hub.RingLen() != 2 {
		t.Fatalf("RingLen = %d, want 2", hub.RingLen())
	}
}
