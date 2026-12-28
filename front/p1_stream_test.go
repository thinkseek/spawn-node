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
