package result

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

// Signer makes envelope-signed requests from the boot's one seq.
type Signer interface {
	NewRequest(method, target string, body []byte) (*proto.SignedRequest, error)
}

// Submitter uploads finished results: every lease the table lists as
// finished and unacknowledged (lease_results_pending), including those a
// previous boot finished, until the gateway signs a 200 or fences it.
type Submitter struct {
	Gateway *transport.Gateway
	Signer  Signer
	Primary ed25519.PublicKey
	Leases  *leases.Manager
	// NoProgress abandons an upload that moved no byte for this long
	// (default 30 s).
	NoProgress time.Duration
	Logf       func(format string, a ...any)
	// Edge is told "completed" when a result is accepted.
	Edge func(edge string)
	// OnTelemetry is called outside locks when upload refusal or backoff counters change.
	OnTelemetry func()

	mu        sync.Mutex
	state     map[proto.JobEpoch]*subState
	telemetry transport.Counters
	wake      chan struct{}
	once      sync.Once
}

// TelemetrySnapshot returns a copy of accumulated result-upload telemetry.
func (s *Submitter) TelemetrySnapshot() transport.Counters {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.telemetry
}

func (s *Submitter) notifyTelemetry() {
	if s.OnTelemetry != nil {
		s.OnTelemetry()
	}
}

func (s *Submitter) recordTransportError() {
	s.mu.Lock()
	s.telemetry.TransportErrors++
	s.mu.Unlock()
	s.notifyTelemetry()
}

func (s *Submitter) recordUnsigned(status int) {
	s.mu.Lock()
	s.telemetry.UnsignedAnswers++
	s.telemetry.RecordTransientHTTP(status)
	s.mu.Unlock()
	s.notifyTelemetry()
}

func (s *Submitter) recordSignedTransient(status int) {
	s.mu.Lock()
	recorded := s.telemetry.RecordTransientHTTP(status)
	s.mu.Unlock()
	if recorded {
		s.notifyTelemetry()
	}
}

type subState struct {
	done     bool // signed 200, or never to be sent
	failures int
	next     time.Time
}

// Outcome of one upload.
type Outcome int

// Outcomes.
const (
	Accepted  Outcome = iota // signed 200
	Fenced                   // signed 409 lease_fenced: kept until GC, not advertised
	Retry                    // transport failure or a refusal that backs off
	Abandon                  // never to be sent as is (self-fenced, 400, 413)
	BeatFirst                // signed 409 beat_first: after the next beat
)

func (s *Submitter) init() {
	s.once.Do(func() {
		s.state = map[proto.JobEpoch]*subState{}
		s.wake = make(chan struct{}, 1)
		if s.Logf == nil {
			s.Logf = func(string, ...any) {}
		}
		if s.Edge == nil {
			s.Edge = func(string) {}
		}
	})
}

// Notify asks for a pass soon (a job finished, a beat was answered).
func (s *Submitter) Notify() {
	s.init()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run makes a pass at every notification and every 5 s until ctx ends.
func (s *Submitter) Run(ctx context.Context) {
	s.init()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		s.Pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-t.C:
		}
	}
}

// Pass tries every pending result that is due.
func (s *Submitter) Pass(ctx context.Context) {
	s.init()
	_, pending := s.Leases.Snapshot()
	now := time.Now()
	s.mu.Lock()
	listed := map[proto.JobEpoch]bool{}
	for _, je := range pending {
		listed[je] = true
	}
	for je := range s.state {
		if !listed[je] {
			delete(s.state, je) // acknowledged or fenced: forgotten
		}
	}
	s.mu.Unlock()
	for _, je := range pending {
		s.mu.Lock()
		st := s.state[je]
		if st == nil {
			st = &subState{}
			s.state[je] = st
		}
		due := !st.done && !now.Before(st.next)
		s.mu.Unlock()
		if !due || ctx.Err() != nil {
			continue
		}
		out, err := s.Submit(ctx, je)
		var backoffRecorded bool
		s.mu.Lock()
		switch out {
		case Accepted, Abandon:
			st.done = true
		case Fenced:
			st.done = true
		case BeatFirst:
			st.next = time.Time{} // the next pass follows the next beat
		case Retry:
			st.failures++
			d := transport.DefaultBackoffPolicy().Delay(st.failures-1, nil)
			st.next = time.Now().Add(d)
			s.telemetry.RecordBackoff(d)
			backoffRecorded = true
		}
		s.mu.Unlock()
		if backoffRecorded {
			s.notifyTelemetry()
		}
		if err != nil {
			s.Logf("result %s@%d: %v", je.JobID, je.LeaseEpoch, err)
		}
		switch out {
		case Accepted:
			s.Logf("result %s@%d: accepted", je.JobID, je.LeaseEpoch)
			s.Edge(proto.EdgeCompleted)
		case Fenced:
			s.Leases.ResultFenced(je)
			s.Edge(proto.EdgeSlotFree)
		case Abandon:
			reason := "abandoned"
			if err != nil {
				reason = err.Error()
			}
			s.Leases.AbandonResult(je, reason)
			s.Edge(proto.EdgeSlotFree)
		}
	}
}

// Submit uploads one result: the metadata line, '\n', then the log,
// streamed; the signature covers the metadata line only.
func (s *Submitter) Submit(ctx context.Context, je proto.JobEpoch) (Outcome, error) {
	dir := s.Leases.ResultDir(je.JobID, je.LeaseEpoch)
	meta, err := readMeta(dir)
	if err != nil {
		return Abandon, err
	}
	if HasJSONNUL(meta) {
		return Abandon, errors.New("meta.json contains NUL (incompatible with jsonb)")
	}
	var m struct {
		JobID      string `json:"job_id"`
		LeaseEpoch uint64 `json:"lease_epoch"`
		SelfFenced bool   `json:"self_fenced"`
		LogBytes   int64  `json:"log_bytes"`
		Return     *struct {
			BundleBytes int64 `json:"bundle_bytes"`
		} `json:"agent_return"`
	}
	if err := json.Unmarshal(meta, &m); err != nil {
		return Abandon, err
	}
	if m.JobID != je.JobID || m.LeaseEpoch != je.LeaseEpoch {
		return Abandon, errors.New("meta.json names another job")
	}
	if m.SelfFenced {
		return Abandon, errors.New("self-fenced: no result is sent (the epoch has moved)")
	}
	log, err := os.Open(filepath.Join(dir, "log"))
	if err != nil {
		return Abandon, err
	}
	defer log.Close()
	fi, err := log.Stat()
	if err != nil {
		return Abandon, err
	}
	if fi.Size() != m.LogBytes || fi.Size() > proto.MaxResultLog {
		return Abandon, fmt.Errorf("log is %d bytes, metadata says %d", fi.Size(), m.LogBytes)
	}
	// An agent's bundle follows the log: the meta line, the log, the
	// bundle (bundle_bytes of it; none when 0).
	parts := []io.Reader{bytes.NewReader(meta), bytes.NewReader([]byte{'\n'}), log}
	size := int64(len(meta)) + 1 + fi.Size()
	if m.Return != nil && m.Return.BundleBytes > 0 {
		bundle, err := os.Open(filepath.Join(dir, BundleFile))
		if err != nil {
			return Abandon, err
		}
		defer bundle.Close()
		bi, err := bundle.Stat()
		if err != nil {
			return Abandon, err
		}
		if bi.Size() != m.Return.BundleBytes || bi.Size() > proto.MaxResultBundle {
			return Abandon, fmt.Errorf("bundle is %d bytes, metadata says %d", bi.Size(), m.Return.BundleBytes)
		}
		parts = append(parts, bundle)
		size += bi.Size()
	}
	target := "/node/v1/jobs/" + je.JobID + "/result"
	req, err := s.Signer.NewRequest("POST", target, append(append([]byte(nil), meta...), '\n'))
	if err != nil {
		return Abandon, err
	}
	body := io.MultiReader(parts...)
	res, err := s.Gateway.PostStream(ctx, req, body, size, s.NoProgress, proto.MaxResponseBody)
	if err != nil {
		s.recordTransportError()
		return Retry, err
	}
	if res.Truncated {
		s.recordUnsigned(res.Status)
		return Retry, errors.New("answer over cap; believed nothing")
	}
	if _, err := proto.VerifyResponse(s.Primary, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		s.recordUnsigned(res.Status)
		return Retry, fmt.Errorf("status %d: %w; believed nothing", res.Status, err)
	}
	var ans struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(res.Body, &ans)
	switch {
	case res.Status == 200:
		return Accepted, nil
	case res.Status == 409 && ans.Error == "lease_fenced":
		return Fenced, errors.New("lease_fenced: kept until GC, no longer advertised")
	case res.Status == 409 && ans.Error == "beat_first":
		return BeatFirst, errors.New("beat_first")
	case res.Status == 400 || res.Status == 413:
		return Abandon, fmt.Errorf("signed refusal %d %s: not retried with the same bytes", res.Status, ans.Error)
	}
	s.recordSignedTransient(res.Status)
	return Retry, fmt.Errorf("signed refusal %d %s", res.Status, ans.Error)
}

func readMeta(dir string) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, MetaFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, proto.MaxResultMeta+1))
	if err != nil {
		return nil, err
	}
	if len(b) > proto.MaxResultMeta || bytes.IndexByte(b, '\n') >= 0 {
		return nil, errors.New("meta.json is not one line under 256 KiB")
	}
	return b, nil
}
