package coord

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/e2e"
)

func TestCoordBlindRelayE2EV2RoundTripAndStream(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	h, err := NewHandler(Config{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	srv := httptest.NewServer(h)
	defer srv.Close()

	_, senderPriv, _ := ed25519.GenerateKey(rand.Reader)
	senderID := e2e.KeyID(senderPriv.Public().(ed25519.PublicKey))
	_, respPriv, _ := ed25519.GenerateKey(rand.Reader)
	respID := e2e.KeyID(respPriv.Public().(ed25519.PublicKey))
	respXPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const chanID = "chan-alpha-1"

	pairPeer := func(peerID string, wantStatus int) {
		body, _ := json.Marshal(map[string]string{"peer_id": peerID})
		resp, err := http.Post(srv.URL+"/coord/v1/channels/"+chanID+"/pair", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != wantStatus {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("pair %s status = %d (%s), want %d", peerID, resp.StatusCode, b, wantStatus)
		}
	}
	pairPeer(senderID, http.StatusOK)
	pairPeer(respID, http.StatusOK)
	// Third peer must be rejected.
	_, thirdPub, _ := ed25519.GenerateKey(rand.Reader)
	pairPeer(e2e.KeyID(thirdPub), http.StatusForbidden)

	// Seal E2E request (plaintext never known to coord).
	const secretPrompt = "secret command: run build & check"
	reqEnv, shared, err := e2e.SealRequest(
		senderPriv, respID, respXPriv.PublicKey().Bytes(), 1, chanID, now.UnixMilli(), []byte(secretPrompt),
	)
	if err != nil {
		t.Fatal(err)
	}
	reqRaw, _ := json.Marshal(reqEnv)
	if bytes.Contains(reqRaw, []byte(secretPrompt)) {
		t.Fatal("sealed envelope must not contain plaintext")
	}

	sendResp, err := http.Post(srv.URL+"/coord/v1/channels/"+chanID+"/send", "application/json", bytes.NewReader(reqRaw))
	if err != nil {
		t.Fatal(err)
	}
	sendResp.Body.Close()
	if sendResp.StatusCode != http.StatusAccepted {
		t.Fatalf("send request status = %d, want 202", sendResp.StatusCode)
	}

	// Responder pulls ciphertext via /recv and opens using X25519 + Ed25519 + HKDF + AES-GCM.
	recvResp, err := http.Get(srv.URL + "/coord/v1/channels/" + chanID + "/recv?peer=" + respID)
	if err != nil {
		t.Fatal(err)
	}
	var recvOut struct {
		Envelopes []json.RawMessage `json:"envelopes"`
	}
	if err := json.NewDecoder(recvResp.Body).Decode(&recvOut); err != nil {
		t.Fatal(err)
	}
	recvResp.Body.Close()
	if len(recvOut.Envelopes) != 1 {
		t.Fatalf("recv got %d envelopes, want 1", len(recvOut.Envelopes))
	}
	var gotReq e2e.RequestEnvelope
	if err := json.Unmarshal(recvOut.Envelopes[0], &gotReq); err != nil {
		t.Fatal(err)
	}
	plain, respShared, err := e2e.OpenRequest(gotReq, respXPriv, e2e.OpenOptions{
		NowMs:       now.UnixMilli(),
		Replay:      e2e.NewReplayCache(),
		ResponderID: respID,
	})
	if err != nil || string(plain) != secretPrompt {
		t.Fatalf("responder OpenRequest failed: %v (plain=%q)", err, plain)
	}

	// Test SSE /stream delivery for the encrypted reply envelope.
	sseResp, err := http.Get(srv.URL + "/coord/v1/channels/" + chanID + "/stream?peer=" + senderID)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE stream status = %d", sseResp.StatusCode)
	}
	const replySecret = "confidential exit=0 output"
	replyEnv, err := e2e.SealReply(gotReq, respShared, []byte(replySecret))
	if err != nil {
		t.Fatal(err)
	}
	replyRaw, _ := json.Marshal(replyEnv)
	rSend, err := http.Post(srv.URL+"/coord/v1/channels/"+chanID+"/send", "application/json", bytes.NewReader(replyRaw))
	if err != nil {
		t.Fatal(err)
	}
	rSend.Body.Close()
	if rSend.StatusCode != http.StatusAccepted {
		t.Fatalf("send reply status = %d", rSend.StatusCode)
	}

	reader := bufio.NewReader(sseResp.Body)
	var dataLine string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE: %v", err)
		}
		if strings.HasPrefix(line, "data: ") {
			dataLine = strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			break
		}
	}
	var gotReply e2e.ReplyEnvelope
	if err := json.Unmarshal([]byte(dataLine), &gotReply); err != nil {
		t.Fatal(err)
	}
	gotReplyPlain, err := e2e.OpenReply(reqEnv, gotReply, shared)
	if err != nil || string(gotReplyPlain) != replySecret {
		t.Fatalf("sender OpenReply failed: %v (%q)", err, gotReplyPlain)
	}
}

func TestCoordSizeRateTTLEnforcementAndSecurityGuards(t *testing.T) {
	if err := CheckZeroDatabaseEnv([]string{"SPAWN_DATABASE_URL=postgres://secret"}); err == nil {
		t.Fatal("expected zero-DB env failure")
	}
	if IsLoopbackListenAddr("0.0.0.0:8792") || IsLoopbackListenAddr(":8792") {
		t.Fatal("0.0.0.0 and :8792 must not be loopback")
	}
	if err := ListenAndServe(context.Background(), Config{ListenAddr: "0.0.0.0:8792"}); err == nil {
		t.Fatal("expected non-loopback startup refusal without SPAWN_COORD_TOKEN")
	}

	var mu sync.Mutex
	curNow := time.Unix(1_795_600_000, 0)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}
	advance := func(d time.Duration) {
		mu.Lock()
		curNow = curNow.Add(d)
		mu.Unlock()
	}

	h, err := NewHandler(Config{
		CoordToken:       "coord-secret-1",
		MaxEnvelopeBytes: 512,
		EnvelopeTTL:      5 * time.Second,
		ChannelTTL:       20 * time.Second,
		RatePerSec:       1,
		RateBurst:        2,
		Clock:            clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Bearer token required.
	unauth, _ := http.Get(srv.URL + "/coord/v1/health")
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /health = %d, want 401", unauth.StatusCode)
	}

	doReq := func(method, path string, body []byte) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer coord-secret-1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	peerA := strings.Repeat("a", 64)
	peerB := strings.Repeat("b", 64)
	for _, p := range []string{peerA, peerB} {
		b, _ := json.Marshal(map[string]string{"peer_id": p})
		r := doReq(http.MethodPost, "/coord/v1/channels/c1/pair", b)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("pair %s = %d", p, r.StatusCode)
		}
	}

	mkEnv := func(padLen int) []byte {
		nowMs := clock().UnixMilli()
		b, _ := json.Marshal(map[string]any{
			"v":          requestVersion,
			"from":       peerA,
			"to":         peerB,
			"channel_id": "c1",
			"at_ms":      nowMs,
			"ct":         e2e.EncodeB64U(bytes.Repeat([]byte("x"), padLen)),
		})
		return b
	}

	// 1. Envelope size limit -> 413.
	big := mkEnv(600)
	rBig := doReq(http.MethodPost, "/coord/v1/channels/c1/send", big)
	rBig.Body.Close()
	if rBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized envelope = %d, want 413", rBig.StatusCode)
	}

	// 2. Burst of 2 passes, 3rd hits rate limit -> 429.
	for i := 0; i < 2; i++ {
		r := doReq(http.MethodPost, "/coord/v1/channels/c1/send", mkEnv(16))
		r.Body.Close()
		if r.StatusCode != http.StatusAccepted {
			t.Fatalf("burst %d = %d, want 202", i, r.StatusCode)
		}
	}
	rLim := doReq(http.MethodPost, "/coord/v1/channels/c1/send", mkEnv(16))
	rLim.Body.Close()
	if rLim.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rate-limited send = %d, want 429", rLim.StatusCode)
	}

	// 3. Envelope TTL expiry drops unread queued messages.
	advance(6 * time.Second)
	h.SweepExpired()
	rRecv := doReq(http.MethodGet, fmt.Sprintf("/coord/v1/channels/c1/recv?peer=%s", peerB), nil)
	var out struct {
		Envelopes []json.RawMessage `json:"envelopes"`
	}
	_ = json.NewDecoder(rRecv.Body).Decode(&out)
	rRecv.Body.Close()
	if len(out.Envelopes) != 0 {
		t.Fatalf("expected 0 envelopes after EnvelopeTTL, got %d", len(out.Envelopes))
	}

	// 4. Channel TTL expiry removes idle channel completely.
	advance(25 * time.Second)
	h.SweepExpired()
	rGone := doReq(http.MethodGet, fmt.Sprintf("/coord/v1/channels/c1/recv?peer=%s", peerB), nil)
	rGone.Body.Close()
	if rGone.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on expired channel, got %d", rGone.StatusCode)
	}
}

func TestCoordGracefulShutdownDrainsWaitersAndRejectsNew(t *testing.T) {
	baseG := runtime.NumGoroutine()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- ListenAndServe(ctx, Config{
			ListenAddr:      addr,
			ShutdownTimeout: 3 * time.Second,
			Clock:           time.Now,
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-serveErr:
			t.Fatalf("coord exited early: %v", err)
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	newClient := func() *http.Client {
		return &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	}

	_, p1, _ := ed25519.GenerateKey(rand.Reader)
	peer1 := e2e.KeyID(p1.Public().(ed25519.PublicKey))
	pairBody, _ := json.Marshal(map[string]string{"peer_id": peer1})
	rp, err := newClient().Post("http://"+addr+"/coord/v1/channels/drain-c1/pair", "application/json", bytes.NewReader(pairBody))
	if err != nil {
		t.Fatal(err)
	}
	rp.Body.Close()
	if rp.StatusCode != http.StatusOK {
		t.Fatalf("pair status = %d", rp.StatusCode)
	}

	// Open a long-poll /recv waiter and an SSE /stream client; shutdown should drain both cleanly.
	recvDone := make(chan int, 1)
	go func() {
		resp, err := newClient().Get(fmt.Sprintf("http://%s/coord/v1/channels/drain-c1/recv?peer=%s&wait_ms=10000", addr, peer1))
		if err != nil {
			recvDone <- -1
			return
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		recvDone <- resp.StatusCode
	}()

	sseResp, err := newClient().Get(fmt.Sprintf("http://%s/coord/v1/channels/drain-c1/stream?peer=%s", addr, peer1))
	if err != nil {
		t.Fatal(err)
	}
	sseDone := make(chan struct{})
	go func() {
		_, _ = io.ReadAll(sseResp.Body)
		_ = sseResp.Body.Close()
		close(sseDone)
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case code := <-recvDone:
		if code != http.StatusOK {
			t.Fatalf("long-poll /recv during shutdown = %d, want 200", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("long-poll /recv did not drain on shutdown")
	}
	select {
	case <-sseDone:
	case <-time.After(3 * time.Second):
		t.Fatal("coord /stream did not close on shutdown")
	}
	if err := <-serveErr; err != nil {
		t.Fatalf("coord ListenAndServe returned error: %v", err)
	}
	if _, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
		t.Fatal("coord listener still reachable after shutdown")
	}
	gDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(gDeadline) {
		runtime.GC()
		runtime.Gosched()
		if runtime.NumGoroutine() <= baseG {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if runtime.NumGoroutine() > baseG {
		t.Fatalf("goroutine leak after coord shutdown: got %d, baseline %d", runtime.NumGoroutine(), baseG)
	}
}

func TestCoordCloseRaceWithRecvAndStream(t *testing.T) {
	peerA := strings.Repeat("a", 64)
	pairBody, _ := json.Marshal(map[string]string{"peer_id": peerA})

	for iter := 0; iter < 20; iter++ {
		h, err := NewHandler(Config{Clock: time.Now})
		if err != nil {
			t.Fatal(err)
		}
		recPair := httptest.NewRecorder()
		h.ServeHTTP(recPair, httptest.NewRequest(http.MethodPost, "/coord/v1/channels/race-ch/pair", bytes.NewReader(pairBody)))
		if recPair.Code != http.StatusOK {
			t.Fatalf("pair = %d", recPair.Code)
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 4; i++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/coord/v1/channels/race-ch/recv?peer="+peerA+"&wait_ms=200", nil))
			}()
			go func() {
				defer wg.Done()
				<-start
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/coord/v1/channels/race-ch/stream?peer="+peerA, nil))
			}()
		}
		close(start)
		h.Close()
		wg.Wait()

		// Direct post-Close calls must not panic on nil waiters/sseSubs maps.
		recRecv := httptest.NewRecorder()
		h.ServeHTTP(recRecv, httptest.NewRequest(http.MethodGet, "/coord/v1/channels/race-ch/recv?peer="+peerA+"&wait_ms=100", nil))
		if recRecv.Code != http.StatusOK {
			t.Fatalf("post-Close recv = %d, want 200", recRecv.Code)
		}
		recStream := httptest.NewRecorder()
		h.ServeHTTP(recStream, httptest.NewRequest(http.MethodGet, "/coord/v1/channels/race-ch/stream?peer="+peerA, nil))
		if recStream.Code != http.StatusServiceUnavailable {
			t.Fatalf("post-Close stream = %d, want 503", recStream.Code)
		}
	}
}

func TestCoordExpireQueueClearsTrailingPayloads(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	peer := strings.Repeat("a", 64)
	backing := []queuedEnvelope{
		{raw: json.RawMessage(`{"expired":1}`), expiresAt: now.Add(-time.Second)},
		{raw: json.RawMessage(`{"live":2}`), expiresAt: now.Add(time.Minute)},
		{raw: json.RawMessage(`{"expired":3}`), expiresAt: now.Add(-time.Second)},
	}
	ch := &channelState{
		queues: map[string][]queuedEnvelope{peer: backing},
	}
	kept := expireQueueLocked(ch, peer, now)
	if len(kept) != 1 || string(kept[0].raw) != `{"live":2}` {
		t.Fatalf("kept = %+v", kept)
	}
	if backing[1].raw != nil || backing[2].raw != nil {
		t.Fatalf("trailing backing slots were not cleared for GC: %+v", backing[1:])
	}
}

func TestCoordRateBucketCapAndPruneCooldown(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	h, err := NewHandler(Config{Clock: func() time.Time { return now }, RatePerSec: 1, RateBurst: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	h.mu.Lock()
	// Fill to rateMaxBuckets with freshly used (non-full) buckets.
	for i := 0; i < rateMaxBuckets; i++ {
		h.buckets[fmt.Sprintf("k-%d", i)] = rateBucket{tokens: 0, at: now}
	}
	// First call triggers prune (finds nothing full) and rejects new key due to cap.
	if h.allowRateLocked("brand-new", now) {
		h.mu.Unlock()
		t.Fatal("expected refusal when buckets at rateMaxBuckets")
	}
	firstPrune := h.lastPrune
	if !firstPrune.Equal(now) {
		h.mu.Unlock()
		t.Fatalf("lastPrune = %v, want %v", firstPrune, now)
	}
	// Within cooldown, prune must not re-run even if buckets refilled slightly earlier.
	now2 := now.Add(500 * time.Millisecond)
	if h.allowRateLocked("brand-new-2", now2) {
		h.mu.Unlock()
		t.Fatal("expected refusal during prune cooldown")
	}
	if !h.lastPrune.Equal(firstPrune) {
		h.mu.Unlock()
		t.Fatalf("prune ran before cooldown elapsed: lastPrune=%v", h.lastPrune)
	}
	// After cooldown AND full refill, prune clears stale buckets and allows new key.
	now3 := now.Add(3 * time.Second)
	if !h.allowRateLocked("brand-new-3", now3) {
		h.mu.Unlock()
		t.Fatal("expected allow after cooldown and bucket refill")
	}
	if len(h.buckets) != 1 {
		h.mu.Unlock()
		t.Fatalf("expected stale buckets pruned, len=%d", len(h.buckets))
	}
	h.mu.Unlock()
}
