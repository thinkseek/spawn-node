package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func startStubServer(t *testing.T, args []string) (startupSummary, func() int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	var stderr bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		code := run(ctx, args, strings.NewReader(""), pw, &stderr)
		_ = pw.Close()
		exitCh <- code
	}()

	lineCh := make(chan string, 1)
	readErrCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(pr)
		if sc.Scan() {
			lineCh <- sc.Text()
		} else {
			readErrCh <- sc.Err()
		}
		_, _ = io.Copy(io.Discard, pr)
	}()

	var line string
	select {
	case line = <-lineCh:
	case err := <-readErrCh:
		cancel()
		code := <-exitCh
		t.Fatalf("gwstub exited before startup line (code=%d err=%v): %s", code, err, stderr.String())
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for gwstub startup line: %s", stderr.String())
	}

	var sum startupSummary
	if err := json.Unmarshal([]byte(line), &sum); err != nil {
		cancel()
		<-exitCh
		t.Fatalf("parse startup summary %q: %v", line, err)
	}

	stop := func() int {
		cancel()
		code := <-exitCh
		if code != exitOK {
			t.Errorf("gwstub server exit=%d, stderr=%s", code, stderr.String())
		}
		return code
	}
	return sum, stop
}

func TestEndToEndServerAndProbeItems1To7(t *testing.T) {
	// Deterministic primary + node keys for test.
	primarySeedHex := strings.Repeat("20", 32)
	nodeSeedHex := strings.Repeat("11", 32)
	nodeKey, err := keyFromSeedHex(nodeSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	nodePubB64U := proto.B64U(nodeKey.Public().(ed25519.PublicKey))

	reqLogPath := filepath.Join(t.TempDir(), "gwstub-p3.jsonl")

	// Local unsigned HTTP 200 server for Item 7 negative control.
	negSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"v":1,"server_time_ms":1234567890}`))
	}))
	defer negSrv.Close()

	sum, stop := startStubServer(t, []string{
		"--listen", "127.0.0.1:0",
		"--primary-seed-hex", primarySeedHex,
		"--node-pubkey-b64u", nodePubB64U,
		"--p3-artifact-bytes", "65536",
		"--next-beat-ms", "50",
		"--request-log", reqLogPath,
	})
	defer stop()

	if sum.P3ArtifactSize != 65536 || !strings.HasPrefix(sum.P3ArtifactDigest, "sha256:") {
		t.Fatalf("unexpected startup summary: %+v", sum)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--probe",
		"--items", "1,2,3,4,5,6,7",
		"--gateway", "http://" + sum.Listen,
		"--primary-pubkey-b64u", sum.PrimaryPubkeyB64U,
		"--artifact-digest", sum.P3ArtifactDigest,
		"--node-seed-hex", nodeSeedHex,
		"--item1-uploads", "2",
		"--item1-bytes", "16384",
		"--item2-runs", "2",
		"--item3-runs", "3",
		"--item4-cycles", "2",
		"--item4-idle-secs", "1",
		"--item6-beats", "5",
		"--item6-interval-ms", "20",
		"--negative-url", negSrv.URL,
	}, strings.NewReader(""), &stdout, &stderr)

	if code != exitOK {
		t.Fatalf("probe exit=%d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}

	var report probeSummary
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal probe summary: %v\n%s", err, stdout.String())
	}
	if !report.Passed {
		t.Fatalf("probe summary passed=false: %s", stdout.String())
	}
	for _, k := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		it, ok := report.Items[k]
		if !ok || !it.Passed {
			t.Errorf("item %s failed or missing: %+v", k, it)
		}
	}

	// Verify request log recorded literal ':' (zero %3A) and Accept-Encoding: identity.
	logBytes, err := os.ReadFile(reqLogPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) == 0 {
		t.Fatal("request log is empty")
	}
	wantArtTarget := "/node/v1/artifacts/" + sum.P3ArtifactDigest
	artHits := 0
	for _, l := range lines {
		var e requestLogEntry
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("bad request log line %q: %v", l, err)
		}
		if e.AcceptEncoding != "identity" {
			t.Errorf("request log %s %s: accept_encoding=%q, want identity", e.Method, e.RawTarget, e.AcceptEncoding)
		}
		if strings.Contains(e.RawTarget, "%3A") || strings.Contains(e.RawTarget, "%3a") {
			t.Errorf("request log saw percent-encoded colon: %q", e.RawTarget)
		}
		if e.RawTarget == wantArtTarget && (e.Status == 200 || e.Status == 206) {
			artHits++
		}
	}
	if artHits < 3 {
		t.Errorf("expected at least 3 literal-colon artifact hits in request log, got %d", artHits)
	}
}

func TestPublicPrefixEnrollTokenAndUnsignedInjection(t *testing.T) {
	primarySeedHex := strings.Repeat("33", 32)
	primaryKey, err := keyFromSeedHex(primarySeedHex)
	if err != nil {
		t.Fatal(err)
	}
	primaryPub := primaryKey.Public().(ed25519.PublicKey)
	pinSum := sha256.Sum256(primaryPub)
	randPart := bytes.Repeat([]byte{0x42}, 32)
	token := "sne1." + proto.B64U(randPart) + "." + proto.B64U(pinSum[:16])

	tokFile := filepath.Join(t.TempDir(), "enroll.token")
	if err := os.WriteFile(tokFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify --enroll-token CLI arg is refused.
	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{"--enroll-token", "sne1.foo.bar"}, strings.NewReader(""), &out, &errBuf); code != exitUsage {
		t.Fatalf("--enroll-token exit=%d, want %d", code, exitUsage)
	}

	sum, stop := startStubServer(t, []string{
		"--listen", "127.0.0.1:0",
		"--public-prefix", "/spawn-gw",
		"--primary-seed-hex", primarySeedHex,
		"--enroll-token-file", tokFile,
		"--p3-artifact-bytes", "8192",
		"--next-beat-ms", "20",
		"--inject-unsigned-every", "2",
	})
	defer stop()

	// Non-matching path must return 404 with Cache-Control: no-store, no-transform.
	resp, err := http.Get("http://" + sum.Listen + "/node/v1/heartbeat")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("non-prefixed path status=%d, want 404", resp.StatusCode)
	}
	if !hasCacheControlTokens(resp.Header, "no-store", "no-transform") {
		t.Fatalf("404 Cache-Control=%q lacks no-store, no-transform", resp.Header.Get("Cache-Control"))
	}

	// Probe enrolls via --enroll-token-file through /spawn-gw prefix, verifies
	// item 5 passes and item 6 rejects the injected unsigned 200 answers.
	out.Reset()
	errBuf.Reset()
	code := run(context.Background(), []string{
		"--probe",
		"--items", "5,6",
		"--gateway", "http://" + sum.Listen + "/spawn-gw",
		"--artifact-digest", sum.P3ArtifactDigest,
		"--enroll-token-file", tokFile,
		"--item6-beats", "4",
		"--item6-interval-ms", "5",
	}, strings.NewReader(""), &out, &errBuf)
	if code != exitFailure {
		t.Fatalf("expected failure when 50%% of item6 beats are unsigned, got code=%d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}
	var report probeSummary
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, out.String())
	}
	if !report.Items["5"].Passed {
		t.Errorf("item 5 should pass under --public-prefix: %+v", report.Items["5"])
	}
	if report.Items["6"].Passed {
		t.Errorf("item 6 should fail with inject-unsigned-every=2: %+v", report.Items["6"])
	}
	if got := report.Items["6"].Metrics["unsigned_rejected"]; got != float64(2) {
		t.Errorf("item 6 unsigned_rejected=%v, want 2", got)
	}
	if got := report.Items["6"].Metrics["unsigned_accepted"]; got != float64(0) {
		t.Errorf("item 6 unsigned_accepted=%v, want 0", got)
	}
}

func TestParseSingleByteRange416(t *testing.T) {
	// Verify invalid/out-of-bounds ranges return false (416) and valid ranges return exact bounds.
	if s, e, ok := parseSingleByteRange("bytes=100-", 200); !ok || s != 100 || e != 199 {
		t.Errorf("bytes=100- on 200: got (%d,%d,%v)", s, e, ok)
	}
	if s, e, ok := parseSingleByteRange("bytes=0-0", 200); !ok || s != 0 || e != 0 {
		t.Errorf("bytes=0-0 on 200: got (%d,%d,%v)", s, e, ok)
	}
	if s, e, ok := parseSingleByteRange("bytes=0-999", 200); !ok || s != 0 || e != 199 {
		t.Errorf("bytes=0-999 on 200: got (%d,%d,%v)", s, e, ok)
	}
	for _, bad := range []string{"bytes=200-", "bytes=100-50", "bytes=-10", "bytes=0-abc", "bytes=0-1,2-3", "items=0-1"} {
		if _, _, ok := parseSingleByteRange(bad, 200); ok {
			t.Errorf("range %q unexpectedly accepted", bad)
		}
	}
}

func TestItem7NegativeControlRequiresHTTP200(t *testing.T) {
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv404.Close()

	srv200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"v":1,"server_time_ms":1234567890}`))
	}))
	defer srv200.Close()

	// 404 server must FAIL item 7 (proves nothing about unsigned HTTP 200 rejection).
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"--probe",
		"--items", "7",
		"--negative-url", srv404.URL,
	}, strings.NewReader(""), &out, &errBuf)
	if code != exitFailure {
		t.Fatalf("item 7 against 404 server exit=%d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFailure, out.String(), errBuf.String())
	}
	var rep404 probeSummary
	if err := json.Unmarshal(out.Bytes(), &rep404); err != nil {
		t.Fatalf("unmarshal 404 report: %v\n%s", err, out.String())
	}
	if rep404.Items["7"].Passed {
		t.Fatalf("item 7 unexpectedly passed against 404 server: %+v", rep404.Items["7"])
	}
	if got := rep404.Items["7"].Metrics["http_200_rejected"]; got != float64(0) {
		t.Errorf("404 server http_200_rejected=%v, want 0", got)
	}

	// Unsigned HTTP 200 server must PASS item 7 with all 5 200s rejected.
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{
		"--probe",
		"--items", "7",
		"--negative-url", srv200.URL,
	}, strings.NewReader(""), &out, &errBuf)
	if code != exitOK {
		t.Fatalf("item 7 against unsigned 200 server exit=%d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitOK, out.String(), errBuf.String())
	}
	var rep200 probeSummary
	if err := json.Unmarshal(out.Bytes(), &rep200); err != nil {
		t.Fatalf("unmarshal 200 report: %v\n%s", err, out.String())
	}
	if !rep200.Items["7"].Passed {
		t.Fatalf("item 7 failed against unsigned 200 server: %+v", rep200.Items["7"])
	}
	if got := rep200.Items["7"].Metrics["http_200_rejected"]; got != float64(5) {
		t.Errorf("200 server http_200_rejected=%v, want 5", got)
	}
}

func TestItem3Strict206AndOriginRequestLog(t *testing.T) {
	primarySeedHex := strings.Repeat("44", 32)
	primaryKey, err := keyFromSeedHex(primarySeedHex)
	if err != nil {
		t.Fatal(err)
	}
	primaryPubB64U := proto.B64U(primaryKey.Public().(ed25519.PublicKey))
	nodeSeedHex := strings.Repeat("55", 32)
	nodeKey, err := keyFromSeedHex(nodeSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	nodePubB64U := proto.B64U(nodeKey.Public().(ed25519.PublicKey))
	fakeDigest := "sha256:" + strings.Repeat("a", 64)

	// 1. Blanket-200 server must FAIL item 3.
	blanket200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer blanket200.Close()

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"--probe",
		"--items", "3",
		"--gateway", blanket200.URL,
		"--primary-pubkey-b64u", primaryPubB64U,
		"--artifact-digest", fakeDigest,
		"--node-seed-hex", nodeSeedHex,
		"--item3-runs", "3",
	}, strings.NewReader(""), &out, &errBuf)
	if code != exitFailure {
		t.Fatalf("item 3 against blanket-200 exit=%d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFailure, out.String(), errBuf.String())
	}
	var repBlanket probeSummary
	if err := json.Unmarshal(out.Bytes(), &repBlanket); err != nil {
		t.Fatalf("unmarshal blanket report: %v\n%s", err, out.String())
	}
	if repBlanket.Items["3"].Passed {
		t.Fatalf("item 3 unexpectedly passed against blanket-200 server: %+v", repBlanket.Items["3"])
	}
	if got := repBlanket.Items["3"].Metrics["origin_log_checked"]; got != false {
		t.Errorf("blanket-200 origin_log_checked=%v, want false", got)
	}

	// 2. Real gwstub with --public-prefix and --origin-request-log must PASS item 3.
	reqLogPath := filepath.Join(t.TempDir(), "origin-item3.jsonl")
	sum, stop := startStubServer(t, []string{
		"--listen", "127.0.0.1:0",
		"--public-prefix", "/spawn-gw",
		"--primary-seed-hex", primarySeedHex,
		"--node-pubkey-b64u", nodePubB64U,
		"--p3-artifact-bytes", "4096",
		"--request-log", reqLogPath,
	})
	defer stop()

	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{
		"--probe",
		"--items", "3",
		"--gateway", "http://" + sum.Listen + "/spawn-gw",
		"--primary-pubkey-b64u", sum.PrimaryPubkeyB64U,
		"--artifact-digest", sum.P3ArtifactDigest,
		"--node-seed-hex", nodeSeedHex,
		"--item3-runs", "3",
		"--origin-request-log", reqLogPath,
	}, strings.NewReader(""), &out, &errBuf)
	if code != exitOK {
		t.Fatalf("item 3 with --origin-request-log exit=%d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitOK, out.String(), errBuf.String())
	}
	var repOK probeSummary
	if err := json.Unmarshal(out.Bytes(), &repOK); err != nil {
		t.Fatalf("unmarshal ok report: %v\n%s", err, out.String())
	}
	if !repOK.Items["3"].Passed {
		t.Fatalf("item 3 failed with valid origin log: %+v", repOK.Items["3"])
	}
	if got := repOK.Items["3"].Metrics["origin_log_checked"]; got != true {
		t.Errorf("origin_log_checked=%v, want true", got)
	}
	if got := repOK.Items["3"].Metrics["origin_literal_hits"]; got != float64(3) {
		t.Errorf("origin_literal_hits=%v, want 3", got)
	}

	// 3. Origin log containing a %3A entry for the artifact path must FAIL item 3.
	badLogEntry, _ := json.Marshal(requestLogEntry{
		TsMs:           time.Now().UnixMilli(),
		Method:         "GET",
		RawTarget:      "/spawn-gw/node/v1/artifacts/" + strings.Replace(sum.P3ArtifactDigest, ":", "%3A", 1),
		Status:         http.StatusBadRequest,
		AcceptEncoding: "identity",
	})
	f, err := os.OpenFile(reqLogPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(badLogEntry, '\n')); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{
		"--probe",
		"--items", "3",
		"--gateway", "http://" + sum.Listen + "/spawn-gw",
		"--primary-pubkey-b64u", sum.PrimaryPubkeyB64U,
		"--artifact-digest", sum.P3ArtifactDigest,
		"--node-seed-hex", nodeSeedHex,
		"--item3-runs", "3",
		"--origin-request-log", reqLogPath,
	}, strings.NewReader(""), &out, &errBuf)
	if code != exitFailure {
		t.Fatalf("item 3 with %%3A in origin log exit=%d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFailure, out.String(), errBuf.String())
	}
	var repBadLog probeSummary
	if err := json.Unmarshal(out.Bytes(), &repBadLog); err != nil {
		t.Fatalf("unmarshal bad log report: %v\n%s", err, out.String())
	}
	if repBadLog.Items["3"].Passed {
		t.Fatalf("item 3 unexpectedly passed when origin log contained %%3A: %+v", repBadLog.Items["3"])
	}
	if got := repBadLog.Items["3"].Metrics["origin_log_checked"]; got != true {
		t.Errorf("origin_log_checked=%v, want true", got)
	}
	if got := repBadLog.Items["3"].Metrics["origin_encoded_colon_hits"]; got != float64(1) {
		t.Errorf("origin_encoded_colon_hits=%v, want 1", got)
	}
}
