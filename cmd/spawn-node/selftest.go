package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/mirror"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/sandbox"
	nodesync "github.com/thinkseek/spawn-node/sync"
	"github.com/thinkseek/spawn-node/watchdog"
)

func init() {
	commands["selftest"] = cmdSelftest
	extraUsage = append(extraUsage, selftestUsage)
}

const selftestUsage = `
  spawn-node selftest [--json] [--timeout <dur>]
      Run deterministic offline loopback self-tests of core Network Agent Runtime
      invariants (CAS singleflight dedup, bulk/heartbeat transport isolation,
      *artifacts.Error wrapping fidelity, and multi-repo warm_bases).
`

type selftestStatus string

const (
	selftestPass selftestStatus = "pass"
	selftestFail selftestStatus = "fail"
)

type selftestCheck struct {
	Name       string         `json:"name"`
	Status     selftestStatus `json:"status"`
	OK         bool           `json:"ok"`
	DurationMs int64          `json:"duration_ms"`
	Metrics    map[string]any `json:"metrics,omitempty"`
	Error      string         `json:"error,omitempty"`
}

type selftestReport struct {
	OK         bool            `json:"ok"`
	Status     selftestStatus  `json:"status"`
	DurationMs int64           `json:"duration_ms"`
	Checks     []selftestCheck `json:"checks"`
}

func cmdSelftest(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	asJSON := fs.Bool("json", false, "emit JSON report")
	timeout := fs.Duration("timeout", 30*time.Second, "overall timeout for all self-test checks")
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stdout, "usage:"+selftestUsage+"\nflags:\n")
		fs.SetOutput(stdout)
		fs.PrintDefaults()
		return exitOK
	case err != nil:
		return exitUsage
	case fs.NArg() != 0:
		fmt.Fprintln(stderr, "spawn-node selftest: unexpected positional arguments")
		return exitUsage
	case *timeout <= 0:
		fmt.Fprintln(stderr, "spawn-node selftest: --timeout must be positive")
		return exitUsage
	}

	root, err := os.MkdirTemp("", "spawn-node-selftest-*")
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node selftest:", err)
		return exitFailure
	}
	defer func() {
		_ = cas.RemoveTree(root)
		_ = os.RemoveAll(root)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	rep := runSelftestSuite(ctx, root)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, "spawn-node selftest:", err)
			return exitFailure
		}
	} else {
		writeSelftestText(stdout, rep)
	}
	if !rep.OK {
		return exitFailure
	}
	return exitOK
}

func runSelftestSuite(ctx context.Context, root string) selftestReport {
	start := time.Now()
	specs := []struct {
		name string
		fn   func(context.Context, string) (map[string]any, error)
	}{
		{"cas_singleflight_dedup", checkCASSingleflightDedup},
		{"transport_isolation", checkTransportIsolation},
		{"error_wrapping_fidelity", checkErrorWrappingFidelity},
		{"multi_repo_warm_bases", checkMultiRepoWarmBases},
	}
	rep := selftestReport{
		OK:     true,
		Status: selftestPass,
		Checks: make([]selftestCheck, 0, len(specs)),
	}
	for _, sp := range specs {
		cStart := time.Now()
		subRoot := filepath.Join(root, sp.name)
		var metrics map[string]any
		err := os.MkdirAll(subRoot, 0o700)
		if err == nil {
			metrics, err = sp.fn(ctx, subRoot)
		}
		chk := selftestCheck{
			Name:       sp.name,
			Status:     selftestPass,
			OK:         err == nil,
			DurationMs: time.Since(cStart).Milliseconds(),
			Metrics:    metrics,
		}
		if err != nil {
			chk.Status = selftestFail
			chk.Error = err.Error()
			rep.OK = false
			rep.Status = selftestFail
		}
		rep.Checks = append(rep.Checks, chk)
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep
}

func writeSelftestText(w io.Writer, rep selftestReport) {
	fmt.Fprintf(w, "selftest: ok=%t status=%s duration_ms=%d checks=%d\n",
		rep.OK, rep.Status, rep.DurationMs, len(rep.Checks))
	for _, c := range rep.Checks {
		tag := "PASS"
		if !c.OK {
			tag = "FAIL"
		}
		fmt.Fprintf(w, "  [%s] %s (%dms)", tag, c.Name, c.DurationMs)
		if len(c.Metrics) > 0 {
			keys := make([]string, 0, len(c.Metrics))
			for k := range c.Metrics {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(w, " %s=%v", k, c.Metrics[k])
			}
		}
		if c.Error != "" {
			fmt.Fprintf(w, " error=%q", c.Error)
		}
		fmt.Fprintln(w)
	}
}

func selftestKeys(seedByte byte) (primaryPriv, nodePriv ed25519.PrivateKey) {
	var pSeed, nSeed [ed25519.SeedSize]byte
	for i := range pSeed {
		pSeed[i] = seedByte + byte(i)
		nSeed[i] = seedByte + 0x40 + byte(i)
	}
	return ed25519.NewKeyFromSeed(pSeed[:]), ed25519.NewKeyFromSeed(nSeed[:])
}

func deterministicPayload(size int, salt byte) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i*17 + i/251 + int(salt))
	}
	return b
}

// pipeGateway bridges transport.Gateway and fakegw.Gateway over in-memory
// net.Pipe connections so selftest exercises full HTTP/1.1 framing, transport
// pooling, and Ed25519 signatures without opening any listening socket.
type pipeGateway struct {
	handler http.Handler
	baseCtx context.Context
	cancel  context.CancelFunc

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

type pipeResponseWriter struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func (w *pipeResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *pipeResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *pipeResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.buf.Write(p)
}

func newSelftestGateway(ctx context.Context, gw *fakegw.Gateway, maxConns int) (*transport.Gateway, func(), error) {
	pCtx, pCancel := context.WithCancel(ctx)
	pg := &pipeGateway{
		handler: gw,
		baseCtx: pCtx,
		cancel:  pCancel,
		conns:   make(map[net.Conn]struct{}),
	}
	tr := &http.Transport{
		DialContext:         pg.dialContext,
		MaxIdleConns:        maxConns * 2,
		MaxIdleConnsPerHost: maxConns,
		MaxConnsPerHost:     maxConns,
		ForceAttemptHTTP2:   false,
		DisableCompression:  true,
		IdleConnTimeout:     30 * time.Second,
	}
	client := &http.Client{Transport: tr}
	tg, err := transport.ParseGateway("http://127.0.0.1", client)
	if err != nil {
		pg.close()
		return nil, nil, err
	}
	return tg, func() {
		client.CloseIdleConnections()
		pg.close()
	}, nil
}

func (p *pipeGateway) dialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := p.baseCtx.Err(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cConn, sConn := net.Pipe()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = cConn.Close()
		_ = sConn.Close()
		return nil, net.ErrClosed
	}
	p.conns[sConn] = struct{}{}
	p.wg.Add(1)
	p.mu.Unlock()

	go p.serveConn(sConn)
	return cConn, nil
}

func (p *pipeGateway) serveConn(conn net.Conn) {
	defer func() {
		p.mu.Lock()
		delete(p.conns, conn)
		p.mu.Unlock()
		_ = conn.Close()
		p.wg.Done()
	}()
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		reqCtx, reqCancel := context.WithCancel(p.baseCtx)
		req = req.WithContext(reqCtx)
		rw := &pipeResponseWriter{}
		p.handler.ServeHTTP(rw, req)
		reqCancel()
		if req.Body != nil {
			_ = req.Body.Close()
		}
		if rw.status == 0 {
			rw.status = http.StatusOK
		}
		bodyBytes := rw.buf.Bytes()
		hdr := rw.header.Clone()
		if hdr == nil {
			hdr = make(http.Header)
		}
		hdr.Del("Content-Length")
		hdr.Del("Transfer-Encoding")
		resp := &http.Response{
			StatusCode:    rw.status,
			Status:        fmt.Sprintf("%d %s", rw.status, http.StatusText(rw.status)),
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        hdr,
			ContentLength: int64(len(bodyBytes)),
			Close:         req.Close || req.ProtoMajor < 1 || (req.ProtoMajor == 1 && req.ProtoMinor == 0),
			Body:          http.NoBody,
		}
		if len(bodyBytes) > 0 {
			resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		}
		if err := resp.Write(conn); err != nil {
			return
		}
		if resp.Close {
			return
		}
	}
}

func (p *pipeGateway) close() {
	p.cancel()
	p.mu.Lock()
	p.closed = true
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func checkCASSingleflightDedup(ctx context.Context, root string) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	primaryPriv, nodePriv := selftestKeys(0x10)
	gw := fakegw.New(primaryPriv)
	gw.AddNode(nodePriv.Public().(ed25519.PublicKey))
	tg, closeGW, err := newSelftestGateway(ctx, gw, 8)
	if err != nil {
		return nil, err
	}
	defer closeGW()

	store, err := cas.Open(filepath.Join(root, "cas"))
	if err != nil {
		return nil, err
	}
	fetcher := &artifacts.Fetcher{
		Store:    store,
		Gateway:  tg,
		Signer:   &fakegw.Signer{Key: nodePriv},
		Primary:  primaryPriv.Public().(ed25519.PublicKey),
		Attempts: 1,
		Sleep:    func(c context.Context, _ time.Duration) bool { return c.Err() == nil },
	}

	payload := deterministicPayload(64<<10, 0x11)
	d := cas.SHA256Of(payload)
	art := proto.ArtifactURL{
		Role:   "baseline_bundle",
		Digest: d.String(),
		Size:   int64(len(payload)),
		URL:    "/node/v1/artifacts/" + d.String(),
	}
	gw.PutArtifact(art.Digest, payload)

	started := make(chan struct{})
	release := make(chan struct{})
	var onceStart, onceRelease sync.Once
	releaseAll := func() { onceRelease.Do(func() { close(release) }) }
	defer releaseAll()

	gw.ServeArtifact = func(_ http.ResponseWriter, r *http.Request, digest string) bool {
		if digest == art.Digest {
			onceStart.Do(func() { close(started) })
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		return false
	}

	const n = 8
	stats := make([]artifacts.FetchStats, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		stats[0], errs[0] = fetcher.FetchWithStats(ctx, cas.NSArtifacts, art)
	}()

	select {
	case <-started:
	case <-ctx.Done():
		releaseAll()
		wg.Wait()
		return nil, ctx.Err()
	}

	var entered sync.WaitGroup
	entered.Add(n - 1)
	wg.Add(n - 1)
	for i := 1; i < n; i++ {
		go func(idx int) {
			defer wg.Done()
			entered.Done()
			stats[idx], errs[idx] = fetcher.FetchWithStats(ctx, cas.NSArtifacts, art)
		}(i)
	}
	entered.Wait()
	for range 32 {
		runtime.Gosched()
	}
	releaseAll()
	wg.Wait()

	var hits, misses int
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			return nil, fmt.Errorf("worker %d: %w", i, errs[i])
		}
		got, err := os.ReadFile(stats[i].Path)
		if err != nil || !bytes.Equal(got, payload) {
			return nil, fmt.Errorf("worker %d stored content mismatch: err=%v len=%d", i, err, len(got))
		}
		if stats[i].CacheHit {
			hits++
		} else {
			misses++
		}
	}

	httpFetches := gw.ArtifactGets(art.Digest)
	var partialLeaks int
	if ents, err := os.ReadDir(filepath.Join(store.Root, "tmp")); err == nil {
		partialLeaks = len(ents)
	} else if _, serr := os.Stat(store.PartialPath(d)); !errors.Is(serr, os.ErrNotExist) {
		partialLeaks = 1
	}
	metrics := map[string]any{
		"http_fetches":  httpFetches,
		"cas_hits":      hits,
		"misses":        misses,
		"partial_leaks": partialLeaks,
	}
	if httpFetches != 1 || hits != n-1 || misses != 1 || partialLeaks != 0 {
		return metrics, fmt.Errorf("unexpected dedup counters: http_fetches=%d cas_hits=%d misses=%d partial_leaks=%d",
			httpFetches, hits, misses, partialLeaks)
	}
	if v := gw.Violations(); len(v) != 0 {
		return metrics, fmt.Errorf("gateway violations: %v", v)
	}
	return metrics, nil
}

func checkTransportIsolation(ctx context.Context, root string) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	primaryPriv, nodePriv := selftestKeys(0x20)
	primaryPub := primaryPriv.Public().(ed25519.PublicKey)
	gw := fakegw.New(primaryPriv)
	gw.AddNode(nodePriv.Public().(ed25519.PublicKey))

	hbGW, closeGW, err := newSelftestGateway(ctx, gw, 1)
	if err != nil {
		return nil, err
	}
	defer closeGW()

	fetchGW := hbGW.CloneTransport()
	if fetchGW == nil || fetchGW.Client == nil {
		return nil, errors.New("CloneTransport returned nil gateway or client")
	}
	defer fetchGW.Client.CloseIdleConnections()

	isolated := fetchGW != hbGW && fetchGW.Client != hbGW.Client && fetchGW.Client.Transport != hbGW.Client.Transport
	if clonedTr, ok := fetchGW.Client.Transport.(*http.Transport); !ok || clonedTr.MaxConnsPerHost != 1 || clonedTr.ForceAttemptHTTP2 {
		isolated = false
	}
	if !isolated {
		return map[string]any{"isolated_transport": false}, errors.New("CloneTransport did not produce an isolated 1-conn HTTP/1.1 transport")
	}

	store, err := cas.Open(filepath.Join(root, "cas"))
	if err != nil {
		return nil, err
	}
	stateDir := filepath.Join(root, "state")
	resultsDir := filepath.Join(root, "results")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	leaseMgr, err := leases.Open(stateDir, resultsDir, leases.Options{})
	if err != nil {
		return nil, err
	}
	defer leaseMgr.Close()

	specJSON, err := enroll.DefaultSpec("selftest", "c0")
	if err != nil {
		return nil, err
	}

	payload := deterministicPayload(16<<10, 0x22)
	d := cas.SHA256Of(payload)
	art := proto.ArtifactURL{
		Role:   "baseline_bundle",
		Digest: d.String(),
		Size:   int64(len(payload)),
		URL:    "/node/v1/artifacts/" + d.String(),
	}
	gw.PutArtifact(art.Digest, payload)

	artStarted := make(chan struct{})
	artRelease := make(chan struct{})
	var onceStart, onceRelease sync.Once
	releaseArt := func() { onceRelease.Do(func() { close(artRelease) }) }
	defer releaseArt()

	gw.ServeArtifact = func(_ http.ResponseWriter, r *http.Request, digest string) bool {
		if digest == art.Digest {
			onceStart.Do(func() { close(artStarted) })
			select {
			case <-artRelease:
			case <-r.Context().Done():
			}
		}
		return false
	}
	gw.OnBeat = func(_ proto.Envelope, _ proto.Heartbeat, _ []byte) fakegw.Reply {
		return gw.Ack(proto.Ack{NextBeatMs: 5, LeaseTTLS: 90})
	}

	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()

	var (
		beatMu     sync.Mutex
		beatStart  time.Time
		maxBeatLat time.Duration
		beatsOK    int
	)
	hbLoop, err := heartbeat.New(heartbeat.Config{
		Gateway:     hbGW,
		Key:         nodePriv,
		BootID:      "00000000000000010123456789abcdef",
		Primary:     primaryPub,
		CellID:      "c0",
		Spec:        specJSON,
		Leases:      leaseMgr,
		MinNextBeat: time.Millisecond,
		EdgeSpacing: time.Millisecond,
		Timeout:     5 * time.Second,
		Logf:        func(string, ...any) {},
		Readiness: func() []proto.UnreadyReason {
			beatMu.Lock()
			beatStart = time.Now()
			beatMu.Unlock()
			return nil
		},
		OnAck: func() {
			beatMu.Lock()
			lat := time.Since(beatStart)
			if lat > maxBeatLat {
				maxBeatLat = lat
			}
			beatsOK++
			done := beatsOK >= 3
			beatMu.Unlock()
			if done {
				hbCancel()
			}
		},
	})
	if err != nil {
		return nil, err
	}

	fetcher := &artifacts.Fetcher{
		Store:    store,
		Gateway:  fetchGW,
		Signer:   hbLoop,
		Primary:  primaryPub,
		Attempts: 1,
		Sleep:    func(c context.Context, _ time.Duration) bool { return c.Err() == nil },
	}

	fetchErrCh := make(chan error, 1)
	go func() {
		_, ferr := fetcher.FetchWithStats(ctx, cas.NSArtifacts, art)
		fetchErrCh <- ferr
	}()

	select {
	case <-artStarted:
	case ferr := <-fetchErrCh:
		return nil, fmt.Errorf("artifact fetch exited before blocking: err=%v", ferr)
	case <-ctx.Done():
		releaseArt()
		<-fetchErrCh
		return nil, ctx.Err()
	}

	hbErrCh := make(chan error, 1)
	go func() {
		hbErrCh <- hbLoop.Run(hbCtx)
	}()

	hbErr := <-hbErrCh
	releaseArt()
	fetchErr := <-fetchErrCh

	beatMu.Lock()
	finalBeats := beatsOK
	finalMaxMs := maxBeatLat.Milliseconds()
	beatMu.Unlock()

	snap := hbLoop.Snapshot()
	violations := gw.Violations()
	totalErrors := int64(snap.Failures) + snap.Refusals.TransportErrors + snap.Refusals.UnsignedAnswers + int64(len(violations))
	metrics := map[string]any{
		"heartbeats_ok":      finalBeats,
		"errors":             totalErrors,
		"heartbeat_max_ms":   finalMaxMs,
		"isolated_transport": isolated,
	}
	if err := ctx.Err(); err != nil {
		return metrics, err
	}
	if finalBeats < 3 || totalErrors != 0 {
		return metrics, fmt.Errorf("heartbeat check failed: beats_ok=%d errors=%d hbErr=%v violations=%v",
			finalBeats, totalErrors, hbErr, violations)
	}
	if hbErr != nil && !errors.Is(hbErr, context.Canceled) {
		return metrics, fmt.Errorf("heartbeat loop error: %w", hbErr)
	}
	if fetchErr != nil {
		return metrics, fmt.Errorf("blocked artifact fetch failed after release: %w", fetchErr)
	}
	return metrics, nil
}

func newSelftestExecutor(root string, tg *transport.Gateway, primaryPriv, nodePriv ed25519.PrivateKey) (*executor.Executor, error) {
	store, err := cas.Open(filepath.Join(root, "cas"))
	if err != nil {
		return nil, err
	}
	fetcher := &artifacts.Fetcher{
		Store:    store,
		Gateway:  tg,
		Signer:   &fakegw.Signer{Key: nodePriv},
		Primary:  primaryPriv.Public().(ed25519.PublicKey),
		Attempts: 1,
		Sleep:    func(c context.Context, _ time.Duration) bool { return c.Err() == nil },
	}
	syncer, err := nodesync.New(nodesync.Config{
		Root:    root,
		Store:   store,
		Fetcher: fetcher,
		Static:  map[string]string{"pg": "16"},
	})
	if err != nil {
		return nil, err
	}
	return executor.New(executor.Config{
		Root:     root,
		WorkRoot: root,
		Store:    store,
		Fetcher:  fetcher,
		Syncer:   syncer,
		Launcher: sandbox.Direct{},
		Budget:   watchdog.NewBudget(65536),
		StateDir: filepath.Join(root, "state"),
		Path:     os.Getenv("PATH"),
		Home:     root,
		Logf:     func(string, ...any) {},
	})
}

func checkErrorWrappingFidelity(ctx context.Context, root string) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	primaryPriv, nodePriv := selftestKeys(0x30)
	gw := fakegw.New(primaryPriv)
	gw.AddNode(nodePriv.Public().(ed25519.PublicKey))
	tg, closeGW, err := newSelftestGateway(ctx, gw, 4)
	if err != nil {
		return nil, err
	}
	defer closeGW()

	exec, err := newSelftestExecutor(root, tg, primaryPriv, nodePriv)
	if err != nil {
		return nil, err
	}
	commit := strings.Repeat("a", 40)

	missing := cas.SHA256Of([]byte("selftest-missing-baseline")).String()
	_, _, errMissing := exec.HoldBase(ctx, "selftest-missing", "spawn-selftest-err", commit, []proto.ArtifactURL{{
		Role:   "baseline_bundle",
		Digest: missing,
		Size:   64,
		URL:    "/node/v1/artifacts/" + missing,
	}})
	var aeMissing *artifacts.Error
	if !errors.As(errMissing, &aeMissing) || aeMissing.Code != artifacts.CodeFetchFailed {
		return nil, fmt.Errorf("missing artifact err=%v, want *artifacts.Error(%s)", errMissing, artifacts.CodeFetchFailed)
	}

	wantCorrupt := cas.SHA256Of([]byte("selftest-expected-baseline")).String()
	badBytes := []byte("selftest-corrupted-baseline-bytes")
	gw.PutArtifact(wantCorrupt, badBytes)
	_, _, errMismatch := exec.HoldBase(ctx, "selftest-mismatch", "spawn-selftest-err", commit, []proto.ArtifactURL{{
		Role:   "baseline_bundle",
		Digest: wantCorrupt,
		Size:   int64(len(badBytes)),
		URL:    "/node/v1/artifacts/" + wantCorrupt,
	}})
	var aeMismatch *artifacts.Error
	if !errors.As(errMismatch, &aeMismatch) || aeMismatch.Code != artifacts.CodeDigestMismatch {
		return nil, fmt.Errorf("corrupt artifact err=%v, want *artifacts.Error(%s)", errMismatch, artifacts.CodeDigestMismatch)
	}
	if strings.Contains(errMissing.Error(), "inputs_missing") || strings.Contains(errMismatch.Error(), "inputs_missing") {
		return nil, errors.New("error message unexpectedly flattened to inputs_missing")
	}
	if v := gw.Violations(); len(v) != 0 {
		return nil, fmt.Errorf("gateway violations: %v", v)
	}
	return map[string]any{
		"fetch_failed_code":    aeMissing.Code,
		"digest_mismatch_code": aeMismatch.Code,
		"errors_as_preserved":  true,
	}, nil
}

func makeSelftestBundle(ctx context.Context, root string) (string, []byte, error) {
	repoDir := filepath.Join(root, "src-repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		return "", nil, err
	}
	runGit := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = repoDir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + root,
			"GIT_AUTHOR_NAME=spawn", "GIT_AUTHOR_EMAIL=spawn@localhost", "GIT_AUTHOR_DATE=1795600000 +0000",
			"GIT_COMMITTER_NAME=spawn", "GIT_COMMITTER_EMAIL=spawn@localhost", "GIT_COMMITTER_DATE=1795600000 +0000",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return strings.TrimSpace(string(out)), nil
	}
	if _, err := runGit("init", "-q", "-b", "main"); err != nil {
		return "", nil, err
	}
	if _, err := runGit("config", "commit.gpgsign", "false"); err != nil {
		return "", nil, err
	}
	if err := os.WriteFile(filepath.Join(repoDir, "README"), []byte("selftest warm base\n"), 0o644); err != nil {
		return "", nil, err
	}
	if _, err := runGit("add", "README"); err != nil {
		return "", nil, err
	}
	if _, err := runGit("commit", "-q", "-m", "selftest base"); err != nil {
		return "", nil, err
	}
	sha, err := runGit("rev-parse", "HEAD")
	if err != nil {
		return "", nil, err
	}
	if _, err := runGit("branch", "spawn-base", sha); err != nil {
		return "", nil, err
	}
	bundlePath := filepath.Join(root, "base.bundle")
	if _, err := runGit("bundle", "create", bundlePath, "spawn-base"); err != nil {
		return "", nil, err
	}
	b, err := os.ReadFile(bundlePath)
	if err != nil {
		return "", nil, err
	}
	return sha, b, nil
}

func checkMultiRepoWarmBases(ctx context.Context, root string) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	primaryPriv, nodePriv := selftestKeys(0x40)
	gw := fakegw.New(primaryPriv)
	gw.AddNode(nodePriv.Public().(ed25519.PublicKey))
	tg, closeGW, err := newSelftestGateway(ctx, gw, 4)
	if err != nil {
		return nil, err
	}
	defer closeGW()

	exec, err := newSelftestExecutor(filepath.Join(root, "exec"), tg, primaryPriv, nodePriv)
	if err != nil {
		return nil, err
	}
	sha, bundleBytes, err := makeSelftestBundle(ctx, filepath.Join(root, "bundle"))
	if err != nil {
		return nil, err
	}
	dig := cas.SHA256Of(bundleBytes).String()
	gw.PutArtifact(dig, bundleBytes)
	artURL := proto.ArtifactURL{
		Role:   "baseline_bundle",
		Digest: dig,
		Size:   int64(len(bundleBytes)),
		URL:    "/node/v1/artifacts/" + dig,
	}

	const repoSlug = "spawn-selftest-nondefault"
	_, release, err := exec.HoldBase(ctx, "selftest-warm-1", repoSlug, sha, []proto.ArtifactURL{artURL})
	if err != nil {
		return nil, err
	}
	defer release()

	wb := exec.WarmBases()
	if !slices.Equal(wb, []string{sha}) || len(wb) > mirror.MaxWarm {
		return nil, fmt.Errorf("WarmBases = %v, want [%s]", wb, sha)
	}
	specJSON, err := enroll.DefaultSpec("selftest", "c0")
	if err != nil {
		return nil, err
	}
	hb := proto.Heartbeat{
		V:          1,
		CellID:     "c0",
		SpecSHA256: proto.SHA256Hex(specJSON),
		State:      "idle",
		Edge:       proto.EdgeTimer,
		WarmBases:  wb,
	}
	if err := proto.ValidateHeartbeat(hb); err != nil {
		return nil, fmt.Errorf("ValidateHeartbeat: %w", err)
	}
	if v := gw.Violations(); len(v) != 0 {
		return nil, fmt.Errorf("gateway violations: %v", v)
	}
	return map[string]any{
		"repo":                  repoSlug,
		"commit":                sha,
		"warm_bases_count":      len(wb),
		"validate_heartbeat_ok": true,
	}, nil
}
