package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

type probeConfig struct {
	itemsCSV          string
	gatewayURL        string
	primaryPubkeyB64U string
	artifactDigest    string
	nodeSeedHex       string
	enrollTokenFile   string
	item1Uploads      int
	item1Bytes        int64
	item2Runs         int
	item3Runs         int
	item4Cycles       int
	item4IdleSecs     int
	item6Beats        int
	item6IntervalMs   int
	negativeURL       string
	originRequestLog  string
}

type probeSummary struct {
	Passed  bool                  `json:"passed"`
	Gateway string                `json:"gateway,omitempty"`
	Items   map[string]itemResult `json:"items"`
}

type itemResult struct {
	Passed  bool           `json:"passed"`
	Error   string         `json:"error,omitempty"`
	Metrics map[string]any `json:"metrics,omitempty"`
}

type probeSigner struct {
	key    ed25519.PrivateKey
	nodeID string
	bootID string
	mu     sync.Mutex
	seq    uint64
}

func newProbeSigner(key ed25519.PrivateKey, bootID string) *probeSigner {
	pub := key.Public().(ed25519.PublicKey)
	return &probeSigner{
		key:    key,
		nodeID: proto.KeyID(pub),
		bootID: bootID,
	}
}

func (s *probeSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	return proto.NewSignedRequest(s.key, method, target, s.nodeID, s.bootID, seq, uint64(time.Now().UnixMilli()), body)
}

func runProbe(ctx context.Context, cfg probeConfig, stdin io.Reader, stdout, stderr io.Writer) int {
	selected, err := parseItems(cfg.itemsCSV)
	if err != nil {
		fmt.Fprintln(stderr, "gwstub --probe:", err)
		return exitUsage
	}

	needGateway := false
	needArtifact := false
	for _, it := range selected {
		if it >= 1 && it <= 6 {
			needGateway = true
		}
		if it == 2 || it == 3 || it == 5 {
			needArtifact = true
		}
	}

	if needGateway && cfg.gatewayURL == "" {
		fmt.Fprintln(stderr, "gwstub --probe: --gateway is required for items 1..6")
		return exitUsage
	}
	if needArtifact && cfg.artifactDigest == "" {
		fmt.Fprintln(stderr, "gwstub --probe: --artifact-digest is required for items 2, 3, or 5")
		return exitUsage
	}
	if needArtifact && !strings.HasPrefix(cfg.artifactDigest, "sha256:") {
		fmt.Fprintf(stderr, "gwstub --probe: --artifact-digest %q must start with sha256:\n", cfg.artifactDigest)
		return exitUsage
	}

	idleTimeout := 180 * time.Second
	if d := time.Duration(cfg.item4IdleSecs+60) * time.Second; d > idleTimeout {
		idleTimeout = d
	}
	client := newProbeHTTPClient(idleTimeout)

	var gw *transport.Gateway
	if needGateway {
		gw, err = transport.ParseGateway(cfg.gatewayURL, client)
		if err != nil {
			fmt.Fprintln(stderr, "gwstub --probe: --gateway:", err)
			return exitUsage
		}
	}

	var primaryPub ed25519.PublicKey
	if cfg.primaryPubkeyB64U != "" {
		raw, err := proto.DecodeB64U(cfg.primaryPubkeyB64U)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			fmt.Fprintln(stderr, "gwstub --probe: --primary-pubkey-b64u: want unpadded base64url 32-byte key")
			return exitUsage
		}
		primaryPub = ed25519.PublicKey(raw)
	}

	var nodeKey ed25519.PrivateKey
	var bootID string
	specBytes, err := enroll.DefaultSpec("p3-probe", "c0")
	if err != nil {
		fmt.Fprintln(stderr, "gwstub --probe: default spec:", err)
		return exitFailure
	}

	if cfg.enrollTokenFile != "" {
		if !needGateway {
			fmt.Fprintln(stderr, "gwstub --probe: --enroll-token-file requires --gateway")
			return exitUsage
		}
		tok, err := enroll.ReadToken(cfg.enrollTokenFile, stdin)
		if err != nil {
			fmt.Fprintln(stderr, "gwstub --probe: --enroll-token-file:", err)
			return exitFailure
		}
		tmpState, err := os.MkdirTemp("", "gwstub-probe-state-*")
		if err != nil {
			fmt.Fprintln(stderr, "gwstub --probe: temp state:", err)
			return exitFailure
		}
		defer os.RemoveAll(tmpState)

		st, err := identity.Open(tmpState)
		if err != nil {
			fmt.Fprintln(stderr, "gwstub --probe: open state:", err)
			return exitFailure
		}
		defer st.Close()

		res, err := enroll.Enroll(ctx, enroll.Config{
			Gateway: gw,
			Token:   tok,
			State:   st,
			Spec:    specBytes,
		})
		if err != nil {
			fmt.Fprintln(stderr, "gwstub --probe: enroll:", err)
			return exitFailure
		}
		nodeKey, err = st.LoadKey()
		if err != nil {
			fmt.Fprintln(stderr, "gwstub --probe: load enrolled key:", err)
			return exitFailure
		}
		pinnedPrimary, err := st.PrimaryPub()
		if err != nil {
			fmt.Fprintln(stderr, "gwstub --probe: load pinned primary:", err)
			return exitFailure
		}
		if primaryPub != nil && !bytes.Equal(primaryPub, pinnedPrimary) {
			fmt.Fprintln(stderr, "gwstub --probe: --primary-pubkey-b64u does not match enrolled primary key")
			return exitFailure
		}
		primaryPub = pinnedPrimary
		bootID = res.BootID
	} else {
		if cfg.nodeSeedHex != "" {
			nodeKey, err = keyFromSeedHex(cfg.nodeSeedHex)
			if err != nil {
				fmt.Fprintln(stderr, "gwstub --probe: --node-seed-hex:", err)
				return exitUsage
			}
		} else {
			_, nodeKey, err = ed25519.GenerateKey(crand.Reader)
			if err != nil {
				fmt.Fprintln(stderr, "gwstub --probe: generate node key:", err)
				return exitFailure
			}
		}
		var b [16]byte
		if _, err := crand.Read(b[:]); err != nil {
			fmt.Fprintln(stderr, "gwstub --probe: boot id:", err)
			return exitFailure
		}
		bootID = hex.EncodeToString(b[:])
	}

	if needGateway && primaryPub == nil {
		fmt.Fprintln(stderr, "gwstub --probe: --primary-pubkey-b64u or --enroll-token-file is required for items 1..6")
		return exitUsage
	}
	if primaryPub == nil {
		// Item 7 standalone: any valid 32-byte primary public key suffices to verify unsigned 200 rejection.
		pub, _, err := ed25519.GenerateKey(crand.Reader)
		if err != nil {
			fmt.Fprintln(stderr, "gwstub --probe: generate dummy primary:", err)
			return exitFailure
		}
		primaryPub = pub
	}

	p := &probeRunner{
		cfg:        cfg,
		gw:         gw,
		client:     client,
		primaryPub: primaryPub,
		signer:     newProbeSigner(nodeKey, bootID),
		specSHA:    proto.SHA256Hex(specBytes),
	}

	summary := probeSummary{
		Passed:  true,
		Gateway: cfg.gatewayURL,
		Items:   make(map[string]itemResult, len(selected)),
	}

	for _, it := range selected {
		if ctx.Err() != nil {
			summary.Items[strconv.Itoa(it)] = itemResult{Passed: false, Error: ctx.Err().Error()}
			summary.Passed = false
			break
		}
		var res itemResult
		switch it {
		case 1:
			res = p.runItem1(ctx)
		case 2:
			res = p.runItem2(ctx)
		case 3:
			res = p.runItem3(ctx)
		case 4:
			res = p.runItem4(ctx)
		case 5:
			res = p.runItem5(ctx)
		case 6:
			res = p.runItem6(ctx)
		case 7:
			res = p.runItem7(ctx)
		}
		summary.Items[strconv.Itoa(it)] = res
		if !res.Passed {
			summary.Passed = false
		}
	}

	out, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Fprintln(stdout, string(out))
	if !summary.Passed {
		return exitFailure
	}
	return exitOK
}

func newProbeHTTPClient(idleTimeout time.Duration) *http.Client {
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.DisableCompression = true
	tr.MaxIdleConnsPerHost = 1
	tr.IdleConnTimeout = idleTimeout
	return &http.Client{Transport: tr}
}

func parseItems(csv string) ([]int, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, errors.New("--items must not be empty")
	}
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 7 {
			return nil, fmt.Errorf("invalid item %q (want 1..7)", part)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

type probeRunner struct {
	cfg        probeConfig
	gw         *transport.Gateway
	client     *http.Client
	primaryPub ed25519.PublicKey
	signer     *probeSigner
	specSHA    string
}

func (p *probeRunner) beatBody() ([]byte, error) {
	hb := proto.Heartbeat{
		V:             1,
		CellID:        "c0",
		State:         "idle",
		SpecSHA256:    p.specSHA,
		Capacities:    proto.Pools{{Name: "gate_sandbox", Free: 1, Total: 1}},
		TmpfsBudgetMB: proto.FreeTotal{Free: 20480, Total: 20480},
		Edge:          proto.EdgeTimer,
	}
	return hb.Marshal()
}

func (p *probeRunner) sendVerifiedHeartbeat(ctx context.Context, gw *transport.Gateway) (*transport.Result, error) {
	body, err := p.beatBody()
	if err != nil {
		return nil, err
	}
	req, err := p.signer.NewRequest("POST", "/node/v1/heartbeat", body)
	if err != nil {
		return nil, err
	}
	res, err := gw.Do(ctx, req, 15*time.Second, proto.MaxResponseBody)
	if err != nil {
		return nil, err
	}
	if res.Truncated {
		return res, errors.New("response over cap")
	}
	if _, err := proto.VerifyResponse(p.primaryPub, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		return res, err
	}
	if res.Status != http.StatusOK {
		return res, fmt.Errorf("status %d", res.Status)
	}
	return res, nil
}

func (p *probeRunner) sendResultUpload(ctx context.Context, jobID string, payload []byte) (*transport.Result, time.Duration, error) {
	localSHA := proto.SHA256Hex(payload)
	meta, err := json.Marshal(struct {
		V          int    `json:"v"`
		JobID      string `json:"job_id"`
		LeaseEpoch uint64 `json:"lease_epoch"`
		LogBytes   int    `json:"log_bytes"`
		LogSHA256  string `json:"log_sha256"`
	}{
		V:          1,
		JobID:      jobID,
		LeaseEpoch: 1,
		LogBytes:   len(payload),
		LogSHA256:  localSHA,
	})
	if err != nil {
		return nil, 0, err
	}
	target := "/node/v1/jobs/" + jobID + "/result"
	req, err := p.signer.NewRequest("POST", target, append(append([]byte(nil), meta...), '\n'))
	if err != nil {
		return nil, 0, err
	}
	body := io.MultiReader(bytes.NewReader(meta), bytes.NewReader([]byte{'\n'}), bytes.NewReader(payload))
	totalLen := int64(len(meta)) + 1 + int64(len(payload))
	start := time.Now()
	res, err := p.gw.PostStream(ctx, req, body, totalLen, 60*time.Second, proto.MaxResponseBody)
	dur := time.Since(start)
	if err != nil {
		return nil, dur, err
	}
	if res.Truncated {
		return res, dur, errors.New("response over cap")
	}
	if _, err := proto.VerifyResponse(p.primaryPub, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		return res, dur, err
	}
	if res.Status != http.StatusOK {
		return res, dur, fmt.Errorf("status %d", res.Status)
	}
	var ans struct {
		ReceivedBytes  int    `json:"received_bytes"`
		ReceivedSHA256 string `json:"received_sha256"`
	}
	if err := json.Unmarshal(res.Body, &ans); err != nil {
		return res, dur, fmt.Errorf("parse result ack: %w", err)
	}
	if ans.ReceivedBytes != len(payload) || ans.ReceivedSHA256 != localSHA {
		return res, dur, fmt.Errorf("result echo mismatch: got bytes=%d sha=%s, want bytes=%d sha=%s",
			ans.ReceivedBytes, ans.ReceivedSHA256, len(payload), localSHA)
	}
	return res, dur, nil
}

// Item 1: 10x serial POST /node/v1/jobs/p3-upload-<i>/result of 32 MiB random bytes, each < 60 s.
func (p *probeRunner) runItem1(ctx context.Context) itemResult {
	if p.cfg.item1Uploads <= 0 || p.cfg.item1Bytes < 0 || p.cfg.item1Bytes > proto.MaxResultLog {
		return itemResult{Passed: false, Error: fmt.Sprintf("invalid item1 parameters: uploads=%d bytes=%d", p.cfg.item1Uploads, p.cfg.item1Bytes)}
	}
	var seed [32]byte
	_, _ = crand.Read(seed[:])
	rng := mrand.NewChaCha8(seed)
	payload := make([]byte, p.cfg.item1Bytes)

	passed := 0
	var maxDur time.Duration
	var firstErr string
	for i := 0; i < p.cfg.item1Uploads; i++ {
		if ctx.Err() != nil {
			firstErr = ctx.Err().Error()
			break
		}
		_, _ = rng.Read(payload)
		jobID := fmt.Sprintf("p3-upload-%02d", i)
		_, dur, err := p.sendResultUpload(ctx, jobID, payload)
		if dur > maxDur {
			maxDur = dur
		}
		if err != nil {
			if firstErr == "" {
				firstErr = fmt.Sprintf("upload %d: %v", i, err)
			}
			continue
		}
		if dur >= 60*time.Second {
			if firstErr == "" {
				firstErr = fmt.Sprintf("upload %d took %v (>= 60s)", i, dur)
			}
			continue
		}
		passed++
	}
	ok := passed == p.cfg.item1Uploads && firstErr == ""
	return itemResult{
		Passed: ok,
		Error:  firstErr,
		Metrics: map[string]any{
			"passed":       passed,
			"total":        p.cfg.item1Uploads,
			"bytes_each":   p.cfg.item1Bytes,
			"max_round_ms": maxDur.Milliseconds(),
		},
	}
}

// Item 2: 5x Range GET (bytes=200000000- for >=256 MiB, scaled for smaller test
// artifacts) + full GET cut at random offset K and resumed with Range: bytes=K-,
// reassembled SHA-256 must match artifact digest.
func (p *probeRunner) runItem2(ctx context.Context) itemResult {
	if p.cfg.item2Runs <= 0 {
		return itemResult{Passed: false, Error: "item2-runs must be > 0"}
	}
	target := "/node/v1/artifacts/" + p.cfg.artifactDigest
	total, err := p.probeArtifactSize(ctx, target)
	if err != nil {
		return itemResult{Passed: false, Error: fmt.Sprintf("probe artifact size: %v", err)}
	}
	if total < 2 {
		return itemResult{Passed: false, Error: fmt.Sprintf("artifact too small for Range resume test: %d bytes", total)}
	}

	var tailStart int64
	if total > 200_000_000 {
		tailStart = 200_000_000
	} else {
		tailStart = total * 3 / 4
	}

	var seedBytes [16]byte
	_, _ = crand.Read(seedBytes[:])
	rng := mrand.New(mrand.NewPCG(binary.LittleEndian.Uint64(seedBytes[:8]), binary.LittleEndian.Uint64(seedBytes[8:])))

	passed := 0
	var firstErr string
	buf := make([]byte, 64<<10)

	for i := 0; i < p.cfg.item2Runs; i++ {
		if ctx.Err() != nil {
			firstErr = ctx.Err().Error()
			break
		}
		// (a) Tail range GET.
		if err := p.verifyRangeTail(ctx, target, tailStart, total, buf); err != nil {
			if firstErr == "" {
				firstErr = fmt.Sprintf("run %d tail range: %v", i, err)
			}
			continue
		}
		// (b) Full GET cut at random offset K, resumed with Range: bytes=K-.
		var minK, maxK int64
		if total > 200<<20 {
			minK, maxK = 16<<20, 200<<20
		} else {
			minK, maxK = max(1, total/4), max(1, total*3/4)
		}
		k := minK
		if maxK > minK {
			k = minK + rng.Int64N(maxK-minK+1)
		}
		if err := p.verifyCutAndResume(ctx, target, k, total, buf); err != nil {
			if firstErr == "" {
				firstErr = fmt.Sprintf("run %d cut/resume at %d: %v", i, k, err)
			}
			continue
		}
		passed++
	}

	ok := passed == p.cfg.item2Runs && firstErr == ""
	return itemResult{
		Passed: ok,
		Error:  firstErr,
		Metrics: map[string]any{
			"passed":        passed,
			"total":         p.cfg.item2Runs,
			"artifact_size": total,
			"tail_start":    tailStart,
		},
	}
}

func (p *probeRunner) probeArtifactSize(ctx context.Context, target string) (int64, error) {
	req, err := p.signer.NewRequest("GET", target, nil)
	if err != nil {
		return 0, err
	}
	resp, err := p.gw.Open(ctx, req, http.Header{"Range": []string{"bytes=0-0"}})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusPartialContent {
		return 0, fmt.Errorf("status %d, want 206", resp.StatusCode)
	}
	_, _, total, err := parseContentRange(resp.Header.Get("Content-Range"))
	if err != nil {
		return 0, err
	}
	return total, nil
}

func (p *probeRunner) verifyRangeTail(ctx context.Context, target string, start, total int64, buf []byte) error {
	req, err := p.signer.NewRequest("GET", target, nil)
	if err != nil {
		return err
	}
	resp, err := p.gw.Open(ctx, req, http.Header{"Range": []string{fmt.Sprintf("bytes=%d-", start)}})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("status %d, want 206", resp.StatusCode)
	}
	wantCR := fmt.Sprintf("bytes %d-%d/%d", start, total-1, total)
	if got := resp.Header.Get("Content-Range"); got != wantCR {
		return fmt.Errorf("Content-Range=%q, want %q", got, wantCR)
	}
	n, err := io.CopyBuffer(io.Discard, resp.Body, buf)
	if err != nil {
		return err
	}
	if n != total-start {
		return fmt.Errorf("read %d bytes, want %d", n, total-start)
	}
	return nil
}

func (p *probeRunner) verifyCutAndResume(ctx context.Context, target string, k, total int64, buf []byte) error {
	h := sha256.New()

	// Part 1: full GET, read K bytes and intentionally close early.
	req1, err := p.signer.NewRequest("GET", target, nil)
	if err != nil {
		return err
	}
	resp1, err := p.gw.Open(ctx, req1, nil)
	if err != nil {
		return err
	}
	if resp1.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp1.Body, 4096))
		resp1.Body.Close()
		return fmt.Errorf("initial GET status %d, want 200", resp1.StatusCode)
	}
	n1, err := io.CopyBuffer(h, io.LimitReader(resp1.Body, k), buf)
	resp1.Body.Close()
	if err != nil {
		return fmt.Errorf("read first %d bytes: %w", k, err)
	}
	if n1 != k {
		return fmt.Errorf("read %d bytes before cut, want %d", n1, k)
	}

	// Part 2: resume from K with Range.
	req2, err := p.signer.NewRequest("GET", target, nil)
	if err != nil {
		return err
	}
	resp2, err := p.gw.Open(ctx, req2, http.Header{"Range": []string{fmt.Sprintf("bytes=%d-", k)}})
	if err != nil {
		return err
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusPartialContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp2.Body, 4096))
		return fmt.Errorf("resume GET status %d, want 206", resp2.StatusCode)
	}
	wantCR := fmt.Sprintf("bytes %d-%d/%d", k, total-1, total)
	if got := resp2.Header.Get("Content-Range"); got != wantCR {
		return fmt.Errorf("resume Content-Range=%q, want %q", got, wantCR)
	}
	n2, err := io.CopyBuffer(h, resp2.Body, buf)
	if err != nil {
		return fmt.Errorf("read resumed tail: %w", err)
	}
	if n2 != total-k {
		return fmt.Errorf("resume read %d bytes, want %d", n2, total-k)
	}

	gotDigest := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if gotDigest != p.cfg.artifactDigest {
		return fmt.Errorf("reassembled digest %s != %s", gotDigest, p.cfg.artifactDigest)
	}
	return nil
}

func parseContentRange(v string) (start, end, total int64, err error) {
	rest, ok := strings.CutPrefix(v, "bytes ")
	if !ok {
		return 0, 0, 0, fmt.Errorf("Content-Range %q: missing bytes prefix", v)
	}
	rangePart, totalStr, ok := strings.Cut(rest, "/")
	if !ok {
		return 0, 0, 0, fmt.Errorf("Content-Range %q: missing /total", v)
	}
	startStr, endStr, ok := strings.Cut(rangePart, "-")
	if !ok {
		return 0, 0, 0, fmt.Errorf("Content-Range %q: missing start-end", v)
	}
	start, err = strconv.ParseInt(startStr, 10, 64)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("Content-Range %q: start: %w", v, err)
	}
	end, err = strconv.ParseInt(endStr, 10, 64)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("Content-Range %q: end: %w", v, err)
	}
	total, err = strconv.ParseInt(totalStr, 10, 64)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("Content-Range %q: total: %w", v, err)
	}
	return start, end, total, nil
}

// Item 3: 10x GET /node/v1/artifacts/sha256:<hex> with Range: bytes=0-0;
// requires HTTP 206, valid Content-Range: bytes 0-0/<total> with positive
// total, and exactly 1 body byte on every attempt. When --origin-request-log
// is provided, also verifies zero %3A entries for the artifact path and at
// least item3Runs literal /node/v1/artifacts/<digest> hits at the origin.
func (p *probeRunner) runItem3(ctx context.Context) itemResult {
	if p.cfg.item3Runs <= 0 {
		return itemResult{Passed: false, Error: "item3-runs must be > 0"}
	}
	target := "/node/v1/artifacts/" + p.cfg.artifactDigest
	passed := 0
	var firstErr string
	for i := 0; i < p.cfg.item3Runs; i++ {
		if ctx.Err() != nil {
			firstErr = ctx.Err().Error()
			break
		}
		req, err := p.signer.NewRequest("GET", target, nil)
		if err != nil {
			firstErr = err.Error()
			break
		}
		resp, err := p.gw.Open(ctx, req, http.Header{"Range": []string{"bytes=0-0"}})
		if err != nil {
			if firstErr == "" {
				firstErr = fmt.Sprintf("run %d: %v", i, err)
			}
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 2))
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if readErr != nil {
			if firstErr == "" {
				firstErr = fmt.Sprintf("run %d: read body: %v", i, readErr)
			}
			continue
		}
		if resp.StatusCode != http.StatusPartialContent {
			if firstErr == "" {
				firstErr = fmt.Sprintf("run %d: status %d, want 206", i, resp.StatusCode)
			}
			continue
		}
		start, end, total, err := parseContentRange(resp.Header.Get("Content-Range"))
		if err != nil || start != 0 || end != 0 || total <= 0 {
			if firstErr == "" {
				firstErr = fmt.Sprintf("run %d: invalid Content-Range %q (want bytes 0-0/<total> with total > 0)", i, resp.Header.Get("Content-Range"))
			}
			continue
		}
		if len(body) != 1 {
			if firstErr == "" {
				firstErr = fmt.Sprintf("run %d: body length %d, want 1", i, len(body))
			}
			continue
		}
		passed++
	}

	metrics := map[string]any{
		"passed":             passed,
		"total":              p.cfg.item3Runs,
		"origin_log_checked": false,
	}

	if p.cfg.originRequestLog != "" {
		metrics["origin_log_checked"] = true
		literalHits, encodedHits, logErr := p.verifyOriginRequestLog(p.cfg.originRequestLog, target, p.cfg.item3Runs)
		metrics["origin_literal_hits"] = literalHits
		metrics["origin_encoded_colon_hits"] = encodedHits
		if logErr != nil && firstErr == "" {
			firstErr = logErr.Error()
		}
	}

	ok := passed == p.cfg.item3Runs && firstErr == ""
	return itemResult{
		Passed:  ok,
		Error:   firstErr,
		Metrics: metrics,
	}
}

func (p *probeRunner) verifyOriginRequestLog(path, target string, wantAttempts int) (literalHits, encodedColonHits int, err error) {
	var prefix string
	if u, parseErr := url.Parse(p.cfg.gatewayURL); parseErr == nil {
		prefix = strings.TrimSuffix(u.Path, "/")
	}

	// On fast loopback, the final request's server-side defer log write may
	// race the client reading the last body byte by a few microseconds; retry
	// briefly if literalHits < wantAttempts and no %3A violation was found.
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		literalHits, encodedColonHits, err = scanOriginRequestLog(path, prefix, target)
		if err != nil {
			return 0, 0, err
		}
		if encodedColonHits > 0 {
			return literalHits, encodedColonHits, fmt.Errorf("origin request log contains %d percent-encoded colon (%%3A) entries for artifact path", encodedColonHits)
		}
		if literalHits >= wantAttempts {
			return literalHits, 0, nil
		}
		if time.Now().After(deadline) {
			return literalHits, 0, fmt.Errorf("origin request log has %d literal %s entries, want at least %d", literalHits, target, wantAttempts)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func scanOriginRequestLog(path, prefix, target string) (literalHits, encodedColonHits int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, fmt.Errorf("open origin request log: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e requestLogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return 0, 0, fmt.Errorf("origin request log line %d: %w", lineNo, err)
		}
		stripped := e.RawTarget
		if prefix != "" && strings.HasPrefix(stripped, prefix+"/") {
			stripped = strings.TrimPrefix(stripped, prefix)
		}
		if strings.HasPrefix(stripped, "/node/v1/artifacts/") {
			if strings.Contains(strings.ToLower(e.RawTarget), "%3a") {
				encodedColonHits++
				continue
			}
			if stripped == target && !strings.Contains(e.RawTarget, "%") {
				literalHits++
			}
		}
	}
	if err := sc.Err(); err != nil {
		return 0, 0, fmt.Errorf("read origin request log: %w", err)
	}
	return literalHits, encodedColonHits, nil
}

// Item 4: 10 cycles on a single http.Client (MaxIdleConnsPerHost: 1): signed
// heartbeat, sleep item4IdleSecs, signed heartbeat.
func (p *probeRunner) runItem4(ctx context.Context) itemResult {
	if p.cfg.item4Cycles <= 0 || p.cfg.item4IdleSecs < 0 {
		return itemResult{Passed: false, Error: fmt.Sprintf("invalid item4 parameters: cycles=%d idle_secs=%d", p.cfg.item4Cycles, p.cfg.item4IdleSecs)}
	}
	idle := time.Duration(p.cfg.item4IdleSecs) * time.Second
	passed := 0
	var firstErr string
	for i := 0; i < p.cfg.item4Cycles; i++ {
		if _, err := p.sendVerifiedHeartbeat(ctx, p.gw); err != nil {
			if firstErr == "" {
				firstErr = fmt.Sprintf("cycle %d pre-idle: %v", i, err)
			}
			continue
		}
		if idle > 0 {
			timer := time.NewTimer(idle)
			select {
			case <-ctx.Done():
				timer.Stop()
				firstErr = ctx.Err().Error()
				return itemResult{Passed: false, Error: firstErr, Metrics: map[string]any{"passed": passed, "total": p.cfg.item4Cycles}}
			case <-timer.C:
			}
		}
		if _, err := p.sendVerifiedHeartbeat(ctx, p.gw); err != nil {
			if firstErr == "" {
				firstErr = fmt.Sprintf("cycle %d post-idle: %v", i, err)
			}
			continue
		}
		passed++
	}
	ok := passed == p.cfg.item4Cycles && firstErr == ""
	return itemResult{
		Passed: ok,
		Error:  firstErr,
		Metrics: map[string]any{
			"passed":    passed,
			"total":     p.cfg.item4Cycles,
			"idle_secs": p.cfg.item4IdleSecs,
		},
	}
}

// Item 5: Verify JSON (heartbeat) and binary (artifact GET, result POST)
// requests and responses keep bytes unchanged, signatures verified,
// Cache-Control includes no-store + no-transform, and Content-Encoding absent.
func (p *probeRunner) runItem5(ctx context.Context) itemResult {
	checks := map[string]bool{
		"heartbeat": false,
		"artifact":  false,
		"result":    false,
	}

	// 1. JSON heartbeat.
	resHB, err := p.sendVerifiedHeartbeat(ctx, p.gw)
	if err != nil {
		return itemResult{Passed: false, Error: fmt.Sprintf("heartbeat: %v", err), Metrics: map[string]any{"checks": checks}}
	}
	if err := checkItem5Headers("heartbeat", resHB.Header); err != nil {
		return itemResult{Passed: false, Error: err.Error(), Metrics: map[string]any{"checks": checks}}
	}
	checks["heartbeat"] = true

	// 2. Binary artifact GET.
	target := "/node/v1/artifacts/" + p.cfg.artifactDigest
	reqArt, err := p.signer.NewRequest("GET", target, nil)
	if err != nil {
		return itemResult{Passed: false, Error: fmt.Sprintf("artifact sign: %v", err), Metrics: map[string]any{"checks": checks}}
	}
	respArt, err := p.gw.Open(ctx, reqArt, http.Header{"Range": []string{"bytes=0-1023"}})
	if err != nil {
		return itemResult{Passed: false, Error: fmt.Sprintf("artifact get: %v", err), Metrics: map[string]any{"checks": checks}}
	}
	_, readErr := io.Copy(io.Discard, respArt.Body)
	respArt.Body.Close()
	if readErr != nil {
		return itemResult{Passed: false, Error: fmt.Sprintf("artifact read: %v", readErr), Metrics: map[string]any{"checks": checks}}
	}
	if respArt.StatusCode != http.StatusPartialContent && respArt.StatusCode != http.StatusOK {
		return itemResult{Passed: false, Error: fmt.Sprintf("artifact status %d", respArt.StatusCode), Metrics: map[string]any{"checks": checks}}
	}
	if err := checkItem5Headers("artifact", respArt.Header); err != nil {
		return itemResult{Passed: false, Error: err.Error(), Metrics: map[string]any{"checks": checks}}
	}
	checks["artifact"] = true

	// 3. Binary + compressible result POST (would trigger proxy auto-gzip if not suppressed).
	payload := bytes.Repeat([]byte(`{"compressible":"payload","bin":"\x00\xff"}`+"\n"), 1024)
	resUp, _, err := p.sendResultUpload(ctx, "p3-item5-check", payload)
	if err != nil {
		return itemResult{Passed: false, Error: fmt.Sprintf("result upload: %v", err), Metrics: map[string]any{"checks": checks}}
	}
	if err := checkItem5Headers("result", resUp.Header); err != nil {
		return itemResult{Passed: false, Error: err.Error(), Metrics: map[string]any{"checks": checks}}
	}
	checks["result"] = true

	return itemResult{
		Passed:  true,
		Metrics: map[string]any{"checks": checks},
	}
}

func checkItem5Headers(label string, h http.Header) error {
	if ce := h.Get("Content-Encoding"); ce != "" {
		return fmt.Errorf("%s: unexpected Content-Encoding %q", label, ce)
	}
	if !hasCacheControlTokens(h, "no-store", "no-transform") {
		return fmt.Errorf("%s: Cache-Control %q lacks no-store and no-transform", label, strings.Join(h.Values("Cache-Control"), ", "))
	}
	return nil
}

func hasCacheControlTokens(h http.Header, want ...string) bool {
	have := map[string]bool{}
	for _, v := range h.Values("Cache-Control") {
		for _, part := range strings.Split(v, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok != "" {
				have[tok] = true
			}
		}
	}
	for _, w := range want {
		if !have[strings.ToLower(w)] {
			return false
		}
	}
	return true
}

// Item 6: Soak (default 1,800 serial signed heartbeats at 2 s).
// Pass bar: >=99.5% succeed, p50 <= 400 ms, p99 <= 2000 ms, <= 1 gap > 30 s,
// 0 unsigned answers accepted.
func (p *probeRunner) runItem6(ctx context.Context) itemResult {
	if p.cfg.item6Beats <= 0 || p.cfg.item6IntervalMs < 0 {
		return itemResult{Passed: false, Error: fmt.Sprintf("invalid item6 parameters: beats=%d interval_ms=%d", p.cfg.item6Beats, p.cfg.item6IntervalMs)}
	}
	interval := time.Duration(p.cfg.item6IntervalMs) * time.Millisecond
	latencies := make([]time.Duration, 0, p.cfg.item6Beats)
	succeeded := 0
	failed := 0
	unsignedRejected := 0
	soakStart := time.Now()
	var lastSuccess time.Time
	var lastBeatFailed bool
	var maxGap time.Duration
	gapsOver30s := 0

	recordGap := func(gap time.Duration) {
		if gap > maxGap {
			maxGap = gap
		}
		if gap > 30*time.Second {
			gapsOver30s++
		}
	}

	for i := 0; i < p.cfg.item6Beats; i++ {
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		res, err := p.sendVerifiedHeartbeat(ctx, p.gw)
		if err == nil {
			lat := time.Since(start)
			latencies = append(latencies, lat)
			succeeded++
			now := time.Now()
			if lastSuccess.IsZero() {
				if failed > 0 {
					recordGap(now.Sub(soakStart))
				}
			} else {
				recordGap(now.Sub(lastSuccess))
			}
			lastSuccess = now
			lastBeatFailed = false
		} else {
			failed++
			lastBeatFailed = true
			if res != nil && (len(res.Header.Values(proto.HeaderPrimaryKey)) == 0 || len(res.Header.Values(proto.HeaderPrimarySig)) == 0) {
				unsignedRejected++
			}
		}

		if i+1 < p.cfg.item6Beats && interval > 0 {
			if rem := time.Until(start.Add(interval)); rem > 0 {
				timer := time.NewTimer(rem)
				select {
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
			}
		}
	}

	soakEnd := time.Now()
	if lastSuccess.IsZero() {
		if failed > 0 {
			recordGap(soakEnd.Sub(soakStart))
		}
	} else if lastBeatFailed {
		recordGap(soakEnd.Sub(lastSuccess))
	}

	var p50, p99 time.Duration
	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		p50 = percentileDuration(latencies, 0.50)
		p99 = percentileDuration(latencies, 0.99)
	}

	var errs []string
	if succeeded*1000 < p.cfg.item6Beats*995 {
		errs = append(errs, fmt.Sprintf("success %d/%d < 99.5%%", succeeded, p.cfg.item6Beats))
	}
	if len(latencies) == 0 {
		errs = append(errs, "zero successful beats")
	} else {
		if p50 > 400*time.Millisecond {
			errs = append(errs, fmt.Sprintf("p50 %v > 400ms", p50))
		}
		if p99 > 2000*time.Millisecond {
			errs = append(errs, fmt.Sprintf("p99 %v > 2000ms", p99))
		}
	}
	if gapsOver30s > 1 {
		errs = append(errs, fmt.Sprintf("gaps_over_30s %d > 1", gapsOver30s))
	}

	return itemResult{
		Passed: len(errs) == 0,
		Error:  strings.Join(errs, "; "),
		Metrics: map[string]any{
			"succeeded":         succeeded,
			"failed":            failed,
			"total":             p.cfg.item6Beats,
			"interval_ms":       p.cfg.item6IntervalMs,
			"unsigned_rejected": unsignedRejected,
			"unsigned_accepted": 0,
			"p50_ms":            p50.Milliseconds(),
			"p99_ms":            p99.Milliseconds(),
			"max_gap_ms":        maxGap.Milliseconds(),
			"gaps_over_30s":     gapsOver30s,
		},
	}
}

func percentileDuration(sorted []time.Duration, q float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(q*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// Item 7: Negative control against --negative-url (default
// https://spawn-relay.fclaude.work): send 5 signed heartbeats and assert every
// HTTP response (especially HTTP 200) is rejected by proto.VerifyResponse.
func (p *probeRunner) runItem7(ctx context.Context) itemResult {
	negGW, err := transport.ParseGateway(p.cfg.negativeURL, p.client)
	if err != nil {
		return itemResult{Passed: false, Error: fmt.Sprintf("negative URL: %v", err)}
	}
	const attempts = 5
	httpResponses := 0
	http200Rejected := 0
	signedAccepted := 0
	failures := 0
	var lastTransportErr string

	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			lastTransportErr = ctx.Err().Error()
			break
		}
		res, err := p.sendVerifiedHeartbeat(ctx, negGW)
		if res != nil {
			httpResponses++
		}
		if err == nil {
			signedAccepted++
			continue
		}
		failures++
		if res != nil && res.Status == http.StatusOK {
			http200Rejected++
		}
		if res == nil {
			lastTransportErr = err.Error()
		}
	}

	var errMsg string
	switch {
	case signedAccepted > 0:
		errMsg = fmt.Sprintf("negative endpoint had %d signed responses accepted (expected 0)", signedAccepted)
	case httpResponses < attempts:
		errMsg = fmt.Sprintf("only %d/%d requests received an HTTP response (last transport error: %s)", httpResponses, attempts, lastTransportErr)
	case http200Rejected != attempts:
		errMsg = fmt.Sprintf("http_200_rejected=%d, want %d (negative control must reject unsigned HTTP 200 responses)", http200Rejected, attempts)
	case failures != attempts:
		errMsg = fmt.Sprintf("failures=%d, want %d", failures, attempts)
	}

	return itemResult{
		Passed: errMsg == "",
		Error:  errMsg,
		Metrics: map[string]any{
			"negative_url":      p.cfg.negativeURL,
			"attempts":          attempts,
			"http_responses":    httpResponses,
			"http_200_rejected": http200Rejected,
			"signed_accepted":   signedAccepted,
			"failures":          failures,
		},
	}
}
