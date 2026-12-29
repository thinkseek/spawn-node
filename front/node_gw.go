package front

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	// MaxNodeClockSkewMs matches `spawn-node-gateway` ±120s window.
	MaxNodeClockSkewMs uint64 = 120_000
	// DefaultMaxArtifactUploadBytes bounds single artifact CAS uploads (64 MiB).
	DefaultMaxArtifactUploadBytes uint64 = 64 * 1024 * 1024
)

// NodeGWConfig configures `spawn-node front --serve node` (`spawn-node-gw`).
type NodeGWConfig struct {
	CoreSock               string
	ListenAddr             string
	KeyFile                string
	PrimaryKey             ed25519.PrivateKey // optional test override; skips KeyFile load/create
	CASDir                 string
	ArtifactsDir           string
	ResultsDir             string
	PublicPrefix           string
	Cells                  []string
	MaxArtifactUploadBytes uint64
	BindRetryTimeout       time.Duration
	ShutdownTimeout        time.Duration
	Clock                  func() time.Time
	SkipStartPing          bool
}

// NodeGWHandler serves `/node/v1/*` and CAS artifacts/manifest on `:18096`
// backed strictly by local Rust `core.sock` (`/ipc/v1/node/*`) with zero `*DATABASE_URL*`.
type NodeGWHandler struct {
	sockPath      string
	transport     *http.Transport
	ipcClient     *http.Client
	primaryPriv   ed25519.PrivateKey
	primaryPub    ed25519.PublicKey
	primaryKeyID  string
	casDir        string
	casStore      *cas.Store
	artifactsDir  string
	resultsDir    string
	publicPrefix  string
	cells         []string
	maxUpload     uint64
	clock         func() time.Time
	keys          *NodeKeyCache
	limiter       *NodeLimiter
	inFlight      *ResultInFlight
	seq           atomic.Uint64
	ipcKeyLookups atomic.Uint64
}

// NewNodeGWHandler validates zero-DB env, core.sock, primary PKCS#8 key, and builds NodeGWHandler.
func NewNodeGWHandler(cfg NodeGWConfig) (*NodeGWHandler, error) {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return nil, err
	}
	if err := ValidateCoreSocket(cfg.CoreSock); err != nil {
		return nil, err
	}
	prefix := strings.TrimSuffix(cfg.PublicPrefix, "/")
	if prefix != "" && (!strings.HasPrefix(prefix, "/") || strings.ContainsAny(prefix, "%?#")) {
		return nil, fmt.Errorf("node-gw: invalid public prefix %q", cfg.PublicPrefix)
	}
	priv := cfg.PrimaryKey
	if len(priv) == 0 {
		loaded, err := LoadOrCreatePrimaryKey(cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		priv = loaded
	} else if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("node-gw: PrimaryKey must be 64-byte Ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)

	transport := NewCoreTransport(cfg.CoreSock)
	if !cfg.SkipStartPing {
		if err := probeCoreHello(transport); err != nil {
			transport.CloseIdleConnections()
			return nil, err
		}
	}

	var casStore *cas.Store
	if cfg.CASDir != "" {
		s, err := cas.Open(cfg.CASDir)
		if err != nil {
			transport.CloseIdleConnections()
			return nil, err
		}
		casStore = s
	}

	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	cells := append([]string(nil), cfg.Cells...)
	if len(cells) == 0 {
		cells = []string{"c0"}
	}
	maxUp := cfg.MaxArtifactUploadBytes
	if maxUp == 0 {
		maxUp = DefaultMaxArtifactUploadBytes
	}

	return &NodeGWHandler{
		sockPath:     cfg.CoreSock,
		transport:    transport,
		ipcClient:    &http.Client{Transport: transport, Timeout: 30 * time.Second},
		primaryPriv:  priv,
		primaryPub:   pub,
		primaryKeyID: proto.KeyID(pub),
		casDir:       cfg.CASDir,
		casStore:     casStore,
		artifactsDir: cfg.ArtifactsDir,
		resultsDir:   cfg.ResultsDir,
		publicPrefix: prefix,
		cells:        cells,
		maxUpload:    maxUp,
		clock:        clk,
		keys:         NewNodeKeyCache(NodeKeyCacheTTL, NodeKeyCacheCap, clk),
		limiter:      NewNodeLimiter(clk),
		inFlight:     NewResultInFlight(),
	}, nil
}

// Close releases idle UDS connections.
func (h *NodeGWHandler) Close() {
	if h.transport != nil {
		h.transport.CloseIdleConnections()
	}
}

// PrimaryPublicKey returns the gateway's Ed25519 public key.
func (h *NodeGWHandler) PrimaryPublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), h.primaryPub...)
}

// KeyCache exposes the node key cache (for testing cache misses & eviction).
func (h *NodeGWHandler) KeyCache() *NodeKeyCache { return h.keys }

// KeyLookupCount reports how many times `/ipc/v1/node/key` was queried.
func (h *NodeGWHandler) KeyLookupCount() uint64 { return h.ipcKeyLookups.Load() }

type nodeRid struct {
	NodeID string
	BootID string
	Seq    uint64
}

func ridOfRequest(r *http.Request) nodeRid {
	var rid nodeRid
	if vals := r.Header.Values(proto.HeaderNodeID); len(vals) == 1 && proto.IsLowerHex(vals[0], 64) {
		rid.NodeID = vals[0]
	}
	if vals := r.Header.Values(proto.HeaderNodeBoot); len(vals) == 1 && proto.IsLowerHex(vals[0], 32) {
		rid.BootID = vals[0]
	}
	if vals := r.Header.Values(proto.HeaderNodeSeq); len(vals) == 1 {
		if seq, err := proto.ParseDecimal(vals[0]); err == nil {
			rid.Seq = seq
		}
	}
	return rid
}

type gwRefusal struct {
	status int
	code   string
}

var (
	refBadRequest   = &gwRefusal{http.StatusBadRequest, "bad_request"}
	refBadSignature = &gwRefusal{http.StatusUnauthorized, "bad_signature"}
	refUnknownNode  = &gwRefusal{http.StatusUnauthorized, "unknown_node"}
	refRevoked      = &gwRefusal{http.StatusUnauthorized, "revoked"}
	// refArtifactRevoked refuses a revoked node's artifact PUT/GET/manifest
	// with 403 after a live core revocation check.
	refArtifactRevoked = &gwRefusal{http.StatusForbidden, "revoked"}
	refClockSkew       = &gwRefusal{http.StatusConflict, "clock_skew"}
	refReplay          = &gwRefusal{http.StatusConflict, "replay"}
	refStaleBoot       = &gwRefusal{http.StatusConflict, "stale_boot"}
	refBeatFirst       = &gwRefusal{http.StatusConflict, "beat_first"}
	refLeaseFenced     = &gwRefusal{http.StatusConflict, "lease_fenced"}
	refTooLarge        = &gwRefusal{http.StatusRequestEntityTooLarge, "too_large"}
	refRateLimited     = &gwRefusal{http.StatusTooManyRequests, "busy"}
	refUnavailable     = &gwRefusal{http.StatusServiceUnavailable, "busy"}
	refNotFound        = &gwRefusal{http.StatusNotFound, "not_found"}
)

func (h *NodeGWHandler) writeSignedJSON(w http.ResponseWriter, status int, rid nodeRid, nowMs uint64, body []byte) {
	in := proto.RespInput{
		Status:        status,
		NodeID:        rid.NodeID,
		BootID:        rid.BootID,
		Seq:           rid.Seq,
		ServerTimeMs:  nowMs,
		BodySHA256Hex: proto.SHA256Hex(body),
	}
	sig := proto.B64U(ed25519.Sign(h.primaryPriv, in.SigningInput()))
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set(proto.HeaderPrimaryKey, h.primaryKeyID)
	w.Header().Set(proto.HeaderPrimarySig, sig)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (h *NodeGWHandler) writeRefusal(w http.ResponseWriter, rid nodeRid, nowMs uint64, ref *gwRefusal) {
	body := fmt.Sprintf(`{"v":1,"error":%q,"server_time_ms":%d}`, ref.code, nowMs)
	h.writeSignedJSON(w, ref.status, rid, nowMs, []byte(body))
}

func (h *NodeGWHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	nowMs := uint64(h.clock().UnixMilli())
	rid := ridOfRequest(r)

	ref := h.route(w, r, nowMs, rid)
	if ref != nil {
		h.writeRefusal(w, rid, nowMs, ref)
	}
}

type routeVerb int

const (
	verbEnroll routeVerb = iota
	verbBeat
	verbSpec
	verbAgentEvents
	verbUsageBuckets
	verbResult
	verbManifest
	verbArtifactGet
	verbArtifactPut
)

func (h *NodeGWHandler) route(w http.ResponseWriter, r *http.Request, nowMs uint64, rid nodeRid) *gwRefusal {
	rawTarget := r.RequestURI
	if rawTarget == "" {
		rawTarget = r.URL.RequestURI()
	}
	target := rawTarget
	if h.publicPrefix != "" {
		var ok bool
		target, ok = strings.CutPrefix(rawTarget, h.publicPrefix)
		if !ok || target == "" {
			return refNotFound
		}
	}

	if err := proto.ValidateTarget(target); err != nil {
		return refBadRequest
	}
	pathOnly := target
	if idx := strings.IndexByte(pathOnly, '?'); idx >= 0 {
		pathOnly = pathOnly[:idx]
	}

	verb, param, matched := matchNodeVerb(r.Method, pathOnly)
	if !matched {
		return refBadRequest
	}

	// Exactly one of each Spawn-Node-* header.
	oneHeader := func(name string) (string, bool) {
		vals := r.Header.Values(name)
		if len(vals) != 1 {
			return "", false
		}
		return vals[0], true
	}
	nodeID, ok1 := oneHeader(proto.HeaderNodeID)
	bootID, ok2 := oneHeader(proto.HeaderNodeBoot)
	seqStr, ok3 := oneHeader(proto.HeaderNodeSeq)
	tsStr, ok4 := oneHeader(proto.HeaderNodeTs)
	sigB64, ok5 := oneHeader(proto.HeaderNodeSig)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return refBadRequest
	}
	if !proto.IsLowerHex(nodeID, 64) || !proto.IsLowerHex(bootID, 32) {
		return refBadRequest
	}
	seq, err := proto.ParseDecimal(seqStr)
	if err != nil {
		return refBadRequest
	}
	tsMs, err := proto.ParseDecimal(tsStr)
	if err != nil {
		return refBadRequest
	}
	if (verb == verbEnroll) != (seq == 0) {
		return refBadRequest
	}

	contentLen, ref := h.parseCanonicalContentLength(r, verb)
	if ref != nil {
		return ref
	}

	// Per-source peer budget pre-auth; the per-node bucket is charged only
	// after the Ed25519 signature verifies (an unauthenticated flood naming
	// another node must never drain that node's bucket).
	class := limitClassAPI
	if verb == verbArtifactGet || verb == verbManifest || verb == verbArtifactPut {
		class = limitClassArtifact
	}
	peer, source := sourceAddresses(r)
	if !h.limiter.AllowSource(class, source, peer) {
		return refRateLimited
	}

	// Clock skew check (±120s).
	if isClockSkewed(tsMs, nowMs) {
		return refClockSkew
	}

	// Check signature syntax before body read.
	sigRaw, err := proto.DecodeB64U(sigB64)
	if err != nil || len(sigRaw) != ed25519.SignatureSize {
		return refBadSignature
	}

	env := proto.Envelope{
		Method: r.Method,
		Path:   target,
		NodeID: nodeID,
		BootID: bootID,
		Seq:    seq,
		TsMs:   tsMs,
	}

	switch verb {
	case verbEnroll:
		return h.handleEnroll(w, r, env, sigRaw, contentLen, nowMs, rid)
	case verbBeat:
		return h.handleBeat(w, r, env, sigRaw, contentLen, nowMs, rid)
	case verbSpec:
		return h.handleSpec(w, r, env, sigRaw, contentLen, nowMs, rid)
	case verbAgentEvents:
		return h.handleAgentEvents(w, r, env, sigRaw, contentLen, nowMs, rid)
	case verbUsageBuckets:
		return h.handleUsageBuckets(w, r, env, sigRaw, contentLen, nowMs, rid)
	case verbResult:
		return h.handleResult(w, r, env, sigRaw, contentLen, param, nowMs, rid)
	case verbArtifactGet:
		return h.handleArtifactGet(w, r, env, sigRaw, param, nowMs, rid)
	case verbArtifactPut:
		return h.handleArtifactPut(w, r, env, sigRaw, contentLen, param, nowMs, rid)
	case verbManifest:
		return h.handleManifest(w, r, env, sigRaw, nowMs, rid)
	default:
		return refBadRequest
	}
}

func matchNodeVerb(method, path string) (verb routeVerb, param string, ok bool) {
	switch {
	case method == http.MethodPost && path == "/node/v1/enroll":
		return verbEnroll, "", true
	case method == http.MethodPost && path == "/node/v1/heartbeat":
		return verbBeat, "", true
	case method == http.MethodPost && path == "/node/v1/spec":
		return verbSpec, "", true
	case method == http.MethodPost && path == proto.AgentEventsPath:
		return verbAgentEvents, "", true
	case method == http.MethodPost && path == proto.NodeUsagePath:
		return verbUsageBuckets, "", true
	case method == http.MethodPost && strings.HasPrefix(path, "/node/v1/jobs/") && strings.HasSuffix(path, "/result"):
		jobID := strings.TrimSuffix(strings.TrimPrefix(path, "/node/v1/jobs/"), "/result")
		if proto.ValidJobID(jobID) {
			return verbResult, jobID, true
		}
		return 0, "", false
	case method == http.MethodGet && path == "/node/v1/registry-manifest":
		return verbManifest, "", true
	case method == http.MethodGet && strings.HasPrefix(path, "/node/v1/artifacts/"):
		digest := strings.TrimPrefix(path, "/node/v1/artifacts/")
		if hexStr, ok := ParseArtifactDigest(digest); ok {
			return verbArtifactGet, hexStr, true
		}
		return 0, "", false
	case (method == http.MethodPut || method == http.MethodPost) && strings.HasPrefix(path, "/node/v1/artifacts/"):
		digest := strings.TrimPrefix(path, "/node/v1/artifacts/")
		if hexStr, ok := ParseArtifactDigest(digest); ok {
			return verbArtifactPut, hexStr, true
		}
		return 0, "", false
	default:
		return 0, "", false
	}
}

func (h *NodeGWHandler) capForVerb(verb routeVerb) uint64 {
	switch verb {
	case verbEnroll:
		return proto.MaxEnrollBody
	case verbBeat:
		return proto.MaxHeartbeatBody
	case verbSpec:
		return proto.MaxSpecBody
	case verbAgentEvents, verbUsageBuckets:
		return proto.MaxAgentEventsBody
	case verbResult:
		return proto.MaxResultMeta + 1 + proto.MaxResultLog
	case verbArtifactPut:
		return h.maxUpload
	case verbManifest, verbArtifactGet:
		return 0
	default:
		return 0
	}
}

func (h *NodeGWHandler) parseCanonicalContentLength(r *http.Request, verb routeVerb) (uint64, *gwRefusal) {
	if len(r.TransferEncoding) > 0 || len(r.Header.Values("Transfer-Encoding")) > 0 {
		return 0, refBadRequest
	}
	clVals := r.Header.Values("Content-Length")
	if verb == verbManifest || verb == verbArtifactGet {
		if len(clVals) == 0 {
			return 0, nil
		}
		if len(clVals) > 1 {
			return 0, refBadRequest
		}
		cl, err := proto.ParseDecimal(clVals[0])
		if err != nil || cl != 0 {
			return 0, refBadRequest
		}
		return 0, nil
	}
	if len(clVals) != 1 {
		return 0, refBadRequest
	}
	cl, err := proto.ParseDecimal(clVals[0])
	if err != nil {
		return 0, refBadRequest
	}
	if cl > h.capForVerb(verb) {
		if verb == verbResult || verb == verbArtifactPut || verb == verbAgentEvents || verb == verbUsageBuckets {
			return 0, refTooLarge
		}
		return 0, refBadRequest
	}
	return cl, nil
}

func isClockSkewed(tsMs, nowMs uint64) bool {
	if tsMs > nowMs {
		return tsMs-nowMs > MaxNodeClockSkewMs
	}
	return nowMs-tsMs > MaxNodeClockSkewMs
}

// parseSourceAddr parses a bare IP, `v4:port` or `[v6]:port`, then unmaps
// IPv4-mapped IPv6 and strips any IPv6 zone so equivalent spellings share
// one rate-limit bucket (a zone cannot mint unlimited buckets).
func parseSourceAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if len(s) > 2 && s[0] == '[' && s[len(s)-1] == ']' {
		if inner := s[1 : len(s)-1]; strings.Contains(inner, ":") {
			if addr, err := netip.ParseAddr(inner); err == nil {
				return addr.Unmap().WithZone(""), true
			}
		}
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().WithZone(""), true
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
			return addr.Unmap().WithZone(""), true
		}
	}
	return netip.Addr{}, false
}

// sourceAddresses returns the actual TCP peer address and the effective
// per-source address (the last X-Forwarded-For hop only for a loopback peer).
// Both are normalized (no zone, IPv4-mapped unmapped). An unparseable
// RemoteAddr fails closed to the shared invalid address and never trusts
// X-Forwarded-For. Callers must always rate-limit the peer too: a loopback
// proxy caller can otherwise rotate X-Forwarded-For to bypass per-source
// limits.
func sourceAddresses(r *http.Request) (peer, source netip.Addr) {
	peer, ok := parseSourceAddr(r.RemoteAddr)
	if !ok {
		return netip.Addr{}, netip.Addr{}
	}
	source = peer
	if peer.IsLoopback() {
		xffs := r.Header.Values("X-Forwarded-For")
		if len(xffs) > 0 {
			lastHdr := xffs[len(xffs)-1]
			parts := strings.Split(lastHdr, ",")
			if cand, candOK := parseSourceAddr(parts[len(parts)-1]); candOK {
				source = cand
			}
		}
	}
	return peer, source
}

func readExactBytes(r io.Reader, n uint64) ([]byte, bool) {
	if n == 0 {
		return []byte{}, true
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	if err != nil {
		return nil, false
	}
	// Ensure sender did not sneak extra trailing bytes if reader wasn't EOF-bounded.
	var extra [1]byte
	if rn, _ := r.Read(extra[:]); rn != 0 {
		return nil, false
	}
	return buf, true
}

func verifyRawEnvelope(env proto.Envelope, pub ed25519.PublicKey, sigRaw []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sigRaw) != ed25519.SignatureSize {
		return false
	}
	if !proto.IsLowerHex(env.NodeID, 64) || !proto.IsLowerHex(env.BootID, 32) || !proto.IsLowerHex(env.BodySHA256Hex, 64) {
		return false
	}
	return ed25519.Verify(pub, env.SigningInput(), sigRaw)
}

func (h *NodeGWHandler) resolveVerifiedNode(ctx context.Context, class limitClass, env proto.Envelope, sigRaw []byte) (ed25519.PublicKey, string, *gwRefusal) {
	return h.resolveVerifiedNodeChecked(ctx, class, env, sigRaw, false)
}

// resolveVerifiedNodeFresh always consults core /ipc/v1/node/key, ignoring a
// warm NodeKeyCache, and refuses a revoked node with 403 (artifact routes).
func (h *NodeGWHandler) resolveVerifiedNodeFresh(ctx context.Context, class limitClass, env proto.Envelope, sigRaw []byte) (ed25519.PublicKey, string, *gwRefusal) {
	return h.resolveVerifiedNodeChecked(ctx, class, env, sigRaw, true)
}

func (h *NodeGWHandler) resolveVerifiedNodeChecked(ctx context.Context, class limitClass, env proto.Envelope, sigRaw []byte, fresh bool) (ed25519.PublicKey, string, *gwRefusal) {
	if cached, ok := h.keys.Get(env.NodeID); ok {
		// Verify locally before any fresh core lookup so unauthenticated
		// bad-signature requests cannot amplify IPC traffic.
		if !verifyRawEnvelope(env, cached.Pub, sigRaw) {
			return nil, "", refBadSignature
		}
		if !fresh {
			if !h.limiter.AllowNode(class, env.NodeID) {
				return nil, "", refRateLimited
			}
			return cached.Pub, cached.BootID, nil
		}
	}

	h.ipcKeyLookups.Add(1)
	keyReq, _ := json.Marshal(struct {
		NodeID string `json:"node_id"`
	}{NodeID: env.NodeID})
	status, rawResp, err := h.callCoreIPC(ctx, "/ipc/v1/node/key", keyReq)
	if err != nil {
		return nil, "", refUnavailable
	}
	if status == http.StatusNotFound {
		h.keys.Evict(env.NodeID)
		return nil, "", refUnknownNode
	}
	if status != http.StatusOK {
		return nil, "", refUnavailable
	}
	var ans struct {
		NodeID    string  `json:"node_id"`
		PubkeyB64 string  `json:"pubkey_b64"`
		BootID    *string `json:"boot_id"`
		Revoked   bool    `json:"revoked"`
	}
	if err := json.Unmarshal(rawResp, &ans); err != nil {
		return nil, "", refUnavailable
	}
	pub, ok := decodeBase64Pubkey(ans.PubkeyB64)
	if !ok || proto.KeyID(pub) != env.NodeID {
		return nil, "", refUnknownNode
	}
	if !verifyRawEnvelope(env, pub, sigRaw) {
		if ans.Revoked {
			h.keys.Evict(env.NodeID)
		}
		return nil, "", refBadSignature
	}
	if ans.Revoked {
		h.keys.Evict(env.NodeID)
		if fresh {
			return nil, "", refArtifactRevoked
		}
		return nil, "", refRevoked
	}
	boot := ""
	if ans.BootID != nil {
		boot = *ans.BootID
	}
	if !h.limiter.AllowNode(class, env.NodeID) {
		return nil, "", refRateLimited
	}
	h.keys.Put(env.NodeID, pub, boot)
	return pub, boot, nil
}

func decodeBase64Pubkey(s string) (ed25519.PublicKey, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if clean == "" {
		return nil, false
	}
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), true
	}
	if b, err := base64.RawURLEncoding.Strict().DecodeString(clean); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), true
	}
	return nil, false
}

func (h *NodeGWHandler) servesCell(cellID string) bool {
	for _, c := range h.cells {
		if c == cellID {
			return true
		}
	}
	return false
}

func (h *NodeGWHandler) handleEnroll(w http.ResponseWriter, r *http.Request, env proto.Envelope, sigRaw []byte, cl uint64, nowMs uint64, rid nodeRid) *gwRefusal {
	body, ok := readExactBytes(r.Body, cl)
	if !ok {
		return refBadRequest
	}
	if err := proto.ValidateJSON(body); err != nil {
		return refBadRequest
	}
	var req struct {
		V      *json.Number    `json:"v"`
		Token  string          `json:"token"`
		Pubkey string          `json:"pubkey"`
		Spec   json.RawMessage `json:"spec"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.V == nil {
		return refBadRequest
	}
	if v, err := proto.ParseDecimal(req.V.String()); err != nil || v != 1 {
		return refBadRequest
	}
	tok, err := enroll.ParseToken(req.Token)
	if err != nil {
		return refBadRequest
	}
	pubRaw, err := proto.DecodeB64U(req.Pubkey)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return refBadRequest
	}
	pub := ed25519.PublicKey(pubRaw)
	if proto.KeyID(pub) != env.NodeID {
		return refBadSignature
	}
	pinSum := sha256.Sum256(h.primaryPub)
	if !bytes.Equal(pinSum[:16], tok.PinPrefix[:]) {
		return refBadRequest
	}
	specBytes, ok := jsonObjectMemberBytes(body, "spec")
	if !ok || len(specBytes) > proto.MaxSpecBody {
		return refBadRequest
	}
	cellID, ok := validateNodeSpec(specBytes)
	if !ok || !h.servesCell(cellID) {
		return refBadRequest
	}

	env.BodySHA256Hex = proto.SHA256Hex(body)
	if !verifyRawEnvelope(env, pub, sigRaw) {
		return refBadSignature
	}
	if !h.limiter.AllowNode(limitClassAPI, env.NodeID) {
		return refRateLimited
	}

	tokSum := sha256.Sum256([]byte(tok.Raw))
	ipcReq, err := marshalCompactNoEscape(struct {
		TokenSHA256Hex string          `json:"token_sha256_hex"`
		PubkeyB64      string          `json:"pubkey_b64"`
		BootID         string          `json:"boot_id"`
		SpecSHA256     string          `json:"spec_sha256"`
		Spec           json.RawMessage `json:"spec"`
	}{
		TokenSHA256Hex: hex.EncodeToString(tokSum[:]),
		PubkeyB64:      base64.StdEncoding.EncodeToString(pub),
		BootID:         env.BootID,
		SpecSHA256:     proto.SHA256Hex(specBytes),
		Spec:           json.RawMessage(specBytes),
	})
	if err != nil {
		return refUnavailable
	}
	status, rawResp, err := h.callCoreIPC(r.Context(), "/ipc/v1/node/enroll", ipcReq)
	if err != nil || status != http.StatusOK {
		return refUnavailable
	}
	var ipcAns struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		Name  string `json:"name"`
	}
	if err := json.Unmarshal(rawResp, &ipcAns); err != nil {
		return refUnavailable
	}
	if !ipcAns.OK {
		switch ipcAns.Error {
		case "bad_request":
			return refBadRequest
		case "bad_token", "key_in_use":
			return refUnknownNode
		default:
			return refUnavailable
		}
	}

	h.keys.Put(env.NodeID, pub, env.BootID)
	ans := struct {
		V             int    `json:"v"`
		ServerTimeMs  uint64 `json:"server_time_ms"`
		PrimaryPubkey string `json:"primary_pubkey"`
		Name          string `json:"name,omitempty"`
	}{
		V:             1,
		ServerTimeMs:  nowMs,
		PrimaryPubkey: proto.B64U(h.primaryPub),
		Name:          ipcAns.Name,
	}
	outBytes, err := marshalCompactNoEscape(ans)
	if err != nil {
		return refUnavailable
	}
	h.writeSignedJSON(w, http.StatusOK, rid, nowMs, outBytes)
	return nil
}

func (h *NodeGWHandler) handleBeat(w http.ResponseWriter, r *http.Request, env proto.Envelope, sigRaw []byte, cl uint64, nowMs uint64, rid nodeRid) *gwRefusal {
	body, ok := readExactBytes(r.Body, cl)
	if !ok {
		return refBadRequest
	}
	if err := proto.ValidateJSON(body); err != nil {
		return refBadRequest
	}
	cellID, ok := validateHeartbeatBody(body)
	if !ok || !h.servesCell(cellID) {
		return refBadRequest
	}
	env.BodySHA256Hex = proto.SHA256Hex(body)

	// Verify node Ed25519 signature BEFORE committing beat in PG via /ipc/v1/node/beat.
	pub, _, ref := h.resolveVerifiedNode(r.Context(), limitClassAPI, env, sigRaw)
	if ref != nil {
		return ref
	}

	ipcReq, err := marshalCompactNoEscape(struct {
		NodeID string          `json:"node_id"`
		BootID string          `json:"boot_id"`
		Seq    uint64          `json:"seq"`
		Beat   json.RawMessage `json:"beat"`
	}{
		NodeID: env.NodeID,
		BootID: env.BootID,
		Seq:    env.Seq,
		Beat:   json.RawMessage(body),
	})
	if err != nil {
		return refUnavailable
	}
	status, rawResp, err := h.callCoreIPC(r.Context(), "/ipc/v1/node/beat", ipcReq)
	if err != nil || status != http.StatusOK {
		return refUnavailable
	}

	var ipcAns struct {
		OK           bool              `json:"ok"`
		Error        string            `json:"error"`
		Pubkey       string            `json:"pubkey"`
		ServerTimeMs uint64            `json:"server_time_ms"`
		NextBeatMs   int64             `json:"next_beat_ms"`
		LeaseTTLS    int64             `json:"lease_ttl_s"`
		NeedSpec     bool              `json:"need_spec"`
		NeedSync     map[string]string `json:"need_sync"`
		Renewed      []proto.JobEpoch  `json:"renewed"`
		Fenced       []proto.Fenced    `json:"fenced"`
		AckedResults []proto.JobEpoch  `json:"acked_results"`
		Grants       []json.RawMessage `json:"grants"`
		Drain        bool              `json:"drain"`
		// Release is the fleet auto-upgrade offer the core ledger attached
		// to this beat answer (spawn-node#26 / spawn PR #464). The Go front
		// reconstructs the signed Ack, so it must copy the field explicitly;
		// a malformed offer is dropped rather than forwarded.
		Release *proto.Release `json:"release,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(rawResp))
	dec.UseNumber()
	if err := dec.Decode(&ipcAns); err != nil {
		return refUnavailable
	}
	if ipcAns.Pubkey != "" {
		if ledgerPub, ok := decodeBase64Pubkey(ipcAns.Pubkey); ok {
			if !verifyRawEnvelope(env, ledgerPub, sigRaw) {
				h.keys.Evict(env.NodeID)
				return refBadSignature
			}
			pub = ledgerPub
		}
	}
	if !ipcAns.OK {
		return h.mapLedgerRefusal(ipcAns.Error, env.NodeID, true)
	}

	expiresMs := ipcAns.ServerTimeMs + uint64(ipcAns.LeaseTTLS)*1000
	signedGrants := make([]proto.SignedGrant, 0, len(ipcAns.Grants))
	for _, gRaw := range ipcAns.Grants {
		grantBytes, err := buildCanonicalGrant(gRaw, env.NodeID, expiresMs)
		if err != nil {
			continue
		}
		sig := proto.B64U(ed25519.Sign(h.primaryPriv, proto.GrantSigningInput(grantBytes)))
		signedGrants = append(signedGrants, proto.SignedGrant{
			Grant: proto.B64U(grantBytes),
			Sig:   sig,
		})
	}
	needSync := ipcAns.NeedSync
	if needSync == nil {
		needSync = map[string]string{}
	}
	renewed := ipcAns.Renewed
	if renewed == nil {
		renewed = []proto.JobEpoch{}
	}
	fenced := ipcAns.Fenced
	if fenced == nil {
		fenced = []proto.Fenced{}
	}
	acked := ipcAns.AckedResults
	if acked == nil {
		acked = []proto.JobEpoch{}
	}
	// The core already validates the offer; re-check here because this front
	// re-signs the reconstructed Ack and must not forward a malformed block.
	release := ipcAns.Release
	if release != nil && proto.ValidateRelease(release) != nil {
		release = nil
	}
	ack := proto.Ack{
		V:            1,
		ServerTimeMs: nowMs,
		NextBeatMs:   ipcAns.NextBeatMs,
		LeaseTTLS:    ipcAns.LeaseTTLS,
		NeedSpec:     ipcAns.NeedSpec,
		NeedSync:     needSync,
		Renewed:      renewed,
		Fenced:       fenced,
		AckedResults: acked,
		Grants:       signedGrants,
		Drain:        ipcAns.Drain,
		Release:      release,
	}
	outBytes, err := marshalCompactNoEscape(ack)
	if err != nil {
		return refUnavailable
	}
	h.keys.Put(env.NodeID, pub, env.BootID)
	h.writeSignedJSON(w, http.StatusOK, rid, nowMs, outBytes)
	return nil
}

func (h *NodeGWHandler) handleSpec(w http.ResponseWriter, r *http.Request, env proto.Envelope, sigRaw []byte, cl uint64, nowMs uint64, rid nodeRid) *gwRefusal {
	body, ok := readExactBytes(r.Body, cl)
	if !ok {
		return refBadRequest
	}
	if err := proto.ValidateJSON(body); err != nil {
		return refBadRequest
	}
	cellID, ok := validateNodeSpec(body)
	if !ok || !h.servesCell(cellID) {
		return refBadRequest
	}
	env.BodySHA256Hex = proto.SHA256Hex(body)

	// Verify signature BEFORE calling /ipc/v1/node/spec.
	pub, _, ref := h.resolveVerifiedNode(r.Context(), limitClassAPI, env, sigRaw)
	if ref != nil {
		return ref
	}

	ipcReq, err := marshalCompactNoEscape(struct {
		NodeID     string          `json:"node_id"`
		BootID     string          `json:"boot_id"`
		SpecSHA256 string          `json:"spec_sha256"`
		Spec       json.RawMessage `json:"spec"`
	}{
		NodeID:     env.NodeID,
		BootID:     env.BootID,
		SpecSHA256: env.BodySHA256Hex,
		Spec:       json.RawMessage(body),
	})
	if err != nil {
		return refUnavailable
	}
	status, rawResp, err := h.callCoreIPC(r.Context(), "/ipc/v1/node/spec", ipcReq)
	if err != nil || status != http.StatusOK {
		return refUnavailable
	}
	var ipcAns struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Pubkey  string `json:"pubkey"`
		Changed bool   `json:"changed"`
	}
	if err := json.Unmarshal(rawResp, &ipcAns); err != nil {
		return refUnavailable
	}
	if ipcAns.Pubkey != "" {
		if ledgerPub, ok := decodeBase64Pubkey(ipcAns.Pubkey); ok {
			if !verifyRawEnvelope(env, ledgerPub, sigRaw) {
				h.keys.Evict(env.NodeID)
				return refBadSignature
			}
			pub = ledgerPub
		}
	}
	if !ipcAns.OK {
		return h.mapLedgerRefusal(ipcAns.Error, env.NodeID, true)
	}
	h.keys.Put(env.NodeID, pub, env.BootID)
	outBytes, _ := marshalCompactNoEscape(struct {
		V            int    `json:"v"`
		ServerTimeMs uint64 `json:"server_time_ms"`
		Changed      bool   `json:"changed"`
	}{
		V:            1,
		ServerTimeMs: nowMs,
		Changed:      ipcAns.Changed,
	})
	h.writeSignedJSON(w, http.StatusOK, rid, nowMs, outBytes)
	return nil
}

func (h *NodeGWHandler) handleUsageBuckets(w http.ResponseWriter, r *http.Request, env proto.Envelope, sigRaw []byte, cl uint64, nowMs uint64, rid nodeRid) *gwRefusal {
	body, ok := readExactBytes(r.Body, cl)
	if !ok {
		return refBadRequest
	}
	if err := proto.ValidateJSON(body); err != nil {
		return refBadRequest
	}
	push, err := proto.ParseNodeUsagePush(body)
	if err != nil {
		if errors.Is(err, proto.ErrBodyTooLarge) {
			return refTooLarge
		}
		return refBadRequest
	}
	if !h.servesCell(push.CellID) {
		return refBadRequest
	}
	env.BodySHA256Hex = proto.SHA256Hex(body)
	pub, _, ref := h.resolveVerifiedNode(r.Context(), limitClassAPI, env, sigRaw)
	if ref != nil {
		return ref
	}
	ipcReq, err := marshalCompactNoEscape(struct {
		NodeID  string                  `json:"node_id"`
		BootID  string                  `json:"boot_id"`
		Buckets []proto.NodeUsageBucket `json:"buckets"`
	}{
		NodeID:  env.NodeID,
		BootID:  env.BootID,
		Buckets: push.Buckets,
	})
	if err != nil {
		return refUnavailable
	}
	status, rawResp, err := h.callCoreIPC(r.Context(), "/ipc/v1/node/usage", ipcReq)
	if err != nil {
		return refUnavailable
	}
	if status == http.StatusRequestEntityTooLarge {
		return refTooLarge
	}
	if status == http.StatusBadRequest {
		return refBadRequest
	}
	if status != http.StatusOK {
		return refUnavailable
	}
	var ipcAns struct {
		OK       bool   `json:"ok"`
		Error    string `json:"error"`
		Pubkey   string `json:"pubkey"`
		Accepted int64  `json:"accepted"`
		Skipped  int64  `json:"skipped"`
	}
	if err := json.Unmarshal(rawResp, &ipcAns); err != nil {
		return refUnavailable
	}
	if ipcAns.Pubkey != "" {
		if ledgerPub, ok := decodeBase64Pubkey(ipcAns.Pubkey); ok {
			if !verifyRawEnvelope(env, ledgerPub, sigRaw) {
				h.keys.Evict(env.NodeID)
				return refBadSignature
			}
			pub = ledgerPub
		}
	}
	if !ipcAns.OK {
		return h.mapLedgerRefusal(ipcAns.Error, env.NodeID, true)
	}
	h.keys.Put(env.NodeID, pub, env.BootID)
	outBytes, err := marshalCompactNoEscape(proto.NodeUsageAnswer{
		V:            1,
		ServerTimeMs: nowMs,
		Accepted:     ipcAns.Accepted,
		Skipped:      ipcAns.Skipped,
	})
	if err != nil {
		return refUnavailable
	}
	h.writeSignedJSON(w, http.StatusOK, rid, nowMs, outBytes)
	return nil
}

func (h *NodeGWHandler) handleAgentEvents(w http.ResponseWriter, r *http.Request, env proto.Envelope, sigRaw []byte, cl uint64, nowMs uint64, rid nodeRid) *gwRefusal {
	body, ok := readExactBytes(r.Body, cl)
	if !ok {
		return refBadRequest
	}
	push, err := proto.ParseAgentEventsPush(body)
	if err != nil {
		if errors.Is(err, proto.ErrBodyTooLarge) {
			return refTooLarge
		}
		return refBadRequest
	}
	if !h.servesCell(push.CellID) {
		return refBadRequest
	}
	env.BodySHA256Hex = proto.SHA256Hex(body)

	// Verify signature BEFORE calling /ipc/v1/node/agent-events.
	pub, _, ref := h.resolveVerifiedNode(r.Context(), limitClassAPI, env, sigRaw)
	if ref != nil {
		return ref
	}

	ipcReq, err := marshalCompactNoEscape(struct {
		NodeID   string                  `json:"node_id"`
		BootID   string                  `json:"boot_id"`
		Terminal string                  `json:"terminal"`
		Events   []proto.AgentEventEntry `json:"events"`
	}{
		NodeID:   env.NodeID,
		BootID:   env.BootID,
		Terminal: push.Terminal,
		Events:   push.Events,
	})
	if err != nil {
		return refUnavailable
	}
	status, rawResp, err := h.callCoreIPC(r.Context(), "/ipc/v1/node/agent-events", ipcReq)
	if err != nil {
		return refUnavailable
	}
	if status == http.StatusRequestEntityTooLarge {
		return refTooLarge
	}
	if status == http.StatusBadRequest {
		return refBadRequest
	}
	if status != http.StatusOK {
		return refUnavailable
	}
	var ipcAns struct {
		OK              bool   `json:"ok"`
		Error           string `json:"error"`
		Pubkey          string `json:"pubkey"`
		TerminalAddress string `json:"terminal_address"`
		Received        uint64 `json:"received"`
		Inserted        uint64 `json:"inserted"`
		Deduplicated    uint64 `json:"deduplicated"`
		LatestEventID   *int64 `json:"latest_event_id"`
	}
	if err := json.Unmarshal(rawResp, &ipcAns); err != nil {
		return refUnavailable
	}
	if ipcAns.Pubkey != "" {
		if ledgerPub, ok := decodeBase64Pubkey(ipcAns.Pubkey); ok {
			if !verifyRawEnvelope(env, ledgerPub, sigRaw) {
				h.keys.Evict(env.NodeID)
				return refBadSignature
			}
			pub = ledgerPub
		}
	}
	if !ipcAns.OK {
		return h.mapLedgerRefusal(ipcAns.Error, env.NodeID, true)
	}
	h.keys.Put(env.NodeID, pub, env.BootID)
	outBytes, _ := marshalCompactNoEscape(proto.AgentEventsAnswer{
		V:               1,
		ServerTimeMs:    nowMs,
		TerminalAddress: ipcAns.TerminalAddress,
		Received:        ipcAns.Received,
		Inserted:        ipcAns.Inserted,
		Deduplicated:    ipcAns.Deduplicated,
		LatestEventID:   ipcAns.LatestEventID,
	})
	h.writeSignedJSON(w, http.StatusOK, rid, nowMs, outBytes)
	return nil
}

func (h *NodeGWHandler) handleResult(w http.ResponseWriter, r *http.Request, env proto.Envelope, sigRaw []byte, totalLen uint64, jobID string, nowMs uint64, rid nodeRid) *gwRefusal {
	// Read only metadata line up to MaxResultMeta + 1 byte before authenticating.
	metaWin := totalLen
	if metaWin > uint64(proto.MaxResultMeta)+1 {
		metaWin = uint64(proto.MaxResultMeta) + 1
	}
	br := bufio.NewReaderSize(r.Body, 64*1024)
	metaWithNL, err := readLineUpTo(br, int(metaWin))
	if err != nil {
		if len(metaWithNL) > proto.MaxResultMeta {
			return refTooLarge
		}
		return refBadRequest
	}
	metaLine := bytes.TrimSuffix(metaWithNL, []byte("\n"))
	if len(metaLine) > proto.MaxResultMeta {
		return refTooLarge
	}
	if err := proto.ValidateJSON(metaLine); err != nil {
		return refBadRequest
	}
	meta, ok := validateResultMeta(metaLine)
	if !ok || meta.JobID != jobID {
		return refBadRequest
	}
	logLen := totalLen - uint64(len(metaLine)) - 1
	if logLen > uint64(proto.MaxResultLog) {
		return refTooLarge
	}
	if logLen != meta.LogBytes {
		return refBadRequest
	}

	env.BodySHA256Hex = proto.SHA256Hex(metaLine)
	_, _, ref := h.resolveVerifiedNode(r.Context(), limitClassAPI, env, sigRaw)
	if ref != nil {
		return ref
	}

	claimKey := fmt.Sprintf("%s.%d", jobID, meta.LeaseEpoch)
	release, ok := h.inFlight.Claim(claimKey)
	if !ok {
		return refRateLimited
	}
	defer release()

	// Read remaining log directly from br (which wraps r.Body and holds any read-ahead).
	storedWritten, storeErr := StoreResult(h.resultsDir, jobID, meta.LeaseEpoch, metaLine, meta.LogBytes, meta.LogSHA256, br)
	if storeErr != nil {
		switch {
		case errors.Is(storeErr, errResultMismatch):
			return refBadRequest
		case errors.Is(storeErr, errResultTooLarge):
			return refTooLarge
		case errors.Is(storeErr, errResultConflict):
			return refLeaseFenced
		default:
			return refUnavailable
		}
	}

	// Inject result_sha256 without converting numbers to floats.
	var metaObj map[string]any
	dec := json.NewDecoder(bytes.NewReader(metaLine))
	dec.UseNumber()
	if err := dec.Decode(&metaObj); err != nil || metaObj == nil {
		if storedWritten {
			RemoveResultDir(h.resultsDir, jobID, meta.LeaseEpoch)
		}
		return refBadRequest
	}
	metaObj["result_sha256"] = env.BodySHA256Hex

	ipcReq, err := marshalCompactNoEscape(struct {
		NodeID     string         `json:"node_id"`
		JobID      string         `json:"job_id"`
		LeaseEpoch uint64         `json:"lease_epoch"`
		Result     map[string]any `json:"result"`
	}{
		NodeID:     env.NodeID,
		JobID:      jobID,
		LeaseEpoch: meta.LeaseEpoch,
		Result:     metaObj,
	})
	if err != nil {
		if storedWritten {
			RemoveResultDir(h.resultsDir, jobID, meta.LeaseEpoch)
		}
		return refUnavailable
	}
	status, rawResp, err := h.callCoreIPC(r.Context(), "/ipc/v1/node/result", ipcReq)
	if err != nil || status != http.StatusOK {
		if storedWritten {
			RemoveResultDir(h.resultsDir, jobID, meta.LeaseEpoch)
		}
		return refUnavailable
	}
	var ipcAns struct {
		OK          bool `json:"ok"`
		LeaseFenced bool `json:"lease_fenced"`
	}
	if err := json.Unmarshal(rawResp, &ipcAns); err != nil {
		if storedWritten {
			RemoveResultDir(h.resultsDir, jobID, meta.LeaseEpoch)
		}
		return refUnavailable
	}
	if !ipcAns.OK || ipcAns.LeaseFenced {
		if storedWritten {
			RemoveResultDir(h.resultsDir, jobID, meta.LeaseEpoch)
		}
		return refLeaseFenced
	}

	outBytes, _ := marshalCompactNoEscape(struct {
		V            int    `json:"v"`
		ServerTimeMs uint64 `json:"server_time_ms"`
		JobID        string `json:"job_id"`
		LeaseEpoch   uint64 `json:"lease_epoch"`
	}{
		V:            1,
		ServerTimeMs: nowMs,
		JobID:        jobID,
		LeaseEpoch:   meta.LeaseEpoch,
	})
	h.writeSignedJSON(w, http.StatusOK, rid, nowMs, outBytes)
	return nil
}

func (h *NodeGWHandler) handleArtifactGet(w http.ResponseWriter, r *http.Request, env proto.Envelope, sigRaw []byte, hexStr string, nowMs uint64, rid nodeRid) *gwRefusal {
	env.BodySHA256Hex = proto.EmptySHA256Hex
	_, boot, ref := h.resolveVerifiedNodeFresh(r.Context(), limitClassArtifact, env, sigRaw)
	if ref != nil {
		return ref
	}
	if boot == "" || boot != env.BootID {
		return refBeatFirst
	}
	f, found := openArtifactFile(h.casDir, h.artifactsDir, hexStr)
	if !found {
		return refNotFound
	}
	defer f.Close()
	if !serveArtifactFileFD(w, r, f) {
		return refNotFound
	}
	return nil
}

func (h *NodeGWHandler) handleArtifactPut(w http.ResponseWriter, r *http.Request, env proto.Envelope, sigRaw []byte, cl uint64, hexStr string, nowMs uint64, rid nodeRid) *gwRefusal {
	// For binary artifact uploads, the request signature binds the target content SHA-256 hex.
	env.BodySHA256Hex = hexStr
	_, boot, ref := h.resolveVerifiedNodeFresh(r.Context(), limitClassArtifact, env, sigRaw)
	if ref != nil {
		return ref
	}
	if boot == "" || boot != env.BootID {
		return refBeatFirst
	}

	casRoot := ""
	if h.casStore != nil {
		casRoot = h.casStore.Root
	}
	written, err := writeCASObject(casRoot, hexStr, cl, h.maxUpload, r.Body)
	if err != nil {
		switch {
		case errors.Is(err, errCASUploadTooLarge):
			return refTooLarge
		case errors.Is(err, errCASDigestMismatch):
			return refBadRequest
		default:
			return refUnavailable
		}
	}

	digest := "sha256:" + hexStr
	pinRef := fmt.Sprintf("%s-%d", env.NodeID[:16], env.Seq)
	casReq, _ := marshalCompactNoEscape(struct {
		Action    string `json:"action"`
		Digest    string `json:"digest"`
		Namespace string `json:"namespace"`
		Owner     string `json:"owner"`
		Ref       string `json:"ref"`
	}{
		Action:    "pin",
		Digest:    digest,
		Namespace: "artifacts",
		Owner:     "node-gw",
		Ref:       pinRef,
	})
	status, rawResp, err := h.callCoreIPC(r.Context(), "/ipc/v1/node/cas", casReq)
	if err != nil || status != http.StatusOK {
		return refUnavailable
	}
	var casAns struct {
		Status    string `json:"status"`
		SizeBytes uint64 `json:"size_bytes"`
	}
	if err := json.Unmarshal(rawResp, &casAns); err != nil {
		return refUnavailable
	}
	if casAns.Status != "ok" {
		return refUnavailable
	}
	outBytes, _ := marshalCompactNoEscape(struct {
		V            int    `json:"v"`
		ServerTimeMs uint64 `json:"server_time_ms"`
		Digest       string `json:"digest"`
		SizeBytes    int64  `json:"size_bytes"`
		Pinned       bool   `json:"pinned"`
	}{
		V:            1,
		ServerTimeMs: nowMs,
		Digest:       digest,
		SizeBytes:    written,
		Pinned:       true,
	})
	h.writeSignedJSON(w, http.StatusOK, rid, nowMs, outBytes)
	return nil
}

func (h *NodeGWHandler) handleManifest(w http.ResponseWriter, r *http.Request, env proto.Envelope, sigRaw []byte, nowMs uint64, rid nodeRid) *gwRefusal {
	env.BodySHA256Hex = proto.EmptySHA256Hex
	_, boot, ref := h.resolveVerifiedNodeFresh(r.Context(), limitClassArtifact, env, sigRaw)
	if ref != nil {
		return ref
	}
	if boot == "" || boot != env.BootID {
		return refBeatFirst
	}
	body, err := LoadRegistryManifest(h.artifactsDir, nowMs)
	if err != nil {
		if errors.Is(err, errManifestMissing) {
			return refNotFound
		}
		return refUnavailable
	}
	h.writeSignedJSON(w, http.StatusOK, rid, nowMs, body)
	return nil
}

func (h *NodeGWHandler) callCoreIPC(ctx context.Context, path string, payload []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://spawn-core"+path, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.ContentLength = int64(len(payload))
	req.TransferEncoding = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", fmt.Sprintf("nodegw-%d-%d", time.Now().UnixNano(), h.seq.Add(1)))

	resp, err := h.ipcClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxIPCBodyBytes+1))
	if err != nil {
		return 0, nil, err
	}
	if len(body) > MaxIPCBodyBytes {
		return 0, nil, fmt.Errorf("ipc response over %d bytes", MaxIPCBodyBytes)
	}
	return resp.StatusCode, body, nil
}

func (h *NodeGWHandler) mapLedgerRefusal(code, nodeID string, sigVerified bool) *gwRefusal {
	switch code {
	case "unknown_node":
		h.keys.Evict(nodeID)
		return refUnknownNode
	case "revoked":
		h.keys.Evict(nodeID)
		if sigVerified {
			return refRevoked
		}
		return refBadSignature
	case "stale_boot":
		if !sigVerified {
			return refBadSignature
		}
		return refStaleBoot
	case "replay":
		if !sigVerified {
			return refBadSignature
		}
		return refReplay
	case "beat_first":
		if !sigVerified {
			return refBadSignature
		}
		return refBeatFirst
	case "bad_request":
		if !sigVerified {
			return refBadSignature
		}
		return refBadRequest
	default:
		if !sigVerified {
			return refBadSignature
		}
		return refUnavailable
	}
}

func readLineUpTo(r *bufio.Reader, maxLen int) ([]byte, error) {
	var line []byte
	for {
		frag, err := r.ReadSlice('\n')
		line = append(line, frag...)
		if len(line) > maxLen {
			return line, errors.New("line too long")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(line) == 0 || line[len(line)-1] != '\n' {
			return line, errors.New("missing newline")
		}
		return line, nil
	}
}

type parsedResultMeta struct {
	V          uint64 `json:"v"`
	JobID      string `json:"job_id"`
	LeaseEpoch uint64 `json:"lease_epoch"`
	LogBytes   uint64 `json:"log_bytes"`
	LogSHA256  string `json:"log_sha256"`
}

func validateResultMeta(metaLine []byte) (parsedResultMeta, bool) {
	var m struct {
		V           *json.Number `json:"v"`
		JobID       string       `json:"job_id"`
		LeaseEpoch  *json.Number `json:"lease_epoch"`
		LogBytes    *json.Number `json:"log_bytes"`
		StdoutBytes *json.Number `json:"stdout_bytes"`
		LogSHA256   string       `json:"log_sha256"`
		VerdictRaw  *string      `json:"verdict_raw"`
	}
	if err := json.Unmarshal(metaLine, &m); err != nil {
		return parsedResultMeta{}, false
	}
	if m.V == nil || m.LeaseEpoch == nil || m.LogBytes == nil || m.StdoutBytes == nil {
		return parsedResultMeta{}, false
	}
	v, err1 := proto.ParseDecimal(m.V.String())
	epoch, err2 := proto.ParseDecimal(m.LeaseEpoch.String())
	logBytes, err3 := proto.ParseDecimal(m.LogBytes.String())
	stdoutBytes, err4 := proto.ParseDecimal(m.StdoutBytes.String())
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || v != 1 || epoch == 0 {
		return parsedResultMeta{}, false
	}
	if !proto.ValidJobID(m.JobID) || !proto.IsLowerHex(m.LogSHA256, 64) {
		return parsedResultMeta{}, false
	}
	if stdoutBytes > logBytes || logBytes > uint64(proto.MaxResultLog) {
		return parsedResultMeta{}, false
	}
	if m.VerdictRaw != nil && len(*m.VerdictRaw) > 64*1024 {
		return parsedResultMeta{}, false
	}
	return parsedResultMeta{
		V:          v,
		JobID:      m.JobID,
		LeaseEpoch: epoch,
		LogBytes:   logBytes,
		LogSHA256:  m.LogSHA256,
	}, true
}

func validateHeartbeatBody(body []byte) (string, bool) {
	var hb proto.Heartbeat
	if err := json.Unmarshal(body, &hb); err != nil {
		return "", false
	}
	if err := proto.ValidateHeartbeat(hb); err != nil {
		return "", false
	}
	return hb.CellID, true
}

func validateNodeSpec(body []byte) (string, bool) {
	var s struct {
		V      *json.Number `json:"v"`
		Name   string       `json:"name"`
		CellID string       `json:"cell_id"`
	}
	if err := json.Unmarshal(body, &s); err != nil || s.V == nil {
		return "", false
	}
	v, err := proto.ParseDecimal(s.V.String())
	if err != nil || v != 1 || s.Name == "" || s.CellID == "" {
		return "", false
	}
	return s.CellID, true
}

// buildCanonicalGrant constructs the canonical JSON grant bytes matching Rust `build_grant`
// and validates against `proto.MaxGrantBytes` and `proto.CheckGrantEnv`.
func buildCanonicalGrant(raw json.RawMessage, nodeID string, expiresMs uint64) ([]byte, error) {
	var lg struct {
		JobID         string           `json:"job_id"`
		LeaseEpoch    uint64           `json:"lease_epoch"`
		Kind          string           `json:"kind"`
		Cost          map[string]int64 `json:"cost"`
		Attempt       int64            `json:"attempt"`
		Spec          json.RawMessage  `json:"spec"`
		NeedsBaseline *bool            `json:"needs_baseline"`
	}
	if err := json.Unmarshal(raw, &lg); err != nil {
		return nil, fmt.Errorf("ledger grant: %w", err)
	}
	if !proto.ValidJobID(lg.JobID) || lg.LeaseEpoch == 0 {
		return nil, fmt.Errorf("grant: bad job_id or lease_epoch")
	}
	var kind string
	switch lg.Kind {
	case "gate", "gate_shadow":
		kind = "gate"
	case "build":
		kind = "build"
	case "de_batch":
		kind = "de_batch"
	case "agent":
		kind = "agent"
	default:
		return nil, fmt.Errorf("grant %s: unknown kind %q", lg.JobID, lg.Kind)
	}

	type artURL = proto.ArtifactURL
	var specParsed struct {
		TimeoutS     *int64            `json:"timeout_s"`
		Inputs       json.RawMessage   `json:"inputs"`
		Env          map[string]string `json:"env"`
		Requires     map[string]string `json:"requires"`
		ArtifactURLs []artURL          `json:"artifact_urls"`
	}
	if len(lg.Spec) > 0 && bytes.HasPrefix(bytes.TrimSpace(lg.Spec), []byte("{")) {
		if err := json.Unmarshal(lg.Spec, &specParsed); err != nil {
			return nil, fmt.Errorf("grant %s spec: %w", lg.JobID, err)
		}
	}
	if err := proto.CheckGrantEnvForKind(kind, specParsed.Env); err != nil {
		return nil, err
	}
	var agentIn proto.AgentGrantInputs // zero: not an agent grant, or one without inputs
	if kind == proto.JobKindAgent && len(bytes.TrimSpace(specParsed.Inputs)) > 0 && string(bytes.TrimSpace(specParsed.Inputs)) != "null" {
		in, err := proto.ParseAgentGrantInputs(specParsed.Inputs)
		if err != nil {
			return nil, fmt.Errorf("grant %s: %w", lg.JobID, err)
		}
		agentIn = in
	}
	var artURLs []artURL
	if len(specParsed.ArtifactURLs) > 0 {
		for _, u := range specParsed.ArtifactURLs {
			if lg.NeedsBaseline != nil && !*lg.NeedsBaseline && u.Role == "baseline_bundle" {
				continue
			}
			artURLs = append(artURLs, u)
		}
	}
	// Never sign a grant the node refuses (proto.Grant.ContextPack).
	if _, _, err := (&proto.Grant{Kind: kind, ArtifactURLs: artURLs}).ContextPack(agentIn.ContextDigest); err != nil {
		return nil, fmt.Errorf("grant %s: %w", lg.JobID, err)
	}
	for _, u := range artURLs {
		if _, ok := ParseArtifactDigest(u.Digest); !ok {
			return nil, fmt.Errorf("grant %s: bad artifact digest %q", lg.JobID, u.Digest)
		}
		if strings.HasPrefix(u.URL, "/") {
			if err := proto.ValidateTarget(u.URL); err != nil {
				return nil, fmt.Errorf("grant %s: bad artifact target: %w", lg.JobID, err)
			}
		} else if !strings.HasPrefix(u.URL, "https://") {
			return nil, fmt.Errorf("grant %s: bad artifact url %q", lg.JobID, u.URL)
		}
	}

	type wireGrant struct {
		V            int               `json:"v"`
		JobID        string            `json:"job_id"`
		LeaseEpoch   uint64            `json:"lease_epoch"`
		NodeID       string            `json:"node_id"`
		Kind         string            `json:"kind"`
		ExpiresMs    uint64            `json:"expires_ms"`
		Attempt      *int64            `json:"attempt,omitempty"`
		Cost         map[string]int64  `json:"cost,omitempty"`
		TimeoutS     *int64            `json:"timeout_s,omitempty"`
		Inputs       json.RawMessage   `json:"inputs,omitempty"`
		Env          map[string]string `json:"env,omitempty"`
		Requires     map[string]string `json:"requires,omitempty"`
		ArtifactURLs []artURL          `json:"artifact_urls,omitempty"`
	}
	wg := wireGrant{
		V:          1,
		JobID:      lg.JobID,
		LeaseEpoch: lg.LeaseEpoch,
		NodeID:     nodeID,
		Kind:       kind,
		ExpiresMs:  expiresMs,
	}
	if lg.Attempt > 0 {
		att := lg.Attempt
		wg.Attempt = &att
	}
	if len(lg.Cost) > 0 {
		wg.Cost = lg.Cost
	}
	if specParsed.TimeoutS != nil {
		wg.TimeoutS = specParsed.TimeoutS
	}
	if len(specParsed.Inputs) > 0 && string(bytes.TrimSpace(specParsed.Inputs)) != "null" {
		wg.Inputs = specParsed.Inputs
	}
	if len(specParsed.Env) > 0 {
		wg.Env = specParsed.Env
	}
	if len(specParsed.Requires) > 0 {
		wg.Requires = specParsed.Requires
	}
	if len(artURLs) > 0 {
		wg.ArtifactURLs = artURLs
	}

	out, err := marshalCompactNoEscape(wg)
	if err != nil {
		return nil, err
	}
	if len(out) > proto.MaxGrantBytes {
		return nil, fmt.Errorf("grant %s: %d bytes over cap", lg.JobID, len(out))
	}
	if err := proto.ValidateJSON(out); err != nil {
		return nil, err
	}
	return out, nil
}

// jsonObjectMemberBytes extracts the exact raw slice of top-level key `targetKey`
// from an already-validated JSON object, matching Rust `span::member`.
func jsonObjectMemberBytes(body []byte, targetKey string) ([]byte, bool) {
	skipWS := func(at int) int {
		for at < len(body) {
			switch body[at] {
			case ' ', '\t', '\n', '\r':
				at++
			default:
				return at
			}
		}
		return at
	}
	stringEnd := func(at int) (int, bool) {
		if at >= len(body) || body[at] != '"' {
			return 0, false
		}
		i := at + 1
		for i < len(body) {
			if body[i] == '\\' {
				i += 2
				continue
			}
			if body[i] == '"' {
				return i + 1, true
			}
			i++
		}
		return 0, false
	}
	valueEnd := func(at int) (int, bool) {
		if at >= len(body) {
			return 0, false
		}
		switch body[at] {
		case '"':
			return stringEnd(at)
		case '{', '[':
			depth := 0
			i := at
			for i < len(body) {
				switch body[i] {
				case '"':
					next, ok := stringEnd(i)
					if !ok {
						return 0, false
					}
					i = next
					continue
				case '{', '[':
					depth++
				case '}', ']':
					depth--
					if depth == 0 {
						return i + 1, true
					}
				}
				i++
			}
			return 0, false
		default:
			i := at
			for i < len(body) {
				switch body[i] {
				case ',', '}', ']', ' ', '\t', '\n', '\r':
					return i, i > at
				}
				i++
			}
			return i, i > at
		}
	}

	at := skipWS(0)
	if at >= len(body) || body[at] != '{' {
		return nil, false
	}
	at = skipWS(at + 1)
	if at < len(body) && body[at] == '}' {
		return nil, false
	}
	for {
		nameEnd, ok := stringEnd(at)
		if !ok {
			return nil, false
		}
		keyName := string(body[at+1 : nameEnd-1])
		at = skipWS(nameEnd)
		if at >= len(body) || body[at] != ':' {
			return nil, false
		}
		valStart := skipWS(at + 1)
		valEnd, ok := valueEnd(valStart)
		if !ok {
			return nil, false
		}
		if keyName == targetKey {
			return body[valStart:valEnd], true
		}
		at = skipWS(valEnd)
		if at >= len(body) || body[at] != ',' {
			return nil, false
		}
		at = skipWS(at + 1)
	}
}

// ListenAndServeNodeGW runs the node gateway HTTPS/HTTP server until ctx is canceled.
func ListenAndServeNodeGW(ctx context.Context, cfg NodeGWConfig) error {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return err
	}
	if cfg.ShutdownTimeout < 0 {
		return fmt.Errorf("node-gw: negative shutdown timeout %s", cfg.ShutdownTimeout)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:18096"
	}
	handler, err := NewNodeGWHandler(cfg)
	if err != nil {
		return err
	}
	defer handler.Close()

	ln, err := listenTCPWithRetry(ctx, cfg.ListenAddr, cfg.BindRetryTimeout)
	if err != nil {
		return fmt.Errorf("node-gw: listen %s: %w", cfg.ListenAddr, err)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       180 * time.Second,
	}
	return serveGracefully(ctx, "node", srv, ln, cfg.ShutdownTimeout, nil)
}
