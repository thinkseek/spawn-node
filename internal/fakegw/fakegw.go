// Package fakegw is a fake signing gateway for tests: an http.Handler (it
// never listens; tests wrap it in httptest) that checks every request the
// way the Rust gateway will (section 4.2) and answers with responses signed
// by a primary key, or deliberately unsigned or wrongly signed ones.
package fakegw

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// Reply is what a handler hook answers.
type Reply struct {
	Status int
	Body   []byte
	// Unsigned sends no Spawn-Primary-* headers (a proxy's blanket 200).
	Unsigned bool
	// SignWith signs with another key (a forged answer).
	SignWith ed25519.PrivateKey
	// Delay holds the answer back (a slow or stalled gateway).
	Delay time.Duration
}

// Seen is one request the gateway received and accepted.
type Seen struct {
	Env  proto.Envelope
	Body []byte
	At   time.Time
}

// Gateway is the fake.
type Gateway struct {
	Primary ed25519.PrivateKey

	mu         sync.Mutex
	nodes      map[string]ed25519.PublicKey // node_id -> key
	tokens     map[[32]byte]string          // sha256(token) -> name
	seen       []Seen
	violations []string

	inFlight    atomic.Int64
	maxInFlight atomic.Int64

	// OnBeat answers a verified heartbeat; nil answers an idle signed ACK.
	OnBeat func(env proto.Envelope, beat proto.Heartbeat, raw []byte) Reply
	// OnEnroll may rewrite the enrollment answer (forgeries); the
	// enrollment itself has already happened.
	OnEnroll func(r Reply) Reply
	// PreEnroll, when it returns true, answers an enrollment with its
	// reply before (instead of) enrolling: a refusal that commits nothing.
	PreEnroll func() (Reply, bool)
	// OnSpec answers a verified spec; nil answers a signed 200.
	OnSpec func(env proto.Envelope, body []byte) Reply
	// Now is the gateway's clock in Unix ms.
	Now func() uint64
	// RefuseUnknownNodes answers a request (other than enroll) from a node
	// the gateway does not know with a signed 401 unknown_node, as the real
	// gateway does, instead of recording a violation.
	RefuseUnknownNodes bool

	// Artifacts are served at GET /node/v1/artifacts/<digest> with Range
	// (unsigned bodies: the content address verifies them).
	artifacts map[string][]byte
	// OnArtifact may replace an artifact's bytes for one request (a
	// corrupt or truncated transfer); nil serves them as stored.
	OnArtifact func(digest string, n int, data []byte) []byte
	artGets    map[string]int
	ranges     []string
	// Manifest is the registry-manifest answer body (without v and
	// server_time_ms, which are stamped).
	Manifest map[string]any
	// OnResult answers a verified result upload; nil answers a signed 200.
	OnResult func(env proto.Envelope, meta, log []byte) Reply
	results  []Result

	// ServeArtifact, when non-nil, handles GET /node/v1/artifacts/<digest>
	// after request envelope verification. Returning true indicates the
	// response was written; false falls back to the in-memory artifacts map.
	ServeArtifact func(w http.ResponseWriter, r *http.Request, digest string) bool

	// DiscardSeen skips retaining accepted requests in seen (bounds RAM in
	// long soaks such as gwstub).
	DiscardSeen bool
	// DiscardResults skips retaining verified result uploads in results
	// (bounds RAM across repeated 32 MiB uploads in gwstub).
	DiscardResults bool
}

// Result is one verified result upload.
type Result struct {
	Env  proto.Envelope
	Meta []byte
	Log  []byte
	// Bundle is an agent result's bundle (agent_return.bundle_bytes of
	// the body after the log; nil when none).
	Bundle []byte
}

// PutArtifact serves data under digest.
func (g *Gateway) PutArtifact(digest string, data []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.artifacts == nil {
		g.artifacts = map[string][]byte{}
	}
	g.artifacts[digest] = data
}

// ArtifactGets is how many GETs an artifact had.
func (g *Gateway) ArtifactGets(digest string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.artGets[digest]
}

// Ranges lists the Range headers received, in order.
func (g *Gateway) Ranges() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.ranges...)
}

// Results lists the verified result uploads.
func (g *Gateway) Results() []Result {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]Result(nil), g.results...)
}

// New returns a fake gateway that signs with primary.
func New(primary ed25519.PrivateKey) *Gateway {
	return &Gateway{
		Primary: primary,
		nodes:   map[string]ed25519.PublicKey{},
		tokens:  map[[32]byte]string{},
		Now:     func() uint64 { return uint64(time.Now().UnixMilli()) },
	}
}

// AddToken makes a one-time enrollment token valid.
func (g *Gateway) AddToken(token, name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tokens[sha256.Sum256([]byte(token))] = name
}

// AddNode registers an already-enrolled node key.
func (g *Gateway) AddNode(pub ed25519.PublicKey) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nodes[proto.KeyID(pub)] = pub
}

func (g *Gateway) preEnroll() (Reply, bool) {
	if g.PreEnroll == nil {
		return Reply{}, false
	}
	return g.PreEnroll()
}

// Seen returns a copy of every accepted request.
func (g *Gateway) Seen() []Seen {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]Seen(nil), g.seen...)
}

// Violations lists every request that failed the gateway's checks: a
// request the node should never have produced.
func (g *Gateway) Violations() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.violations...)
}

// MaxInFlight is the most requests the gateway ever held at once.
func (g *Gateway) MaxInFlight() int64 { return g.maxInFlight.Load() }

func (g *Gateway) violate(format string, a ...any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.violations = append(g.violations, fmt.Sprintf(format, a...))
}

// ServeHTTP checks and answers one request.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := g.inFlight.Add(1)
	defer g.inFlight.Add(-1)
	for {
		m := g.maxInFlight.Load()
		if n <= m || g.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}
	limit := int64(proto.MaxEnrollBody + 1)
	if strings.HasSuffix(r.URL.Path, "/result") {
		limit = proto.MaxResultMeta + 1 + proto.MaxResultLog + proto.MaxResultBundle + 1
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		g.violate("read body: %v", err)
		w.WriteHeader(400)
		return
	}
	raw := &proto.RawRequest{Method: r.Method, Target: r.RequestURI, Header: r.Header, Body: body}
	var pub ed25519.PublicKey
	var enrollBody struct {
		V      int             `json:"v"`
		Token  string          `json:"token"`
		Pubkey string          `json:"pubkey"`
		Spec   json.RawMessage `json:"spec"`
	}
	if r.RequestURI == "/node/v1/enroll" {
		if err := proto.ValidateJSON(body); err != nil || json.Unmarshal(body, &enrollBody) != nil {
			g.violate("enroll body: %v", err)
			w.WriteHeader(400)
			return
		}
		k, err := proto.DecodeB64U(enrollBody.Pubkey)
		if err != nil || len(k) != ed25519.PublicKeySize {
			g.violate("enroll pubkey: %v", err)
			w.WriteHeader(400)
			return
		}
		pub = k
	} else {
		g.mu.Lock()
		pub = g.nodes[r.Header.Get(proto.HeaderNodeID)]
		g.mu.Unlock()
		if pub == nil && g.RefuseUnknownNodes {
			seq, _ := proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
			env := proto.Envelope{Method: r.Method, Path: r.RequestURI, NodeID: r.Header.Get(proto.HeaderNodeID),
				BootID: r.Header.Get(proto.HeaderNodeBoot), Seq: seq}
			g.mu.Lock()
			g.seen = append(g.seen, Seen{env, body, time.Now()})
			g.mu.Unlock()
			g.write(w, env, g.Refusal(401, "unknown_node"))
			return
		}
		if pub == nil {
			pub = make(ed25519.PublicKey, ed25519.PublicKeySize) // verification fails below
		}
	}
	env, err := proto.CheckRequest(raw, pub)
	if err != nil {
		g.violate("%s %s: %v", r.Method, r.RequestURI, err)
		w.WriteHeader(400)
		return
	}
	if !g.DiscardSeen {
		g.mu.Lock()
		g.seen = append(g.seen, Seen{env, body, time.Now()})
		g.mu.Unlock()
	}

	var reply Reply
	switch {
	case env.Path == "/node/v1/enroll":
		if pre, ok := g.preEnroll(); ok {
			reply = pre
			break
		}
		reply = g.enroll(env, enrollBody.Token, pub, enrollBody.Spec)
		if g.OnEnroll != nil {
			reply = g.OnEnroll(reply)
		}
	case env.Path == "/node/v1/heartbeat":
		var hb proto.Heartbeat
		if err := json.Unmarshal(body, &hb); err != nil {
			g.violate("beat: %v", err)
		}
		if g.OnBeat != nil {
			reply = g.OnBeat(env, hb, body)
		} else {
			reply = g.Ack(proto.Ack{NextBeatMs: 30000, LeaseTTLS: 90})
		}
	case env.Path == "/node/v1/spec" && g.OnSpec != nil:
		reply = g.OnSpec(env, body)
	case strings.HasPrefix(env.Path, "/node/v1/artifacts/"):
		digest := strings.TrimPrefix(env.Path, "/node/v1/artifacts/")
		if g.ServeArtifact != nil && g.ServeArtifact(w, r, digest) {
			return
		}
		g.serveArtifact(w, r, digest)
		return
	case env.Path == "/node/v1/registry-manifest":
		g.mu.Lock()
		m := map[string]any{"v": 1, "server_time_ms": g.Now()}
		for k, v := range g.Manifest {
			m[k] = v
		}
		have := g.Manifest != nil
		g.mu.Unlock()
		if !have {
			reply = g.Refusal(404, "not_found")
			break
		}
		b, _ := json.Marshal(m)
		reply = Reply{Status: 200, Body: b}
	case strings.HasPrefix(env.Path, "/node/v1/jobs/") && strings.HasSuffix(env.Path, "/result"):
		meta, rest, _ := bytes.Cut(body, []byte("\n"))
		var mm struct {
			JobID     string `json:"job_id"`
			LogBytes  int    `json:"log_bytes"`
			LogSHA256 string `json:"log_sha256"`
			Return    *struct {
				BundleBytes  int    `json:"bundle_bytes"`
				BundleSHA256 string `json:"bundle_sha256"`
			} `json:"agent_return"`
		}
		_ = json.Unmarshal(meta, &mm)
		// The body is the meta line, the log, then an agent's bundle.
		log, bundle := rest, []byte(nil)
		if mm.Return != nil && mm.Return.BundleBytes > 0 && mm.LogBytes >= 0 && mm.LogBytes <= len(rest) {
			log, bundle = rest[:mm.LogBytes], rest[mm.LogBytes:]
			if len(bundle) != mm.Return.BundleBytes || proto.SHA256Hex(bundle) != mm.Return.BundleSHA256 {
				g.violate("result: the bundle disagrees with agent_return")
				reply = g.Refusal(400, "bad_request")
				break
			}
		}
		if "/node/v1/jobs/"+mm.JobID+"/result" != env.Path || mm.LogBytes != len(log) || mm.LogSHA256 != proto.SHA256Hex(log) {
			g.violate("result: job_id, log_bytes or log_sha256 disagree with the body")
			reply = g.Refusal(400, "bad_request")
			break
		}
		if !g.DiscardResults {
			g.mu.Lock()
			g.results = append(g.results, Result{env, append([]byte(nil), meta...), append([]byte(nil), log...), bundle})
			g.mu.Unlock()
		}
		if g.OnResult != nil {
			reply = g.OnResult(env, meta, log)
		} else {
			reply = g.Ack(proto.Ack{})
		}
	default:
		reply = g.Ack(proto.Ack{})
	}
	g.write(w, env, reply)
}

func (g *Gateway) serveArtifact(w http.ResponseWriter, r *http.Request, digest string) {
	g.mu.Lock()
	data, ok := g.artifacts[digest]
	if g.artGets == nil {
		g.artGets = map[string]int{}
	}
	g.artGets[digest]++
	n := g.artGets[digest]
	if rg := r.Header.Get("Range"); rg != "" {
		g.ranges = append(g.ranges, rg)
	}
	hook := g.OnArtifact
	g.mu.Unlock()
	if !ok {
		http.Error(w, "not found", 404)
		return
	}
	if hook != nil {
		data = hook(digest, n, data)
	}
	w.Header().Set("Accept-Ranges", "bytes")
	rg := r.Header.Get("Range")
	if rg == "" {
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(200)
		w.Write(data)
		return
	}
	spec, ok := strings.CutPrefix(rg, "bytes=")
	a, b, ok2 := strings.Cut(spec, "-")
	start, err := strconv.Atoi(a)
	end := len(data) - 1
	if b != "" {
		if e, err := strconv.Atoi(b); err == nil && e < end {
			end = e
		}
	}
	if !ok || !ok2 || err != nil || start < 0 || start >= len(data) || end < start {
		w.Header().Set("Content-Range", "bytes */"+strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
	w.Header().Set("Content-Length", strconv.Itoa(end-start+1))
	w.WriteHeader(http.StatusPartialContent)
	w.Write(data[start : end+1])
}

func (g *Gateway) enroll(env proto.Envelope, token string, pub ed25519.PublicKey, spec json.RawMessage) Reply {
	g.mu.Lock()
	defer g.mu.Unlock()
	sum := sha256.Sum256([]byte(token))
	name, ok := g.tokens[sum]
	if !ok || env.Seq != 0 {
		return g.refusalWithTime(401, "bad_token", g.Now())
	}
	delete(g.tokens, sum)
	g.nodes[env.NodeID] = pub
	body, _ := json.Marshal(map[string]any{
		"v": 1, "server_time_ms": g.Now(), "name": name, "node_id": env.NodeID,
		"primary_pubkey": proto.B64U(g.Primary.Public().(ed25519.PublicKey)),
		"spec_sha256":    proto.SHA256Hex(spec),
	})
	return Reply{Status: 200, Body: body}
}

// Ack builds a signed 200 answer from a, stamping v and server_time_ms.
func (g *Gateway) Ack(a proto.Ack) Reply {
	a.V = 1
	a.ServerTimeMs = g.Now()
	if a.NeedSync == nil {
		a.NeedSync = map[string]string{}
	}
	for _, l := range []*[]proto.JobEpoch{&a.Renewed, &a.AckedResults} {
		if *l == nil {
			*l = []proto.JobEpoch{}
		}
	}
	if a.Fenced == nil {
		a.Fenced = []proto.Fenced{}
	}
	if a.Grants == nil {
		a.Grants = []proto.SignedGrant{}
	}
	b, _ := json.Marshal(a)
	return Reply{Status: 200, Body: b}
}

// Refusal builds a signed refusal of section 2.4.
func (g *Gateway) Refusal(status int, errCode string) Reply {
	return g.refusalWithTime(status, errCode, g.Now())
}

// RefusalAt is a refusal whose server_time_ms is st (clock_skew tests).
func (g *Gateway) RefusalAt(status int, errCode string, st uint64) Reply {
	return g.refusalWithTime(status, errCode, st)
}

func (g *Gateway) refusalWithTime(status int, errCode string, st uint64) Reply {
	return Reply{Status: status, Body: []byte(fmt.Sprintf(`{"v":1,"error":%q,"server_time_ms":%d}`, errCode, st))}
}

// SignGrant builds a grant entry signed by the primary.
func (g *Gateway) SignGrant(grantJSON []byte) proto.SignedGrant {
	return proto.SignedGrant{
		Grant: proto.B64U(grantJSON),
		Sig:   proto.B64U(ed25519.Sign(g.Primary, proto.GrantSigningInput(grantJSON))),
	}
}

func (g *Gateway) write(w http.ResponseWriter, env proto.Envelope, reply Reply) {
	if reply.Delay > 0 {
		time.Sleep(reply.Delay)
	}
	if reply.Status == 0 {
		reply.Status = 200
	}
	if !reply.Unsigned {
		var st struct {
			ServerTimeMs uint64 `json:"server_time_ms"`
		}
		_ = json.Unmarshal(reply.Body, &st)
		key := g.Primary
		if reply.SignWith != nil {
			key = reply.SignWith
		}
		h, err := proto.SignResponse(key, env, reply.Status, st.ServerTimeMs, reply.Body)
		if err != nil {
			g.violate("sign: %v", err)
		}
		for k, v := range h {
			w.Header()[k] = v
		}
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(reply.Status)
	w.Write(reply.Body)
}

// Signer signs requests for one node key and boot with an increasing seq
// (tests of packages that do not run a beat loop).
type Signer struct {
	Key  ed25519.PrivateKey
	Boot string

	mu  sync.Mutex
	seq uint64
}

// NewRequest signs one request.
func (s *Signer) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	boot := s.Boot
	if boot == "" {
		boot = "00000000000000018796a5b4c3d2e1f0"
	}
	return proto.NewSignedRequest(s.Key, method, target, proto.KeyID(s.Key.Public().(ed25519.PublicKey)), boot, seq, uint64(time.Now().UnixMilli()), body)
}
