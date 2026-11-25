// Package fakegw is a fake signing gateway for tests: an http.Handler (it
// never listens; tests wrap it in httptest) that checks every request the
// way the Rust gateway will (section 4.2) and answers with responses signed
// by a primary key, or deliberately unsigned or wrongly signed ones.
package fakegw

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	// OnEnroll may rewrite the enrollment answer (forgeries).
	OnEnroll func(r Reply) Reply
	// OnSpec answers a verified spec; nil answers a signed 200.
	OnSpec func(env proto.Envelope, body []byte) Reply
	// Now is the gateway's clock in Unix ms.
	Now func() uint64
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
	body, err := io.ReadAll(io.LimitReader(r.Body, proto.MaxEnrollBody+1))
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
	g.mu.Lock()
	g.seen = append(g.seen, Seen{env, body, time.Now()})
	g.mu.Unlock()

	var reply Reply
	switch {
	case env.Path == "/node/v1/enroll":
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
	default:
		reply = g.Ack(proto.Ack{})
	}
	g.write(w, env, reply)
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
