// Package enroll is `spawn-node enroll` (section 2.5): make the node key,
// prove possession with a self-signed seq-0 POST /node/v1/enroll, and pin
// the primary's key only if it matches the 16-byte prefix in the one-time
// token.
package enroll

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/buildinfo"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

// Version is the daemon's version string (see buildinfo.Version).
const Version = buildinfo.Version

// SpecFile is the spec sent at enrollment, kept in the state directory so
// the daemon's beats name the same spec_sha256.
const SpecFile = identity.SpecFile

// Token is a parsed `sne1.<rand>.<prefix>` enrollment token.
type Token struct {
	Raw       string
	PinPrefix [16]byte // first 16 bytes of SHA-256(primary public key)
}

// ParseToken checks the token's exact shape: "sne1.", 32 random bytes and
// 16 prefix bytes, both unpadded base64url.
func ParseToken(s string) (*Token, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 || parts[0] != "sne1" {
		return nil, errors.New("token: want sne1.<random>.<prefix>")
	}
	r, err := proto.DecodeB64U(parts[1])
	if err != nil || len(r) != 32 {
		return nil, errors.New("token: random part is not 32 base64url bytes")
	}
	p, err := proto.DecodeB64U(parts[2])
	if err != nil || len(p) != 16 {
		return nil, errors.New("token: prefix part is not 16 base64url bytes")
	}
	t := &Token{Raw: s}
	copy(t.PinPrefix[:], p)
	return t, nil
}

// ReadToken reads a token from a file, or from stdin when path is "-".
// The token is never taken from the command line.
func ReadToken(path string, stdin io.Reader) (*Token, error) {
	var r io.Reader
	if path == "-" {
		r = stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, 1025))
	if err != nil {
		return nil, err
	}
	if len(b) > 1024 {
		return nil, errors.New("token: input over 1 KiB")
	}
	return ParseToken(strings.TrimSpace(string(b)))
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
var cellRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,15}$`)

// DefaultSpec is the minimal spec of a node with no executors yet (N3
// adds holds and capacities): name, cell, labels and versions.
func DefaultSpec(name, cell string) ([]byte, error) {
	if !nameRE.MatchString(name) {
		return nil, fmt.Errorf("name %q: want [A-Za-z0-9][A-Za-z0-9._-]{0,62}", name)
	}
	if !cellRE.MatchString(cell) {
		return nil, fmt.Errorf("cell %q: want [a-z0-9][a-z0-9-]{0,15}", cell)
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	if arch == "" {
		arch = runtime.GOARCH
	}
	spec := map[string]any{
		"v": 1, "name": name, "cell_id": cell,
		"labels":   []string{runtime.GOOS, arch},
		"versions": map[string]string{"spawn_node": Version},
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(spec); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Config is one enrollment.
type Config struct {
	Gateway *transport.Gateway
	Token   *Token
	State   *identity.State
	Spec    []byte           // the spec's exact bytes (a JSON object)
	Now     func() time.Time // default time.Now
	Timeout time.Duration    // default 10 s
	// Replace re-enrolls a node whose primary.pub is already pinned (by
	// default that is ErrAlreadyEnrolled). It is refused while the lease
	// table holds any lease or unacknowledged result (they belong to the
	// current identity). A candidate node key and the spec are staged
	// durably in state/replace-pending before the enrollment is sent, and
	// node.key, spec.json and primary.pub are replaced together (see
	// identity.ReplaceDir) only after the gateway's signed 200 is
	// verified; any failure before that leaves all three as they were
	// (the boot counter still advances, which only ever moves it forward).
	// A retry after an attempt whose answer was lost first asks the
	// gateway, with the staged key, whether that attempt was taken.
	Replace bool
}

// Result is what a successful enrollment pinned.
type Result struct {
	NodeID       string
	BootID       string
	PrimaryKeyID string
	Name         string // "" when Recovered
	// Recovered: an earlier --replace attempt had been taken by the
	// gateway with its answer lost; this run only committed it.
	Recovered bool
}

// ErrAlreadyEnrolled means primary.pub is already pinned.
var ErrAlreadyEnrolled = errors.New("already enrolled: state/primary.pub exists")

// ErrOutstandingLeases refuses a re-enrollment while the lease table
// holds leases or results of the current identity.
var ErrOutstandingLeases = errors.New("re-enrollment refused: the lease table still holds leases or unacknowledged results of this identity")

// RefusedError is a refusal signed by the primary the token pins.
type RefusedError struct {
	Status int
	Code   string
}

func (e *RefusedError) Error() string { return fmt.Sprintf("enroll refused: %d %s", e.Status, e.Code) }

var codeRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// safeCode is a signed refusal's error code as printed: the gateway's
// codes are short snake_case words; anything else is not echoed.
func safeCode(s string) string {
	if codeRE.MatchString(s) {
		return s
	}
	return "unrecognized_code"
}

// Enroll runs the whole of section 2.5 step 2–3 on the node (see
// Config.Replace for a node already enrolled).
func Enroll(ctx context.Context, c Config) (*Result, error) {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	enrolled := c.State.HasPrimary()
	if enrolled && !c.Replace {
		return nil, ErrAlreadyEnrolled
	}
	if len(c.Spec) > proto.MaxSpecBody || !bytes.HasPrefix(c.Spec, []byte("{")) {
		return nil, errors.New("spec: want a JSON object of at most 64 KiB")
	}
	if err := proto.ValidateJSON(c.Spec); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	if enrolled {
		return reenroll(ctx, c)
	}
	priv, err := c.State.LoadOrCreateKey()
	if err != nil {
		return nil, err
	}
	bootID, _, err := c.State.NextBoot()
	if err != nil {
		return nil, err
	}
	ans, err := sendEnroll(ctx, c, priv, bootID, nil)
	if err != nil {
		return nil, err
	}
	if err := identity.WriteFileDurable(filepath.Join(c.State.Dir, SpecFile), c.Spec, 0o600); err != nil {
		return nil, err
	}
	if err := c.State.PinPrimary(ans.primary); err != nil {
		return nil, err
	}
	return ans.result(priv, bootID), nil
}

// enrollAnswer is a verified 200 to POST /node/v1/enroll.
type enrollAnswer struct {
	primary ed25519.PublicKey
	name    string
}

func (a *enrollAnswer) result(priv ed25519.PrivateKey, bootID string) *Result {
	return &Result{NodeID: identity.NodeID(priv), BootID: bootID, PrimaryKeyID: proto.KeyID(a.primary), Name: a.name}
}

// sendEnroll posts the seq-0 enrollment signed by priv and verifies the
// answer: its primary_pubkey must match the token's pin and have signed
// it, and the status must be 200. A refusal the token's primary signed is
// a *RefusedError: a 200 can never follow it for this attempt. pinned,
// when set, is a primary already pinned that the token's pin matches: it
// verifies refusals, which name no primary key. The text of an answer
// that cannot be verified is never repeated.
func sendEnroll(ctx context.Context, c Config, priv ed25519.PrivateKey, bootID string, pinned ed25519.PublicKey) (*enrollAnswer, error) {
	pub := priv.Public().(ed25519.PublicKey)
	tok, _ := json.Marshal(c.Token.Raw)
	body := []byte(`{"v":1,"token":` + string(tok) + `,"pubkey":"` + proto.B64U(pub) + `","spec":` + string(c.Spec) + `}`)
	req, err := proto.NewSignedRequest(priv, "POST", "/node/v1/enroll", proto.KeyID(pub), bootID, 0, uint64(c.Now().UnixMilli()), body)
	if err != nil {
		return nil, err
	}
	res, err := c.Gateway.Do(ctx, req, c.Timeout, proto.MaxResponseBody)
	if err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	if res.Truncated {
		return nil, errors.New("enroll: answer over cap")
	}
	if err := proto.ValidateJSON(res.Body); err != nil {
		return nil, fmt.Errorf("enroll: answer (status %d) is not valid JSON", res.Status)
	}
	var ans struct {
		PrimaryPubkey string `json:"primary_pubkey"`
		Error         string `json:"error"`
		Name          string `json:"name"`
	}
	if err := json.Unmarshal(res.Body, &ans); err != nil {
		return nil, fmt.Errorf("enroll: answer (status %d) is not an enrollment answer", res.Status)
	}
	if ans.PrimaryPubkey == "" {
		if pinned != nil && res.Status != 200 {
			if _, err := proto.VerifyResponse(pinned, req.Envelope, res.Status, res.Header, res.Body); err == nil {
				return nil, &RefusedError{res.Status, safeCode(ans.Error)}
			}
		}
		// A refusal carries no key to check its signature against: report
		// its status, believe nothing (not even its text), persist nothing.
		return nil, fmt.Errorf("enroll: status %d without a primary key (unverified answer; its text is not shown)", res.Status)
	}
	primary, err := proto.DecodeB64U(ans.PrimaryPubkey)
	if err != nil || len(primary) != ed25519.PublicKeySize {
		return nil, errors.New("enroll: primary_pubkey is not a base64url 32-byte key")
	}
	if !pinMatches(primary, c.Token) {
		return nil, errors.New("enroll: primary_pubkey does not match the token's pin (a proxy substituted its key?); nothing pinned")
	}
	if _, err := proto.VerifyResponse(primary, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	if res.Status != 200 {
		return nil, &RefusedError{res.Status, safeCode(ans.Error)}
	}
	return &enrollAnswer{primary: primary, name: ans.Name}, nil
}

func pinMatches(primary ed25519.PublicKey, t *Token) bool {
	sum := sha256.Sum256(primary)
	return bytes.Equal(sum[:16], t.PinPrefix[:])
}

// reenroll is Enroll on a node already enrolled (Config.Replace).
func reenroll(ctx context.Context, c Config) (*Result, error) {
	running, finished, err := leases.Outstanding(c.State.Dir)
	if err != nil {
		return nil, fmt.Errorf("enroll --replace: cannot read the lease table (%v); nothing changed", err)
	}
	if running+finished > 0 {
		return nil, fmt.Errorf("%w (%d running, %d finished): start the daemon until they are fenced or acknowledged, drain it, then retry; nothing changed",
			ErrOutstandingLeases, running, finished)
	}
	// The primary pinned now verifies the gateway's refusals and the probe
	// below, when the token pins that same primary.
	var pinned ed25519.PublicKey
	if p, err := c.State.PrimaryPub(); err == nil && pinMatches(p, c.Token) {
		pinned = p
	}
	r, err := c.State.LoadReplacement()
	if err != nil {
		return nil, fmt.Errorf("enroll --replace: %v (remove state/%s to abandon that attempt); nothing changed", err, identity.ReplaceDir)
	}
	if r != nil && r.BootID != "" && pinned != nil {
		// An earlier attempt sent this candidate key: the gateway may have
		// taken it (spending the token) and its answer been lost.
		taken, err := probeCandidate(ctx, c, r, pinned)
		if err != nil {
			return nil, fmt.Errorf("enroll --replace: whether an earlier attempt was taken is unknown (%w); nothing changed, retry", err)
		}
		if taken {
			if err := c.State.CommitReplacement(pinned); err != nil {
				return nil, err
			}
			return &Result{NodeID: identity.NodeID(r.Key), BootID: r.BootID, PrimaryKeyID: proto.KeyID(pinned), Recovered: true}, nil
		}
		// Not taken: try again with the same candidate.
	} else if r != nil && r.BootID != "" {
		// Nothing can ask the gateway (the token pins another primary):
		// start over with a fresh candidate.
		r = nil
	}
	if r == nil {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		r = &identity.Replacement{Key: priv}
	}
	bootID, _, err := c.State.NextBoot()
	if err != nil {
		return nil, err
	}
	r.Spec, r.BootID, r.NextSeq = c.Spec, bootID, 1
	if err := c.State.StageReplacement(r); err != nil {
		return nil, err
	}
	ans, err := sendEnroll(ctx, c, r.Key, bootID, pinned)
	if err != nil {
		if _, refused := errors.AsType[*RefusedError](err); refused {
			// The token's primary refused this candidate: nothing to recover.
			if derr := c.State.DiscardReplacement(); derr != nil {
				return nil, errors.Join(err, derr)
			}
		}
		return nil, err
	}
	if err := c.State.CommitReplacement(ans.primary); err != nil {
		return nil, err
	}
	return ans.result(r.Key, bootID), nil
}

// probeCandidate asks the gateway whether the staged candidate key is
// enrolled: it posts the staged spec signed by that key under the staged
// boot (the next staged seq, recorded before use) and verifies the answer
// with the pinned primary. A signed 200 means taken, a signed 401
// unknown_node not taken; anything else is an error.
func probeCandidate(ctx context.Context, c Config, r *identity.Replacement, primary ed25519.PublicKey) (bool, error) {
	seq := max(r.NextSeq, 1)
	r.NextSeq = seq + 1
	if err := c.State.StageReplacement(r); err != nil {
		return false, err
	}
	req, err := proto.NewSignedRequest(r.Key, "POST", "/node/v1/spec", identity.NodeID(r.Key), r.BootID, seq, uint64(c.Now().UnixMilli()), r.Spec)
	if err != nil {
		return false, err
	}
	res, err := c.Gateway.Do(ctx, req, c.Timeout, proto.MaxResponseBody)
	if err != nil {
		return false, err
	}
	if res.Truncated {
		return false, errors.New("answer over cap")
	}
	if _, err := proto.VerifyResponse(primary, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		return false, err
	}
	if res.Status == 200 {
		return true, nil
	}
	var ans struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(res.Body, &ans)
	if res.Status == 401 && ans.Error == "unknown_node" {
		return false, nil
	}
	return false, &RefusedError{res.Status, safeCode(ans.Error)}
}
