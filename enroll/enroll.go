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
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/buildinfo"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// Version is the daemon's version string (see buildinfo.Version).
const Version = buildinfo.Version

// SpecFile is the spec sent at enrollment, kept in the state directory so
// the daemon's beats name the same spec_sha256.
const SpecFile = "spec.json"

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
	// default that is ErrAlreadyEnrolled): a fresh node key is made in
	// memory and node.key, spec.json and primary.pub are replaced only
	// after the gateway's signed 200 is verified. Any failure before that
	// leaves all three as they were (the boot counter still advances,
	// which only ever moves it forward).
	Replace bool
}

// Result is what a successful enrollment pinned.
type Result struct {
	NodeID       string
	BootID       string
	PrimaryKeyID string
	Name         string
}

// ErrAlreadyEnrolled means primary.pub is already pinned.
var ErrAlreadyEnrolled = errors.New("already enrolled: state/primary.pub exists")

// RefusedError is a refusal the gateway signed with the pinned-to-be key.
type RefusedError struct {
	Status int
	Code   string
}

func (e *RefusedError) Error() string { return fmt.Sprintf("enroll refused: %d %s", e.Status, e.Code) }

// Enroll runs the whole of section 2.5 step 2–3 on the node (see
// Config.Replace for a node already enrolled).
func Enroll(ctx context.Context, c Config) (*Result, error) {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	replace := c.State.HasPrimary()
	if replace && !c.Replace {
		return nil, ErrAlreadyEnrolled
	}
	if len(c.Spec) > proto.MaxSpecBody || !bytes.HasPrefix(c.Spec, []byte("{")) {
		return nil, errors.New("spec: want a JSON object of at most 64 KiB")
	}
	if err := proto.ValidateJSON(c.Spec); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	var priv ed25519.PrivateKey
	var err error
	if replace {
		// Kept in memory until the gateway's signed 200 is verified.
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	} else {
		priv, err = c.State.LoadOrCreateKey()
	}
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(pub)
	bootID, _, err := c.State.NextBoot()
	if err != nil {
		return nil, err
	}
	tok, _ := json.Marshal(c.Token.Raw)
	body := []byte(`{"v":1,"token":` + string(tok) + `,"pubkey":"` + proto.B64U(pub) + `","spec":` + string(c.Spec) + `}`)
	req, err := proto.NewSignedRequest(priv, "POST", "/node/v1/enroll", nodeID, bootID, 0, uint64(c.Now().UnixMilli()), body)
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
		return nil, fmt.Errorf("enroll: answer (status %d) is not valid: %w", res.Status, err)
	}
	var ans struct {
		PrimaryPubkey string `json:"primary_pubkey"`
		Error         string `json:"error"`
		Name          string `json:"name"`
	}
	if err := json.Unmarshal(res.Body, &ans); err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	if ans.PrimaryPubkey == "" {
		// A refusal carries no key to check its signature against: report
		// it, believe nothing, persist nothing.
		return nil, fmt.Errorf("enroll: status %d %q (unverified: the answer names no primary key)", res.Status, ans.Error)
	}
	primary, err := proto.DecodeB64U(ans.PrimaryPubkey)
	if err != nil || len(primary) != ed25519.PublicKeySize {
		return nil, errors.New("enroll: primary_pubkey is not a base64url 32-byte key")
	}
	sum := sha256.Sum256(primary)
	if !bytes.Equal(sum[:16], c.Token.PinPrefix[:]) {
		return nil, errors.New("enroll: primary_pubkey does not match the token's pin (a proxy substituted its key?); nothing pinned")
	}
	if _, err := proto.VerifyResponse(primary, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	if res.Status != 200 {
		return nil, &RefusedError{res.Status, ans.Error}
	}
	if replace {
		// The gateway now knows the new key: write it first, then the
		// spec, then primary.pub last (as in a first enrollment).
		if err := c.State.WriteKey(priv); err != nil {
			return nil, err
		}
	}
	if err := identity.WriteFileDurable(c.State.Dir+"/"+SpecFile, c.Spec, 0o600); err != nil {
		return nil, err
	}
	if err := c.State.PinPrimary(primary); err != nil {
		return nil, err
	}
	return &Result{NodeID: nodeID, BootID: bootID, PrimaryKeyID: proto.KeyID(primary), Name: ans.Name}, nil
}
