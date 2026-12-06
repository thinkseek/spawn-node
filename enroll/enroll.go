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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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

// Version is the daemon's version string (see buildinfo.Version). It is a
// var alias so a release build's -X stamp reaches `spawn-node version` and
// the enrollment spec's versions map.
var Version = buildinfo.Version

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
		return nil, fmt.Errorf("enroll: %w", transportError(err))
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
		return nil, fmt.Errorf("enroll: status %d not signed by the token's primary (unverified answer; its text is not shown)", res.Status)
	}
	if res.Status != 200 {
		return nil, &RefusedError{res.Status, safeCode(ans.Error)}
	}
	return &enrollAnswer{primary: primary, name: ans.Name}, nil
}

// Transport failures, as reported: the error of an HTTP exchange can
// carry what the peer sent (a malformed status line, a redirect's
// Location), so only its kind is kept.
var (
	ErrGatewayTimeout   = errors.New("the gateway did not answer in time")
	ErrGatewayCanceled  = errors.New("canceled")
	ErrGatewayUnreached = errors.New("cannot connect to the gateway")
	ErrGatewayTransport = errors.New("gateway transport error (response not verified; its text is not shown)")
)

func transportError(err error) error {
	var op *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		return ErrGatewayTimeout
	case errors.Is(err, context.Canceled):
		return ErrGatewayCanceled
	case errors.As(err, &op) && op.Op == "dial":
		return ErrGatewayUnreached
	}
	return ErrGatewayTransport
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
	tokenPin := hex.EncodeToString(c.Token.PinPrefix[:])
	tokenSum := sha256.Sum256([]byte(c.Token.Raw))
	tokenHash := hex.EncodeToString(tokenSum[:])
	r, err := c.State.LoadReplacement()
	if err != nil {
		return nil, fmt.Errorf("enroll --replace: %v; nothing changed. state/%s may hold a candidate key a primary accepted: "+
			"repair it, or confirm on the target primary that its candidate was not accepted before removing it", err, identity.ReplaceDir)
	}
	if r != nil && r.PrimaryPub != nil {
		// The primary accepted this candidate (primary.pub is staged only
		// then): finish its commit, nothing to ask the gateway.
		return finishAccepted(c, r, tokenHash)
	}
	// Did this very token already finish a re-enrollment (a crash or a
	// failed sync after its commit hid the outcome)? Checked before any
	// staged candidate (a later attempt's) is probed.
	if res, err := spentByReceipt(c, tokenHash); res != nil || err != nil {
		return res, err
	}
	// The primary pinned now verifies the gateway's refusals and the probe
	// below, when the token pins that same primary.
	var pinned ed25519.PublicKey
	if p, err := c.State.PrimaryPub(); err == nil && pinMatches(p, c.Token) {
		pinned = p
	}
	sentBefore := r != nil && r.BootID != ""
	if sentBefore {
		// An earlier attempt sent this candidate key: the gateway may have
		// taken it (spending the token) and its answer been lost. Its key
		// is never replaced until that is known.
		if r.PinPrefix == "" {
			return nil, unconfirmedCandidate(r.Key, errors.New("an earlier attempt did not record which primary it targeted"))
		}
		if r.PinPrefix != tokenPin {
			return nil, unconfirmedCandidate(r.Key, errors.New("an earlier attempt targeted a different primary than this token"))
		}
		if pinned == nil {
			return nil, unconfirmedCandidate(r.Key, errors.New("an earlier attempt to the token's primary (not the one pinned now) "+
				"may have been accepted, and its answer cannot be verified without that primary's key"))
		}
		if !bytes.Equal(r.Spec, c.Spec) {
			// The gateway may hold the earlier spec with this key; the
			// staging keeps it, never replaced by a retry's.
			return nil, fmt.Errorf("%w: an earlier attempt for this candidate sent a different spec; retry with that spec "+
				"(state/%s/%s), or remove state/%s to abandon it; nothing changed",
				ErrReplacementPending, identity.ReplaceDir, identity.SpecFile, identity.ReplaceDir)
		}
		if res, done, err := recoverIfTaken(ctx, c, r, pinned, tokenHash); done || err != nil {
			if errors.Is(err, ErrCommitIncomplete) {
				return nil, err
			}
			if err != nil {
				return nil, keptCandidate(err) // pinned verified the probe
			}
			return res, nil
		}
		// Not taken: it is sent again only with the token it was sent
		// with. A request under another token would share its node, boot
		// and seq 0, so neither answer would tell which token was spent.
		nodeID := identity.NodeID(r.Key)
		switch r.TokenHash {
		case tokenHash:
		case "":
			return nil, fmt.Errorf("%w: an earlier attempt for candidate %s did not record which token it used; "+
				"confirm on the target primary whether that candidate was already accepted before removing state/%s to abandon it; nothing changed",
				ErrReplacementPending, nodeID, identity.ReplaceDir)
		default:
			return nil, fmt.Errorf("%w: an earlier attempt for candidate %s used a different token; retry with that token, "+
				"or confirm on the target primary that the candidate was not accepted and remove state/%s to abandon it; nothing changed",
				ErrReplacementPending, nodeID, identity.ReplaceDir)
		}
	} else {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		r = &identity.Replacement{Key: priv, Spec: c.Spec}
	}
	if !sentBefore {
		// A candidate is bound to one token: every send of it uses this
		// one, so a commit's receipt names the token it spent.
		r.TokenHash = tokenHash
		// A fresh candidate gets a boot of its own; a candidate sent before
		// keeps its boot (the gateway may hold it from a late commit) and
		// its sequence numbers only move forward.
		bootID, _, err := c.State.NextBoot()
		if err != nil {
			return nil, err
		}
		r.BootID, r.NextSeq = bootID, 1
	}
	bootID := r.BootID
	r.PinPrefix = tokenPin // r.Spec is c.Spec: fresh, or checked equal above
	if err := c.State.StageReplacement(r); err != nil {
		return nil, keptIfStaged(c.State, r.Key, pinned, err) // whatever is staged stays uncommitted
	}
	ans, err := sendEnroll(ctx, c, r.Key, bootID, pinned)
	if err != nil {
		re, refused := errors.AsType[*RefusedError](err)
		if !refused || re.Status < 400 || re.Status > 499 {
			// No answer, an unverified one, or a signed 5xx (the primary
			// may have committed with its reply lost): keep the candidate
			// for the next attempt to probe.
			return nil, keptIfStaged(c.State, r.Key, pinned, err)
		}
		// A signed 4xx: this request was refused, but another one for
		// this candidate (an earlier attempt's, or a duplicate of this
		// POST a proxy sent first) may have committed it. Without a
		// pinned primary to verify a probe, the candidate is kept.
		if pinned == nil {
			return nil, keptIfStaged(c.State, r.Key, pinned, err)
		}
		if res, done, perr := recoverIfTaken(ctx, c, r, pinned, tokenHash); done || perr != nil {
			if errors.Is(perr, ErrCommitIncomplete) {
				return nil, perr
			}
			if perr != nil {
				return nil, keptCandidate(errors.Join(err, perr))
			}
			return res, nil
		}
		// Unknown at the probe, but a request still in flight (an earlier
		// attempt's, a proxy's duplicate) may commit it after: the key is
		// never dropped here, only the operator abandons it.
		return nil, fmt.Errorf("%w: %w; a duplicate or delayed request for candidate %s may yet commit; "+
			"retry with the same token to probe again, or confirm on the primary that it was not accepted and remove state/%s to abandon it; nothing changed",
			ErrReplacementPending, err, identity.NodeID(r.Key), identity.ReplaceDir)
	}
	if err := c.State.CommitReplacement(ans.primary); err != nil {
		return nil, commitIncomplete(err)
	}
	return ans.result(r.Key, bootID), nil
}

// ErrReplacementPending marks a re-enrollment that ends with an
// uncommitted candidate kept in state/replace-pending (the gateway may
// have accepted it, or may yet): refused to protect it, or not finished
// (no answer, an unverified or 5xx one, a probe or staging failure). The
// operator may retry, or remove the staging to abandon the candidate.
// Errors before anything is staged (input, the lease table, an unreadable
// staging) carry their own errors, and a candidate the primary accepted
// whose commit did not finish is ErrCommitIncomplete, never this.
var ErrReplacementPending = errors.New("re-enrollment not completed: a candidate key is kept in state/" + identity.ReplaceDir)

// ErrCommitIncomplete: the primary accepted the candidate but publishing
// it (identity.CommitReplacement) did not finish. The staging holds the
// only copy of the accepted key and must not be removed: a retry of the
// same re-enrollment finishes it, and so does the next start once the
// commit marker is written.
var ErrCommitIncomplete = errors.New("re-enrollment accepted by the primary but not finished")

func commitIncomplete(err error) error {
	return fmt.Errorf("%w (%w): do NOT remove state/%s, it holds the accepted key; "+
		"retry enroll --replace with the same token and spec to finish it (once state/%s/%s exists, the next start finishes it too)",
		ErrCommitIncomplete, err, identity.ReplaceDir, identity.ReplaceDir, identity.CommittedFile)
}

// keptCandidate is err for a re-enrollment that keeps its staged
// candidate: the next run probes it before anything else.
func keptCandidate(err error) error {
	return fmt.Errorf("%w (retry to ask the gateway about it, or remove state/%s to abandon it): %w",
		ErrReplacementPending, identity.ReplaceDir, err)
}

// keptIfStaged is err for a re-enrollment step that failed: a candidate
// key still staged is kept (ErrReplacementPending), with the advice to
// confirm on the target primary first when no pinned primary can verify
// its outcome; with no key staged, nothing is pending and err is returned.
func keptIfStaged(st *identity.State, key ed25519.PrivateKey, pinned ed25519.PublicKey, err error) error {
	switch {
	case !st.HasStagedKey():
		return err
	case pinned == nil:
		return unconfirmedCandidate(key, err)
	}
	return keptCandidate(err)
}

// unconfirmedCandidate is the refusal for a staged candidate whose outcome
// this run cannot verify (no pinned key of the primary it targeted): the
// primary may have accepted it, and only the operator can find out.
func unconfirmedCandidate(key ed25519.PrivateKey, why error) error {
	return fmt.Errorf("%w: %w; candidate node_id %s may have been accepted and this run cannot verify it: "+
		"do NOT remove state/%s until you confirm on the target primary whether that candidate was already accepted "+
		"(if it was not, remove it and use a fresh token); the live identity is unchanged",
		ErrReplacementPending, why, identity.NodeID(key), identity.ReplaceDir)
}

// finishAccepted commits a candidate the primary already accepted (r
// holds its primary key): no request is sent. Its receipt keeps the
// staged token (the one the primary accepted), whatever this run's. A token pinning another
// primary or a different spec is refused as ErrCommitIncomplete: the
// staging holds the accepted key and is never to be removed.
func finishAccepted(c Config, r *identity.Replacement, tokenHash string) (*Result, error) {
	nodeID, keyID := identity.NodeID(r.Key), proto.KeyID(r.PrimaryPub)
	if !pinMatches(r.PrimaryPub, c.Token) {
		return nil, fmt.Errorf("%w: candidate node_id %s was accepted by primary %s, not this token's: do NOT remove state/%s; "+
			"retry enroll --replace with a token for that primary to finish it; nothing sent",
			ErrCommitIncomplete, nodeID, keyID, identity.ReplaceDir)
	}
	if !bytes.Equal(r.Spec, c.Spec) {
		return nil, fmt.Errorf("%w: candidate node_id %s was accepted with another spec: do NOT remove state/%s; "+
			"retry enroll --replace with that spec (state/%s/%s) to finish it; nothing sent",
			ErrCommitIncomplete, nodeID, identity.ReplaceDir, identity.ReplaceDir, identity.SpecFile)
	}
	if r.TokenHash == "" { // a staging from before token_hash
		r.TokenHash = tokenHash
		if err := c.State.StageReplacement(r); err != nil {
			return nil, commitIncomplete(err)
		}
	}
	if err := c.State.CommitReplacement(r.PrimaryPub); err != nil {
		return nil, commitIncomplete(err)
	}
	return &Result{NodeID: nodeID, BootID: r.BootID, PrimaryKeyID: keyID, Recovered: true}, nil
}

// spentByReceipt reports the re-enrollment this token (tokenHash)
// already finished, from state/replace-receipt.json: Recovered when the
// live identity is still that one with this spec, an error (nothing sent)
// when it no longer is. Another token is no match (nil, nil): a fresh
// re-enrollment follows.
func spentByReceipt(c Config, tokenHash string) (*Result, error) {
	rc, err := c.State.LoadReceipt()
	if err != nil {
		return nil, fmt.Errorf("enroll --replace: %v (it only records the last re-enrollment: remove it to go on); nothing sent", err)
	}
	if rc == nil || rc.TokenHash != tokenHash {
		return nil, nil
	}
	spent := func(why string, a ...any) error {
		return fmt.Errorf("enroll --replace: this token already finished the re-enrollment of node_id %s, but "+why+
			"; nothing sent (a new re-enrollment needs a fresh token)", append([]any{rc.NodeID}, a...)...)
	}
	key, err := c.State.LoadKey()
	if err != nil {
		return nil, spent("node.key: %v", err)
	}
	primary, err := c.State.PrimaryPub()
	if err != nil {
		return nil, spent("primary.pub: %v", err)
	}
	if identity.NodeID(key) != rc.NodeID || proto.KeyID(primary) != rc.PrimaryKeyID || !pinMatches(primary, c.Token) {
		return nil, spent("the live identity is no longer that one")
	}
	spec, err := os.ReadFile(filepath.Join(c.State.Dir, SpecFile))
	if err != nil {
		return nil, spent("%s: %v", SpecFile, err)
	}
	if !bytes.Equal(spec, c.Spec) {
		return nil, spent("with another spec (state/%s)", SpecFile)
	}
	return &Result{NodeID: rc.NodeID, BootID: rc.BootID, PrimaryKeyID: rc.PrimaryKeyID, Recovered: true}, nil
}

// recoverIfTaken probes the staged candidate and, if the gateway knows
// it, commits it (done). An unknown candidate is neither done nor an
// error; an unknown outcome is an error with nothing changed.
func recoverIfTaken(ctx context.Context, c Config, r *identity.Replacement, pinned ed25519.PublicKey, tokenHash string) (*Result, bool, error) {
	taken, err := probeCandidate(ctx, c, r, pinned)
	if err != nil {
		return nil, false, fmt.Errorf("enroll --replace: whether an earlier attempt was taken is unknown (%w); nothing changed, retry", err)
	}
	if !taken {
		return nil, false, nil
	}
	if r.TokenHash == "" {
		// A staging from before token_hash, taken: the acceptance is made
		// durable first (primary.pub), so an interrupted run is finished
		// offline by the next one (finishAccepted), never probed or sent
		// again; only then the receipt's token, this run's, is staged.
		if err := c.State.StageAcceptedPrimary(pinned); err != nil {
			return nil, false, commitIncomplete(err)
		}
		r.TokenHash = tokenHash
		if err := c.State.StageReplacement(r); err != nil {
			return nil, false, commitIncomplete(err)
		}
	}
	if err := c.State.CommitReplacement(pinned); err != nil {
		return nil, false, commitIncomplete(err)
	}
	return &Result{NodeID: identity.NodeID(r.Key), BootID: r.BootID, PrimaryKeyID: proto.KeyID(pinned), Recovered: true}, true, nil
}

// probeCandidate asks the gateway whether the staged candidate key is
// enrolled: it posts the staged spec signed by that key under the staged
// boot (the next staged seq, recorded before use) and verifies the answer
// with the pinned primary. A signed 200 means taken, a signed 401
// unknown_node not taken; anything else is an error. Errors never repeat
// the answer's text (it is not trusted until verified).
func probeCandidate(ctx context.Context, c Config, r *identity.Replacement, primary ed25519.PublicKey) (bool, error) {
	seq := max(r.NextSeq, 1)
	if seq >= proto.MaxWireSize { // a seq is below 2^53; NextSeq never passes it
		return false, errors.New("the staged candidate has used every sequence number of its boot")
	}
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
		return false, transportError(err)
	}
	if res.Truncated {
		return false, errors.New("answer over cap")
	}
	if _, err := proto.VerifyResponse(primary, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		return false, fmt.Errorf("status %d not signed by the pinned primary (unverified answer; its text is not shown)", res.Status)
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
