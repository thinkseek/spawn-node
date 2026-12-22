package proto

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// SignedRequest is a request the node is about to send: the target, the
// five Spawn-Node-* headers and the body. It is only ever built by
// NewSignedRequest, which refuses anything a gateway would refuse.
type SignedRequest struct {
	Envelope
	Sig        string // base64url, no padding
	Body       []byte // the whole body as sent
	SignedBody []byte // what the signature covers (the body, or a result's metadata line)
}

// Headers returns the five envelope headers.
func (r *SignedRequest) Headers() http.Header {
	h := http.Header{}
	h.Set(HeaderNodeID, r.NodeID)
	h.Set(HeaderNodeBoot, r.BootID)
	h.Set(HeaderNodeSeq, fmtUint(r.Seq))
	h.Set(HeaderNodeTs, fmtUint(r.TsMs))
	h.Set(HeaderNodeSig, r.Sig)
	return h
}

// NewSignedRequest validates and signs one request. body is the whole body;
// for POST …/result the signed body is the metadata line (everything before
// the first '\n'), otherwise it is the whole body. A JSON body is checked by
// ValidateJSON and the verb's size cap.
func NewSignedRequest(priv ed25519.PrivateKey, method, target, nodeID, bootID string, seq, tsMs uint64, body []byte) (*SignedRequest, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("private key: want 64 bytes")
	}
	if KeyID(priv.Public().(ed25519.PublicKey)) != nodeID {
		return nil, errors.New("node_id is not the SHA-256 of this key")
	}
	if seq == 0 && target != "/node/v1/enroll" {
		return nil, errors.New("seq 0 is reserved for enroll")
	}
	signed, err := signedBodyOf(method, target, body)
	if err != nil {
		return nil, err
	}
	env := Envelope{method, target, nodeID, bootID, seq, tsMs, SHA256Hex(signed)}
	sig, err := env.Sign(priv)
	if err != nil {
		return nil, err
	}
	return &SignedRequest{Envelope: env, Sig: sig, Body: body, SignedBody: signed}, nil
}

func signedBodyOf(method, target string, body []byte) ([]byte, error) {
	limit, known := CapFor(method, target)
	if !known {
		return nil, fmt.Errorf("%s %s: not a v1 verb", method, target)
	}
	if method == http.MethodGet {
		if len(body) != 0 {
			return nil, errors.New("GET with a body")
		}
		return body, nil
	}
	signed := body
	if strings.HasSuffix(target, "/result") {
		i := bytes.IndexByte(body, '\n')
		if i < 0 {
			return nil, errors.New("result body: no metadata line")
		}
		signed = body[:i]
		if len(body)-i-1 > MaxResultLog {
			return nil, errors.New("result log over 32 MiB")
		}
	} else if target == RawSessionSegmentsPath {
		i := bytes.IndexByte(body, '\n')
		if i < 0 {
			return nil, errors.New("raw session body: no metadata line")
		}
		signed = body[:i]
		if len(body)-i-1 > MaxRawSessionCiphertextBytes {
			return nil, errors.New("raw session ciphertext over 16 MiB")
		}
	}
	if len(signed) > limit {
		return nil, fmt.Errorf("body of %d bytes is over the %d-byte cap", len(signed), limit)
	}
	if method != http.MethodPut {
		if err := ValidateJSON(signed); err != nil {
			return nil, err
		}
	}
	return signed, nil
}

// RawRequest is a request as a gateway receives it: a target, headers and
// body. ParseRawRequest reads the text form used by the reject fixtures.
type RawRequest struct {
	Method string
	Target string
	Header http.Header
	Body   []byte
}

// ParseRawRequest reads "<METHOD> <target>\n", header lines "Name: value\n",
// an empty line, then the body bytes verbatim.
func ParseRawRequest(b []byte) (*RawRequest, error) {
	head, body, ok := bytes.Cut(b, []byte("\n\n"))
	if !ok {
		return nil, errors.New("raw request: no blank line after the headers")
	}
	lines := strings.Split(string(head), "\n")
	method, target, ok := strings.Cut(lines[0], " ")
	if !ok {
		return nil, errors.New("raw request: bad request line")
	}
	r := &RawRequest{Method: method, Target: target, Header: http.Header{}, Body: body}
	for _, l := range lines[1:] {
		name, value, ok := strings.Cut(l, ": ")
		if !ok {
			return nil, fmt.Errorf("raw request: bad header line %q", l)
		}
		r.Header.Add(name, value)
	}
	return r, nil
}

// Render is the inverse of ParseRawRequest (headers in envelope order).
func (r *RawRequest) Render() []byte {
	var b bytes.Buffer
	b.WriteString(r.Method + " " + r.Target + "\n")
	for _, name := range []string{HeaderNodeID, HeaderNodeBoot, HeaderNodeSeq, HeaderNodeTs, HeaderNodeSig} {
		for _, v := range r.Header.Values(name) {
			b.WriteString(name + ": " + v + "\n")
		}
	}
	b.WriteString("\n")
	b.Write(r.Body)
	return b.Bytes()
}

// CheckRequest does what a gateway does before any work (section 4.2,
// steps 1 and 4–5 without the clock and rate checks): parse the target and
// the five headers strictly, apply the verb's cap and the JSON rules, and
// verify the signature against pub. It returns the parsed envelope.
func CheckRequest(r *RawRequest, pub ed25519.PublicKey) (Envelope, error) {
	var env Envelope
	if err := ValidateTarget(r.Target); err != nil {
		return env, err
	}
	one := func(name string) (string, error) {
		v := r.Header.Values(name)
		if len(v) != 1 {
			return "", fmt.Errorf("header %s: want exactly one", name)
		}
		return v[0], nil
	}
	var err error
	if env.NodeID, err = one(HeaderNodeID); err != nil {
		return env, err
	}
	if env.BootID, err = one(HeaderNodeBoot); err != nil {
		return env, err
	}
	seqS, err := one(HeaderNodeSeq)
	if err != nil {
		return env, err
	}
	if env.Seq, err = ParseDecimal(seqS); err != nil {
		return env, fmt.Errorf("seq: %w", err)
	}
	tsS, err := one(HeaderNodeTs)
	if err != nil {
		return env, err
	}
	if env.TsMs, err = ParseDecimal(tsS); err != nil {
		return env, fmt.Errorf("ts_ms: %w", err)
	}
	sig, err := one(HeaderNodeSig)
	if err != nil {
		return env, err
	}
	signed, err := signedBodyOf(r.Method, r.Target, r.Body)
	if err != nil {
		return env, err
	}
	env.Method, env.Path, env.BodySHA256Hex = r.Method, r.Target, SHA256Hex(signed)
	if err := env.Verify(pub, sig); err != nil {
		return env, err
	}
	if env.Seq == 0 && r.Target != "/node/v1/enroll" {
		return env, errors.New("seq 0 outside enroll")
	}
	return env, nil
}

func fmtUint(n uint64) string { return fmt.Sprintf("%d", n) }
