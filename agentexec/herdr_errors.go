package agentexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"syscall"
)

// ErrHerdrUnavailable marks a spawn-hc call that got no answer at all:
// the socket is missing, the dial or the write failed, or the connection
// closed or timed out before a full reply. Only this is temporary (a
// restarting core): it alone may put a job in its Blind phase. Anything
// spawn-hc did answer, a JSON-RPC refusal or a reply that breaks the
// protocol, is definite and strikes at once.
var ErrHerdrUnavailable = errors.New("spawn-hc unavailable")

type unavailableError struct{ err error }

func (e *unavailableError) Error() string   { return e.err.Error() }
func (e *unavailableError) Unwrap() []error { return []error{ErrHerdrUnavailable, e.err} }

// herdrUnavailable wraps err (formatted like fmt.Errorf) as ErrHerdrUnavailable.
func herdrUnavailable(format string, a ...any) error {
	return &unavailableError{err: fmt.Errorf(format, a...)}
}

// transientErrnos are the transport failures of a core that is restarting
// or busy: no socket yet, nobody accepting, the peer gone mid-call, the
// queue full, a timeout. Everything else (EACCES, EPERM, ENOTDIR,
// ENOTSOCK, ENAMETOOLONG, EINVAL, EPROTOTYPE, ...) is a local permission,
// path or configuration fault that waiting will not fix.
var transientErrnos = []syscall.Errno{
	syscall.ENOENT, syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EPIPE,
	syscall.EAGAIN, syscall.EWOULDBLOCK, syscall.ETIMEDOUT,
}

// transientTransport reports a transport error a restarting spawn-hc
// explains (see transientErrnos), an EOF before the reply, or a deadline.
func transientTransport(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	for _, e := range transientErrnos {
		if errors.Is(err, e) {
			return true
		}
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// transportError wraps a dial, write or read failure: ErrHerdrUnavailable
// only when transientTransport says so, otherwise definite.
func transportError(err error, format string, a ...any) error {
	wrapped := fmt.Errorf(format+": %w", append(a, err)...)
	if transientTransport(err) {
		return &unavailableError{err: wrapped}
	}
	return wrapped
}

// HerdrRefusedError is a definite JSON-RPC error answer from spawn-hc
// (terminal not found, permission denied, a protocol error, ...).
type HerdrRefusedError struct {
	Method  string
	Code    int
	Kind    string // error.data.kind ("internal" when absent)
	Message string
}

func (e *HerdrRefusedError) Error() string {
	return fmt.Sprintf("herdr %s refused (%s): %s", e.Method, e.Kind, e.Message)
}

// IsNotFound reports spawn-hc's definite answer that it has no such
// terminal (error.data.kind "not_found").
func IsNotFound(err error) bool {
	var r *HerdrRefusedError
	return errors.As(err, &r) && r.Kind == "not_found"
}

// ErrRequestNotSent marks a call that failed before any byte of its
// request reached spawn-hc (socket check, dial, encoding, a write that
// wrote nothing): spawn-hc cannot have acted on it.
var ErrRequestNotSent = errors.New("spawn-hc request not sent")

type notSentError struct{ err error }

func (e *notSentError) Error() string   { return e.err.Error() }
func (e *notSentError) Unwrap() []error { return []error{ErrRequestNotSent, e.err} }

// notSent marks err as ErrRequestNotSent, keeping its classification.
func notSent(err error) error { return &notSentError{err: err} }

// errNoPID is a terminal.get answer claiming a live terminal without its
// pid: a protocol violation, so definite.
var errNoPID = errors.New("terminal.get: a live terminal without a pid")

// socketCheckError classifies a failed socket owner/mode check: a missing
// socket is a restarting core (temporary); a wrong owner, mode or type is
// definite.
func socketCheckError(method, path string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return herdrUnavailable("herdr %s verify %s: %w", method, path, err)
	}
	return fmt.Errorf("herdr %s verify %s: %w", method, path, err)
}

// isJSONObject reports whether raw is a JSON object (not null, an array
// or a scalar).
func isJSONObject(raw []byte) bool {
	for _, c := range raw {
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		}
		return c == '{'
	}
	return false
}
