package coord

import (
	"errors"
	"net/http"
	"time"
)

// setUnaryWriteDeadline arms a per-response write deadline for unary JSON
// responses so a stalled client cannot pin a handler goroutine (and any
// retained dequeued-byte charge) indefinitely. Writers without deadline
// support (httptest.ResponseRecorder) report ErrNotSupported and are ignored.
func setUnaryWriteDeadline(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return
	}
}
