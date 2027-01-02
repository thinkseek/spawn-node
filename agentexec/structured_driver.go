package agentexec

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

type TurnItemEvent = agentobs.TurnItemEvent
type TurnAck = agentobs.TurnAck
type TurnItem = agentobs.TurnItem

// ApprovalDecision is the closed set of user decisions for a pending approval.
type ApprovalDecision string

const (
	ApprovalAccept           ApprovalDecision = "accept"
	ApprovalAcceptForSession ApprovalDecision = "acceptForSession"
	ApprovalDecline          ApprovalDecision = "decline"
	ApprovalCancel           ApprovalDecision = "cancel"
)

func (d ApprovalDecision) valid() bool {
	switch d {
	case ApprovalAccept, ApprovalAcceptForSession, ApprovalDecline, ApprovalCancel:
		return true
	default:
		return false
	}
}

// Typed rejection reasons returned in TurnAck.Reason for invalid/stale Respond calls.
const (
	ApprovalRejectUnattended      = "approvals disabled in unattended mode"
	ApprovalRejectInvalidDecision = "invalid approval decision"
	ApprovalRejectUnknown         = "unknown approval request"
	ApprovalRejectAlreadyResolved = "approval request already resolved"
	ApprovalRejectExpired         = "approval request expired"
	ApprovalRejectUnknownOption   = "unknown approval option"
)

// ApprovalOption describes one selectable choice presented by an approval prompt.
type ApprovalOption struct {
	OptionID string           `json:"option_id,omitempty"`
	Decision ApprovalDecision `json:"decision,omitempty"`
	Label    string           `json:"label"`
	Kind     string           `json:"kind,omitempty"`
}

// ApprovalPendingPayload is the redacted JSON payload attached to a blocked
// TurnItem when an attended structured driver awaits a user approval decision.
type ApprovalPendingPayload struct {
	Kind      string           `json:"kind"`
	RequestID string           `json:"request_id"`
	Method    string           `json:"method,omitempty"`
	ToolName  string           `json:"tool_name,omitempty"`
	Summary   string           `json:"summary,omitempty"`
	Input     json.RawMessage  `json:"input,omitempty"`
	Options   []ApprovalOption `json:"options,omitempty"`
}

// ApprovalResponse answers one pending approval request in attended mode.
type ApprovalResponse struct {
	MsgID     string           `json:"msg_id,omitempty"`
	RequestID string           `json:"request_id"`
	Decision  ApprovalDecision `json:"decision"`
	Feedback  string           `json:"feedback,omitempty"`
	OptionID  string           `json:"option_id,omitempty"`
}

// Stream is the full-duplex stdio of the engine started by jailed agent-wrap.
// Only the signed grant supplies the session identity, never engine output.
type Spec struct {
	Stream                                  engineStream
	Kind, Prompt, Model, Cwd, Self, Runtime string
	OneShot                                 bool
	Attended                                bool
	RawWireLog                              io.WriteCloser
	slot                                    func(context.Context, bool)
	onSession                               func(string)
}

// engineStream is the narrow deadline-capable byte stream the driver reads
// JSON-RPC from and writes to. Both net.Pipe/*net.UnixConn and the direct
// os.Pipe-backed pipeStream satisfy it.
type engineStream interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// turnStatus is the closed outcome of one engine turn.
type turnStatus uint8

const (
	turnRunning turnStatus = iota // the turn is still emitting/notifications
	turnCompleted
	turnFailed
	turnProviderRefused // a quota/auth/rate-limit refusal (Keep failover)
	turnBlocked
)

// turnOutcome is the terminal result of one codec-handled engine message.
type turnOutcome struct {
	status turnStatus
	text   string
}

// wireCodec owns every engine-specific wire dialect. The streamDriver loop
// contains no engine-kind branches: a single factory selects the codec.
type wireCodec interface {
	needsInit() bool
	init(d *streamDriver, rpc callRPC, server object) error
	begin(d *streamDriver, text string) error
	// steer handles a live turn; handled=false asks the driver to queue the
	// text as a follow-up for the next turn.
	steer(d *streamDriver, c submission) (handled bool, err error)
	interrupt(d *streamDriver, c submission) error
	handle(d *streamDriver, m object) (turnOutcome, error)
}

// newWireCodec is the single engine-kind lookup at driver startup.
func newWireCodec(kind string) wireCodec {
	switch kind {
	case "acp":
		return &acpCodec{}
	case "claude_stream":
		return &claudeCodec{}
	case "codex_appserver":
		return &codexCodec{}
	default:
		return nil
	}
}

type StructuredDriver interface {
	Start(context.Context, Spec) error
	Events() <-chan TurnItemEvent
	Steer(ctx context.Context, msgID, text string) (TurnAck, error)
	FollowUp(ctx context.Context, msgID, text string) (TurnAck, error)
	Respond(ctx context.Context, req ApprovalResponse) (TurnAck, error)
	Interrupt(ctx context.Context, reason string) error
	Wait() error
	Close() error
}

type object = map[string]any

type callRPC func(string, object) (object, error)

func str(m object, key string) string   { s, _ := m[key].(string); return s }
func child(m object, key string) object { c, _ := m[key].(object); return c }
func raw(v any) json.RawMessage         { b, _ := json.Marshal(v); return b }
func jsonLines(r io.Reader) *bufio.Scanner {
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 4096), 4<<20)
	return scan
}

type submission struct {
	agentobs.TurnCommand
	ctx   context.Context
	reply chan TurnAck
}

const (
	defaultWriteTimeout = 5 * time.Second
	cancelWriteTimeout  = 500 * time.Millisecond
)

type approvalState uint8

const (
	approvalResolved approvalState = iota + 1
	approvalExpired
)

// pendingApproval tracks one interactive engine permission request awaiting a
// Respond call in attended mode.
type pendingApproval struct {
	requestID string
	respond   func(resp ApprovalResponse) (rejectReason string, err error)
	cancel    func(reason string) error
}

// The loop exclusively owns the turn, FIFO and engine request ids. In
// particular a stale steer can never be applied to a queued successor.
type receiptKey struct {
	kind  string
	msgID string
}

type streamDriver struct {
	Spec
	ctx             context.Context
	cancel          context.CancelFunc
	codec           wireCodec
	events          chan TurnItemEvent
	commands        chan submission
	done            chan struct{}
	err             error
	thread, turn    string
	parking         bool
	question        string
	seq, requestID  uint64
	promptID        string
	queue           []string
	receipts        map[receiptKey]TurnAck
	pending         map[string]submission
	approvals       map[string]*pendingApproval
	approvalOrder   []string
	approvalHistory map[string]approvalState
	writeTimeout    time.Duration
	wireMu          sync.Mutex
	reportMu        sync.Mutex
	finalReport     string
}

var _ StructuredDriver = (*streamDriver)(nil)

func (d *streamDriver) Start(ctx context.Context, s Spec) error {
	if d.ctx != nil {
		return errors.New("driver already started")
	}
	if s.Stream == nil || s.OneShot && s.Prompt == "" {
		return errors.New("missing engine stream or initial prompt")
	}
	codec := newWireCodec(s.Kind)
	if codec == nil {
		return errors.New("unsupported structured driver")
	}
	*d = streamDriver{
		Spec: s, codec: codec, events: make(chan TurnItemEvent, 32), commands: make(chan submission),
		done: make(chan struct{}), receipts: make(map[receiptKey]TurnAck), pending: make(map[string]submission),
		approvals: make(map[string]*pendingApproval), approvalHistory: make(map[string]approvalState),
	}
	d.ctx, d.cancel = context.WithCancel(ctx)
	go func() {
		defer close(d.done)
		defer close(d.events)
		defer d.cancel()
		defer d.Stream.Close()
		if d.RawWireLog != nil {
			defer d.RawWireLog.Close()
		}
		d.err = d.run()
		if d.FinalReport() == "" {
			if pr, ok := d.codec.(partialReporter); ok {
				d.noteReport(pr.partialReport())
			}
		}
		if d.err != nil && d.ctx.Err() == nil {
			if d.turn == "" {
				d.seq, d.turn = 0, rand.Text()
			}
			d.emit(TurnItem{Kind: "failed", Text: d.err.Error()})
		}
	}()
	return nil
}
func (d *streamDriver) Events() <-chan TurnItemEvent { return d.events }
func (d *streamDriver) Wait() error                  { <-d.done; return d.err }
func (d *streamDriver) noteReport(text string) {
	rep := sanitizeReport(text)
	if rep == "" {
		return
	}
	d.reportMu.Lock()
	d.finalReport = rep
	d.reportMu.Unlock()
}
func (d *streamDriver) FinalReport() string {
	d.reportMu.Lock()
	defer d.reportMu.Unlock()
	return d.finalReport
}
func (d *streamDriver) Close() error {
	if d.cancel != nil {
		d.cancel()
	}
	return nil
}
func (d *streamDriver) Steer(ctx context.Context, id, text string) (TurnAck, error) {
	return d.submit(ctx, agentobs.TurnCommand{Type: "turn.steer", MsgID: id, Text: text})
}
func (d *streamDriver) FollowUp(ctx context.Context, id, text string) (TurnAck, error) {
	return d.submit(ctx, agentobs.TurnCommand{Type: "turn.followup", MsgID: id, Text: text})
}
func (d *streamDriver) Respond(ctx context.Context, req ApprovalResponse) (TurnAck, error) {
	return d.submit(ctx, agentobs.TurnCommand{
		Type:      "turn.respond",
		MsgID:     req.MsgID,
		RequestID: req.RequestID,
		Decision:  string(req.Decision),
		Feedback:  req.Feedback,
		OptionID:  req.OptionID,
	})
}
func (d *streamDriver) Interrupt(ctx context.Context, reason string) error {
	a, err := d.submit(ctx, agentobs.TurnCommand{Type: "turn.interrupt", Reason: reason})
	if err == nil && a.Reason != nil {
		return errors.New(*a.Reason)
	}
	return err
}
func (d *streamDriver) submit(ctx context.Context, c agentobs.TurnCommand) (TurnAck, error) {
	if err := ctx.Err(); err != nil {
		return TurnAck{}, err
	}
	req := submission{c, ctx, make(chan TurnAck, 1)}
	select {
	case <-ctx.Done():
		return TurnAck{}, ctx.Err()
	case <-d.done:
		return TurnAck{}, net.ErrClosed
	case d.commands <- req:
	}
	select {
	case <-ctx.Done():
		return TurnAck{}, ctx.Err()
	case a := <-req.reply:
		return a, nil
	case <-d.done:
		select {
		case a := <-req.reply:
			return a, nil
		default:
			return TurnAck{}, net.ErrClosed
		}
	}
}
func (d *streamDriver) ack(c submission, disposition, reason string) {
	a := TurnAck{MsgID: cmp.Or(c.MsgID, c.RequestID), Disposition: disposition}
	if reason != "" {
		a.Reason = &reason
	}
	if c.MsgID != "" {
		if len(d.receipts) >= 1024 {
			clear(d.receipts)
		}
		d.receipts[receiptKey{kind: c.Type, msgID: c.MsgID}] = a
	}
	c.reply <- a
}
func (d *streamDriver) write(v object) error {
	timeout := d.writeTimeout
	if timeout <= 0 {
		timeout = defaultWriteTimeout
	}
	_ = d.Stream.SetWriteDeadline(time.Now().Add(timeout))
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	d.logWire("in", b)
	_, err = d.Stream.Write(append(b, '\n'))
	return err
}

func (d *streamDriver) logWire(dir string, rawLine []byte) {
	if d.RawWireLog == nil || len(rawLine) == 0 {
		return
	}
	rec, err := json.Marshal(map[string]any{
		"ts_ms": time.Now().UnixMilli(),
		"dir":   dir,
		"frame": json.RawMessage(rawLine),
	})
	if err != nil {
		return
	}
	d.wireMu.Lock()
	_, _ = d.RawWireLog.Write(append(rec, '\n'))
	d.wireMu.Unlock()
}
func (d *streamDriver) request(method string, params object) (string, error) {
	d.requestID++
	return fmt.Sprint(d.requestID), d.write(object{"jsonrpc": "2.0", "id": d.requestID, "method": method, "params": params})
}
func (d *streamDriver) emit(item TurnItem) {
	if d.turn == "" {
		return
	}
	d.seq++
	select {
	case d.events <- TurnItemEvent{TurnID: d.turn, Seq: d.seq, TsMs: time.Now().UnixMilli(), Item: item}:
	case <-d.ctx.Done():
	}
}
func (d *streamDriver) begin(text string) error {
	if d.parking && d.slot != nil {
		d.slot(d.ctx, false)
	}
	d.parking = false
	if d.ctx.Err() != nil {
		return d.ctx.Err()
	}
	d.seq, d.turn = 0, rand.Text()
	return d.codec.begin(d, text)
}
func textInput(text string) []object { return []object{{"type": "text", "text": text}} }

// queueOrBegin acknowledges a queued follow-up and starts it immediately when
// no turn is active.
func (d *streamDriver) queueOrBegin(c submission) error {
	if len(d.queue) >= 32 {
		d.ack(c, "rejected", "queue full")
		return nil
	}
	d.ack(c, "queued", "")
	if d.turn == "" {
		return d.begin(c.Text)
	}
	d.queue = append(d.queue, c.Text)
	return nil
}

func (d *streamDriver) emitApprovalPending(pa *pendingApproval, payload ApprovalPendingPayload) {
	payload.Kind = "approval_pending"
	payload.RequestID = pa.requestID
	payload.ToolName = agentobs.TruncateUTF8(agentobs.RedactString(payload.ToolName), 256)
	payload.Summary = agentobs.TruncateUTF8(agentobs.RedactString(payload.Summary), 1024)
	if len(payload.Input) > 0 {
		payload.Input = agentobs.RedactJSON(payload.Input)
	}
	for i := range payload.Options {
		payload.Options[i].Label = agentobs.TruncateUTF8(agentobs.RedactString(payload.Options[i].Label), 256)
	}
	rawPayload := agentobs.RedactJSON(raw(payload))

	if d.approvals == nil {
		d.approvals = make(map[string]*pendingApproval)
	}
	if _, exists := d.approvals[pa.requestID]; !exists {
		d.approvalOrder = append(d.approvalOrder, pa.requestID)
	}
	d.approvals[pa.requestID] = pa

	text := payload.Summary
	if text == "" {
		text = cmp.Or(payload.ToolName, payload.Method)
	}
	d.emit(TurnItem{
		Kind:     "blocked",
		Text:     text,
		ToolName: payload.ToolName,
		CallID:   pa.requestID,
		Payload:  rawPayload,
	})
}

func (d *streamDriver) recordApprovalHistory(reqID string, state approvalState) {
	if reqID == "" {
		return
	}
	if d.approvalHistory == nil {
		d.approvalHistory = make(map[string]approvalState)
	}
	if len(d.approvalHistory) >= 1024 {
		clear(d.approvalHistory)
	}
	d.approvalHistory[reqID] = state
}

func (d *streamDriver) respondApproval(c submission) error {
	if !d.Attended {
		d.ack(c, "rejected", ApprovalRejectUnattended)
		return nil
	}
	if c.TurnID != "" && d.turn != "" && c.TurnID != d.turn {
		d.ack(c, "rejected", "turn is not active")
		return nil
	}
	dec := ApprovalDecision(c.Decision)
	if !dec.valid() {
		d.ack(c, "rejected", ApprovalRejectInvalidDecision)
		return nil
	}
	if c.RequestID == "" {
		d.ack(c, "rejected", ApprovalRejectUnknown)
		return nil
	}
	pa, ok := d.approvals[c.RequestID]
	if !ok {
		switch d.approvalHistory[c.RequestID] {
		case approvalResolved:
			d.ack(c, "rejected", ApprovalRejectAlreadyResolved)
		case approvalExpired:
			d.ack(c, "rejected", ApprovalRejectExpired)
		default:
			d.ack(c, "rejected", ApprovalRejectUnknown)
		}
		return nil
	}
	rejectReason, err := pa.respond(ApprovalResponse{
		MsgID:     c.MsgID,
		RequestID: c.RequestID,
		Decision:  dec,
		Feedback:  c.Feedback,
		OptionID:  c.OptionID,
	})
	if rejectReason != "" {
		d.ack(c, "rejected", rejectReason)
		return nil
	}
	if err != nil {
		d.ack(c, "rejected", err.Error())
		return err
	}
	delete(d.approvals, c.RequestID)
	d.approvalOrder = slices.DeleteFunc(d.approvalOrder, func(id string) bool { return id == c.RequestID })
	d.recordApprovalHistory(c.RequestID, approvalResolved)
	d.ack(c, "responded", "")
	return nil
}

func (d *streamDriver) cancelPendingApprovals(reason string, writeTimeout time.Duration) {
	if len(d.approvals) == 0 {
		return
	}
	prev := d.writeTimeout
	if writeTimeout > 0 {
		d.writeTimeout = writeTimeout
	}
	defer func() { d.writeTimeout = prev }()

	order := d.approvalOrder
	d.approvalOrder = nil
	for _, id := range order {
		pa, ok := d.approvals[id]
		if !ok {
			continue
		}
		delete(d.approvals, id)
		d.recordApprovalHistory(id, approvalExpired)
		_ = pa.cancel(reason)
	}
	for id, pa := range d.approvals {
		delete(d.approvals, id)
		d.recordApprovalHistory(id, approvalExpired)
		_ = pa.cancel(reason)
	}
}

func (d *streamDriver) command(c submission) error {
	if c.ctx.Err() != nil {
		return nil
	}
	if c.Type == "terminal" {
		c.Type = "turn.steer"
		if d.turn == "" {
			c.Type = "turn.followup"
		}
	}
	if c.Type == "turn.interrupt" && c.MsgID == "" {
		c.MsgID = d.turn
	}
	if c.MsgID != "" {
		if a, ok := d.receipts[receiptKey{kind: c.Type, msgID: c.MsgID}]; ok {
			c.reply <- a
			return nil
		}
	}
	if c.Type == "turn.respond" {
		return d.respondApproval(c)
	}
	if c.Type != "turn.followup" && (d.turn == "" || c.TurnID != "" && c.TurnID != d.turn) {
		d.ack(c, "rejected", "turn is not active")
		return nil
	}
	if c.Type == "park" {
		// A blocked spawn_report parks the turn and interrupts its engine
		// request exactly like an interrupt, but the run loop emits blocked.
		d.cancelPendingApprovals(cmp.Or(c.Text, "turn parked"), cancelWriteTimeout)
		d.parking, d.question = true, c.Text
		return d.codec.interrupt(d, c)
	}
	switch c.Type {
	case "turn.followup":
		return d.queueOrBegin(c)
	case "turn.steer":
		if d.parking {
			return d.queueOrBegin(c)
		}
		handled, err := d.codec.steer(d, c)
		if err != nil || handled {
			return err
		}
		return d.queueOrBegin(c)
	case "turn.interrupt":
		d.cancelPendingApprovals(cmp.Or(c.Reason, "turn interrupted"), cancelWriteTimeout)
		return d.codec.interrupt(d, c)
	}
	return nil
}
func (d *streamDriver) accept(c submission) {
	if c.Type == "turn.steer" {
		d.ack(c, "steered", "")
	} else {
		d.ack(c, "interrupted", "")
	}
}

func (d *streamDriver) run() error {
	scan := jsonLines(d.Stream)
	d.Stream.SetReadDeadline(time.Now().Add(30 * time.Second))
	if d.codec.needsInit() {
		stopInit := context.AfterFunc(d.ctx, func() { _ = d.Stream.Close() })
		err := d.initialize(scan)
		stopInit()
		if err != nil {
			return err
		}
		if d.thread != "" && d.onSession != nil {
			d.onSession(d.thread)
		}
	}
	d.Stream.SetReadDeadline(time.Time{})
	if d.Prompt != "" {
		if err := d.begin(d.Prompt); err != nil {
			return err
		}
	}
	lines := make(chan object)
	scanStop := make(chan struct{})
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		defer close(lines)
		for scan.Scan() {
			rawText := scan.Text()
			d.logWire("out", []byte(rawText))
			var m object
			dec := json.NewDecoder(strings.NewReader(rawText))
			dec.UseNumber()
			if dec.Decode(&m) != nil {
				return
			}
			select {
			case lines <- m:
			case <-scanStop:
				return
			case <-d.ctx.Done():
				return
			}
		}
	}()
	// LIFO defers: cancel pending approvals while Stream is still open, then
	// stop/close Stream and wait for the scanner goroutine so Close/Wait
	// never leak goroutines while preserving d.ctx.Err() for unexpected errors.
	defer func() {
		close(scanStop)
		_ = d.Stream.Close()
		<-scanDone
	}()
	defer func() {
		d.cancelPendingApprovals("session closed", cancelWriteTimeout)
	}()
	for {
		select {
		case <-d.ctx.Done():
			return d.ctx.Err()
		case c := <-d.commands:
			if err := d.command(c); err != nil {
				return err
			}
		case m, ok := <-lines:
			if !ok {
				return errors.New("engine closed or invalid JSON stream")
			}
			id := fmt.Sprint(m["id"])
			if c, ok := d.pending[id]; ok && m["method"] == nil {
				delete(d.pending, id)
				if m["error"] != nil || m["result"] == nil {
					if c.Type == "park" {
						d.parking = false
					}
					d.ack(c, "rejected", "engine refused request")
				} else {
					d.accept(c)
				}
				continue
			}
			outcome, err := d.codec.handle(d, m)
			if err != nil {
				return err
			}
			if outcome.status == turnRunning || d.turn == "" {
				continue
			}
			d.cancelPendingApprovals("turn ended", cancelWriteTimeout)
			if d.parking {
				d.emit(TurnItem{Kind: "blocked", Text: d.question})
				if d.slot != nil {
					d.slot(d.ctx, true)
				}
			} else {
				item := TurnItem{}
				switch outcome.status {
				case turnCompleted:
					item.Kind = "completed"
				case turnBlocked:
					item.Kind = "blocked"
					item.Text = outcome.text
				default: // turnFailed / turnProviderRefused
					item.Kind = "failed"
					item.Text = outcome.text
				}
				d.emit(item)
			}
			d.turn = ""
			if len(d.queue) > 0 {
				text := d.queue[0]
				d.queue = d.queue[1:]
				if err := d.begin(text); err != nil {
					return err
				}
			} else if d.OneShot && !d.parking {
				// Signal EOF on stdin but keep draining trailing notifications.
				// Closing both halves can fail agent-wrap's stdout copy.
				if cw, ok := d.Stream.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
					_ = d.Stream.SetReadDeadline(time.Now().Add(5 * time.Second))
					for {
						select {
						case _, ok := <-lines:
							if !ok {
								return nil
							}
						case <-d.ctx.Done():
							return d.ctx.Err()
						}
					}
				}
				return nil
			}
		}
	}
}

func (d *streamDriver) initialize(scan *bufio.Scanner) error {
	rpc := func(method string, params object) (object, error) {
		id, err := d.request(method, params)
		if err != nil {
			return nil, err
		}
		for scan.Scan() {
			var m object
			if json.Unmarshal(scan.Bytes(), &m) != nil || m["method"] != nil || fmt.Sprint(m["id"]) != id {
				continue
			}
			if res := child(m, "result"); res != nil {
				return res, nil
			}
			break
		}
		return nil, fmt.Errorf("engine rejected %s", method)
	}
	server := object{"command": d.Self, "args": []string{"agent-mcp", d.Runtime}}
	return d.codec.init(d, rpc, server)
}
