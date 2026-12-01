package agentobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/thinkseek/spawn-node/proto"
)

// HerdrTerminalInfo summarizes live terminal state from `spawn-hc` (`terminal.get`).
type HerdrTerminalInfo struct {
	Address string
	Alive   bool
	Exit    *int
	PID     int
	Title   string
}

// HerdrReader queries live terminal state and text snapshots from `spawn-hc`.
type HerdrReader interface {
	GetTerminal(ctx context.Context, address string) (HerdrTerminalInfo, error)
	ReadTerminal(ctx context.Context, address string, tailLines int) (string, error)
}

// ObservationInput describes a locally fused agent event before redaction.
type ObservationInput struct {
	BootID          string
	Terminal        string
	Engine          string
	NativeSessionID string
	Fidelity        string
	Origins         []string
	EventKind       string
	Summary         string
	ObservedAtMs    int64
	Metadata        json.RawMessage
	Seq             uint64
	// SourceEventID, when set, is the entry's key as is (a stable key such
	// as UsageSourceEventID); otherwise MakeSourceEventID derives one from
	// boot, terminal, origin, Seq and payload.
	SourceEventID string
}

// MakeSourceEventID produces a retry-safe deterministic key (`<= 256` bytes,
// printable ASCII) scoped by boot, local terminal, origin, sequence, and payload hash.
func MakeSourceEventID(bootID, terminal, origin string, seq uint64, payload []byte) string {
	boot8 := bootID
	if len(boot8) > 8 {
		boot8 = boot8[:8]
	}
	if boot8 == "" {
		boot8 = "00000000"
	}
	cleanOrigin := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, origin)
	if cleanOrigin == "" {
		cleanOrigin = "obs"
	}
	sum := proto.SHA256Hex(payload)[:12]
	id := fmt.Sprintf("n:%s:%s:%s:%d:%s", boot8, terminal, cleanOrigin, seq, sum)
	if len(id) > proto.MaxEventKeyBytes {
		return id[:proto.MaxEventKeyBytes]
	}
	return id
}

// DigestScreen returns a short stable digest for screen-diff change detection.
func DigestScreen(screen string) string {
	return proto.SHA256Hex([]byte(screen))[:16]
}

// BuildObservedEvent validates node-local terminal naming, wraps an
// `agent.observed` entry, and applies egress redaction.
func BuildObservedEvent(in ObservationInput) (proto.AgentEventEntry, error) {
	if !proto.ValidNodeLocalTerminal(in.Terminal) {
		return proto.AgentEventEntry{}, fmt.Errorf("agentobs: invalid node-local terminal %q", in.Terminal)
	}
	if !proto.ValidFidelity(in.Fidelity) {
		return proto.AgentEventEntry{}, fmt.Errorf("agentobs: invalid fidelity %q", in.Fidelity)
	}
	if in.EventKind == "" {
		return proto.AgentEventEntry{}, errors.New("agentobs: empty event_kind")
	}

	var enginePtr *string
	if in.Engine != "" {
		e := in.Engine
		enginePtr = &e
	}
	var nativePtr *string
	if in.NativeSessionID != "" {
		ns := in.NativeSessionID
		nativePtr = &ns
	}
	var summaryPtr *string
	if in.Summary != "" {
		s := in.Summary
		summaryPtr = &s
	}
	var tsPtr *int64
	if in.ObservedAtMs > 0 {
		t := in.ObservedAtMs
		tsPtr = &t
	}
	originTag := "pty"
	if len(in.Origins) > 0 {
		originTag = in.Origins[0]
	}

	meta := in.Metadata
	if len(bytes.TrimSpace(meta)) == 0 {
		meta = json.RawMessage(`{}`)
	}

	key := in.SourceEventID
	if key == "" {
		key = MakeSourceEventID(in.BootID, in.Terminal, originTag, in.Seq, []byte(in.EventKind+"|"+in.Summary+"|"+string(meta)))
	} else if !proto.ValidEventKey(key) {
		return proto.AgentEventEntry{}, fmt.Errorf("agentobs: invalid source_event_id %q", key)
	}
	entry := proto.AgentEventEntry{
		SourceEventID: key,
		Kind: proto.AgentObservedKind{
			Name: proto.AgentEventObservedKind,
			Detail: proto.AgentObservedDetail{
				TerminalAddress:  in.Terminal, // always node-local; gateway stamps <node_name>/<terminal>
				ManagedSessionID: nil,
				Engine:           enginePtr,
				NativeSessionID:  nativePtr,
				Fidelity:         in.Fidelity,
				Origins:          append([]string(nil), in.Origins...),
				EventKind:        in.EventKind,
				Summary:          summaryPtr,
				ObservedAtMs:     tsPtr,
				Metadata:         meta,
			},
		},
	}
	RedactEvent(&entry)
	return entry, nil
}

// TailTranscriptFile incrementally reads complete newline-terminated lines from
// path starting at offset, returning only lines complete up to the last '\n'
// and the offset just past them. A partial last line is left for the next
// call. A single line longer than maxBytes is skipped whole once its '\n'
// is written (never parsed in part, never stalling the tail).
func TailTranscriptFile(path string, offset int64, maxBytes int64) ([]string, int64, error) {
	if maxBytes <= 0 {
		maxBytes = 512 * 1024
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, offset, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, offset, err
	}
	if fi.Size() <= offset {
		return nil, offset, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, err
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, offset, err
	}
	lastNL := bytes.LastIndexByte(buf, '\n')
	if lastNL < 0 {
		if int64(len(buf)) < maxBytes {
			return nil, offset, nil // a partial line: wait for its '\n'
		}
		return nil, skipOversizedLine(f, offset+int64(len(buf)), offset), nil
	}
	chunk := buf[:lastNL+1]
	rawLines := bytes.Split(bytes.TrimSuffix(chunk, []byte("\n")), []byte("\n"))
	lines := make([]string, 0, len(rawLines))
	for _, rl := range rawLines {
		s := strings.TrimSpace(string(rl))
		if s != "" {
			lines = append(lines, s)
		}
	}
	return lines, offset + int64(len(chunk)), nil
}

// skipOversizedLine returns the offset just past the '\n' ending the line f
// is positioned in (f already read up to pos), or stay while that line is
// still being written.
func skipOversizedLine(f *os.File, pos, stay int64) int64 {
	buf := make([]byte, 64*1024)
	for {
		n, err := f.Read(buf)
		if i := bytes.IndexByte(buf[:n], '\n'); i >= 0 {
			return pos + int64(i) + 1
		}
		pos += int64(n)
		if err != nil {
			return stay
		}
	}
}
