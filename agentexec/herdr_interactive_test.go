//go:build unix

package agentexec

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

type herdrAttachParamsRec struct {
	Terminal            string
	Observe             bool
	Cols, Rows          uint16
	ResizeNotifications bool
}

type herdrWireRec struct {
	Ch      uint32
	Kind    byte
	Payload []byte
}

type herdrFramedRecorder struct {
	mu       sync.Mutex
	attaches []herdrAttachParamsRec
	frames   []herdrWireRec
}

func (r *herdrFramedRecorder) recordAttach(p herdrAttachParamsRec) {
	r.mu.Lock()
	r.attaches = append(r.attaches, p)
	r.mu.Unlock()
}

func (r *herdrFramedRecorder) recordFrame(ch uint32, kind byte, payload []byte) {
	r.mu.Lock()
	r.frames = append(r.frames, herdrWireRec{Ch: ch, Kind: kind, Payload: append([]byte(nil), payload...)})
	r.mu.Unlock()
}

func (r *herdrFramedRecorder) attachSnapshot() []herdrAttachParamsRec {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]herdrAttachParamsRec(nil), r.attaches...)
}

func (r *herdrFramedRecorder) waitAttach(t *testing.T, want func(herdrAttachParamsRec) bool, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		ok := false
		for _, a := range r.attaches {
			if want(a) {
				ok = true
				break
			}
		}
		r.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.Lock()
	got := append([]herdrAttachParamsRec(nil), r.attaches...)
	r.mu.Unlock()
	t.Fatalf("timed out waiting for herdr attach params; got %+v", got)
}

func (r *herdrFramedRecorder) waitFrame(t *testing.T, want func(herdrWireRec) bool, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for _, f := range r.frames {
			if want(f) {
				r.mu.Unlock()
				return
			}
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.Lock()
	got := append([]herdrWireRec(nil), r.frames...)
	r.mu.Unlock()
	t.Fatalf("timed out waiting for herdr wire frame; got %d frames: %+v", len(got), got)
}

// startFakeHerdrFramed runs a UDS mock that speaks both the line JSON-RPC
// used by HerdrClient (terminal.get) and the framed attach protocol used by
// dialHerdrFramed. The framed side records the attach "observe" flag and all
// channel frames the handle sends, and pushes one inbound data + resize pair.
func startFakeHerdrFramed(t *testing.T) (string, *herdrFramedRecorder) {
	t.Helper()
	// Short path under /tmp so the UDS sun_path stays within 108 bytes even
	// when the caller's TMPDIR is the ADR-012 long path (CI).
	dir, err := os.MkdirTemp("/tmp", "spn-herdr-framed-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "hc.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("net.Listen(%q): %v", sock, err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rec := &herdrFramedRecorder{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeHerdrFramedConn(c, rec)
		}
	}()
	return sock, rec
}

func serveFakeHerdrFramedConn(c net.Conn, rec *herdrFramedRecorder) {
	defer c.Close()
	br := bufio.NewReader(c)
	first, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	var head struct {
		Method string `json:"method"`
		Params struct {
			Framed bool `json:"framed"`
		} `json:"params"`
	}
	_ = json.Unmarshal(first, &head)
	if head.Method != "hello" || !head.Params.Framed {
		serveFakeHerdrRPCLine(c, first)
		return
	}
	_, _ = c.Write([]byte(`{"jsonrpc":"2.0","id":0,"result":{"generation":1,"framed":true}}` + "\n"))

	ch, kind, payload, err := readHerdrWireFrame(br)
	if err != nil || ch != 0 || kind != herdrWireData {
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Params struct {
			Terminal            string `json:"terminal"`
			Observe             bool   `json:"observe"`
			Cols                uint16 `json:"cols"`
			Rows                uint16 `json:"rows"`
			ResizeNotifications bool   `json:"resize_notifications"`
		} `json:"params"`
	}
	if json.Unmarshal(payload, &req) != nil {
		return
	}
	rec.recordAttach(herdrAttachParamsRec{
		Terminal: req.Params.Terminal, Observe: req.Params.Observe,
		Cols: req.Params.Cols, Rows: req.Params.Rows,
		ResizeNotifications: req.Params.ResizeNotifications,
	})
	const channel uint32 = 77
	reply, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1,
		"result": map[string]any{"channel": channel, "resize_notifications": true},
	})
	if err := writeHerdrWireFrame(c, 0, herdrWireData, reply); err != nil {
		return
	}
	// Server→client live frames: one data chunk and one resize notification.
	_ = writeHerdrWireFrame(c, channel, herdrWireData, []byte("HERDR-LIVE-OUT"))
	rz := proto.EncodeBridgeResizePayload(90, 30)
	_ = writeHerdrWireFrame(c, channel, herdrWireResize, rz[:])

	for {
		fCh, fKind, fPl, err := readHerdrWireFrame(br)
		if err != nil {
			return
		}
		rec.recordFrame(fCh, fKind, fPl)
		if fKind == herdrWireClose {
			return
		}
	}
}

// serveFakeHerdrRPCLine answers a single line-delimited JSON-RPC call (the
// HerdrClient path used by findHerdrSocketFor/herdrForScoped).
func serveFakeHerdrRPCLine(c net.Conn, line []byte) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params map[string]any  `json:"params"`
	}
	if json.Unmarshal(line, &req) != nil {
		return
	}
	var res any
	switch req.Method {
	case "terminal.get":
		res = map[string]any{
			"address": "m1", "pid": 100, "cols": 120, "rows": 40, "alive": true,
			"labels": map[string]string{"spawn_owner": "loop1", "spawn_terminal": "main"},
		}
	case "terminal.list":
		res = map[string]any{"terminals": []map[string]any{
			{"address": "m1", "pid": 100, "cols": 120, "rows": 40,
				"labels": map[string]string{"spawn_owner": "loop1", "spawn_terminal": "main"}},
		}}
	default:
		res = map[string]any{}
	}
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
	_, _ = c.Write(append(out, '\n'))
}

func newFramedTestBackend(sock string) *ObserveBackend {
	return NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr: func() []string { return []string{sock} },
	})
}

func TestHerdrInteractiveAttachWriteResizeAndIngress(t *testing.T) {
	sock, rec := startFakeHerdrFramed(t)
	be := newFramedTestBackend(sock)
	emitRec := &bridgeEmitRecorder{}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, rn, rpcE := be.Attach(ctx, "m1", proto.BridgeScopeAll, true, 80, 24, emitRec.emit)
	if rpcE != nil {
		t.Fatalf("Attach(interactive) = %+v", rpcE)
	}
	if !rn {
		t.Fatal("interactive herdr attach must report resize_notifications=true")
	}
	defer st.Close()

	rec.waitAttach(t, func(a herdrAttachParamsRec) bool {
		return a.Terminal == "m1" && !a.Observe && a.Cols == 80 && a.Rows == 24
	}, 3*time.Second)

	h, ok := st.(*herdrAttachHandle)
	if !ok {
		t.Fatalf("stream concrete type = %T, want *herdrAttachHandle", st)
	}
	if !h.interactive {
		t.Fatal("herdrAttachHandle must be marked interactive")
	}

	if err := st.Write([]byte("ls -la\r")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := st.Resize(100, 30); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	rec.waitFrame(t, func(f herdrWireRec) bool {
		return f.Ch == 77 && f.Kind == herdrWireData && string(f.Payload) == "ls -la\r"
	}, 3*time.Second)
	rec.waitFrame(t, func(f herdrWireRec) bool {
		return f.Ch == 77 && f.Kind == herdrWireResize && len(f.Payload) == 4 &&
			binary.LittleEndian.Uint16(f.Payload[0:2]) == 100 &&
			binary.LittleEndian.Uint16(f.Payload[2:4]) == 30
	}, 3*time.Second)

	// Server-pushed data/resize are translated to proto binary emits.
	emitRec.waitContains(t, "HERDR-LIVE-OUT", 3*time.Second)
	emitRec.waitResize(t, 90, 30, 3*time.Second)

	st.Close()
	rec.waitFrame(t, func(f herdrWireRec) bool {
		return f.Ch == 77 && f.Kind == herdrWireClose
	}, 3*time.Second)
}

func TestHerdrObserveAttachSendsObserveFlagAndGuardsWrite(t *testing.T) {
	sock, rec := startFakeHerdrFramed(t)
	be := newFramedTestBackend(sock)
	emitRec := &bridgeEmitRecorder{}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, _, rpcE := be.Attach(ctx, "m1", proto.BridgeScopeAll, false, 80, 24, emitRec.emit)
	if rpcE != nil {
		t.Fatalf("Attach(observe) = %+v", rpcE)
	}
	defer st.Close()

	rec.waitAttach(t, func(a herdrAttachParamsRec) bool { return a.Observe }, 3*time.Second)

	h := st.(*herdrAttachHandle)
	if h.interactive {
		t.Fatal("observe attach handle must not be interactive")
	}
	if err := st.Write([]byte("any-key")); err == nil {
		t.Fatal("observe herdr handle Write must be refused")
	}
	if err := st.Resize(100, 30); err == nil {
		t.Fatal("observe herdr handle Resize must be refused")
	}
	// The guard must prevent any data/resize frame from reaching herdr-core.
	time.Sleep(150 * time.Millisecond)
	rec.mu.Lock()
	var leaked []herdrWireRec
	for _, f := range rec.frames {
		if f.Ch == 77 && (f.Kind == herdrWireData || f.Kind == herdrWireResize) {
			leaked = append(leaked, f)
		}
	}
	rec.mu.Unlock()
	if len(leaked) != 0 {
		t.Fatalf("observe stream leaked write/resize frames: %+v", leaked)
	}
	emitRec.waitContains(t, "HERDR-LIVE-OUT", 3*time.Second)
}

func TestObserveBackendAttachPermissionBoundary(t *testing.T) {
	sock, _ := startFakeHerdrFramed(t)
	be := newFramedTestBackend(sock)
	emitRec := &bridgeEmitRecorder{}
	ctx := context.Background()

	cases := []struct {
		name        string
		local       string
		scope       proto.BridgeScope
		interactive bool
		wantStatus  uint16
		wantKind    string
	}{
		{"viewer scope interactive herdr", "m1", proto.BridgeScopeSpawnManagedOnly, true, 403, "forbidden_readonly"},
		{"viewer scope interactive proc", "proc-500", proto.BridgeScopeSpawnManagedOnly, true, 403, "forbidden_readonly"},
		{"all scope interactive proc", "proc-500", proto.BridgeScopeAll, true, 409, "unobservable_or_readonly"},
		{"all scope observe proc", "proc-500", proto.BridgeScopeAll, false, 409, "observe_only"},
		{"viewer scope observe proc", "proc-500", proto.BridgeScopeSpawnManagedOnly, false, 403, "forbidden_external"},
		{"invalid local", "bad local!!", proto.BridgeScopeAll, true, 400, "invalid_params"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, _, rpcE := be.Attach(ctx, tc.local, tc.scope, tc.interactive, 80, 24, emitRec.emit)
			if rpcE == nil {
				if st != nil {
					st.Close()
				}
				t.Fatalf("Attach(%s) succeeded, want %d %s", tc.local, tc.wantStatus, tc.wantKind)
			}
			if rpcE.Status != tc.wantStatus || rpcE.Kind != tc.wantKind {
				t.Fatalf("Attach(%s) = %d/%s, want %d/%s (msg=%s)",
					tc.local, rpcE.Status, rpcE.Kind, tc.wantStatus, tc.wantKind, rpcE.Message)
			}
			if st != nil {
				st.Close()
			}
		})
	}
}
