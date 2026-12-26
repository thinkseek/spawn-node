//go:build unix

package agentexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// bridgeEmitRecorder captures everything an Attach stream emits so tests
// can assert on the raw byte stream and resize notifications.
type bridgeEmitRecorder struct {
	mu      sync.Mutex
	data    bytes.Buffer
	resizes [][2]uint16
	closed  bool
}

func (r *bridgeEmitRecorder) emit(wt byte, payload []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch wt {
	case proto.WireData:
		r.data.Write(payload)
	case proto.WireResize:
		if cols, rows, ok := proto.DecodeBridgeResizePayload(payload); ok {
			r.resizes = append(r.resizes, [2]uint16{cols, rows})
		}
	case proto.WireClose:
		r.closed = true
	}
	return true
}

func (r *bridgeEmitRecorder) len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.data.Len()
}

func (r *bridgeEmitRecorder) wasClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

func (r *bridgeEmitRecorder) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.data.String()
}

func (r *bridgeEmitRecorder) waitContains(t *testing.T, want string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if strings.Contains(r.text(), want) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.mu.Lock()
	tail := r.data.String()
	if len(tail) > 6000 {
		tail = tail[len(tail)-6000:]
	}
	r.mu.Unlock()
	t.Fatalf("emitted PTY stream never contained %q within %s; tail=%q", want, d, tail)
}

func (r *bridgeEmitRecorder) waitResize(t *testing.T, cols, rows uint16, d time.Duration) {
	t.Helper()
	want := [2]uint16{cols, rows}
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		found := false
		for _, z := range r.resizes {
			if z == want {
				found = true
				break
			}
		}
		r.mu.Unlock()
		if found {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.mu.Lock()
	got := append([][2]uint16(nil), r.resizes...)
	r.mu.Unlock()
	t.Fatalf("emitted resize %dx%d not seen within %s; got %v", cols, rows, d, got)
}

// tmuxTestBin resolves tmux for the integration tests and skips when tmux is
// not installed (stock CI images without tmux exercise the skip path; the
// N252 verification lane has tmux 3.5a on PATH).
func tmuxTestBin(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("tmux")
	if err != nil {
		t.Skipf("tmux binary not available: %v", err)
	}
	// The lane's toolchain tmux links the bundled ncurses; point ncurses at
	// its terminfo tree when present so TERM=xterm-256color resolves. On
	// stock CI this path does not exist and the system terminfo is used.
	if ti := "/data00/spawn-toolchain/opt/ncurses-6.5/share/terminfo"; isDir(ti) {
		t.Setenv("TERMINFO", ti)
	}
	// Simulate a polluted node/service environment where the inherited TERM
	// is not a full xterm: the PTY attach must force xterm-256color itself.
	t.Setenv("TERM", "dumb")
	return p
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func tmuxRun(t *testing.T, bin, sock string, args ...string) string {
	t.Helper()
	full := append([]string{"-S", sock}, args...)
	out, err := exec.Command(bin, full...).CombinedOutput()
	if err != nil {
		t.Fatalf("tmux %v failed: %v: %s", args, err, strings.TrimSpace(string(out)))
	}
	return string(out)
}

func waitUntil(t *testing.T, d time.Duration, msg string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(msg)
}

func tmuxCapture(t *testing.T, bin, sock, pane string) string {
	t.Helper()
	out, err := exec.Command(bin, "-S", sock, "capture-pane", "-p", "-e", "-t", pane).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

// newRealTmuxSession creates a short-socket detached tmux session with a
// unique name and returns (socket, session, paneID, nonce). The socket dir
// is deliberately under /tmp with a short name: tmux socket paths must fit
// the 108-byte SUN_LEN bound even under the ADR-012 long CI TMPDIR.
func newRealTmuxSession(t *testing.T, bin, prefix string) (sock, session, paneID, nonce string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "spn-pty-"+prefix+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock = filepath.Join(dir, "t.sock")
	nonce = strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + strconv.Itoa(os.Getpid())
	session = prefix + nonce
	tmuxRun(t, bin, sock, "new-session", "-d", "-s", session, "-x", "200", "-y", "50")
	t.Cleanup(func() { _ = exec.Command(bin, "-S", sock, "kill-server").Run() })
	// Turn the status line off so the sole pane's geometry equals the PTY
	// geometry exactly (otherwise tmux reserves one row for the status bar:
	// a 40-row PTY yields a 39-row pane).
	tmuxRun(t, bin, sock, "set-option", "-t", session, "status", "off")
	waitUntil(t, 3*time.Second, "tmux session did not start", func() bool {
		return exec.Command(bin, "-S", sock, "has-session", "-t", session).Run() == nil
	})
	var p TmuxPane
	waitUntil(t, 3*time.Second, "tmux pane not discovered by listTmuxSocketPanes", func() bool {
		panes := listTmuxSocketPanes(context.Background(), sock, "tmux-e2e-p")
		if len(panes) > 0 {
			p = panes[0]
			return true
		}
		return false
	})
	return sock, session, p.PaneID, nonce
}

func newPTYTestBackend(t *testing.T, bin, sock string) *ObserveBackend {
	t.Helper()
	return NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr: func() []string { return nil },
		ListTmux: func(context.Context) []TmuxPane {
			return listTmuxSocketPanes(context.Background(), sock, "tmux-e2e-p")
		},
		TmuxBin: bin,
	})
}

// TestTmuxPTYAttachInteractiveEndToEnd is the ttyd-grade acceptance test:
// a real tmux session behind a real PTY, raw keystrokes round-trip into the
// pane and back as stream bytes, resize reflows the pane, and closing the
// bridge stream detaches only the attach client while the tmux session
// survives and stays usable.
func TestTmuxPTYAttachInteractiveEndToEnd(t *testing.T) {
	bin := tmuxTestBin(t)
	sock, session, paneID, nonce := newRealTmuxSession(t, bin, "e2e")

	// Prime the pane BEFORE attaching so the first PTY paint must contain a
	// marker that only a full native screen draw would show (no polling).
	before := "BEFORE_" + nonce
	tmuxRun(t, bin, sock, "send-keys", "-t", paneID, "echo", before, "Enter")
	waitUntil(t, 5*time.Second, "pre-attach marker never reached the pane", func() bool {
		return strings.Contains(tmuxCapture(t, bin, sock, paneID), before)
	})

	be := newPTYTestBackend(t, bin, sock)
	rec := &bridgeEmitRecorder{}
	st, rn, rpcE := be.Attach(context.Background(), "tmux-e2e-p0", proto.BridgeScopeAll, true, 100, 24, rec.emit)
	if rpcE != nil {
		t.Fatalf("Attach(interactive PTY): %+v", rpcE)
	}
	if !rn {
		t.Fatal("PTY tmux attach must advertise resize notifications")
	}
	defer st.Close()

	ptySt, ok := st.(*tmuxPTYAttachStream)
	if !ok {
		t.Fatalf("stream type = %T, want *tmuxPTYAttachStream", st)
	}
	if !ptySt.interactive {
		t.Fatal("PTY stream must be interactive")
	}
	if !slices.Contains(ptySt.cmd.Args, "attach-session") {
		t.Fatalf("attach argv = %v, want attach-session", ptySt.cmd.Args)
	}
	if slices.Contains(ptySt.cmd.Args, "-r") {
		t.Fatalf("interactive attach must not use read-only -r: %v", ptySt.cmd.Args)
	}

	// Initial native redraw carries the pre-primed marker.
	rec.waitContains(t, before, 12*time.Second)
	// Despite the test process inheriting TERM=dumb, the attach child is
	// forced to xterm-256color and the stream therefore carries real CSI
	// cursor/rendering sequences rather than dumb plain text.
	rec.waitContains(t, "\x1b[", 5*time.Second)

	// Raw keyboard bytes (including CR as Enter) execute in the pane and
	// their output streams back through the PTY master.
	after := "AFTER_" + nonce
	if err := st.Write([]byte("echo " + after + "\r")); err != nil {
		t.Fatalf("Write keys: %v", err)
	}
	rec.waitContains(t, after, 12*time.Second)
	waitUntil(t, 6*time.Second, "server-side pane missing AFTER marker", func() bool {
		return strings.Contains(tmuxCapture(t, bin, sock, paneID), after)
	})

	// Resize flows TIOCSWINSZ -> SIGWINCH -> tmux pane reflow, and the
	// applied geometry is echoed as a WireResize emit.
	if err := st.Resize(120, 40); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	rec.waitResize(t, 120, 40, 5*time.Second)
	waitUntil(t, 8*time.Second, "tmux pane did not reflow to 120x40", func() bool {
		out, err := exec.Command(bin, "-S", sock, "list-panes", "-t", paneID, "-F", "#{pane_width} #{pane_height}").Output()
		return err == nil && strings.TrimSpace(string(out)) == "120 40"
	})

	// Ctrl-C (0x03) reaches the foreground process and interrupts sleep.
	if err := st.Write([]byte("sleep 30\r")); err != nil {
		t.Fatalf("Write sleep: %v", err)
	}
	waitUntil(t, 6*time.Second, "sleep did not become foreground", func() bool {
		out, err := exec.Command(bin, "-S", sock, "list-panes", "-t", paneID, "-F", "#{pane_current_command}").Output()
		return err == nil && strings.TrimSpace(string(out)) == "sleep"
	})
	if err := st.Write([]byte{0x03}); err != nil {
		t.Fatalf("Write Ctrl-C: %v", err)
	}
	waitUntil(t, 6*time.Second, "Ctrl-C did not return the pane to its shell", func() bool {
		out, err := exec.Command(bin, "-S", sock, "list-panes", "-t", paneID, "-F", "#{pane_current_command}").Output()
		if err != nil {
			return false
		}
		switch strings.TrimSpace(string(out)) {
		case "bash", "sh", "zsh", "dash":
			return true
		default:
			return false
		}
	})

	// Closing the bridge stream must disconnect ONLY this attach client.
	st.Close()
	waitUntil(t, 6*time.Second, "attach client still listed after Close", func() bool {
		out, err := exec.Command(bin, "-S", sock, "list-clients", "-F", "#{client_tty}").Output()
		return err == nil && strings.TrimSpace(string(out)) == ""
	})
	if err := exec.Command(bin, "-S", sock, "has-session", "-t", session).Run(); err != nil {
		t.Fatalf("closing the PTY attach killed the underlying tmux session: %v", err)
	}
	post := "POST_DETACH_" + nonce
	tmuxRun(t, bin, sock, "send-keys", "-t", paneID, "echo", post, "Enter")
	waitUntil(t, 6*time.Second, "tmux session not usable after attach detach", func() bool {
		return strings.Contains(tmuxCapture(t, bin, sock, paneID), post)
	})
}

// TestTmuxPTYObserveAttachReadOnly verifies Mode=observe still gets a native
// PTY stream but the client is `attach-session -r` and the stream refuses
// Write/Resize (defense in depth behind the bridge fail-closed gate).
func TestTmuxPTYObserveAttachReadOnly(t *testing.T) {
	bin := tmuxTestBin(t)
	sock, session, paneID, nonce := newRealTmuxSession(t, bin, "obs")
	marker := "OBS_BEFORE_" + nonce
	tmuxRun(t, bin, sock, "send-keys", "-t", paneID, "echo", marker, "Enter")
	waitUntil(t, 5*time.Second, "observe pre-marker missing", func() bool {
		return strings.Contains(tmuxCapture(t, bin, sock, paneID), marker)
	})

	be := newPTYTestBackend(t, bin, sock)
	rec := &bridgeEmitRecorder{}
	st, _, rpcE := be.Attach(context.Background(), "tmux-e2e-p0", proto.BridgeScopeAll, false, 90, 20, rec.emit)
	if rpcE != nil {
		t.Fatalf("Attach(observe PTY): %+v", rpcE)
	}
	defer st.Close()
	ptySt, ok := st.(*tmuxPTYAttachStream)
	if !ok {
		t.Fatalf("stream type = %T, want *tmuxPTYAttachStream", st)
	}
	if ptySt.interactive {
		t.Fatal("observe stream must be marked non-interactive")
	}
	if !slices.Contains(ptySt.cmd.Args, "-r") {
		t.Fatalf("observe attach must use read-only -r: %v", ptySt.cmd.Args)
	}
	rec.waitContains(t, marker, 12*time.Second)
	if err := st.Write([]byte("x")); err == nil {
		t.Fatal("observe PTY stream Write must be refused")
	}
	if err := st.Resize(100, 30); err == nil {
		t.Fatal("observe PTY stream Resize must be refused")
	}
	st.Close()
	if err := exec.Command(bin, "-S", sock, "has-session", "-t", session).Run(); err != nil {
		t.Fatalf("observe close killed tmux session: %v", err)
	}
}

// TestTmuxAttachFallbackPollingStream covers the no-PTY degradation: an
// opener failure selects the capture-pane polling stream, whose Write routes
// through the injectable raw send path and whose Resize through the
// injectable resize hook; observe mode still guards writes.
func TestTmuxAttachFallbackPollingStream(t *testing.T) {
	var rawWrites [][]byte
	var resized [][2]uint16
	be := NewObserveBackendWithOptions(ObserveOptions{
		DiscoverHerdr: func() []string { return nil },
		ListTmux: func(context.Context) []TmuxPane {
			return []TmuxPane{{Local: "tmux-fb-p0", PaneID: "%0", Session: "fb:0.0", SessionName: "fb",
				Socket: "/nonexistent/fb.sock", Cols: 80, Rows: 24, Attached: 1}}
		},
		CaptureTmux: func(context.Context, TmuxPane) (string, error) {
			return "FALLBACK_SCREEN_MARKER\n", nil
		},
		WriteTmuxRaw: func(_ context.Context, _ TmuxPane, data []byte) error {
			rawWrites = append(rawWrites, append([]byte(nil), data...))
			return nil
		},
		ResizeTmux: func(_ context.Context, _ TmuxPane, cols, rows uint16) error {
			resized = append(resized, [2]uint16{cols, rows})
			return nil
		},
		OpenPTY: func(uint16, uint16) (ptyDevice, *os.File, error) {
			return nil, nil, errors.New("ptmx unavailable in injected test")
		},
	})

	rec := &bridgeEmitRecorder{}
	st, rn, rpcE := be.Attach(context.Background(), "tmux-fb-p0", proto.BridgeScopeAll, true, 80, 24, rec.emit)
	if rpcE != nil {
		t.Fatalf("fallback Attach: %+v", rpcE)
	}
	if !rn {
		t.Fatal("fallback attach must report resize notifications")
	}
	fb, ok := st.(*tmuxPollingAttachStream)
	if !ok {
		t.Fatalf("stream type = %T, want *tmuxPollingAttachStream", st)
	}
	if !fb.interactive {
		t.Fatal("fallback stream must carry interactive flag")
	}
	rec.waitContains(t, "FALLBACK_SCREEN_MARKER", 3*time.Second)
	if err := st.Write([]byte("echo hi\r")); err != nil {
		t.Fatalf("fallback Write: %v", err)
	}
	if len(rawWrites) != 1 || string(rawWrites[0]) != "echo hi\r" {
		t.Fatalf("raw fallback writes = %q, want [echo hi\\r]", rawWrites)
	}
	if err := st.Resize(100, 30); err != nil {
		t.Fatalf("fallback Resize: %v", err)
	}
	if len(resized) != 1 || resized[0] != [2]uint16{100, 30} {
		t.Fatalf("fallback resizes = %v, want [[100 30]]", resized)
	}
	st.Close()

	// Observe fallback stream refuses Write/Resize.
	obsRec := &bridgeEmitRecorder{}
	obsSt, _, rpcE := be.Attach(context.Background(), "tmux-fb-p0", proto.BridgeScopeAll, false, 80, 24, obsRec.emit)
	if rpcE != nil {
		t.Fatalf("observe fallback Attach: %+v", rpcE)
	}
	defer obsSt.Close()
	if err := obsSt.Write([]byte("x")); err == nil {
		t.Fatal("observe fallback Write must be refused")
	}
	if err := obsSt.Resize(10, 10); err == nil {
		t.Fatal("observe fallback Resize must be refused")
	}
}

// TestDefaultWriteTmuxRawEncodesHex verifies the no-PTY input path builds
// `tmux send-keys -H` hex arguments for every raw byte (control bytes and
// UTF-8 alike) without needing a live server: a missing socket makes the
// command fail, but the argument construction is checked via a fake tmux
// on PATH through TmuxBin... defaultWriteTmuxRaw hardcodes "tmux", so the
// construction contract is covered by the fallback injection test above;
// here we only assert the hex formatting helper behavior indirectly via the
// real binary's argument parser on a throwaway session.
// TestWithTermEnv ensures the PTY child gets exactly one authoritative
// TERM even when the node process environment already carries TERM.
func TestWithTermEnv(t *testing.T) {
	got := withTermEnv([]string{"PATH=/usr/bin", "TERM=dumb", "HOME=/home/t", "TERM=xterm"}, "xterm-256color")
	var terms []string
	for _, kv := range got {
		if strings.HasPrefix(kv, "TERM=") {
			terms = append(terms, kv)
		}
	}
	if len(terms) != 1 || terms[0] != "TERM=xterm-256color" {
		t.Fatalf("TERM entries = %v, want exactly [TERM=xterm-256color]; full env=%v", terms, got)
	}
	if !slices.Contains(got, "PATH=/usr/bin") || !slices.Contains(got, "HOME=/home/t") {
		t.Fatalf("unrelated env entries dropped: %v", got)
	}
}

// TestWithTermEnvForOSLocale pins the macOS launchd UTF-8 fallback: the
// PTY child gets LC_CTYPE=en_US.UTF-8 only on darwin and only when no
// non-empty LANG/LC_ALL/LC_CTYPE is inherited.
func TestWithTermEnvForOSLocale(t *testing.T) {
	const fallback = "LC_CTYPE=en_US.UTF-8"
	cases := []struct {
		name string
		env  []string
		goos string
		want []string
	}{
		{"darwin no locale", []string{"PATH=/usr/bin", "TERM=dumb"}, "darwin",
			[]string{"PATH=/usr/bin", "TERM=xterm-256color", fallback}},
		{"darwin LANG set", []string{"LANG=fr_FR.UTF-8"}, "darwin",
			[]string{"LANG=fr_FR.UTF-8", "TERM=xterm-256color"}},
		{"darwin LC_ALL set", []string{"LC_ALL=C"}, "darwin",
			[]string{"LC_ALL=C", "TERM=xterm-256color"}},
		{"darwin LC_CTYPE set", []string{"LC_CTYPE=UTF-8"}, "darwin",
			[]string{"LC_CTYPE=UTF-8", "TERM=xterm-256color"}},
		{"darwin empty LC_CTYPE", []string{"LC_CTYPE=", "LANG=", "HOME=/h"}, "darwin",
			[]string{"LANG=", "HOME=/h", "TERM=xterm-256color", fallback}},
		{"linux no locale", []string{"PATH=/usr/bin"}, "linux",
			[]string{"PATH=/usr/bin", "TERM=xterm-256color"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := withTermEnvForOS(tc.env, "xterm-256color", tc.goos); !slices.Equal(got, tc.want) {
				t.Fatalf("withTermEnvForOS(%v, %q) = %v, want %v", tc.env, tc.goos, got, tc.want)
			}
		})
	}
}

func TestDefaultWriteTmuxRawAgainstRealSession(t *testing.T) {
	bin := tmuxTestBin(t)
	sock, _, paneID, nonce := newRealTmuxSession(t, bin, "raw")
	marker := "RAWHEX_" + nonce
	// Feed `echo <marker>` + CR as raw bytes through the -H hex path.
	payload := []byte("echo " + marker + "\r")
	if err := defaultWriteTmuxRaw(context.Background(), TmuxPane{Socket: sock, PaneID: paneID}, payload); err != nil {
		t.Fatalf("defaultWriteTmuxRaw: %v", err)
	}
	waitUntil(t, 6*time.Second, "hex raw path marker missing", func() bool {
		return strings.Contains(tmuxCapture(t, bin, sock, paneID), marker)
	})
}

// Pinned go_sha256 from spec/cairn/pty_credit.proof.json.
const expectedPtyCreditGoSHA256 = "81019dcae79950800b80623221f0f3e8276eb6d4c42766a78fcd1cf9a15704ca"

func TestCairnPtyCreditArtifactSHA256(t *testing.T) {
	data, err := os.ReadFile("pty_credit_verified.go")
	if err != nil {
		t.Fatalf("read pty_credit_verified.go: %v", err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != expectedPtyCreditGoSHA256 {
		t.Fatalf("pty_credit_verified.go drifted: got %s, want %s", got, expectedPtyCreditGoSHA256)
	}

	proofRaw, err := os.ReadFile(filepath.Join("..", "spec", "cairn", "pty_credit.proof.json"))
	if err != nil {
		t.Fatalf("read spec/cairn/pty_credit.proof.json: %v", err)
	}
	var proof struct {
		GoSHA256  string `json:"go_sha256"`
		Protocols []struct {
			Name      string `json:"name"`
			Bound     int    `json:"bound"`
			Inductive bool   `json:"inductive"`
		} `json:"protocols"`
	}
	if err := json.Unmarshal(proofRaw, &proof); err != nil {
		t.Fatalf("unmarshal pty_credit.proof.json: %v", err)
	}
	if proof.GoSHA256 != got {
		t.Fatalf("proof go_sha256 = %s, want %s", proof.GoSHA256, got)
	}
	if len(proof.Protocols) != 1 || proof.Protocols[0].Name != "PtyCreditProtocol" || !proof.Protocols[0].Inductive || proof.Protocols[0].Bound != 8 {
		t.Fatalf("unexpected protocol proof record: %+v", proof.Protocols)
	}

	// Verify kernel bounds and saturation directly.
	st := SpawnPtyCreditInitWindow(tmuxPTYInitialCreditWindow, tmuxPTYMaxCreditWindow)
	if st.Window != tmuxPTYInitialCreditWindow || st.MaxWindow != tmuxPTYMaxCreditWindow || st.Closed {
		t.Fatalf("init state = %+v", st)
	}
	st = SpawnPtyCreditGrantCredit(st, 10*tmuxPTYMaxCreditWindow)
	if st.Window != tmuxPTYMaxCreditWindow {
		t.Fatalf("grant cap window = %d, want %d", st.Window, tmuxPTYMaxCreditWindow)
	}
	st = SpawnPtyCreditConsumeSend(st, 1000)
	if st.Window != tmuxPTYMaxCreditWindow-1000 || st.TotalSent != 1000 {
		t.Fatalf("after consume state = %+v", st)
	}
	st = SpawnPtyCreditCloseStream(st)
	if !st.Closed || SpawnPtyCreditAllowedSend(st) != 0 {
		t.Fatalf("after close state = %+v, allowed=%d", st, SpawnPtyCreditAllowedSend(st))
	}
}

type pipePTYDevice struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func newPipePTYDevice() *pipePTYDevice {
	r, w := io.Pipe()
	return &pipePTYDevice{r: r, w: w}
}

func (p *pipePTYDevice) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipePTYDevice) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipePTYDevice) Resize(uint16, uint16) error { return nil }
func (p *pipePTYDevice) Close() error {
	_ = p.r.Close()
	_ = p.w.Close()
	return nil
}

// TestTmuxPTYCreditBackpressurePauseAndResume verifies that output exceeding
// the initial 256 KiB credit window pauses cleanly until Credit(delta) arrives,
// and that incremental Credit calls resume streaming to exact completion.
func TestTmuxPTYCreditBackpressurePauseAndResume(t *testing.T) {
	ptyDev := newPipePTYDevice()
	defer ptyDev.Close()

	rec := &bridgeEmitRecorder{}
	st := newTmuxPTYAttachStream(ptyDev, nil, rec.emit, true, 80, 24, tmuxPTYInitialCreditWindow, tmuxPTYMaxCreditWindow)
	defer st.Close()

	totalBytes := int(tmuxPTYInitialCreditWindow) + 128*1024
	payload := make([]byte, totalBytes)
	for i := range payload {
		payload[i] = byte('a' + (i % 26))
	}

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		st.runReadLoop(rec.emit)
	}()

	writeErrCh := make(chan error, 1)
	go func() {
		_, err := ptyDev.w.Write(payload)
		_ = ptyDev.w.Close()
		writeErrCh <- err
	}()

	// Initial 256 KiB drains without needing Credit(), then pauses at exact window.
	waitUntil(t, 3*time.Second, "initial 256 KiB window did not drain", func() bool {
		return rec.len() >= int(tmuxPTYInitialCreditWindow)
	})
	time.Sleep(50 * time.Millisecond)
	if got := rec.len(); got != int(tmuxPTYInitialCreditWindow) {
		t.Fatalf("emitted %d bytes without credit, want exact pause at %d", got, tmuxPTYInitialCreditWindow)
	}
	select {
	case <-loopDone:
		t.Fatal("read loop exited prematurely while paused at zero credit")
	default:
	}

	// First partial credit (64 KiB) advances by exact delta and pauses again.
	if err := st.Credit(64 * 1024); err != nil {
		t.Fatalf("first Credit(64 KiB): %v", err)
	}
	wantMid := int(tmuxPTYInitialCreditWindow) + 64*1024
	waitUntil(t, 3*time.Second, "stream did not advance after first Credit", func() bool {
		return rec.len() >= wantMid
	})
	time.Sleep(50 * time.Millisecond)
	if got := rec.len(); got != wantMid {
		t.Fatalf("emitted %d bytes after 64 KiB credit, want exact pause at %d", got, wantMid)
	}

	// Second credit resumes streaming through EOF.
	if err := st.Credit(128 * 1024); err != nil {
		t.Fatalf("second Credit(128 KiB): %v", err)
	}
	select {
	case <-loopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("read loop did not finish after replenishing remaining credit")
	}
	if err := <-writeErrCh; err != nil {
		t.Fatalf("pipe writer error: %v", err)
	}
	if !rec.wasClosed() {
		t.Fatal("expected WireClose frame on PTY EOF")
	}
	if got := rec.text(); got != string(payload) {
		t.Fatalf("streamed payload mismatch: len=%d, want %d", len(got), len(payload))
	}

	st.creditMu.Lock()
	cs := st.credit
	st.creditMu.Unlock()
	if cs.TotalSent != int64(totalBytes) {
		t.Fatalf("TotalSent = %d, want %d", cs.TotalSent, totalBytes)
	}
	if cs.TotalSent > tmuxPTYInitialCreditWindow+cs.TotalCredited {
		t.Fatalf("credit accounting violated: sent=%d > init+credited=%d", cs.TotalSent, tmuxPTYInitialCreditWindow+cs.TotalCredited)
	}
}

// TestTmuxPTYCreditCloseUnblocksStalledStream verifies Close() immediately
// wakes a read loop parked at zero credit with zero goroutine leak, and that
// Credit() after Close() returns os.ErrClosed.
func TestTmuxPTYCreditCloseUnblocksStalledStream(t *testing.T) {
	ptyDev := newPipePTYDevice()
	rec := &bridgeEmitRecorder{}
	const smallInitial int64 = 4096
	st := newTmuxPTYAttachStream(ptyDev, nil, rec.emit, true, 80, 24, smallInitial, tmuxPTYMaxCreditWindow)

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		st.runReadLoop(rec.emit)
	}()

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		_, _ = ptyDev.w.Write(bytes.Repeat([]byte("X"), 16*1024))
	}()

	waitUntil(t, 3*time.Second, "small initial credit window did not drain", func() bool {
		return rec.len() == int(smallInitial)
	})
	time.Sleep(30 * time.Millisecond)
	select {
	case <-loopDone:
		t.Fatal("read loop exited before Close() while stalled at zero credit")
	default:
	}

	// Close must wake the zero-credit condvar waiter immediately.
	st.Close()
	select {
	case <-loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close() failed to unblock zero-credit stalled read loop (goroutine leak)")
	}
	select {
	case <-writerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close() failed to unblock pipe writer")
	}

	// Idempotent second Close() and post-Close Credit() error contract.
	st.Close()
	if err := st.Credit(4096); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Credit(4096) after Close() = %v, want os.ErrClosed", err)
	}
	if err := st.Credit(0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Credit(0) after Close() = %v, want os.ErrClosed", err)
	}
}

// TestTmuxPTYCreditConcurrentGrantsAndClose exercises concurrent Credit calls,
// streaming reads, and Close under -race to verify lock discipline and window cap.
func TestTmuxPTYCreditConcurrentGrantsAndClose(t *testing.T) {
	ptyDev := newPipePTYDevice()
	rec := &bridgeEmitRecorder{}
	st := newTmuxPTYAttachStream(ptyDev, nil, rec.emit, true, 80, 24, 1024, tmuxPTYMaxCreditWindow)

	const totalBytes = 64 * 1024
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		st.runReadLoop(rec.emit)
	}()

	go func() {
		_, _ = ptyDev.w.Write(bytes.Repeat([]byte("Z"), totalBytes))
		_ = ptyDev.w.Close()
	}()

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 16 {
				_ = st.Credit(1024)
				time.Sleep(time.Millisecond)
			}
		}()
	}

	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		st.Close()
		t.Fatal("concurrent credit stream did not complete")
	}
	wg.Wait()

	if got := rec.len(); got != totalBytes {
		t.Fatalf("emitted %d bytes, want %d", got, totalBytes)
	}
	st.Close()
	if err := st.Credit(1); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Credit after Close = %v, want os.ErrClosed", err)
	}
}
