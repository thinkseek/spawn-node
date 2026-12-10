//go:build unix

package agentexec

import (
	"bytes"
	"context"
	"errors"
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
	}
	return true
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
