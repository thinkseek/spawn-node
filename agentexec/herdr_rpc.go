// Package agentexec implements spawn-hc (herdr-core) supervision and execution
// for JobKind::Agent leases without requiring Linux offline user/net namespaces.
package agentexec

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

// ExpectedHerdrGeneration is the wire generation spoken by spawn-hc (`EXPECTED_GENERATION = 1`).
const ExpectedHerdrGeneration = 1

// MaxHerdrResponseBytes bounds single UDS JSON-RPC response lines read from spawn-hc.
const MaxHerdrResponseBytes int64 = 4 << 20

// ServerStatus is the parsed `server.status` response from spawn-hc.
type ServerStatus struct {
	Generation int             `json:"generation"`
	Session    string          `json:"session"`
	Version    string          `json:"version"`
	Raw        json.RawMessage `json:"-"`
}

// RunTerminalReq configures a `terminal.run` JSON-RPC call on spawn-hc.
type RunTerminalReq struct {
	Argv   []string          `json:"argv"`
	Cwd    string            `json:"cwd,omitempty"`
	Cols   int               `json:"cols,omitempty"`
	Rows   int               `json:"rows,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
	Env    map[string]string `json:"env,omitempty"`
}

// HerdrAPI abstracts a spawn-hc (herdr-core) daemon over UDS JSON-RPC v1.
type HerdrAPI interface {
	ServerStatus(ctx context.Context) (ServerStatus, error)
	ListTerminals(ctx context.Context) ([]string, error)
	GetTerminal(ctx context.Context, addr string) (agentobs.HerdrTerminalInfo, error)
	ReadTerminal(ctx context.Context, addr string, tailLines int) (string, error)
	SendText(ctx context.Context, addr, text string) error
	RunTerminal(ctx context.Context, req RunTerminalReq) (string, error)
	KillTerminal(ctx context.Context, addr string) error
}

// HerdrClient is a zero-dependency Go stdlib Unix-domain-socket JSON-RPC 2.0 client.
type HerdrClient struct {
	SocketPath       string
	Timeout          time.Duration
	MaxResponseBytes int64
	seq              atomic.Uint64
}

// NewHerdrClient creates a client talking to the UDS socket at socketPath.
func NewHerdrClient(socketPath string) *HerdrClient {
	return &HerdrClient{
		SocketPath: socketPath,
		Timeout:    5 * time.Second,
	}
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      uint64 `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Kind string `json:"kind"`
	} `json:"data"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

func (c *HerdrClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	return c.callCtx(ctx, method, params, false)
}

// callCtx is call; with ctxDeadline a deadline ctx carries bounds the call
// instead of Timeout (terminal.run: spawn-hc may take its whole spawn
// timeout). Failures before any byte of the request left are marked
// ErrRequestNotSent: spawn-hc cannot have acted on them.
func (c *HerdrClient) callCtx(ctx context.Context, method string, params any, ctxDeadline bool) (json.RawMessage, error) {
	if err := verifySocketOwnerAndMode(c.SocketPath, false); err != nil {
		return nil, notSent(socketCheckError(method, c.SocketPath, err))
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	if _, ok := ctx.Deadline(); ok && ctxDeadline {
		callCtx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(callCtx, "unix", c.SocketPath)
	if err != nil {
		return nil, notSent(transportError(err, "herdr %s connect %s", method, c.SocketPath))
	}
	defer conn.Close()
	// The context ending (a settle's bound, Close) cuts an in-flight write
	// or read at once, not at the connection's deadline.
	stop := context.AfterFunc(callCtx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	defer stop()
	if dl, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	reqBytes, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      c.seq.Add(1),
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, notSent(err)
	}
	reqBytes = append(reqBytes, '\n')
	if n, err := conn.Write(reqBytes); err != nil {
		if n == 0 {
			return nil, notSent(transportError(err, "herdr %s write", method))
		}
		return nil, transportError(err, "herdr %s write", method)
	}

	maxBytes := c.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = MaxHerdrResponseBytes
	}
	br := bufio.NewReader(io.LimitReader(conn, maxBytes+1))
	line, err := br.ReadBytes('\n')
	if int64(len(line)) > maxBytes {
		return nil, fmt.Errorf("herdr %s read: response exceeds %d bytes", method, maxBytes)
	}
	if err != nil && len(line) == 0 {
		return nil, transportError(err, "herdr %s read", method)
	}
	var resp rpcResponse
	if derr := json.Unmarshal(line, &resp); derr != nil {
		if err != nil { // cut off before its newline: the connection went
			return nil, transportError(err, "herdr %s read", method)
		}
		return nil, fmt.Errorf("herdr %s decode: %w", method, derr)
	}
	if resp.Error != nil {
		kind := resp.Error.Data.Kind
		if kind == "" {
			kind = "internal"
		}
		return nil, &HerdrRefusedError{Method: method, Code: resp.Error.Code, Kind: kind, Message: resp.Error.Message}
	}
	return resp.Result, nil
}

// HerdrListTimeout bounds one terminal.list: spawn-hc waits up to 3 s for
// its remote peers before it answers with its local panes.
const HerdrListTimeout = 5 * time.Second

// HelloResult is spawn-hc's `hello` answer: its wire generation (which
// `server.status` does not carry), its version and its core.
type HelloResult struct {
	Generation int
	Version    string
	CoreID     string
	CoreName   string
}

// Hello calls `hello`, where spawn-hc names its wire generation.
func (c *HerdrClient) Hello(ctx context.Context) (HelloResult, error) {
	res, err := c.call(ctx, "hello", map[string]any{})
	if err != nil {
		return HelloResult{}, err
	}
	var raw struct {
		Generation int    `json:"generation"`
		Version    string `json:"version"`
		Core       struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"core"`
	}
	if err := json.Unmarshal(res, &raw); err != nil {
		return HelloResult{}, fmt.Errorf("herdr hello parse: %w", err)
	}
	return HelloResult{Generation: raw.Generation, Version: raw.Version, CoreID: raw.Core.ID, CoreName: raw.Core.Name}, nil
}

// ServerStatus queries `server.status` on the spawn-hc daemon.
func (c *HerdrClient) ServerStatus(ctx context.Context) (ServerStatus, error) {
	res, err := c.call(ctx, "server.status", map[string]any{})
	if err != nil {
		return ServerStatus{}, err
	}
	var raw struct {
		Generation   int    `json:"generation"`
		Session      string `json:"session"`
		Version      string `json:"version"`
		HerdrVersion string `json:"herdr_version"`
	}
	if err := json.Unmarshal(res, &raw); err != nil {
		return ServerStatus{}, fmt.Errorf("herdr server.status parse: %w", err)
	}
	ver := raw.Version
	if ver == "" {
		ver = raw.HerdrVersion
	}
	return ServerStatus{
		Generation: raw.Generation,
		Session:    raw.Session,
		Version:    ver,
		Raw:        res,
	}, nil
}

// ListTerminals calls `terminal.list` and returns known terminal addresses.
func (c *HerdrClient) ListTerminals(ctx context.Context) ([]string, error) {
	res, err := c.call(ctx, "terminal.list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(res, &items); err != nil {
		var wrap struct {
			Terminals []json.RawMessage `json:"terminals"`
		}
		if err2 := json.Unmarshal(res, &wrap); err2 != nil {
			return nil, fmt.Errorf("herdr terminal.list parse: %w", err)
		}
		items = wrap.Terminals
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		var s string
		if json.Unmarshal(it, &s) == nil && s != "" {
			out = append(out, s)
			continue
		}
		var obj struct {
			Address  string `json:"address"`
			Terminal string `json:"terminal"`
			Name     string `json:"name"`
		}
		if json.Unmarshal(it, &obj) == nil {
			switch {
			case obj.Address != "":
				out = append(out, obj.Address)
			case obj.Terminal != "":
				out = append(out, obj.Terminal)
			case obj.Name != "":
				out = append(out, obj.Name)
			}
		}
	}
	return out, nil
}

// LabeledTerminal is a spawn-hc pane with the labels terminal.run gave it
// (nil: spawn-hc reported none, so whose launch it is stays unknown).
type LabeledTerminal struct {
	Address string
	Labels  map[string]string
}

// LabeledLister lists spawn-hc panes with their labels: how a job whose
// terminal.run answer was lost finds the pane it may have started.
type LabeledLister interface {
	ListTerminalLabels(ctx context.Context) ([]LabeledTerminal, error)
}

// isLocalTerminalAddr reports an address of a pane on this spawn-hc: not
// empty, not machine-qualified ("machine/t7" is another machine's).
func isLocalTerminalAddr(addr string) bool {
	return addr != "" && !strings.Contains(addr, "/")
}

// ListTerminalLabels calls `terminal.list` and, for a pane it lists
// without a labels field (absent or null), `terminal.get`. Labels listed
// as {} are known: none. A pane whose terminal.get says not_found is gone
// (skipped); one whose terminal.get fails otherwise stays listed with
// unknown labels (nil), the scan going on. Only the listing itself (or an
// entry it cannot parse) fails it.
func (c *HerdrClient) ListTerminalLabels(ctx context.Context) ([]LabeledTerminal, error) {
	res, err := c.call(ctx, "terminal.list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(res, &items); err != nil {
		var wrap struct {
			Terminals []json.RawMessage `json:"terminals"`
		}
		if err2 := json.Unmarshal(res, &wrap); err2 != nil {
			return nil, fmt.Errorf("herdr terminal.list parse: %w", err)
		}
		items = wrap.Terminals
	}
	type entry struct {
		Address  string            `json:"address"`
		Terminal string            `json:"terminal"`
		Name     string            `json:"name"`
		Labels   map[string]string `json:"labels"`
	}
	out := make([]LabeledTerminal, 0, len(items))
	for _, it := range items {
		var e entry
		var s string
		if json.Unmarshal(it, &s) == nil {
			e.Address = s
		} else if err := json.Unmarshal(it, &e); err != nil {
			return nil, fmt.Errorf("herdr terminal.list entry: %w", err)
		}
		addr := cmp.Or(e.Address, e.Terminal, e.Name)
		if addr == "" {
			return nil, errors.New("herdr terminal.list: an entry without an address")
		}
		if e.Labels == nil {
			g, err := c.call(ctx, "terminal.get", map[string]any{"terminal": addr})
			if IsNotFound(err) {
				continue // gone since the listing
			}
			var got entry
			if err == nil && json.Unmarshal(g, &got) == nil {
				e.Labels = got.Labels // still nil (unknown) when it has none
			}
		}
		out = append(out, LabeledTerminal{Address: addr, Labels: e.Labels})
	}
	return out, nil
}

// GetTerminal queries `terminal.get` for addr.
func (c *HerdrClient) GetTerminal(ctx context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	res, err := c.call(ctx, "terminal.get", map[string]any{"terminal": addr})
	if err != nil {
		return agentobs.HerdrTerminalInfo{}, err
	}
	if !isJSONObject(res) {
		return agentobs.HerdrTerminalInfo{}, errors.New("herdr terminal.get: result is not an object")
	}
	var raw struct {
		Address  string `json:"address"`
		Alive    *bool  `json:"alive"`
		Running  *bool  `json:"running"`
		Exit     *int   `json:"exit"`
		ExitCode *int   `json:"exit_code"`
		Signal   *int   `json:"signal"`
		State    string `json:"state"`
		Reason   string `json:"reason"`
		PID      int    `json:"pid"`
		Title    string `json:"title"`
	}
	if err := json.Unmarshal(res, &raw); err != nil {
		return agentobs.HerdrTerminalInfo{}, fmt.Errorf("herdr terminal.get parse: %w", err)
	}
	info := agentobs.HerdrTerminalInfo{
		Address: raw.Address,
		PID:     raw.PID,
		Title:   raw.Title,
		Signal:  raw.Signal,
		State:   raw.State,
		Reason:  raw.Reason,
	}
	if info.Address == "" {
		info.Address = addr
	}
	if raw.Exit != nil {
		info.Exit = raw.Exit
	} else if raw.ExitCode != nil {
		info.Exit = raw.ExitCode
	}
	// Any sign of an end wins: herdr-core reports a finished pane as
	// state "finished", possibly with no exit code and no pid (a signal).
	ended := raw.State == "finished" || raw.Signal != nil || info.Exit != nil ||
		(raw.Alive != nil && !*raw.Alive) || (raw.Running != nil && !*raw.Running)
	info.Alive = !ended
	if info.Alive && info.Exit == nil && info.PID <= 0 {
		return agentobs.HerdrTerminalInfo{}, errors.New("herdr terminal.get: a live terminal without a pid")
	}
	return info, nil
}

// ReadTerminal reads plain-text screen/history lines via `terminal.read`.
func (c *HerdrClient) ReadTerminal(ctx context.Context, addr string, tailLines int) (string, error) {
	params := map[string]any{"terminal": addr}
	if tailLines > 0 {
		params["lines"] = tailLines
	}
	res, err := c.call(ctx, "terminal.read", params)
	if err != nil {
		return "", err
	}
	var raw struct {
		Text   string `json:"text"`
		Output string `json:"output"`
	}
	if err := json.Unmarshal(res, &raw); err != nil {
		return "", fmt.Errorf("herdr terminal.read parse: %w", err)
	}
	if raw.Text != "" {
		return raw.Text, nil
	}
	return raw.Output, nil
}

// SendText writes input text into a running terminal via `terminal.send`.
func (c *HerdrClient) SendText(ctx context.Context, addr, text string) error {
	_, err := c.call(ctx, "terminal.send", map[string]any{
		"terminal": addr,
		"text":     text,
	})
	return err
}

// RunTerminal spawns a detached terminal process inside spawn-hc via `terminal.run`.
func (c *HerdrClient) RunTerminal(ctx context.Context, req RunTerminalReq) (string, error) {
	cols := req.Cols
	if cols <= 0 {
		cols = 200
	}
	rows := req.Rows
	if rows <= 0 {
		rows = 120
	}
	params := map[string]any{
		"argv":      req.Argv,
		"cwd":       req.Cwd,
		"size":      map[string]int{"cols": cols, "rows": rows},
		"no_parent": true,
		"no_notify": true,
		"keep":      false,
		"rm":        false,
		"wait":      false,
	}
	if len(req.Labels) > 0 {
		params["labels"] = req.Labels
	}
	if len(req.Env) > 0 {
		params["env"] = req.Env
	}
	res, err := c.callCtx(ctx, "terminal.run", params, true)
	if err != nil {
		return "", err
	}
	var out struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		return "", fmt.Errorf("herdr terminal.run parse: %w", err)
	}
	if out.Address == "" {
		return "", errors.New("herdr terminal.run returned empty address")
	}
	return out.Address, nil
}

// KillTerminal stops a running terminal via `terminal.kill` only: its
// record stays, so terminal.get can still confirm it finished.
func (c *HerdrClient) KillTerminal(ctx context.Context, addr string) error {
	_, err := c.call(ctx, "terminal.kill", map[string]any{"terminal": addr})
	return err
}

// TerminalRemover drops a finished terminal's record (`terminal.rm`).
type TerminalRemover interface {
	RemoveTerminal(ctx context.Context, addr string) error
}

// RemoveTerminal drops addr's record via `terminal.rm`: only once the
// pane's exit is confirmed (it erases the evidence).
func (c *HerdrClient) RemoveTerminal(ctx context.Context, addr string) error {
	_, err := c.call(ctx, "terminal.rm", map[string]any{"terminal": addr})
	return err
}

// DiscoverHerdrSockets locates candidate live non-symlink herdr-core UDS endpoints
// across HC_SOCKET/SPAWN_HERDR_SOCKET/HERDR_SOCKET, $XDG_RUNTIME_DIR/herdr-core,
// /run/user/<uid>/herdr-core, and $TMPDIR/herdr-core (Darwin fallback).
// Directory scans only consider *.sock files and skip internal holder sockets
// (*.holder.*.sock) and temporary bind sockets (*.tmp.sock).
func DiscoverHerdrSockets(environ []string) []string {
	envMap := make(map[string]string, len(environ))
	for _, entry := range environ {
		if k, v, ok := strings.Cut(entry, "="); ok {
			envMap[k] = v
		}
	}
	var dirs []string
	var explicit []string
	for _, k := range []string{"HC_SOCKET", "SPAWN_HERDR_SOCKET", "HERDR_SOCKET"} {
		if v := strings.TrimSpace(envMap[k]); v != "" {
			explicit = append(explicit, v)
		}
	}
	if xdg := strings.TrimSpace(envMap["XDG_RUNTIME_DIR"]); xdg != "" {
		dirs = append(dirs, filepath.Join(xdg, "herdr-core"))
	}
	dirs = append(dirs, filepath.Join("/run/user", strconv.Itoa(os.Getuid()), "herdr-core"))
	if tmp := strings.TrimSpace(envMap["TMPDIR"]); tmp != "" {
		dirs = append(dirs, filepath.Join(tmp, "herdr-core"))
	}
	dirs = append(dirs, filepath.Join(os.TempDir(), "herdr-core"))

	seen := map[string]bool{}
	var found []string
	checkSock := func(p string, checkParent bool) {
		if p == "" || seen[p] {
			return
		}
		if err := verifySocketOwnerAndMode(p, checkParent); err != nil {
			return
		}
		seen[p] = true
		found = append(found, p)
	}

	for _, p := range explicit {
		checkSock(p, false)
	}
	for _, dir := range dirs {
		if err := verifyDirOwnerAndMode(dir); err != nil {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var names []string
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".sock") {
				continue
			}
			// Internal holder sockets and in-flight temp binds are not
			// herdr-core RPC endpoints.
			if strings.Contains(name, ".holder.") || strings.HasSuffix(name, ".tmp.sock") {
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			checkSock(filepath.Join(dir, name), true)
		}
	}
	return found
}
