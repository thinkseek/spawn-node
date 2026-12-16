package agentexec

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

// Only the private directory is rebound read-only. Open it first so even a
// long tier path fits sockaddr_un, both outside and inside the Linux jail.
func socketPath(dir string) (string, func(), error) {
	f, err := os.Open(dir)
	if err != nil {
		return "", nil, err
	}
	return fmt.Sprintf("/proc/self/fd/%d/mcp", f.Fd()), func() { f.Close() }, nil
}

func listenJob(dir string) (*net.UnixListener, error) {
	path, closeDir, err := socketPath(dir)
	if err != nil {
		return nil, err
	}
	defer closeDir()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// The fd number may be reused before Close. Remove by real path instead.
	l.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func dialJob(dir string) (*net.UnixConn, error) {
	path, closeDir, err := socketPath(dir)
	if err != nil {
		return nil, err
	}
	defer closeDir()
	return net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
}

// MCPStdio runs inside the jail. No credentials or session id cross this shim.
func MCPStdio(dir string, in io.Reader, out io.Writer) error {
	c, err := dialJob(dir)
	if err != nil {
		return err
	}
	defer c.Close()
	go func() { io.Copy(c, in); c.CloseWrite() }()
	_, err = io.Copy(out, c)
	return err
}

var tools = map[string]string{
	"spawn_report":        "Report status (progress, blocked or done) and summary. Include question when blocked to pause until answered.",
	"spawn_delegate_task": "Delegate a task (string) and return its task_id and session_id.",
	"spawn_wait":          "Wait for a child by integer task_id. Pauses until notified.",
	"spawn_read_thread":   "Read a page of items. Optional session_id, integer cursor, through and limit. Returns next_cursor.",
}

type callTool func(context.Context, string, json.RawMessage) (json.RawMessage, error)

func serveMCP(ctx context.Context, l *net.UnixListener, call callTool) {
	slots := make(chan struct{}, 8)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots; c.Close() }()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				scan := jsonLines(c)
				for scan.Scan() {
					if len(scan.Bytes()) > proto.MaxBridgeWSPayload {
						return
					}
					res := mcpReply(ctx, scan.Bytes(), call)
					if res != nil && json.NewEncoder(c).Encode(res) != nil {
						return
					}
				}
			}()
		default:
			c.Close()
		}
	}
}

func mcpReply(ctx context.Context, line []byte, call callTool) object {
	var req struct {
		JSONRPC string
		ID      json.RawMessage
		Method  string
		Params  struct {
			Name      string
			Arguments json.RawMessage
		}
	}
	err := json.Unmarshal(line, &req)
	response := object{"jsonrpc": "2.0", "id": req.ID}
	fail := func(code int, msg string) object {
		response["error"] = object{"code": code, "message": msg}
		return response
	}
	if err != nil {
		return fail(-32700, "invalid JSON")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return fail(-32600, "invalid request")
	}
	if req.ID == nil {
		return nil
	} // includes notifications/initialized
	switch req.Method {
	case "initialize":
		response["result"] = object{"protocolVersion": "2025-06-18", "capabilities": object{"tools": object{}}, "serverInfo": object{"name": "spawn", "version": "1"}}
	case "ping":
		response["result"] = object{}
	case "tools/list":
		var list []object
		for name, description := range tools {
			list = append(list, object{"name": name, "description": description, "inputSchema": object{"type": "object", "additionalProperties": true}})
		}
		response["result"] = object{"tools": list}
	case "tools/call":
		args := req.Params.Arguments
		if args == nil {
			args = json.RawMessage("{}")
		}
		if tools[req.Params.Name] == "" || args[0] != '{' {
			return fail(-32602, "invalid tool or arguments")
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		result, err := call(ctx, req.Params.Name, args)
		if err != nil {
			return fail(-32000, err.Error())
		}
		response["result"] = object{"content": textInput(string(result))}
	default:
		return fail(-32601, "method not found")
	}
	return response
}

// Park before returning the tool response, so the engine cannot start a new
// inference while waiting for input. Only the authenticated response can park.
func (d *streamDriver) tools(call callTool) callTool {
	return func(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error) {
		res, err := call(ctx, name, args)
		if err != nil {
			return nil, err
		}
		var state struct{ Released bool }
		var input struct{ Question, Status string }
		if json.Unmarshal(res, &state) == nil && state.Released && json.Unmarshal(args, &input) == nil && (name == "spawn_wait" || name == "spawn_report" && input.Status == "blocked") {
			a, submitErr := d.submit(ctx, agentobs.TurnCommand{Type: "park", MsgID: rand.Text(), Text: input.Question})
			if submitErr != nil || a.Disposition != "interrupted" {
				return nil, fmt.Errorf("unable to suspend turn: %v", submitErr)
			}
		}
		return res, err
	}
}
