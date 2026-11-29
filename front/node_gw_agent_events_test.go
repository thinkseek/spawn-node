package front

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func TestNodeGWAgentEventsForwardingCapsAndGrantAgent(t *testing.T) {
	_, primaryPriv, _ := ed25519.GenerateKey(rand.Reader)
	primaryPub := primaryPriv.Public().(ed25519.PublicKey)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	bootID := strings.Repeat("0", 15) + "2" + strings.Repeat("b", 16)
	nowMs := uint64(1795600000000)

	sock := shortTempSock(t, "core-ag-ev.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)

	var ipcAgentCalls atomic.Int64
	var gotIPCBody []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":false}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub), bootID)
	})
	mux.HandleFunc("/ipc/v1/node/agent-events", func(w http.ResponseWriter, r *http.Request) {
		ipcAgentCalls.Add(1)
		b, _ := io.ReadAll(r.Body)
		gotIPCBody = b
		var req map[string]any
		if err := json.Unmarshal(b, &req); err != nil {
			t.Fatalf("bad IPC request JSON: %v", err)
		}
		if _, ok := req["cell_id"]; ok {
			t.Fatalf("unexpected cell_id forwarded to strict NodeAgentEventsReq: %s", b)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"pubkey":%q,"terminal_address":"n252/t7","received":1,"inserted":1,"deduplicated":0,"latest_event_id":42}`,
			base64.StdEncoding.EncodeToString(nodePub))
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:   sock,
		PrimaryKey: primaryPriv,
		CASDir:     t.TempDir(),
		Cells:      []string{"c0"},
		Clock:      func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	// 1. Happy path POST /node/v1/agent-events
	pushBody, err := (proto.AgentEventsPush{
		V:         1,
		CellID:    "c0",
		Terminal:  "t7",
		Fidelity:  "session_enriched",
		LatestKey: "k-1",
		Events: []proto.AgentEventEntry{
			{
				SourceEventID: "node:t7:k-1",
				Kind: proto.AgentObservedKind{
					Name: proto.AgentEventObservedKind,
					Detail: proto.AgentObservedDetail{
						TerminalAddress: "t7",
						Fidelity:        "session_enriched",
						EventKind:       "turn_started",
						Metadata:        json.RawMessage(`{"turn":1}`),
					},
				},
			},
		},
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sreq, err := proto.NewSignedRequest(nodePriv, http.MethodPost, proto.AgentEventsPath, nodeID, bootID, 1, nowMs, pushBody)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+proto.AgentEventsPath, bytes.NewReader(sreq.Body))
	req.Header = sreq.Headers()
	req.ContentLength = int64(len(sreq.Body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent-events status = %d, body = %s", resp.StatusCode, respBody)
	}
	if _, err := proto.VerifyResponse(primaryPub, sreq.Envelope, resp.StatusCode, resp.Header, respBody); err != nil {
		t.Fatalf("VerifyResponse: %v", err)
	}
	var ans proto.AgentEventsAnswer
	if err := json.Unmarshal(respBody, &ans); err != nil {
		t.Fatal(err)
	}
	if ans.TerminalAddress != "n252/t7" || ans.Inserted != 1 || ans.LatestEventID == nil || *ans.LatestEventID != 42 {
		t.Fatalf("unexpected AgentEventsAnswer: %+v (ipc=%s)", ans, gotIPCBody)
	}
	if ipcAgentCalls.Load() != 1 {
		t.Fatalf("ipcAgentCalls = %d, want 1", ipcAgentCalls.Load())
	}

	// 2. Oversize Content-Length (> 256 KiB) rejected with 413 BEFORE calling IPC.
	overBody := bytes.Repeat([]byte("a"), proto.MaxAgentEventsBody+1)
	overEnv := proto.Envelope{
		Method:        http.MethodPost,
		Path:          proto.AgentEventsPath,
		NodeID:        nodeID,
		BootID:        bootID,
		Seq:           2,
		TsMs:          nowMs,
		BodySHA256Hex: proto.SHA256Hex(overBody),
	}
	overSig, _ := overEnv.Sign(nodePriv)
	overReq, _ := http.NewRequest(http.MethodPost, srv.URL+proto.AgentEventsPath, bytes.NewReader(overBody))
	overReq.Header.Set(proto.HeaderNodeID, overEnv.NodeID)
	overReq.Header.Set(proto.HeaderNodeBoot, overEnv.BootID)
	overReq.Header.Set(proto.HeaderNodeSeq, "2")
	overReq.Header.Set(proto.HeaderNodeTs, fmt.Sprintf("%d", nowMs))
	overReq.Header.Set(proto.HeaderNodeSig, overSig)
	overReq.ContentLength = int64(len(overBody))
	overResp, err := http.DefaultClient.Do(overReq)
	if err != nil {
		t.Fatal(err)
	}
	overResp.Body.Close()
	if overResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize agent-events status = %d, want 413", overResp.StatusCode)
	}
	if ipcAgentCalls.Load() != 1 {
		t.Fatalf("oversize request reached core IPC (calls=%d)", ipcAgentCalls.Load())
	}

	// 3. Invalid local terminal rejected with 400.
	badTermBody := []byte(`{"v":1,"cell_id":"c0","terminal":"\u00a0t1","events":[]}`)
	// Cannot use NewSignedRequest because CapFor would pass while local check inside handler catches invalid terminal.
	badReq, err := proto.NewSignedRequest(nodePriv, http.MethodPost, proto.AgentEventsPath, nodeID, bootID, 3, nowMs, badTermBody)
	if err != nil {
		t.Fatal(err)
	}
	hBad, _ := http.NewRequest(http.MethodPost, srv.URL+proto.AgentEventsPath, bytes.NewReader(badReq.Body))
	hBad.Header = badReq.Headers()
	hBad.ContentLength = int64(len(badReq.Body))
	rBad, err := http.DefaultClient.Do(hBad)
	if err != nil {
		t.Fatal(err)
	}
	rBad.Body.Close()
	if rBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad terminal status = %d, want 400", rBad.StatusCode)
	}

	// 4. buildCanonicalGrant supports kind == "agent" and blocks DATABASE_URL.
	rawGrant := json.RawMessage(fmt.Sprintf(`{
		"job_id":"agent-01234567",
		"lease_epoch":1,
		"kind":"agent",
		"cost":{"agent_claude":1},
		"attempt":1,
		"spec":{
			"timeout_s":1800,
			"inputs":{"engine":"claude","terminal":"a-agent01","prompt_mode":"oneshot"},
			"env":{"SPAWN_AGENT_MODEL":"sonnet"}
		}
	}`))
	built, err := buildCanonicalGrant(rawGrant, nodeID, nowMs+30000)
	if err != nil {
		t.Fatalf("buildCanonicalGrant(agent): %v", err)
	}
	sig := proto.B64U(ed25519.Sign(primaryPriv, proto.GrantSigningInput(built)))
	parsed, _, err := proto.VerifyGrant(primaryPub, proto.SignedGrant{
		Grant: proto.B64U(built),
		Sig:   sig,
	}, nodeID, nowMs)
	if err != nil || parsed.Kind != proto.JobKindAgent {
		t.Fatalf("VerifyGrant(built agent): parsed=%+v err=%v", parsed, err)
	}

	badGrant := json.RawMessage(`{
		"job_id":"agent-01234567",
		"lease_epoch":1,
		"kind":"agent",
		"cost":{"agent_claude":1},
		"attempt":1,
		"spec":{"env":{"SPAWN_DATABASE_URL":"postgres://secret"}}
	}`)
	if _, err := buildCanonicalGrant(badGrant, nodeID, nowMs+30000); err == nil {
		t.Fatal("expected buildCanonicalGrant(agent) with SPAWN_DATABASE_URL to fail")
	}
}
