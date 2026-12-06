package front

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// TestNodeGWBeatReleasePassThrough verifies the Go node front copies the
// core ledger's optional `release` offer into the reconstructed, signed Ack
// (spawn-node#26 / thinkseek/spawn PR #464) and forwards the beat's
// `upgrade` block verbatim to /ipc/v1/node/beat.
func TestNodeGWBeatReleasePassThrough(t *testing.T) {
	nodePub, nodePriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, primaryPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := proto.KeyID(nodePub)
	bootID := strings.Repeat("b", 32)
	specSHA := strings.Repeat("c", 64)
	targetSHA := strings.Repeat("a", 40)
	assetDigest := proto.AssetDigestPrefix + strings.Repeat("b", 64)

	sock := shortTempSock(t, "core-gw-upg.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0o600)

	var forwardedBeat json.RawMessage
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"node_id":    nodeID,
			"pubkey_b64": base64.StdEncoding.EncodeToString(nodePub),
			"boot_id":    bootID,
			"revoked":    false,
		})
	})
	mux.HandleFunc("/ipc/v1/node/beat", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Beat json.RawMessage `json:"beat"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		forwardedBeat = req.Beat
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"server_time_ms": 1795600000100,
			"next_beat_ms":   5000,
			"lease_ttl_s":    90,
			"release": map[string]any{
				"seq":       7,
				"tag":       "v0.1.7",
				"build_sha": targetSHA,
				"assets":    map[string]string{"linux/amd64": assetDigest},
			},
		})
	})
	coreSrv := &http.Server{Handler: mux}
	go func() { _ = coreSrv.Serve(ln) }()
	defer coreSrv.Close()

	nowMs := uint64(1795600000000)
	gw, err := NewNodeGWHandler(NodeGWConfig{
		CoreSock:   sock,
		PrimaryKey: primaryPriv,
		KeyFile:    filepath.Join(t.TempDir(), "unused.pk8"),
		Clock:      func() time.Time { return time.UnixMilli(int64(nowMs)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	hb := proto.Heartbeat{
		V: 1, CellID: "c0", State: "active", SpecSHA256: specSHA,
		Capacities:    proto.Pools{{Name: "gate_sandbox", Free: 1, Total: 1}},
		TmpfsBudgetMB: proto.FreeTotal{Free: 1, Total: 1},
		Edge:          proto.EdgeTimer,
		Upgrade:       &proto.Upgrade{Seq: 7, State: proto.UpgradeStateUpgrading, BuildSHA: targetSHA},
	}
	body, err := hb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sr, err := proto.NewSignedRequest(nodePriv, http.MethodPost, "/node/v1/heartbeat", nodeID, bootID, 1, nowMs, body)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/node/v1/heartbeat", bytes.NewReader(body))
	req.Header = sr.Headers()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, respBody)
	}

	// The reconstructed Ack must carry the release offer verbatim.
	var ack proto.Ack
	if err := json.Unmarshal(respBody, &ack); err != nil {
		t.Fatalf("decode ack: %v body=%s", err, respBody)
	}
	if ack.Release == nil {
		t.Fatalf("Ack.Release missing from front response: %s", respBody)
	}
	if ack.Release.Seq != 7 || ack.Release.Tag != "v0.1.7" || ack.Release.BuildSHA != targetSHA {
		t.Fatalf("release = %+v", ack.Release)
	}
	if ack.Release.Assets["linux/amd64"] != assetDigest {
		t.Fatalf("release assets = %+v", ack.Release.Assets)
	}

	// The beat's upgrade block reached the core IPC untouched.
	var fwd proto.Heartbeat
	if err := json.Unmarshal(forwardedBeat, &fwd); err != nil {
		t.Fatal(err)
	}
	if fwd.Upgrade == nil || fwd.Upgrade.Seq != 7 || fwd.Upgrade.State != proto.UpgradeStateUpgrading {
		t.Fatalf("forwarded upgrade = %+v", fwd.Upgrade)
	}
}
