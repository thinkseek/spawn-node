package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

func TestLoadConfigPeerMirrorsValidation(t *testing.T) {
	load := func(body string) (*Config, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "node.json")
		writeConfig(t, p, body)
		return LoadConfig(p)
	}

	t.Run("valid and normalized", func(t *testing.T) {
		cfg, err := load(`{"peer_mirrors":[
			"http://10.0.0.2:8080/",
			"https://mirror.lan/sub///",
			"http://[::1]:9090/"
		]}`)
		if err != nil {
			t.Fatalf("LoadConfig failed: %v", err)
		}
		want := []string{
			"http://10.0.0.2:8080",
			"https://mirror.lan/sub",
			"http://[::1]:9090",
		}
		if !slices.Equal(cfg.PeerMirrors, want) {
			t.Fatalf("PeerMirrors = %v, want %v", cfg.PeerMirrors, want)
		}

		// Empty array normalizes to nil (matches omitted).
		emptyCfg, err := load(`{"peer_mirrors":[]}`)
		if err != nil {
			t.Fatalf("empty peer_mirrors failed: %v", err)
		}
		if emptyCfg.PeerMirrors != nil {
			t.Fatalf("empty PeerMirrors = %#v, want nil", emptyCfg.PeerMirrors)
		}

		// Exactly 8 entries accepted.
		eight := make([]string, 8)
		for i := range eight {
			eight[i] = fmt.Sprintf(`"http://10.0.0.%d:8080"`, i+1)
		}
		if cfg8, err := load(`{"peer_mirrors":[` + strings.Join(eight, ",") + `]}`); err != nil {
			t.Fatalf("8 peer_mirrors failed: %v", err)
		} else if len(cfg8.PeerMirrors) != 8 {
			t.Fatalf("len(PeerMirrors) = %d, want 8", len(cfg8.PeerMirrors))
		}
	})

	t.Run("invalid entries rejected", func(t *testing.T) {
		nine := make([]string, 9)
		for i := range nine {
			nine[i] = fmt.Sprintf(`"http://10.0.0.%d:8080"`, i+1)
		}
		cases := []struct {
			name string
			body string
		}{
			{"over max 8", `{"peer_mirrors":[` + strings.Join(nine, ",") + `]}`},
			{"empty string", `{"peer_mirrors":[""]}`},
			{"whitespace", `{"peer_mirrors":[" http://10.0.0.1:8080 "]}`},
			{"ftp scheme", `{"peer_mirrors":["ftp://10.0.0.1:8080"]}`},
			{"missing scheme", `{"peer_mirrors":["10.0.0.1:8080"]}`},
			{"relative path", `{"peer_mirrors":["/artifacts"]}`},
			{"empty host", `{"peer_mirrors":["http://"]}`},
			{"hostless port", `{"peer_mirrors":["http://:8080"]}`},
			{"trailing colon", `{"peer_mirrors":["http://10.0.0.1:"]}`},
			{"port out of range", `{"peer_mirrors":["http://10.0.0.1:99999"]}`},
			{"userinfo", `{"peer_mirrors":["http://user:pass@10.0.0.1:8080"]}`},
			{"raw query", `{"peer_mirrors":["http://10.0.0.1:8080?x=1"]}`},
			{"trailing question mark", `{"peer_mirrors":["http://10.0.0.1:8080?"]}`},
			{"fragment", `{"peer_mirrors":["http://10.0.0.1:8080#frag"]}`},
			{"trailing hash", `{"peer_mirrors":["http://10.0.0.1:8080#"]}`},
			{"dot segment", `{"peer_mirrors":["http://10.0.0.1:8080/a/../b"]}`},
			{"percent path", `{"peer_mirrors":["http://10.0.0.1:8080/a%2Fb"]}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := load(tc.body)
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("LoadConfig(%s) err = %v, want ErrInvalidConfig", tc.body, err)
				}
				var fe *FieldError
				if !errors.As(err, &fe) || fe.Key != "peer_mirrors" {
					t.Fatalf("LoadConfig(%s) FieldError = %+v, want Key=peer_mirrors", tc.body, fe)
				}
			})
		}
	})
}

func TestReloadPeerMirrorsLiveAndFailureIsolation(t *testing.T) {
	payload := []byte("daemon-reloaded-peer-mirror-artifact")
	dig := cas.SHA256Of(payload)

	mirror1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer mirror1.Close()

	wantPath := fmt.Sprintf("/artifacts/%s/%s/%s", dig.Algo, dig.Hex[:2], dig.Hex)
	mirror2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wantPath {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer mirror2.Close()

	n := newNode(t)
	path := filepath.Join(t.TempDir(), "node.json")
	writeConfig(t, path, fmt.Sprintf(`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"peer_mirrors":["%s/"]}`, mirror1.URL))
	var err error
	n.cfg, err = LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	n.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, _ []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		return n.gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90})
	}
	n.gw.PutArtifact(dig.String(), payload)

	reloadCh := make(chan struct{}, 1)
	d := n.startWith(func(o *Options) {
		o.ConfigPath = path
		o.Reload = reloadCh
	})
	n.beatsSince(0, 1)

	// Boot config wires normalized mirror1 into Fetcher.
	if got := d.Fetcher.GetPeerMirrors(); !slices.Equal(got, []string{mirror1.URL}) {
		t.Fatalf("boot Fetcher.GetPeerMirrors = %v, want [%s]", got, mirror1.URL)
	}

	// Hot-reload via Reload channel (SIGHUP simulation) swaps peer_mirrors live.
	specsBefore := func() int {
		n.mu.Lock()
		defer n.mu.Unlock()
		return len(n.specs)
	}()
	writeConfig(t, path, fmt.Sprintf(`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"peer_mirrors":["%s/"]}`, mirror2.URL))
	reloadCh <- struct{}{}
	eventually(t, 5*time.Second, "peer_mirrors SIGHUP reload", func() bool {
		return d.ReloadStats().Reloaded == 1
	})
	if got := d.Fetcher.GetPeerMirrors(); !slices.Equal(got, []string{mirror2.URL}) {
		t.Fatalf("reloaded Fetcher.GetPeerMirrors = %v, want [%s]", got, mirror2.URL)
	}
	if gotSpecs := specsBefore; func() int {
		n.mu.Lock()
		defer n.mu.Unlock()
		return len(n.specs)
	}() != gotSpecs {
		t.Fatal("peer_mirrors reload unexpectedly reposted spec")
	}

	// Log events must record only the key name, never mirror URLs.
	lines := n.configLines()
	if len(lines) != 1 || lines[0] != "config.reloaded generation=1 keys=peer_mirrors" {
		t.Fatalf("config lines = %q", lines)
	}
	if strings.Contains(lines[0], mirror2.URL) {
		t.Fatalf("config log leaked mirror URL: %s", lines[0])
	}

	// Fetching through d.Fetcher now hits mirror2 without hitting the gateway.
	p, err := d.Fetcher.Fetch(context.Background(), cas.NSArtifacts, proto.ArtifactURL{
		Role:   "delta_bundle",
		Digest: dig.String(),
		Size:   int64(len(payload)),
		URL:    "/node/v1/artifacts/" + dig.String(),
	})
	if err != nil {
		t.Fatalf("Fetch after SIGHUP reload: %v", err)
	}
	gotBytes, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatal("stored bytes differ from reloaded peer mirror")
	}
	if n.gw.ArtifactGets(dig.String()) != 0 {
		t.Fatalf("gateway hits = %d, want 0", n.gw.ArtifactGets(dig.String()))
	}

	// Invalid peer_mirrors fails reload without touching live mirrors or leaking values.
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"peer_mirrors":["http://user:hunter2@10.0.0.1:8080"]}`)
	res := d.Reload(context.Background(), path)
	if res.Event != EventReloadFailed || res.Reason != "invalid peer_mirrors" {
		t.Fatalf("invalid reload = %+v, want failed invalid peer_mirrors", res)
	}
	if got := d.Fetcher.GetPeerMirrors(); !slices.Equal(got, []string{mirror2.URL}) {
		t.Fatalf("live Fetcher mirrors mutated on failed reload: %v", got)
	}
	for _, l := range n.configLines() {
		if strings.Contains(l, "hunter2") {
			t.Fatalf("config log leaked invalid credential value: %s", l)
		}
	}

	// Clearing peer_mirrors via SIGHUP removes them live.
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"peer_mirrors":[]}`)
	reloadCh <- struct{}{}
	eventually(t, 5*time.Second, "clear peer_mirrors reload", func() bool {
		return d.ReloadStats().Reloaded == 2
	})
	if got := d.Fetcher.GetPeerMirrors(); len(got) != 0 {
		t.Fatalf("cleared Fetcher.GetPeerMirrors = %v, want empty", got)
	}
}
