package heartbeat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// bootBeat runs the loop until the boot beat arrives and returns its decoded
// form and raw bytes.
func bootBeat(t *testing.T, h *harness) (proto.Heartbeat, []byte) {
	t.Helper()
	var mu sync.Mutex
	var got []proto.Heartbeat
	var raws [][]byte
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		mu.Lock()
		got = append(got, hb)
		raws = append(raws, bytes.Clone(raw))
		mu.Unlock()
		return h.gw.Ack(proto.Ack{NextBeatMs: 60_000, LeaseTTLS: 90})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.loop.Run(ctx)
	eventually(t, 5*time.Second, "boot beat", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) >= 1 })
	mu.Lock()
	defer mu.Unlock()
	return got[0], raws[0]
}

func TestBeatCarriesBuildSHAAndNodeVersion(t *testing.T) {
	const sha = "e3f8ca5e3f8ca5e3f8ca5e3f8ca5e3f8ca5e3f8c"
	h := newHarness(t, opts{cfg: func(c *Config) {
		c.BuildSHA = sha
		c.NodeVersion = "0.1.0"
	}})
	hb, raw := bootBeat(t, h)
	if hb.BuildSHA != sha || hb.NodeVersion != "0.1.0" {
		t.Fatalf("beat build_sha=%q node_version=%q", hb.BuildSHA, hb.NodeVersion)
	}
	if !bytes.Contains(raw, []byte(`"build_sha":"`+sha+`"`)) || !bytes.Contains(raw, []byte(`"node_version":"0.1.0"`)) {
		t.Fatalf("raw beat lacks build fields: %s", raw)
	}
}

func TestBeatOmitsUnsetBuildFields(t *testing.T) {
	h := newHarness(t, opts{})
	hb, raw := bootBeat(t, h)
	if hb.BuildSHA != "" || hb.NodeVersion != "" {
		t.Fatalf("beat build_sha=%q node_version=%q, want both empty", hb.BuildSHA, hb.NodeVersion)
	}
	if bytes.Contains(raw, []byte("build_sha")) || bytes.Contains(raw, []byte("node_version")) {
		t.Fatalf("unset build fields must be omitted: %s", raw)
	}
}

func TestNewRefusesInvalidBuildFields(t *testing.T) {
	_, primary, _ := ed25519.GenerateKey(nil)
	_, key, _ := ed25519.GenerateKey(nil)
	gw := fakegw.New(primary)
	h := newHarness(t, opts{gw: gw, node: key})
	base := h.loop.cfg
	for name, mut := range map[string]func(*Config){
		"short sha":       func(c *Config) { c.BuildSHA = "abc123" },
		"upper sha":       func(c *Config) { c.BuildSHA = "ABCDEF0" },
		"long sha":        func(c *Config) { c.BuildSHA = strings.Repeat("a", 65) },
		"non-hex sha":     func(c *Config) { c.BuildSHA = "abcdefg" },
		"control version": func(c *Config) { c.NodeVersion = "0.1.0\n" },
		"long version":    func(c *Config) { c.NodeVersion = strings.Repeat("v", 65) },
		"utf8 version":    func(c *Config) { c.NodeVersion = "0.1.0-é" },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			mut(&c)
			if _, err := New(c); err == nil {
				t.Fatal("New accepted an invalid build field")
			}
		})
	}
}
