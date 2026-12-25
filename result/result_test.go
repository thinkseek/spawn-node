package result

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

// The metadata marshals to the golden result.meta.json byte for byte.
func TestMetaReproducesFixture(t *testing.T) {
	want, err := os.ReadFile("../testdata/node-protocol-v1/result.meta.json")
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	v := "{\"v\":1,\"verdict\":\"accepted\",\"base\":\"" + strings.Repeat("a", 40) + "\",\"candidate\":\"" + strings.Repeat("b", 40) + "\"}\n"
	m := Meta{JobID: "gate-0123456789ab-k3x9q2ma", LeaseEpoch: 1, ExitCode: &zero, Seconds: 274, VerdictRaw: &v,
		StdoutBytes: 11, LogBytes: 18, LogSHA256: "b1828b9641adff7294821e40ef30e6e73c644d8fa89e9765445a76c82d2161da"}
	got, err := m.Marshal()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s (%v)", got, want, err)
	}
}

func capture(t *testing.T, dir, name string, lim Limits, data []byte) *Capture {
	t.Helper()
	c, err := NewCapture(dir, name, lim)
	if err != nil {
		t.Fatal(err)
	}
	// Odd-sized writes exercise the head/ring boundaries.
	for len(data) > 0 {
		k := min(len(data), 37)
		c.Write(data[:k])
		data = data[k:]
	}
	return c
}

func seq(prefix string, n int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		b.WriteString(prefix)
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteByte('\n')
	}
	return b.Bytes()[:n]
}

// The log is stdout then stderr, whole when they fit; otherwise each
// stream keeps its head, one marker line and its tail, the result never
// passes the cap, and the hash covers exactly the bytes written.
func TestBuildLogTruncation(t *testing.T) {
	lim := Limits{LogCap: 4096, HeadKeep: 256}
	cases := []struct {
		name       string
		out, err   int
		cutO, cutE bool
	}{
		{"fits", 1000, 1000, false, false},
		{"exactly", 2048, 2048, false, false},
		{"stdout-huge", 100_000, 300, true, false},
		{"stderr-huge", 200, 50_000, false, true},
		{"both-huge", 40_000, 30_000, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			out, errb := seq("out", c.out), seq("err", c.err)
			co, ce := capture(t, dir, "stdout", lim, out), capture(t, dir, "stderr", lim, errb)
			info, err := BuildLog(dir, co, ce, lim)
			if err != nil {
				t.Fatal(err)
			}
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			sum := sha256.Sum256(log)
			if int64(len(log)) != info.Bytes || hex.EncodeToString(sum[:]) != info.SHA256 || info.Bytes > lim.LogCap {
				t.Fatalf("info %+v, log %d bytes", info, len(log))
			}
			if info.Truncated != (c.cutO || c.cutE) {
				t.Fatalf("truncated %v", info.Truncated)
			}
			so, se := log[:info.StdoutBytes], log[info.StdoutBytes:]
			check := func(part, orig []byte, cut bool) {
				if !cut {
					if !bytes.Equal(part, orig) {
						t.Fatal("an uncut stream differs")
					}
					return
				}
				if !bytes.HasPrefix(part, orig[:lim.HeadKeep]) {
					t.Fatal("head not kept")
				}
				rest := part[lim.HeadKeep:]
				nl := bytes.IndexByte(rest, '\n')
				marker := string(rest[:nl+1])
				tail := rest[nl+1:]
				if !bytes.HasSuffix(orig, tail) || len(tail) == 0 {
					t.Fatal("tail is not the stream's end")
				}
				omitted := int64(len(orig)) - lim.HeadKeep - int64(len(tail))
				if marker != Marker(omitted) {
					t.Fatalf("marker %q, want %q", marker, Marker(omitted))
				}
			}
			check(so, out, c.cutO)
			check(se, errb, c.cutE)
			for _, f := range []string{"stdout.head", "stdout.tail", "log.part"} {
				if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
					t.Errorf("%s left behind", f)
				}
			}
		})
	}
}

// The tail ring never grows past LogCap − HeadKeep, however much a stream
// writes.
func TestCaptureDiskBounded(t *testing.T) {
	lim := Limits{LogCap: 1024, HeadKeep: 128}
	dir := t.TempDir()
	c := capture(t, dir, "stdout", lim, seq("y", 1_000_000))
	defer c.Close()
	fi, _ := os.Stat(filepath.Join(dir, "stdout.tail"))
	if fi.Size() > lim.LogCap-lim.HeadKeep || c.Total() != 1_000_000 {
		t.Fatalf("tail file %d bytes, total %d", fi.Size(), c.Total())
	}
}

func TestDefaultLimitsArePlanned(t *testing.T) {
	p := PlanLog(40<<20, 1<<20, DefaultLimits)
	if !p.Stdout.Cut || p.Stderr.Cut || p.Stdout.Head != 4<<20 || p.Stdout.Size()+p.Stderr.Size() > 32<<20 {
		t.Fatalf("%+v", p)
	}
}

func TestVerdictString(t *testing.T) {
	if VerdictString(nil, false) != nil || VerdictString([]byte{0xff}, true) != nil || VerdictString(make([]byte, MaxVerdict+1), true) != nil {
		t.Fatal("absent, invalid or oversize verdict carried")
	}
	if s := VerdictString([]byte("{}\n"), true); s == nil || *s != "{}\n" {
		t.Fatal("verdict lost")
	}
	// A NUL is valid UTF-8 but the server's text column refuses it.
	for _, b := range [][]byte{{0}, []byte("{\"a\":1}\x00"), []byte("\x00{}")} {
		if VerdictString(b, true) != nil {
			t.Fatalf("verdict with NUL carried: %q", b)
		}
	}
}

func TestSubmitterFencedEmitsSlotFreeEdge(t *testing.T) {
	_, nodeKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, primaryKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gw := fakegw.New(primaryKey)
	gw.AddNode(nodeKey.Public().(ed25519.PublicKey))
	gw.OnResult = func(env proto.Envelope, meta, log []byte) fakegw.Reply {
		return gw.Refusal(409, "lease_fenced")
	}
	srv := httptest.NewServer(gw)
	defer srv.Close()

	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mgr, err := leases.Open(dir, filepath.Join(dir, "results"), leases.Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	je := proto.JobEpoch{JobID: "gate-fenced-edge-0001", LeaseEpoch: 2}
	grant := &proto.Grant{JobID: je.JobID, LeaseEpoch: je.LeaseEpoch, Kind: "gate"}
	if err := mgr.Add(grant, gw.SignGrant([]byte(`{}`)), "00000000000000018796a5b4c3d2e1f0", nil, time.Now(), 90*time.Second); err != nil {
		t.Fatal(err)
	}
	mgr.MarkFinished(je, 0)

	logBytes := []byte("fenced log\n")
	zero := 0
	metaBytes, err := (Meta{
		JobID: je.JobID, LeaseEpoch: je.LeaseEpoch, ExitCode: &zero, Seconds: 1,
		LogBytes: int64(len(logBytes)), LogSHA256: proto.SHA256Hex(logBytes),
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	resDir := mgr.ResultDir(je.JobID, je.LeaseEpoch)
	if err := os.MkdirAll(resDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resDir, MetaFile), metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resDir, "log"), logBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var edges []string
	sub := &Submitter{
		Gateway: g,
		Signer:  &fakegw.Signer{Key: nodeKey},
		Primary: primaryKey.Public().(ed25519.PublicKey),
		Leases:  mgr,
		Logf:    t.Logf,
		Edge: func(e string) {
			mu.Lock()
			edges = append(edges, e)
			mu.Unlock()
		},
	}
	sub.Pass(context.Background())

	if v := gw.Violations(); len(v) != 0 {
		t.Fatalf("gateway violations: %v", v)
	}
	if _, pending := mgr.Snapshot(); len(pending) != 0 {
		t.Fatalf("pending leases after Fenced = %v, want empty", pending)
	}
	mu.Lock()
	gotEdges := append([]string(nil), edges...)
	mu.Unlock()
	if !slices.Contains(gotEdges, proto.EdgeSlotFree) {
		t.Fatalf("edges = %v, want %q", gotEdges, proto.EdgeSlotFree)
	}
}

func TestSubmitterAbandonDropsPendingLeaseAndEmitsSlotFree(t *testing.T) {
	_, nodeKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, primaryKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gw := fakegw.New(primaryKey)
	gw.AddNode(nodeKey.Public().(ed25519.PublicKey))
	gw.OnResult = func(env proto.Envelope, meta, log []byte) fakegw.Reply {
		return gw.Refusal(400, "bad_request")
	}
	srv := httptest.NewServer(gw)
	defer srv.Close()

	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		selfFenced bool
	}{
		{name: "local_self_fenced", selfFenced: true},
		{name: "signed_400_refusal", selfFenced: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mgr, err := leases.Open(dir, filepath.Join(dir, "results"), leases.Options{Logf: t.Logf})
			if err != nil {
				t.Fatal(err)
			}
			defer mgr.Close()

			je := proto.JobEpoch{JobID: "gate-abandon-" + tc.name, LeaseEpoch: 3}
			grant := &proto.Grant{JobID: je.JobID, LeaseEpoch: je.LeaseEpoch, Kind: "gate"}
			if err := mgr.Add(grant, gw.SignGrant([]byte(`{}`)), "00000000000000018796a5b4c3d2e1f0", nil, time.Now(), 90*time.Second); err != nil {
				t.Fatal(err)
			}
			mgr.MarkFinished(je, 0)

			logBytes := []byte("abandoned log\n")
			zero := 0
			metaBytes, err := (Meta{
				JobID: je.JobID, LeaseEpoch: je.LeaseEpoch, ExitCode: &zero, Seconds: 1,
				SelfFenced: tc.selfFenced, LogBytes: int64(len(logBytes)), LogSHA256: proto.SHA256Hex(logBytes),
			}).Marshal()
			if err != nil {
				t.Fatal(err)
			}
			resDir := mgr.ResultDir(je.JobID, je.LeaseEpoch)
			if err := os.MkdirAll(resDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(resDir, MetaFile), metaBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(resDir, "log"), logBytes, 0o600); err != nil {
				t.Fatal(err)
			}

			var mu sync.Mutex
			var edges []string
			sub := &Submitter{
				Gateway: g,
				Signer:  &fakegw.Signer{Key: nodeKey},
				Primary: primaryKey.Public().(ed25519.PublicKey),
				Leases:  mgr,
				Logf:    t.Logf,
				Edge: func(e string) {
					mu.Lock()
					edges = append(edges, e)
					mu.Unlock()
				},
			}
			sub.Pass(context.Background())

			if held, pending := mgr.Snapshot(); len(held) != 0 || len(pending) != 0 {
				t.Fatalf("after Abandon: held=%v pending=%v, want both empty", held, pending)
			}
			if _, err := os.Stat(filepath.Join(resDir, ".acked")); err != nil {
				t.Fatalf("expected GC marker .acked in %s: %v", resDir, err)
			}
			mu.Lock()
			gotEdges := append([]string(nil), edges...)
			mu.Unlock()
			if !slices.Contains(gotEdges, proto.EdgeSlotFree) {
				t.Fatalf("edges = %v, want %q", gotEdges, proto.EdgeSlotFree)
			}
		})
	}
}
