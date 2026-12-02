package result

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

// GO_RESULT_META_AGENT (AR-5C §2.9): a runtime-2 agent's metadata line,
// byte for byte, with its agent_return.
func TestGoResultMetaAgent(t *testing.T) {
	want, err := os.ReadFile("../testdata/ar5c/go_result_meta_agent.json")
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	m := Meta{
		JobID: "agent-0123456789abcdef", LeaseEpoch: 1, ExitCode: &zero, Seconds: 812,
		StdoutBytes: 5, LogBytes: 5, LogSHA256: "d117fa006ba9208500b2930ce69cbde436c647afa917cb7396a9bc9111a46dd2",
		Env: &Env{Host: "n252", Node: "n252", Tier: "tmpfs-bwrap"},
		AgentReturn: &AgentReturn{
			Base: "5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c", Head: "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d",
			BundleBytes: 1234, BundleSHA256: "1e6ed65d77d6364eeaed5a745ba5c4985ae2b700dd85d7cf7f027bdf294a33fc",
			Report: "Fixed the flaky test.\n",
		},
	}
	got, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("GO_RESULT_META_AGENT:\n%s\nwant\n%s", got, want)
	}
	var back Meta
	if err := json.Unmarshal(want, &back); err != nil || back.AgentReturn == nil || *back.AgentReturn != *m.AgentReturn {
		t.Fatalf("round trip: %+v %v", back.AgentReturn, err)
	}
}

// agent_return's bounds hold at Marshal: 40-hex commits, bundle_bytes 0
// exactly when head == base and at most 64 MiB, a 64-hex digest, a report
// of at most 64 KiB.
func TestAgentReturnBounds(t *testing.T) {
	ok := AgentReturn{Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40), BundleBytes: 1, BundleSHA256: strings.Repeat("c", 64)}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	same := AgentReturn{Base: strings.Repeat("a", 40), Head: strings.Repeat("a", 40), BundleSHA256: proto.EmptySHA256Hex}
	if err := same.Validate(); err != nil {
		t.Fatal(err)
	}
	// M5: an empty bundle carries the empty file's digest, no other.
	same.BundleSHA256 = strings.Repeat("c", 64)
	if err := same.Validate(); err == nil {
		t.Error("an empty bundle with another digest accepted")
	}
	for name, mut := range map[string]func(*AgentReturn){
		"short base":          func(a *AgentReturn) { a.Base = "abc" },
		"upper head":          func(a *AgentReturn) { a.Head = strings.Repeat("B", 40) },
		"no bundle, moved":    func(a *AgentReturn) { a.BundleBytes = 0 },
		"bundle over 64 MiB":  func(a *AgentReturn) { a.BundleBytes = 64<<20 + 1 },
		"negative bundle":     func(a *AgentReturn) { a.BundleBytes = -1 },
		"digest":              func(a *AgentReturn) { a.BundleSHA256 = "x" },
		"report over 64 KiB":  func(a *AgentReturn) { a.Report = strings.Repeat("r", 64<<10+1) },
		"bundle with no move": func(a *AgentReturn) { a.Head = a.Base },
	} {
		a := ok
		mut(&a)
		if err := a.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
		if _, err := (Meta{AgentReturn: &a}).Marshal(); err == nil {
			t.Errorf("%s marshaled", name)
		}
	}
}

// An agent result uploads the meta line, the log, then the bundle; the
// gateway checks the bundle against agent_return.
func TestSubmitAgentBundle(t *testing.T) {
	_, nodeKey, _ := ed25519.GenerateKey(nil)
	_, primaryKey, _ := ed25519.GenerateKey(nil)
	gw := fakegw.New(primaryKey)
	gw.AddNode(nodeKey.Public().(ed25519.PublicKey))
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
	je := proto.JobEpoch{JobID: "agent-0123456789abcdef", LeaseEpoch: 1}
	if err := mgr.Add(&proto.Grant{JobID: je.JobID, LeaseEpoch: 1, Kind: "agent"}, gw.SignGrant([]byte(`{}`)), "00000000000000018796a5b4c3d2e1f0", nil, time.Now(), 90*time.Second); err != nil {
		t.Fatal(err)
	}
	mgr.MarkFinished(je, 0)
	logBytes, bundle := []byte("done\n"), []byte("# v2 git bundle\nfake pack bytes")
	zero := 0
	meta, err := (Meta{JobID: je.JobID, LeaseEpoch: 1, ExitCode: &zero, LogBytes: 5, StdoutBytes: 5, LogSHA256: proto.SHA256Hex(logBytes),
		AgentReturn: &AgentReturn{Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40), BundleBytes: int64(len(bundle)), BundleSHA256: proto.SHA256Hex(bundle)}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	res := mgr.ResultDir(je.JobID, 1)
	_ = os.MkdirAll(res, 0o700)
	for name, b := range map[string][]byte{MetaFile: meta, "log": logBytes, BundleFile: bundle} {
		if err := os.WriteFile(filepath.Join(res, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sub := &Submitter{Gateway: g, Signer: &fakegw.Signer{Key: nodeKey}, Primary: primaryKey.Public().(ed25519.PublicKey), Leases: mgr, Logf: t.Logf}
	out, err := sub.Submit(context.Background(), je)
	if err != nil || out != Accepted {
		t.Fatalf("submit: %v %v (violations %v)", out, err, gw.Violations())
	}
	rs := gw.Results()
	if len(rs) != 1 || string(rs[0].Log) != "done\n" || string(rs[0].Bundle) != string(bundle) {
		t.Fatalf("gateway got %+v", rs)
	}
	// A bundle that does not match its metadata is never sent.
	_ = os.WriteFile(filepath.Join(res, BundleFile), []byte("short"), 0o600)
	if out, err := sub.Submit(context.Background(), je); out != Abandon || err == nil {
		t.Fatalf("a short bundle: %v %v", out, err)
	}
}

// A 64 KiB report of control bytes escapes to 384 KiB: the metadata line
// still fits 256 KiB, the report cut on a UTF-8 boundary with the
// truncation note; a report that fits is never touched.
func TestMetaReportEscapingFitsCap(t *testing.T) {
	ret := &AgentReturn{Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40), BundleBytes: 1, BundleSHA256: strings.Repeat("c", 64)}
	for name, report := range map[string]string{
		"control bytes": strings.Repeat("\x01", proto.MaxAgentReport),
		"mixed UTF-8":   strings.Repeat("\x01\x02\x03\x04é", proto.MaxAgentReport/6),
	} {
		r := *ret
		r.Report = report
		line, err := (Meta{JobID: "agent-0123456789", LeaseEpoch: 1, LogSHA256: proto.EmptySHA256Hex, AgentReturn: &r}).Marshal()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(line) > proto.MaxResultMeta {
			t.Fatalf("%s: %d bytes", name, len(line))
		}
		var back Meta
		if err := json.Unmarshal(line, &back); err != nil {
			t.Fatal(err)
		}
		got := back.AgentReturn.Report
		if !strings.HasSuffix(got, ReportTruncated) || !utf8.ValidString(got) || !strings.HasPrefix(report, strings.TrimSuffix(got, ReportTruncated)) {
			t.Fatalf("%s: report not cut cleanly (%d bytes)", name, len(got))
		}
		if r.Report != report {
			t.Fatalf("%s: the caller's AgentReturn was changed", name)
		}
	}
	r := *ret
	r.Report = strings.Repeat(`"\`, proto.MaxAgentReport/2) // escapes to 128 KiB: fits
	line, err := (Meta{JobID: "agent-0123456789", LeaseEpoch: 1, LogSHA256: proto.EmptySHA256Hex, AgentReturn: &r}).Marshal()
	var back Meta
	if err != nil || json.Unmarshal(line, &back) != nil || back.AgentReturn.Report != r.Report {
		t.Fatalf("a report that fits was changed: %v", err)
	}
}

// The ledger stores the metadata as jsonb, which refuses \u0000: a report
// with a NUL byte is no valid agent_return, and no metadata line carries
// one.
func TestAgentReturnRejectsNUL(t *testing.T) {
	base := strings.Repeat("a", 40)
	ok := AgentReturn{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, Report: "done\n"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"\x00", "done\x00", "a\x00b\n"} {
		bad := ok
		bad.Report = r
		if err := bad.Validate(); err == nil {
			t.Fatalf("report %q accepted", r)
		}
		line, err := Meta{V: 1, JobID: "agent-0123456789", LeaseEpoch: 1, LogSHA256: proto.EmptySHA256Hex, AgentReturn: &bad}.Marshal()
		if err == nil || strings.Contains(string(line), `\u0000`) {
			t.Fatalf("report %q marshalled: %s", r, line)
		}
	}
}

// P2-8: no metadata string may hold a NUL (jsonb refuses \u0000): Marshal
// refuses one in any field, and HasJSONNUL finds it in keys and nested
// values alike.
func TestMetaRejectsNULAnywhere(t *testing.T) {
	nul := "x\x00y"
	zero := 0
	base := Meta{JobID: "agent-0123456789", LeaseEpoch: 1, ExitCode: &zero, LogSHA256: proto.EmptySHA256Hex}
	if _, err := base.Marshal(); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]Meta{
		"verdict_raw":   func() Meta { m := base; m.VerdictRaw = &nul; return m }(),
		"env.host":      func() Meta { m := base; m.Env = &Env{Host: nul, Node: "n", Tier: "t"}; return m }(),
		"wrapper_error": func() Meta { m := base; m.WrapperError = nul; return m }(),
		"agent_handoff": func() Meta {
			m := base
			m.AgentHandoff = &AgentHandoff{HandoffReason: "drain", Terminal: "t", Engine: "claude", LatestKey: nul}
			return m
		}(),
	} {
		if line, err := m.Marshal(); !errors.Is(err, ErrMetaNUL) {
			t.Errorf("%s: marshalled %s (%v)", name, line, err)
		}
	}
	for doc, want := range map[string]bool{
		`{"a":"b"}`:                   false,
		`{"a":"\u0000"}`:              true,
		`{"\u0000":1}`:                true,
		`{"a":[1,{"b":["c\u0000"]}]}`: true,
		`{"a":"\\u0000"}`:             false, // an escaped backslash, then text
		`{"a":"\u0001"}`:              false,
	} {
		if got := HasJSONNUL([]byte(doc)); got != want {
			t.Errorf("HasJSONNUL(%s) = %v", doc, got)
		}
	}
}

// P2-8: a meta.json already on disk with \u0000 (written before this
// check) is abandoned, never sent to wedge the ledger.
func TestSubmitAbandonsMetaWithNUL(t *testing.T) {
	_, nodeKey, _ := ed25519.GenerateKey(nil)
	_, primaryKey, _ := ed25519.GenerateKey(nil)
	gw := fakegw.New(primaryKey)
	gw.AddNode(nodeKey.Public().(ed25519.PublicKey))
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
	je := proto.JobEpoch{JobID: "agent-0123456789abcdef", LeaseEpoch: 1}
	if err := mgr.Add(&proto.Grant{JobID: je.JobID, LeaseEpoch: 1, Kind: "agent"}, gw.SignGrant([]byte(`{}`)), "00000000000000018796a5b4c3d2e1f0", nil, time.Now(), 90*time.Second); err != nil {
		t.Fatal(err)
	}
	mgr.MarkFinished(je, 0)
	res := mgr.ResultDir(je.JobID, 1)
	_ = os.MkdirAll(res, 0o700)
	logBytes := []byte("done\n")
	meta := `{"v":1,"job_id":"agent-0123456789abcdef","lease_epoch":1,"exit_code":0,"signal":null,"timed_out":false,"self_fenced":false,"seconds":0,"verdict_raw":"a\u0000b","stdout_bytes":5,"log_bytes":5,"log_sha256":"` + proto.SHA256Hex(logBytes) + `"}`
	_ = os.WriteFile(filepath.Join(res, MetaFile), []byte(meta), 0o600)
	_ = os.WriteFile(filepath.Join(res, "log"), logBytes, 0o600)
	sub := &Submitter{Gateway: g, Signer: &fakegw.Signer{Key: nodeKey}, Primary: primaryKey.Public().(ed25519.PublicKey), Leases: mgr, Logf: t.Logf}
	out, err := sub.Submit(context.Background(), je)
	if out != Abandon || err == nil || !strings.Contains(err.Error(), "NUL") {
		t.Fatalf("submit: %v %v", out, err)
	}
	if len(gw.Results()) != 0 {
		t.Fatal("a meta with NUL reached the gateway")
	}
}
