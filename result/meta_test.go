package result

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// Review rounds 11 (P2-7) and 12 (P2-3): Validate is upstream
// ResultMeta::validate: v 1, sizes and seconds not negative, log_bytes
// bounded and at least stdout_bytes, a 64-hex log digest, one of an exit
// code 0..255 and a signal 1..128, not both timed_out and self_fenced,
// some outcome, a valid agent_return.
func TestMetaValidate(t *testing.T) {
	n := func(v int) *int { return &v }
	ret := &AgentReturn{Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40), BundleBytes: 3, BundleSHA256: strings.Repeat("c", 64)}
	ok := func(mod func(*Meta)) Meta {
		m := Meta{V: 1, JobID: "agent-0123456789", ExitCode: n(0), StdoutBytes: 2, LogBytes: 5, LogSHA256: strings.Repeat("d", 64)}
		mod(&m)
		return m
	}
	for name, tc := range map[string]struct {
		m    Meta
		want bool
	}{
		"exit 0":           {ok(func(*Meta) {}), true},
		"exit 255":         {ok(func(m *Meta) { m.ExitCode = n(255) }), true},
		"signal 1":         {ok(func(m *Meta) { m.ExitCode, m.Signal = nil, n(1) }), true},
		"signal 128":       {ok(func(m *Meta) { m.ExitCode, m.Signal = nil, n(128) }), true},
		"timed_out":        {ok(func(m *Meta) { m.ExitCode, m.TimedOut = nil, true }), true},
		"self_fenced":      {ok(func(m *Meta) { m.ExitCode, m.SelfFenced = nil, true }), true},
		"wrapper error":    {ok(func(m *Meta) { m.ExitCode, m.WrapperError = nil, WrapSandboxFailed }), true},
		"exit with return": {ok(func(m *Meta) { m.AgentReturn = ret }), true},
		"log at the limit": {ok(func(m *Meta) { m.LogBytes = proto.MaxResultLog }), true},
		"v 2":              {ok(func(m *Meta) { m.V = 2 }), false},
		"no job_id":        {ok(func(m *Meta) { m.JobID = "" }), false},
		"job_id not an id": {ok(func(m *Meta) { m.JobID = "a/b" }), false},
		// Review round 14 (P2-1): upstream's is_job_id.
		"job_id A":               {ok(func(m *Meta) { m.JobID = "A" }), true},
		"job_id _job1234":        {ok(func(m *Meta) { m.JobID = "_job1234" }), true},
		"job_id .":               {ok(func(m *Meta) { m.JobID = "." }), false},
		"job_id ..":              {ok(func(m *Meta) { m.JobID = ".." }), false},
		"job_id 128":             {ok(func(m *Meta) { m.JobID = strings.Repeat("j", 128) }), true},
		"job_id 129":             {ok(func(m *Meta) { m.JobID = strings.Repeat("j", 129) }), false},
		"job_id with space":      {ok(func(m *Meta) { m.JobID = "a b" }), false},
		"job_id non-ASCII":       {ok(func(m *Meta) { m.JobID = "jé" }), false},
		"verdict at 64 KiB":      {ok(func(m *Meta) { v := strings.Repeat("v", MaxVerdict); m.VerdictRaw = &v }), true},
		"verdict over 64 KiB":    {ok(func(m *Meta) { v := strings.Repeat("v", MaxVerdict+1); m.VerdictRaw = &v }), false},
		"negative seconds":       {ok(func(m *Meta) { m.Seconds = -1 }), false},
		"negative stdout":        {ok(func(m *Meta) { m.StdoutBytes = -1 }), false},
		"negative log":           {ok(func(m *Meta) { m.LogBytes, m.StdoutBytes = -1, -1 }), false},
		"log over the limit":     {ok(func(m *Meta) { m.LogBytes = proto.MaxResultLog + 1 }), false},
		"stdout over log":        {ok(func(m *Meta) { m.StdoutBytes = 6 }), false},
		"digest not hex":         {ok(func(m *Meta) { m.LogSHA256 = strings.Repeat("D", 64) }), false},
		"digest short":           {ok(func(m *Meta) { m.LogSHA256 = "abc" }), false},
		"exit -1":                {ok(func(m *Meta) { m.ExitCode = n(-1) }), false},
		"exit 256":               {ok(func(m *Meta) { m.ExitCode = n(256) }), false},
		"signal 0":               {ok(func(m *Meta) { m.ExitCode, m.Signal = nil, n(0) }), false},
		"signal 129":             {ok(func(m *Meta) { m.ExitCode, m.Signal = nil, n(129) }), false},
		"exit and signal":        {ok(func(m *Meta) { m.Signal = n(9) }), false},
		"timed_out and fenced":   {ok(func(m *Meta) { m.ExitCode, m.TimedOut, m.SelfFenced = nil, true, true }), false},
		"no outcome":             {ok(func(m *Meta) { m.ExitCode = nil }), false},
		"invalid return":         {ok(func(m *Meta) { m.AgentReturn = &AgentReturn{Base: "x"} }), false},
		"tmpfs_peak_mb 0":        {ok(func(m *Meta) { m.TmpfsPeakMB = 0 }), true},
		"tmpfs_peak_mb max":      {ok(func(m *Meta) { m.TmpfsPeakMB = proto.MaxTmpfsBudgetMB }), true},
		"tmpfs_peak_mb negative": {ok(func(m *Meta) { m.TmpfsPeakMB = -1 }), false},
		"tmpfs_peak_mb over max": {ok(func(m *Meta) { m.TmpfsPeakMB = proto.MaxTmpfsBudgetMB + 1 }), false},
	} {
		if err := tc.m.Validate(); (err == nil) != tc.want {
			t.Errorf("%s: Validate %v, want valid %v", name, err, tc.want)
		}
	}
}

// Review round 12 (P2-3): a meta.json saying "wrapper_error": "" (which
// decoding reads as absent) is refused by ReadMeta; one without the key,
// or with a code, reads.
func TestReadMetaRefusesEmptyWrapperError(t *testing.T) {
	const base = `{"v":1,"job_id":"j","lease_epoch":1,"exit_code":0,"signal":null,"timed_out":false,"self_fenced":false,"seconds":0,"verdict_raw":null,"stdout_bytes":0,"log_bytes":0,"log_sha256":"` + proto.EmptySHA256Hex + `"`
	for body, want := range map[string]bool{
		base + `}`: false,
		base + `,"wrapper_error":"sandbox_failed"}`: false,
		base + `,"wrapper_error":""}`:               true,
		base + `,"wrapper_error" : "" }`:            true,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, MetaFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadMeta(dir); (err != nil) != want {
			t.Errorf("%s: ReadMeta %v, want refused %v", body, err, want)
		}
	}
}

// Review round 16 (P2-4): 64 KiB of control bytes in the verdict escape
// to about 384 KiB: the metadata drops the verdict (none) and keeps the
// exit status and the log's facts under 256 KiB; a verdict that fits is
// kept.
func TestMarshalDropsVerdictOverMetaLimit(t *testing.T) {
	code := 3
	v := VerdictString([]byte(strings.Repeat("\x01", MaxVerdict)), true)
	if v == nil {
		t.Fatal("a control-byte verdict is a verdict")
	}
	m := Meta{V: 1, JobID: "gate-0123456789", ExitCode: &code, StdoutBytes: 2, LogBytes: 5, LogSHA256: strings.Repeat("d", 64), VerdictRaw: v}
	line, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if len(line) > proto.MaxResultMeta || strings.Contains(string(line), "verdict_raw\":\"") || !strings.Contains(string(line), `"exit_code":3`) ||
		!strings.Contains(string(line), `"log_sha256":"`+strings.Repeat("d", 64)+`"`) {
		t.Fatalf("meta %d bytes: %.200s", len(line), line)
	}
	fits := VerdictString([]byte(strings.Repeat("\x01", 1000)), true)
	m.VerdictRaw = fits
	if line, err := m.Marshal(); err != nil || !strings.Contains(string(line), `"verdict_raw":"\u0001`) {
		t.Fatalf("a verdict that fits: %v %.200s", err, line)
	}
}

func TestMetaTmpfsPeakRoundTrip(t *testing.T) {
	zero := 0
	m := Meta{V: 1, JobID: "gate-0123456789", ExitCode: &zero, LogBytes: 1, LogSHA256: strings.Repeat("d", 64)}
	raw, err := m.Marshal()
	if err != nil || strings.Contains(string(raw), "tmpfs_peak_mb") {
		t.Fatalf("zero tmpfs_peak_mb: %s (%v)", raw, err)
	}
	m.TmpfsPeakMB = 513
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err = m.Marshal()
	if err != nil || !strings.Contains(string(raw), `"tmpfs_peak_mb":513`) {
		t.Fatalf("marshal tmpfs_peak_mb: %s (%v)", raw, err)
	}
	var got Meta
	if err := json.Unmarshal(raw, &got); err != nil || got.TmpfsPeakMB != 513 || got.Validate() != nil {
		t.Fatalf("round-trip got %+v (%v)", got, err)
	}
}

func TestMetaEnvAttributionAndGateOmission(t *testing.T) {
	zero := 0
	gate := Meta{
		V: 1, JobID: "gate-0123456789", ExitCode: &zero, LogBytes: 1, LogSHA256: strings.Repeat("d", 64),
		Env: &Env{Host: "n252", Toolchain: "1.95.0", Node: "n252", Tier: "tmpfs-bwrap"},
	}
	rawGate, err := gate.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"engine", "requested_model", "reported_model", "usage_source", "usage_reason"} {
		if strings.Contains(string(rawGate), `"`+k+`"`) {
			t.Fatalf("gate meta unexpectedly carries %q: %s", k, rawGate)
		}
	}

	agent := Meta{
		V: 1, JobID: "agent-0123456789", ExitCode: &zero, LogBytes: 1, LogSHA256: strings.Repeat("d", 64),
		Env: &Env{
			Host: "n252", Node: "n252", Tier: "tmpfs-bwrap",
			Engine: "agy", RequestedModel: "gemini-pro-orchestrator-neon",
			ReportedModel: "gemini-pro-orchestrator-neon", UsageSource: "native_session",
		},
	}
	rawAgent, err := agent.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Env map[string]string `json:"env"`
	}
	if err := json.Unmarshal(rawAgent, &parsed); err != nil {
		t.Fatalf("env is not a flat string map (OrderedMap<String> compat): %v (%s)", err, rawAgent)
	}
	if parsed.Env["engine"] != "agy" || parsed.Env["requested_model"] != "gemini-pro-orchestrator-neon" ||
		parsed.Env["reported_model"] != "gemini-pro-orchestrator-neon" || parsed.Env["usage_source"] != "native_session" {
		t.Fatalf("unexpected agent env map: %+v", parsed.Env)
	}
}
