package agentobs_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

type testSigner struct {
	priv   ed25519.PrivateKey
	nodeID string
	bootID string
	seq    atomic.Uint64
}

func newTestSigner(t *testing.T) *testSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &testSigner{
		priv:   priv,
		nodeID: proto.KeyID(pub),
		bootID: strings.Repeat("0", 15) + "1" + strings.Repeat("b", 16),
	}
}

func (s *testSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	seq := s.seq.Add(1)
	return proto.NewSignedRequest(s.priv, method, target, s.nodeID, s.bootID, seq, uint64(time.Now().UnixMilli()), body)
}

func TestEgressRedactionAndFederatedTerminalRejection(t *testing.T) {
	ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
		BootID:          strings.Repeat("a", 32),
		Terminal:        "t7",
		Engine:          "claude",
		NativeSessionID: "nat-1",
		Fidelity:        "session_enriched",
		Origins:         []string{"herdr_pty", "native_session"},
		EventKind:       "tool_started",
		Summary:         "export GH_TOKEN=ghp_0123456789abcdefghij012345 Authorization: Bearer sk-ant-secretkey1234567890",
		ObservedAtMs:    1700000000000,
		Metadata: json.RawMessage(`{
			"cmd": "psql postgres://user:pass@127.0.0.1/db",
			"nested": {"api_key": "should-hide", "note": "safe"}
		}`),
		Seq: 1,
	})
	if err != nil {
		t.Fatalf("BuildObservedEvent: %v", err)
	}
	if ev.Kind.Detail.ManagedSessionID != nil {
		t.Fatal("managed_session_id must be nil on node egress")
	}
	sum := *ev.Kind.Detail.Summary
	if strings.Contains(sum, "ghp_012345") || strings.Contains(sum, "sk-ant-") || !strings.Contains(sum, agentobs.Redacted) {
		t.Fatalf("secret leaked in summary: %q", sum)
	}
	meta := string(ev.Kind.Detail.Metadata)
	if strings.Contains(meta, ":pass@") || strings.Contains(meta, "should-hide") || !strings.Contains(meta, agentobs.Redacted) || !strings.Contains(meta, "safe") {
		t.Fatalf("metadata redaction mismatch: %s", meta)
	}

	if _, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
		BootID:    strings.Repeat("a", 32),
		Terminal:  "n252/t7",
		Fidelity:  "screen_only",
		EventKind: "output",
		Seq:       2,
	}); err == nil {
		t.Fatal("expected federated terminal n252/t7 to be rejected")
	}
}

func TestCursorStoreAtomicPersistenceAndTailTranscript(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, agentobs.CursorsFile)
	cs, err := agentobs.OpenCursorStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Advance("t7", agentobs.TerminalCursor{
		LatestKey:        "k-10",
		Seq:              10,
		TranscriptOffset: 256,
		UpdatedMs:        1700000000000,
	}); err != nil {
		t.Fatal(err)
	}
	cs2, err := agentobs.OpenCursorStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := cs2.Get("t7")
	if !ok || got.LatestKey != "k-10" || got.Seq != 10 || got.TranscriptOffset != 256 {
		t.Fatalf("reopened cursor mismatch: ok=%v got=%+v", ok, got)
	}

	// Incremental JSONL tail only returns complete newline-terminated lines.
	logPath := filepath.Join(dir, "session.jsonl")
	if err := os.WriteFile(logPath, []byte("{\"type\":\"turn\"}\n{\"partial\":"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, off, err := agentobs.TailTranscriptFile(logPath, 0, 0)
	if err != nil || len(lines) != 1 || off != int64(len("{\"type\":\"turn\"}\n")) {
		t.Fatalf("first tail = (%v, %d, %v)", lines, off, err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("true}\n")
	f.Close()
	lines2, off2, err := agentobs.TailTranscriptFile(logPath, off, 0)
	if err != nil || len(lines2) != 1 || lines2[0] != "{\"partial\":true}" || off2 <= off {
		t.Fatalf("second tail = (%v, %d, %v)", lines2, off2, err)
	}
}

func TestPusherBatchSplitBytesCapAndSignedCursorAdvance(t *testing.T) {
	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	primPub := primPriv.Public().(ed25519.PublicKey)
	signer := newTestSigner(t)

	var (
		mu       sync.Mutex
		batches  []proto.AgentEventsPush
		rawSizes []int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != proto.AgentEventsPath {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		push, err := proto.ParseAgentEventsPush(body)
		if err != nil {
			t.Fatalf("invalid push body (%d bytes): %v", len(body), err)
		}
		mu.Lock()
		batches = append(batches, push)
		rawSizes = append(rawSizes, len(body))
		mu.Unlock()

		env := proto.Envelope{
			NodeID: r.Header.Get(proto.HeaderNodeID),
			BootID: r.Header.Get(proto.HeaderNodeBoot),
		}
		seq, _ := proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		env.Seq = seq
		nowMs := uint64(time.Now().UnixMilli())
		ansBytes, _ := json.Marshal(proto.AgentEventsAnswer{
			V:               1,
			ServerTimeMs:    nowMs,
			TerminalAddress: "n252/" + push.Terminal,
			Received:        uint64(len(push.Events)),
			Inserted:        uint64(len(push.Events)),
		})
		hdr, _ := proto.SignResponse(primPriv, env, http.StatusOK, nowMs, ansBytes)
		for k, vals := range hdr {
			w.Header()[k] = vals
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ansBytes)
	}))
	defer srv.Close()

	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	cs, err := agentobs.OpenCursorStore(filepath.Join(t.TempDir(), agentobs.CursorsFile))
	if err != nil {
		t.Fatal(err)
	}
	pusher, err := agentobs.NewPusher(agentobs.PusherConfig{
		Gateway: gw,
		Signer:  signer,
		Primary: primPub,
		CellID:  "c0",
		Cursors: cs,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enqueue 255 entries so Pusher must split (> 200 events and > 220 KiB bytes).
	largeSummary := strings.Repeat("x", 1000)
	entries := make([]proto.AgentEventEntry, 255)
	for i := range entries {
		ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
			BootID:       signer.bootID,
			Terminal:     "t7",
			Fidelity:     "session_enriched",
			Origins:      []string{"native_session"},
			EventKind:    "assistant_delta",
			Summary:      fmt.Sprintf("item-%03d-%s", i, largeSummary),
			ObservedAtMs: 1700000000000 + int64(i),
			Seq:          uint64(i + 1),
		})
		if err != nil {
			t.Fatal(err)
		}
		entries[i] = ev
	}
	if err := pusher.Enqueue("t7", "session_enriched", "k-final", entries...); err != nil {
		t.Fatal(err)
	}
	if err := pusher.Enqueue("n252/t7", "screen_only", "k-bad", entries[0]); err == nil {
		t.Fatal("expected Enqueue to reject federated terminal n252/t7")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := pusher.FlushTerminal(ctx, "t7"); err != nil {
		t.Fatalf("FlushTerminal: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(batches) < 2 {
		t.Fatalf("expected >= 2 split batches, got %d", len(batches))
	}
	totalSeen := 0
	for i, b := range batches {
		if len(b.Events) > agentobs.MaxBatchEvents {
			t.Fatalf("batch %d exceeded MaxBatchEvents: %d", i, len(b.Events))
		}
		if rawSizes[i] > agentobs.MaxBatchBytes {
			t.Fatalf("batch %d exceeded MaxBatchBytes: %d", i, rawSizes[i])
		}
		totalSeen += len(b.Events)
	}
	if totalSeen != 255 {
		t.Fatalf("total pushed = %d, want 255", totalSeen)
	}
	cur, ok := cs.Get("t7")
	if !ok || cur.LatestKey != "k-final" {
		t.Fatalf("cursor not advanced after signed 200: ok=%v cur=%+v", ok, cur)
	}
}

func TestRedactStringUpstreamGoldenAndOpusVectors(t *testing.T) {
	r := agentobs.Redacted
	cases := []struct {
		name string
		in   string
		want string
	}{
		// Opus R1 11 probe shapes:
		{"auth_basic", "Authorization: Basic YWxpY2U6aHVudGVyMg==", "Authorization: Basic " + r},
		{"cookie_hdr", "Cookie: sid=abc123secretvalue", "Cookie: " + r},
		{"private_token_glpat", "PRIVATE-TOKEN: glpat-AbCdEf0123456789", "PRIVATE-TOKEN: " + r},
		{"json_api_key", `{"api_key": "abcd1234efgh5678ijkl"}`, `{"api_key": "` + r + `"}`},
		{"cli_token_flag", "spawn login --token abcd1234efgh5678ijkl", "spawn login --token " + r},
		{"https_userinfo", "https://alice:hunter2pass@github.com/x/y", "https://alice:" + r + "@github.com/x/y"},
		{"openssh_pem_trunc", "-----BEGIN OPENSSH PRIVATE KEY----- ...", r},
		{"openssh_pem_full", "key:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----\ndone", "key:\n" + r + "\ndone"},
		{"password_hdr", "password: hunter2hunter2", "password: " + r},
		{"slack_xoxb", "xoxb-1234567890-abcdefghijkl", r},
		{"anthropic_elided", "ANTHROPIC_API_KEY=sk-ant-...Zq9xW3vT0aBcDeFgHiJk", "ANTHROPIC_API_KEY=" + r},
		{"postgres_dsn", "postgres://u:p@h/db", "postgres://u:" + r + "@h/db"},

		// Upstream crates/spawn-core/src/redact.rs test suite:
		{"rust_sk", "auth failed for sk-ant-api03-AbCdEf0123456789xyz, retry", "auth failed for " + r + ", retry"},
		{"rust_ghp", "token ghp_0123456789abcdefABCDEF0123 rejected", "token " + r + " rejected"},
		{"rust_ghpat", "github_pat_11ABCDEFG0123456789_abcdefghijklmnop", r},
		{"rust_aws", "key AKIAIOSFODNN7EXAMPLE used", "key " + r + " used"},
		{"rust_neg_sk_learn", "pip install sk-learn", "pip install sk-learn"},
		{"rust_neg_risk", "risk-...done", "risk-...done"},
		{"rust_neg_sk_dots", "sk-... and more", "sk-... and more"},
		{"rust_neg_sk_learn_dots", "sk-learn...done", "sk-learn...done"},
		{"rust_neg_sk_learn_ellip", "use sk-learn\u2026done here", "use sk-learn\u2026done here"},
		{"rust_neg_akia_short", "AKIAX is short", "AKIAX is short"},
		{"rust_elided_colon", "ANTHROPIC_API_KEY: sk-ant-...Zq9xW3vT0aBcDeFgHiJk", "ANTHROPIC_API_KEY: " + r},
		{"rust_elided_unicode_box", "\u2502 ANTHROPIC_API_KEY: sk-ant-...Zq9xW3vT0aBcDeFgHiJk \u2502", "\u2502 ANTHROPIC_API_KEY: " + r + " \u2502"},
		{"rust_elided_tail_punct", "key='sk-...ab.cd/ef', next", "key='" + r + "', next"},
		{"rust_elided_parens", "(sk-...abcd=)", "(" + r + ")"},
		{"rust_elided_short_tail", "sk-...a.b", "sk-...a.b"},
		{"rust_bearer", "curl -H 'Authorization: Bearer eyJhbGciOi.J9x-y_z' https://api", "curl -H 'Authorization: Bearer " + r + "' https://api"},
		{"rust_bearer_prose", "the bearer of bad news", "the bearer of bad news"},
		{"rust_x_api_key", "x-api-key: abcdef0123456789", "x-api-key: " + r},
		{"rust_json_x_api_key", `{"X-Api-Key": "abc123def"}`, `{"X-Api-Key": "` + r + `"}`},
		{"rust_auth_raw", `curl -H "Authorization: s3cr3tR4wT0k3n" https://x`, `curl -H "Authorization: ` + r + `" https://x`},
		{"rust_auth_token_scheme", "curl -H 'Authorization: token 0123456789abcdef0123' https://x", "curl -H 'Authorization: token " + r + "' https://x"},
		{"rust_proxy_auth", "Proxy-Authorization: Basic dTpw", "Proxy-Authorization: Basic " + r},
		{"rust_x_auth_token", "curl -H 'X-Auth-Token: abcd1234efgh5678' https://x", "curl -H 'X-Auth-Token: " + r + "' https://x"},
		{"rust_x_client_secret", "X-Client-Secret: q1w2e3", "X-Client-Secret: " + r},
		{"rust_x_db_password", "X-Db-Password: q1w2e3", "X-Db-Password: " + r},
		{"rust_neg_auth_prose", "Authorization failed: check it", "Authorization failed: check it"},
		{"rust_neg_content_type", "Content-Type: application/json", "Content-Type: application/json"},
		{"rust_neg_author", "author: Ann", "author: Ann"},
		{"rust_url_at_pass", "psql postgres://spawn:hun@ter2pass@db/spawn", "psql postgres://spawn:" + r + "@db/spawn"},
		{"rust_url_slash_pass", "psql postgres://spawn:hun/ter2pass@db/spawn", "psql postgres://spawn:" + r + "@db/spawn"},
		{"rust_url_port_at", "https://example.com:8080/a@b/c", "https://example.com:8080/a@b/c"},
		{"rust_url_path_colon_at", "https://example.com/a:b@c", "https://example.com/a:b@c"},
		{"rust_git_ssh_and_user_only", "git@github.com:o/r.git and https://user@host/x", "git@github.com:o/r.git and https://user@host/x"},
		{"rust_url_no_userinfo", "http://127.0.0.1:8791/v1", "http://127.0.0.1:8791/v1"},
		{"rust_flag_u", "curl -u alice:hunter2pass https://api.example/v1", "curl -u alice:" + r + " https://api.example/v1"},
		{"rust_flag_user", "curl --user alice:hunter2pass https://x", "curl --user alice:" + r + " https://x"},
		{"rust_flag_password", "mysql --password hunter2pass -u root", "mysql --password " + r + " -u root"},
		{"rust_flag_mysql_p", "mysql -phunter2pass -u root", "mysql -p" + r + " -u root"},
		{"rust_flag_mariadb_p", "mariadb -uroot -phunter2pass db", "mariadb -uroot -p" + r + " db"},
		{"rust_flag_sshpass", "sshpass -p hunter2pass ssh host", "sshpass -p " + r + " ssh host"},
		{"rust_neg_flag_u", "curl -u alice https://x", "curl -u alice https://x"},
		{"rust_neg_flag_ssh_p", "ssh -p 2222 host", "ssh -p 2222 host"},
		{"rust_neg_flag_mkdir_p", "mkdir -p crates/x", "mkdir -p crates/x"},
		{"rust_neg_flag_cargo_p", "cargo test -p spawn-cli", "cargo test -p spawn-cli"},
		{"rust_neg_flag_git_p", "git log -p -3", "git log -p -3"},
		{"rust_neg_flag_ps_u", "ps -u ckl", "ps -u ckl"},
		{"rust_pass_env", "DB_PASS=hunter2pass ./run", "DB_PASS=" + r + " ./run"},
		{"rust_pwd_env", "PGPWD=hunter2pass ./run", "PGPWD=" + r + " ./run"},
		{"rust_passphrase_env", "SMTP_PASSPHRASE=x ./run", "SMTP_PASSPHRASE=" + r + " ./run"},
		{"rust_auth_env", "GH_AUTH=abc ./run", "GH_AUTH=" + r + " ./run"},
		{"rust_creds_env", "GCP_CREDENTIALS=abc ./run", "GCP_CREDENTIALS=" + r + " ./run"},
		{"rust_cookie_env", "SESSION_COOKIE=abc ./run", "SESSION_COOKIE=" + r + " ./run"},
		{"rust_json_escaped_pass", `{"password":"p\"w","user":"u"}`, `{"password":"` + r + `","user":"u"}`},
		{"rust_json_non_secret_kept", `{"tokens": 3, "user": "u", "path": "/x"}`, `{"tokens": 3, "user": "u", "path": "/x"}`},
		{"rust_neg_rust_log", "RUST_LOG=debug ./run", "RUST_LOG=debug ./run"},
		{"rust_neg_empty_assign", "PATH=/bin a==b KEY= x", "PATH=/bin a==b KEY= x"},
		{"rust_neg_cjk_and_prompt", "命令失败：没有这个文件 ❯ ready", "命令失败：没有这个文件 ❯ ready"},
		{"rust_cli_flags_eq", "--api_key=xyz --client-secret=q", "--api_key=" + r + " --client-secret=" + r},
		{"rust_query_token_amp", "GET /cb?token=abc&page=2", "GET /cb?token=" + r + "&page=2"},
		{"rust_export_quoted", `export GITHUB_TOKEN="abc def"; next`, `export GITHUB_TOKEN="` + r + `"; next`},
		{"rust_aws_secret_assign", "AWS_SECRET_ACCESS_KEY=wJal", "AWS_SECRET_ACCESS_KEY=" + r},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentobs.RedactString(tc.in)
			if got != tc.want {
				t.Fatalf("RedactString(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
			// Idempotence: redacting twice produces identical output.
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("RedactString not idempotent:\nonce:  %q\ntwice: %q", got, twice)
			}
		})
	}
}

func TestRedactSplitPEMKeyAcrossChunks(t *testing.T) {
	r := agentobs.Redacted
	chunk1 := "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n"
	chunk2 := "AAAAC3NzaC1lZDI1NTE5AAAA\nBBBBBBBBBBBBBBBBBBBBBBBB\n-----END OPENSSH PRIVATE KEY-----\nafter"

	c1 := agentobs.RedactString(chunk1)
	c2 := agentobs.RedactString(chunk2)
	if c1 != "before\n"+r+"\n" {
		t.Fatalf("split PEM chunk1 = %q, want %q", c1, "before\n"+r+"\n")
	}
	if c2 != r+"\nafter" {
		t.Fatalf("split PEM chunk2 = %q, want %q", c2, r+"\nafter")
	}

	proseAndEnd := "prose line\nAAAAC3NzaC1lZDI1NTE5AAAA\n-----END RSA PRIVATE KEY-----\n"
	got := agentobs.RedactString(proseAndEnd)
	if got != "prose line\n"+r+"\n" {
		t.Fatalf("lone END with preceding prose = %q, want %q", got, "prose line\n"+r+"\n")
	}
}

// Issue #24: a key shown through a TUI gutter and split across screen reads.
// agentexec redacts each screen delta, then the joined log again; no body line
// may survive either partial-key path (BEGIN without END, END without BEGIN).
func TestRedactSplitPEMWithTUIGutter(t *testing.T) {
	const begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
	const end = "-----END OPENSSH PRIVATE KEY-----"
	// Single-case rows: only the rule for rows next to a marker can catch
	// them, since a row with no marker needs both letter cases.
	body := []string{
		"AAAA+FAKE/FAKEFAKEFAKEFAKEFAKEFAKE0001",
		"AAAA+FAKE/FAKEFAKEFAKEFAKEFAKEFAKE0002",
		"AAAA+FAKE/FAKEFAKEFAKEFAKEFAKEFAKE0003",
		"AAAA+FAKE/FAKEFAKEFAKEFAKEFAKEFAKE0004",
	}
	// wrap draws the gutter around screen line s, numbered n; first marks the
	// first visible line.
	gutters := []struct {
		name string
		wrap func(first bool, n int, s string) string
	}{
		{"spaces", func(_ bool, _ int, s string) string { return "    " + s }},
		{"nbsp", func(_ bool, _ int, s string) string { return "\u00a0\u00a0" + s }}, // the old TrimSpace stripped it too
		{"crlf", func(_ bool, _ int, s string) string { return s + "\r" }},
		{"box-gutter", func(_ bool, _ int, s string) string { return "│ " + s }},
		{"box-closed", func(_ bool, _ int, s string) string { return fmt.Sprintf("│ %-40s │", s) }},
		{"heavy-box", func(_ bool, _ int, s string) string { return "┃ " + s + " ┃" }},
		{"double-box", func(_ bool, _ int, s string) string { return "║ " + s + " ║" }},
		{"ascii-box", func(_ bool, _ int, s string) string { return "| " + s + " |" }},
		{"line-number", func(_ bool, n int, s string) string { return fmt.Sprintf("%6d→%s", n, s) }},
		{"cat-n-tab", func(_ bool, n int, s string) string { return fmt.Sprintf("%6d\t%s", n, s) }},
		{"cat-n-screen", func(_ bool, n int, s string) string { return fmt.Sprintf("%6d  %s", n, s) }},
		{"bat", func(_ bool, n int, s string) string { return fmt.Sprintf("%4d │ %s", n, s) }},
		{"grep-n", func(_ bool, n int, s string) string { return fmt.Sprintf("%d:%s", n, s) }},
		// cat -n's tab after a number ending at column 7 renders as one space
		{"cat-n-wide-number", func(_ bool, n int, s string) string { return fmt.Sprintf("%d %s", 1_000_000+n, s) }},
		{"cat-n-in-bar", func(_ bool, n int, s string) string { return fmt.Sprintf("|%6d %s |", n, s) }},
		{"less-N", func(_ bool, n int, s string) string { return fmt.Sprintf("%7d %s", n, s) }},
		{"number-bar", func(_ bool, n int, s string) string { return fmt.Sprintf("%4d│%s", n, s) }},
		{"zero-padded-number", func(_ bool, n int, s string) string { return fmt.Sprintf("%06d\t%s", n, s) }}, // nl -n rz
		{"number-hook", func(_ bool, n int, s string) string { return fmt.Sprintf("%4d⎿ %s", n, s) }},
		{"hook-on-first-line", func(first bool, _ int, s string) string {
			if first {
				return "  ⎿  " + s
			}
			return "     " + s
		}},
		{"hook-and-number", func(first bool, n int, s string) string {
			if first {
				return fmt.Sprintf("  ⎿  %6d→%s", n, s)
			}
			return fmt.Sprintf("     %6d→%s", n, s)
		}},
		{"box-and-number", func(_ bool, n int, s string) string { return fmt.Sprintf("│ %4d→%-40s │", n, s) }},
	}
	for _, g := range gutters {
		t.Run("split-deltas/"+g.name, func(t *testing.T) {
			lines := append(append([]string{begin}, body...), end)
			for i := range lines {
				lines[i] = g.wrap(i == 0, 98+i, lines[i]) // line numbers 98-103: two and three digits
			}
			d1 := agentobs.RedactString(strings.Join(lines[:3], "\n")) // BEGIN + 2 body lines
			d2 := agentobs.RedactString(strings.Join(lines[3:], "\n")) // 2 body lines + END
			if log := agentobs.RedactString(d1 + "\n" + d2); strings.Contains(log, "FAKE") {
				t.Fatalf("key body survived redaction:\n%s", log)
			}
		})
		t.Run("lone-end/"+g.name, func(t *testing.T) {
			// BEGIN scrolled off: the first visible line is a body line.
			lines := append(append([]string{}, body...), end)
			for i := range lines {
				lines[i] = g.wrap(i == 0, 99+i, lines[i])
			}
			if got := agentobs.RedactString(strings.Join(lines, "\n")); strings.Contains(got, "FAKE") {
				t.Fatalf("key body survived redaction:\n%s", got)
			}
		})
	}
}

// Ordinary text stays as written, even behind a gutter right next to a lone
// BEGIN or END marker. Near a lone marker the rule takes any base64-shaped
// row, so a digest or a lone word (numbered or not) there is redacted too: the
// rows cannot be told apart without a marker on the other side.
func TestRedactPEMGutterKeepsOrdinaryText(t *testing.T) {
	r := agentobs.Redacted
	ordinary := []string{
		// = is base64 padding only at the end, so these are not key rows
		"│ BuildMode=Debug │",
		"│ ===== │",
		// a Go source listing: cat -n raw and on screen, and grep -n
		"     3\tfunc isKey(line string) bool {",
		"     4          return strings.HasPrefix(line, header)",
		"12:func isKey(line string) bool {",
		// tables, prose, a URL, a tool summary and a status line
		"│ file        │ purpose      │",
		"| name | value |",
		"    12→ hello world, this is prose",
		"    12 hello world, this is prose",
		"https://example.com/keys/id_ed25519.pub",
		"  ⎿  Read 40 lines",
		"      7 passed, 0 failed",
		"-2 ENOENT", // a signed number is not a line number
		"• Explored",
	}
	for _, line := range ordinary {
		if got := agentobs.RedactString("-----BEGIN RSA PRIVATE KEY-----\n" + line); got != r+"\n"+line {
			t.Errorf("after a lone BEGIN, %q became %q", line, got)
		}
		if got := agentobs.RedactString(line + "\n-----END RSA PRIVATE KEY-----"); got != line+"\n"+r {
			t.Errorf("before a lone END, %q became %q", line, got)
		}
	}
}

// Next to a marker a key row needs 8+ characters; only the key's last row,
// touching END or ending a BEGIN run, may be shorter (2+, padding included).
func TestRedactPEMKeyRowLengths(t *testing.T) {
	r := agentobs.Redacted
	rows := "MIIBOg+BAA/B\nAKj34GkxFhD9\nQQ==" // two 12-character rows and the short last row
	cases := []struct{ name, in, want string }{
		{"after BEGIN", "-----BEGIN RSA PRIVATE KEY-----\n" + rows + "\nDone", r + "\nDone"},
		// 1-character and 3+-padded rows are not valid base64 rows
		{"one-character row", "11axQb4\nQ\n-----END RSA PRIVATE KEY-----", "11axQb4\nQ\n" + r},
		{"three padding characters", "-----BEGIN RSA PRIVATE KEY-----\nAAAA====\nDone", r + "\nAAAA====\nDone"},
		{"before END", "Done\n" + rows + "\n-----END RSA PRIVATE KEY-----", "Done\n" + r},
		// interior rows need 8+ characters: 8 is taken, 7 stops the scan
		{"8-character rows after BEGIN", "-----BEGIN RSA PRIVATE KEY-----\nAKj34Gkx\nMIIBOg+B\nQQ==\nDone", r + "\nDone"},
		{"8-character rows before END", "Done\nAKj34Gkx\nMIIBOg+B\nQQ==\n-----END RSA PRIVATE KEY-----", "Done\n" + r},
		{"7-character row before END", "Done\nAKj34Gk\nMIIBOg+B\nQQ==\n-----END RSA PRIVATE KEY-----", "Done\nAKj34Gk\n" + r},
		// documented scope: a number, one space and a short word next to a lone
		// marker is the shape of a less -N key's short last row
		{"numbered word before END", "      7 passed\n-----END RSA PRIVATE KEY-----", r},
		{"numeric table before END", "12 304 78002451\n11 302 97032145\n-----END RSA PRIVATE KEY-----", r},
	}
	for _, c := range cases {
		if got := agentobs.RedactString(c.in); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// With no marker in the text (a middle screen read of a key), a row is key
// material only when it is one base64 token of 60+ characters, padding
// included, with both letter cases. Digests and short numbered rows stay; a
// long camelCase identifier is taken too.
func TestRedactLongKeyRowsWithoutMarker(t *testing.T) {
	r := agentobs.Redacted
	cases := []struct {
		name     string
		row      string
		redacted bool
	}{
		{"git SHA", "1f9e0c2b7a4d5e6f8091a2b3c4d5e6f708192a3b", false},
		{"sha256 hex", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", false},
		{"sha256 hex, upper case", "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08", false},
		{"44-char base64 digest", "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=", false},
		{"59-char mixed-case token", strings.Repeat("Ab+/", 14) + "Ab1", false}, // 1 character short of the rule
		{"60-char mixed-case token", strings.Repeat("Ab+/", 15), true},
		{"60 characters with padding", strings.Repeat("Ab+/", 14) + "Ab==", true},
		{"numbered short row", "12 apples", false},
		{"uniq -c row", "      7 passed", false},
		// a base64 sha512 digest is 86 characters and mixed case: taken too
		{"88-char base64 sha512 digest", "7iaw3Ur350mqGo7jwQrpkj9hiYB3Lkc/iBml1JQODbJ6wYX4oOHV+E+IvIh/1nsUNzLDBMxfqa2Ob1f1ACio/w==", true},
		{"SHA-512 manifest row (fails closed)", "12 304 7iaw3Ur350mqGo7jwQrpkj9hiYB3Lkc/iBml1JQODbJ6wYX4oOHV+E+IvIh/1nsUNzLDBMxfqa2Ob1f1ACio/w==", true},
		{"60-char camelCase identifier", "handleTerminalScreenDeltaRedactionForSplitPrivateKeyBodyRows", true},
		{"64-char key row behind a gutter", "│ " + strings.Repeat("Rk9V", 16) + " │", true},
	}
	for _, c := range cases {
		// the row first, in the middle, and last with no newline after it
		for _, in := range []string{c.row + "\nafter", "before\n" + c.row + "\nafter", "before\n" + c.row} {
			want := in
			if c.redacted {
				want = strings.Replace(in, c.row, r, 1)
			}
			if got := agentobs.RedactString(in); got != want {
				t.Errorf("%s in %q: got %q, want %q", c.name, in, got, want)
			}
		}
	}
}

// Several markerless key rows among UTF-8 and CRLF rows: each is replaced at
// its byte offset, and the text before, between and after them is kept.
func TestRedactLongKeyRowsAmongUTF8AndCRLF(t *testing.T) {
	r := agentobs.Redacted
	key1, key2 := strings.Repeat("Rk9V", 16), strings.Repeat("U1lO", 16)
	in := "naïve café ✓\r\n" + key1 + "\r\n│ résumé │\r\n" + key2 + "\r\ndone ✓"
	want := "naïve café ✓\r\n" + r + "\n│ résumé │\r\n" + r + "\ndone ✓"
	if got := agentobs.RedactString(in); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// RedactString on a log at the result cap, as agentexec redacts it at finish.
// Run with GOMEMLIMIT=512MiB, as spawn-node.service does.
func BenchmarkRedactStringMaxLog(b *testing.B) {
	fill := func(lines ...string) string {
		unit := strings.Join(lines, "\n") + "\n"
		return strings.Repeat(unit, proto.MaxResultLog/len(unit)+1)[:proto.MaxResultLog]
	}
	for _, c := range []struct {
		name string
		log  func() string
	}{
		{"blank-lines", func() string { return strings.Repeat("\n", proto.MaxResultLog) }},
		{"mixed-text", func() string {
			return fill("⏺ Read the redaction code and the failing test.",
				"  ⎿  Read 778 lines (ctrl+r to expand)",
				"     12→func pemBlocks(text string) string {",
				"│ file        │ purpose                        │",
				"commit 1f9e0c2b7a4d5e6f8091a2b3c4d5e6f708192a3b",
				"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  spawn-node",
				"ok  \tgithub.com/thinkseek/spawn-node/agentobs\t0.591s",
				`{"event":"output_delta","summary":"Build finished in 12.3 s","origins":["herdr_pty"]}`,
				"See https://github.com/thinkseek/spawn-node/pull/27 for the review.",
				"")
		}},
		{"200-char-lines", func() string {
			return fill(strings.Repeat("The Quick brown Fox jumps over the lazy Dog. ", 5)[:199])
		}},
	} {
		b.Run(c.name, func(b *testing.B) {
			log := c.log()
			b.SetBytes(int64(len(log)))
			for b.Loop() {
				_ = agentobs.RedactString(log)
			}
		})
	}
}

func TestTailUTF8AndOutputDeltaSummaryKeepsTail(t *testing.T) {
	// Multi-byte UTF-8 boundary check: "é" is 2 bytes, "中" is 3 bytes.
	s := strings.Repeat("a", 10) + "中" + strings.Repeat("b", 5)
	got := agentobs.TailUTF8(s, 7) // 5 'b' + 2 bytes of "中" -> skips incomplete rune, keeps "bbbbb"
	if got != "bbbbb" {
		t.Fatalf("TailUTF8 mid-rune = %q, want bbbbb", got)
	}
	got2 := agentobs.TailUTF8(s, 8) // 5 'b' + 3 bytes of "中" -> keeps "中bbbbb"
	if got2 != "中bbbbb" {
		t.Fatalf("TailUTF8 exact-rune = %q, want 中bbbbb", got2)
	}

	longScreen := "OLD_PREFIX_" + strings.Repeat("x", 1500) + "_NEW_TAIL_MARKER"
	ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
		BootID:    strings.Repeat("a", 32),
		Terminal:  "t7",
		Fidelity:  "screen_only",
		EventKind: "output_delta",
		Summary:   longScreen,
		Seq:       3,
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := *ev.Kind.Detail.Summary
	if strings.Contains(sum, "OLD_PREFIX") || !strings.HasSuffix(sum, "_NEW_TAIL_MARKER") {
		t.Fatalf("output_delta summary did not keep newest tail: %q", sum)
	}
}

func makeObsEntry(t *testing.T, bootID, term, key string, seq uint64) proto.AgentEventEntry {
	t.Helper()
	ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
		BootID:       bootID,
		Terminal:     term,
		Fidelity:     "screen_only",
		Origins:      []string{"herdr_pty"},
		EventKind:    "output_delta",
		Summary:      fmt.Sprintf("ev-%s-%d", key, seq),
		ObservedAtMs: 1700000000000 + int64(seq),
		Seq:          seq,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestPusherQueueCapDropsOldestAndCountsDrops(t *testing.T) {
	signer := newTestSigner(t)
	cs, err := agentobs.OpenCursorStore(filepath.Join(t.TempDir(), agentobs.CursorsFile))
	if err != nil {
		t.Fatal(err)
	}
	pusher, err := agentobs.NewPusher(agentobs.PusherConfig{
		CellID:              "c0",
		Cursors:             cs,
		MaxQueuePerTerminal: 5,
		Signer:              signer,
	})
	if err != nil {
		t.Fatal(err)
	}

	var entries []proto.AgentEventEntry
	for i := 1; i <= 8; i++ {
		entries = append(entries, makeObsEntry(t, signer.bootID, "t1", fmt.Sprintf("k%d", i), uint64(i)))
	}
	if err := pusher.Enqueue("t1", "screen_only", "k8", entries...); err != nil {
		t.Fatal(err)
	}
	if got := pusher.Pending("t1"); got != 5 {
		t.Fatalf("Pending(t1) = %d, want 5", got)
	}
	if dropped := pusher.DroppedCount(); dropped != 3 {
		t.Fatalf("DroppedCount() = %d, want 3", dropped)
	}

	// Enqueue 2 more -> total dropped should be 5.
	if err := pusher.Enqueue("t1", "screen_only", "k10",
		makeObsEntry(t, signer.bootID, "t1", "k9", 9),
		makeObsEntry(t, signer.bootID, "t1", "k10", 10),
	); err != nil {
		t.Fatal(err)
	}
	if dropped := pusher.DroppedCount(); dropped != 5 {
		t.Fatalf("DroppedCount() after 2nd enqueue = %d, want 5", dropped)
	}
}

func TestPusherRefusalsBackoff401_403_StaleBoot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		errStr string
	}{
		{"401", http.StatusUnauthorized, "unauthorized"},
		{"403", http.StatusForbidden, "revoked"},
		{"stale_boot", http.StatusConflict, "stale_boot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
			primPub := primPriv.Public().(ed25519.PublicKey)
			signer := newTestSigner(t)

			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				nowMs := uint64(time.Now().UnixMilli())
				env := proto.Envelope{NodeID: r.Header.Get(proto.HeaderNodeID), BootID: r.Header.Get(proto.HeaderNodeBoot)}
				env.Seq, _ = proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
				body, _ := json.Marshal(map[string]any{"v": 1, "error": tc.errStr, "server_time_ms": nowMs})
				hdr, _ := proto.SignResponse(primPriv, env, tc.status, nowMs, body)
				for k, vals := range hdr {
					w.Header()[k] = vals
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write(body)
			}))
			defer srv.Close()

			gw, _ := transport.ParseGateway(srv.URL, srv.Client())
			pusher, err := agentobs.NewPusher(agentobs.PusherConfig{
				Gateway: gw,
				Signer:  signer,
				Primary: primPub,
				CellID:  "c0",
				Backoff: transport.BackoffPolicy{Base: 2 * time.Second, Cap: 10 * time.Second, MaxShift: 3},
			})
			if err != nil {
				t.Fatal(err)
			}
			ev := makeObsEntry(t, signer.bootID, "t1", "k1", 1)
			if err := pusher.Enqueue("t1", "screen_only", ev.SourceEventID, ev); err != nil {
				t.Fatal(err)
			}

			// First Pass hits server once and sets exponential backoff.
			pusher.Pass(context.Background())
			// Subsequent immediate Pass calls must skip due to backoff (no tight retry spin).
			pusher.Pass(context.Background())
			pusher.Pass(context.Background())

			if got := hits.Load(); got != 1 {
				t.Fatalf("hits = %d, want 1 (subsequent Passes must respect backoff on %s)", got, tc.name)
			}
			if snap := pusher.TelemetrySnapshot(); snap.BackoffEvents == 0 {
				t.Fatalf("expected BackoffEvents > 0 for %s", tc.name)
			}
		})
	}
}

func TestPusherConcurrentPassAndFlushNoLostEventsOrCursorRewind(t *testing.T) {
	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	primPub := primPriv.Public().(ed25519.PublicKey)
	signer := newTestSigner(t)

	var (
		mu       sync.Mutex
		inFlight int
		maxConc  int
		seenIDs  []string
		seqKeys  []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inFlight++
		if inFlight > maxConc {
			maxConc = inFlight
		}
		mu.Unlock()

		time.Sleep(15 * time.Millisecond)
		body, _ := io.ReadAll(r.Body)
		push, err := proto.ParseAgentEventsPush(body)
		if err != nil {
			t.Fatalf("ParseAgentEventsPush: %v", err)
		}

		mu.Lock()
		for _, ev := range push.Events {
			seenIDs = append(seenIDs, ev.SourceEventID)
		}
		if push.LatestKey != "" {
			seqKeys = append(seqKeys, push.LatestKey)
		}
		inFlight--
		mu.Unlock()

		nowMs := uint64(time.Now().UnixMilli())
		env := proto.Envelope{NodeID: r.Header.Get(proto.HeaderNodeID), BootID: r.Header.Get(proto.HeaderNodeBoot)}
		env.Seq, _ = proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		ans, _ := json.Marshal(proto.AgentEventsAnswer{
			V: 1, ServerTimeMs: nowMs, TerminalAddress: "n252/t1",
			Received: uint64(len(push.Events)), Inserted: uint64(len(push.Events)),
		})
		hdr, _ := proto.SignResponse(primPriv, env, 200, nowMs, ans)
		for k, vals := range hdr {
			w.Header()[k] = vals
		}
		w.WriteHeader(200)
		_, _ = w.Write(ans)
	}))
	defer srv.Close()

	gw, _ := transport.ParseGateway(srv.URL, srv.Client())
	cs, _ := agentobs.OpenCursorStore(filepath.Join(t.TempDir(), agentobs.CursorsFile))
	pusher, err := agentobs.NewPusher(agentobs.PusherConfig{
		Gateway:       gw,
		Signer:        signer,
		Primary:       primPub,
		CellID:        "c0",
		Cursors:       cs,
		FlushInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	var runWG sync.WaitGroup
	runWG.Add(1)
	go func() {
		defer runWG.Done()
		pusher.Run(runCtx)
	}()

	const total = 40
	var wantIDs []string
	var lastID string
	for i := 1; i <= total; i++ {
		ev := makeObsEntry(t, signer.bootID, "t1", fmt.Sprintf("c%02d", i), uint64(i))
		wantIDs = append(wantIDs, ev.SourceEventID)
		lastID = ev.SourceEventID
		if err := pusher.Enqueue("t1", "screen_only", ev.SourceEventID, ev); err != nil {
			t.Fatal(err)
		}
		if i%10 == 0 {
			fCtx, fCancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := pusher.FlushTerminal(fCtx, "t1"); err != nil {
				fCancel()
				t.Fatalf("FlushTerminal(%d): %v", i, err)
			}
			fCancel()
		}
		time.Sleep(3 * time.Millisecond)
	}

	fCtx, fCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := pusher.FlushTerminal(fCtx, "t1"); err != nil {
		fCancel()
		t.Fatalf("final FlushTerminal: %v", err)
	}
	fCancel()
	cancelRun()
	runWG.Wait()

	mu.Lock()
	defer mu.Unlock()
	if maxConc > 1 {
		t.Fatalf("concurrent in-flight requests for same terminal = %d, want <= 1", maxConc)
	}
	if len(seenIDs) != len(wantIDs) {
		t.Fatalf("pushed %d events, want %d (dropped or duplicated under concurrent flush)", len(seenIDs), len(wantIDs))
	}
	seenSet := map[string]bool{}
	for _, id := range seenIDs {
		seenSet[id] = true
	}
	for _, id := range wantIDs {
		if !seenSet[id] {
			t.Fatalf("lost event %q during concurrent Pass + FlushTerminal + Enqueue", id)
		}
	}
	cur, ok := cs.Get("t1")
	if !ok || cur.LatestKey != lastID {
		t.Fatalf("final cursor = (%v, %+v), want LatestKey=%q", ok, cur, lastID)
	}
}
