package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var traceT0 = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func span(ago time.Duration, op string, ms float64, status string) string {
	return fmt.Sprintf(`{"ts":%q,"op":%q,"dur_ms":%g,"status":%q}`, traceT0.Add(-ago).Format(time.RFC3339Nano), op, ms, status)
}

func runTrace(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	old := traceNow
	traceNow = func() time.Time { return traceT0 }
	t.Cleanup(func() { traceNow = old })
	var out, errb bytes.Buffer
	code := run(append([]string{"trace", "summary"}, args...), strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestTraceSummaryAggregatesAndSorts(t *testing.T) {
	var lines []string
	for i := 1; i <= 20; i++ {
		lines = append(lines, span(time.Minute, "cas.fetch", float64(i), "ok"))
	}
	lines = append(lines,
		span(time.Minute, "cas.fetch", 100, "error"),
		"spawn-node: 2026/12/08 11:59:00 "+span(2*time.Minute, "gate.prepare", 400, "interrupted"), // log prefix
		span(time.Minute, "gate.prepare", 200, "ok"),
		span(time.Minute, "rpc.beat", 5, "ok"),
		span(2*time.Hour, "rpc.beat", 9999, "ok"), // outside --since 30m
		`{"op":"rpc.beat","dur_ms":7}`,            // no ts: outside any window
		"plain log line",
		`{"ts":"2026-12-08T11:59:00Z","op":"x"}`, // no dur_ms
		`{"ts":"2026-12-08T11:59:00Z","op":"x","dur_ms":-1}`,
		"",
		`{"ts":"2026-12-08T11:59:00Z","op":"cas.fetch","dur_`, // truncated tail, no newline
	)
	code, out, errb := runTrace(t, strings.Join(lines, "\n"), "--json")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errb)
	}
	var sum traceSummary
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatal(err, out)
	}
	want := []TraceSpanSummary{
		{Op: "gate.prepare", Count: 2, Interrupted: 1, P50Ms: 200, P95Ms: 400, MaxMs: 400, TotalMs: 600},
		{Op: "cas.fetch", Count: 21, Errs: 1, P50Ms: 11, P95Ms: 20, MaxMs: 100, TotalMs: 310},
		{Op: "rpc.beat", Count: 1, P50Ms: 5, P95Ms: 5, MaxMs: 5, TotalMs: 5},
	}
	if sum.Spans != 24 || sum.Skipped != 4 || sum.Since != "30m0s" || fmt.Sprint(sum.Ops) != fmt.Sprint(want) {
		t.Fatalf("got %+v\nwant ops %+v", sum, want)
	}

	// --since 0 keeps every span, ts or not; --limit keeps the hottest.
	_, out, _ = runTrace(t, strings.Join(lines, "\n"), "--json", "--since", "0", "--limit", "1")
	sum = traceSummary{}
	json.Unmarshal([]byte(out), &sum)
	if sum.Spans != 26 || len(sum.Ops) != 1 || sum.Ops[0].Op != "rpc.beat" || sum.Ops[0].TotalMs != 10011 {
		t.Fatalf("since 0: %+v", sum)
	}
}

func TestTraceSummaryFilesTextAndErrors(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "trace.jsonl"), filepath.Join(dir, "trace.jsonl.1")
	os.WriteFile(a, []byte(span(time.Second, "op", 3, "ok")+"\n"), 0o600)
	// A line over the cap is skipped whole, and the next one still counts.
	os.WriteFile(b, []byte(`{"op":"big","pad":"`+strings.Repeat("x", maxTraceLine)+`"}`+"\n"+span(time.Second, "op", 1, "ok")+"\n"), 0o600)
	code, out, _ := runTrace(t, "", a, b)
	if code != exitOK || !strings.Contains(out, "spans=2 skipped=1") || !strings.Contains(out, "op ") || strings.Contains(out, "big") {
		t.Fatalf("text: %d\n%s", code, out)
	}
	code, out, _ = runTrace(t, "", "--json")
	if code != exitOK || !strings.Contains(out, `"ops": []`) {
		t.Fatalf("empty stdin: %d %s", code, out)
	}
	if code, _, errb := runTrace(t, "", filepath.Join(dir, "missing")); code != exitFailure || !strings.Contains(errb, "missing") {
		t.Fatalf("missing file: %d %s", code, errb)
	}
	for _, args := range [][]string{{"--since", "-1m"}, {"--limit", "-1"}} {
		if code, _, _ := runTrace(t, "", args...); code != exitUsage {
			t.Fatalf("%v: %d", args, code)
		}
	}
	var errb bytes.Buffer
	if code := run([]string{"trace"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("bare trace: %d", code)
	}
}
