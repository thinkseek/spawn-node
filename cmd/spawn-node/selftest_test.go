package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSelftestHelp(t *testing.T) {
	for _, fl := range []string{"--help", "-h"} {
		var out, errb bytes.Buffer
		if code := run([]string{"selftest", fl}, nil, &out, &errb); code != exitOK {
			t.Fatalf("selftest %s exit=%d, want %d; stderr=%s", fl, code, exitOK, errb.String())
		}
		if errb.Len() != 0 {
			t.Fatalf("selftest %s wrote unexpected stderr: %s", fl, errb.String())
		}
		txt := out.String()
		for _, want := range []string{"spawn-node selftest", "-json", "-timeout"} {
			if !strings.Contains(txt, want) {
				t.Fatalf("selftest %s output missing %q:\n%s", fl, want, txt)
			}
		}
	}
}

func TestSelftestUsageErrors(t *testing.T) {
	cases := [][]string{
		{"selftest", "--bogus-flag"},
		{"selftest", "positional"},
		{"selftest", "--timeout", "0s"},
		{"selftest", "--timeout", "-1s"},
	}
	for _, args := range cases {
		var out, errb bytes.Buffer
		if code := run(args, nil, &out, &errb); code != exitUsage {
			t.Errorf("%v: exit=%d, want %d; stderr=%s", args, code, exitUsage, errb.String())
		}
	}
}

func TestSelftestJSONPasses(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"selftest", "--json", "--timeout", "15s"}, nil, &out, &errb)
	if code != exitOK {
		t.Fatalf("selftest --json exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errb.String())
	}
	var rep selftestReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode selftest JSON: %v\n%s", err, out.String())
	}
	if !rep.OK || rep.Status != selftestPass {
		t.Fatalf("expected passing report, got %+v", rep)
	}
	wantNames := []string{
		"cas_singleflight_dedup",
		"transport_isolation",
		"error_wrapping_fidelity",
		"multi_repo_warm_bases",
	}
	if len(rep.Checks) != len(wantNames) {
		t.Fatalf("got %d checks, want %d: %+v", len(rep.Checks), len(wantNames), rep.Checks)
	}
	byName := make(map[string]selftestCheck, len(rep.Checks))
	for i, c := range rep.Checks {
		if c.Name != wantNames[i] {
			t.Fatalf("check[%d].Name = %q, want %q", i, c.Name, wantNames[i])
		}
		if !c.OK || c.Status != selftestPass || c.Error != "" {
			t.Fatalf("check %s failed: %+v", c.Name, c)
		}
		byName[c.Name] = c
	}

	dedup := byName["cas_singleflight_dedup"].Metrics
	if dedup["http_fetches"] != float64(1) || dedup["cas_hits"] != float64(7) ||
		dedup["misses"] != float64(1) || dedup["partial_leaks"] != float64(0) {
		t.Fatalf("unexpected cas_singleflight_dedup metrics: %+v", dedup)
	}

	iso := byName["transport_isolation"].Metrics
	if iso["isolated_transport"] != true || iso["errors"] != float64(0) {
		t.Fatalf("unexpected transport_isolation metrics: %+v", iso)
	}
	if hb, ok := iso["heartbeats_ok"].(float64); !ok || hb < 3 {
		t.Fatalf("unexpected heartbeats_ok: %+v", iso)
	}

	wrap := byName["error_wrapping_fidelity"].Metrics
	if wrap["fetch_failed_code"] != "fetch_failed" ||
		wrap["digest_mismatch_code"] != "digest_mismatch" ||
		wrap["errors_as_preserved"] != true {
		t.Fatalf("unexpected error_wrapping_fidelity metrics: %+v", wrap)
	}

	warm := byName["multi_repo_warm_bases"].Metrics
	if warm["warm_bases_count"] != float64(1) || warm["validate_heartbeat_ok"] != true {
		t.Fatalf("unexpected multi_repo_warm_bases metrics: %+v", warm)
	}
}

func TestSelftestTextPasses(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"selftest", "--timeout", "15s"}, nil, &out, &errb)
	if code != exitOK {
		t.Fatalf("selftest text exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errb.String())
	}
	txt := out.String()
	for _, want := range []string{
		"selftest: ok=true status=pass",
		"[PASS] cas_singleflight_dedup",
		"[PASS] transport_isolation",
		"[PASS] error_wrapping_fidelity",
		"[PASS] multi_repo_warm_bases",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("text output missing %q:\n%s", want, txt)
		}
	}
}

func TestSelftestExpiredTimeoutFailsCleanly(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"selftest", "--json", "--timeout", "1ns"}, nil, &out, &errb)
	if code != exitFailure {
		t.Fatalf("selftest expired exit=%d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFailure, out.String(), errb.String())
	}
	var rep selftestReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode failed selftest JSON: %v\n%s", err, out.String())
	}
	if rep.OK || rep.Status != selftestFail || len(rep.Checks) != 4 {
		t.Fatalf("expected failing 4-check report, got %+v", rep)
	}
}
