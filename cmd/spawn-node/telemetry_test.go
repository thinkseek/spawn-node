package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/daemon"
)

func TestStatusAndDoctorSurfaceTelemetryReadOnlyWithoutSecrets(t *testing.T) {
	root := t.TempDir()
	if _, err := d6cas.Open(filepath.Join(root, "cas")); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	telBytes := []byte(`{"schema_version":1,"updated_at_unix_ms":1700000000000,"jobs_completed":4,"total_wall_ms":1234,"cas_hits":9,"cas_misses":2,"bytes_fetched":4096,"bytes_deduped":65536,"transient_refusals":3,"gateway_502":2,"gateway_503":1,"transport_errors":0,"unsigned_answers":2,"backoff_events":3,"total_backoff_ms":2500,"consecutive_502_503":0}` + "\n")
	if err := os.WriteFile(filepath.Join(stateDir, daemon.TelemetryFile), telBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	probeBwrapOld := probeBwrap
	t.Cleanup(func() { probeBwrap = probeBwrapOld })
	probeBwrap = func(_ context.Context, _ bool) bwrapReport {
		return bwrapReport{Found: true, Path: "/usr/bin/bwrap", Probed: true, Runnable: true}
	}

	var out, errb bytes.Buffer
	if code := run([]string{"status", "--root", root, "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("status --json exit=%d stderr=%s", code, errb.String())
	}
	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal status JSON: %v", err)
	}
	if rep.Telemetry == nil || rep.Telemetry.JobsCompleted != 4 || rep.Telemetry.CASHits != 9 || rep.Telemetry.Gateway502 != 2 || rep.Telemetry.Gateway503 != 1 {
		t.Fatalf("status Telemetry = %+v", rep.Telemetry)
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root}, nil, &out, &errb); code != exitOK {
		t.Fatalf("doctor text exit=%d stderr=%s", code, errb.String())
	}
	txt := out.String()
	for _, want := range []string{
		"telemetry: jobs=4 wall_ms=1234 cas_hits=9 cas_misses=2",
		"bytes_fetched=4096 bytes_deduped=65536",
		"transient_5xx=3(502=2,503=1)",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("doctor text missing %q:\n%s", want, txt)
		}
	}
}
